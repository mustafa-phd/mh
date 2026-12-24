use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use marbhttp_body::{decode_chunked_with, BodyConfig, BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder, Step};
use marbhttp_body_secure::{decode_secure_chunked_with, SecureBodyConfig, SecureBodyDecoder, SecureChunkedDecoder, SecureClDecoder, SecureCloseDelimitedDecoder};

#[cfg(kani)]
mod kani_proofs;
pub mod parser_competitors;
pub mod timing;
pub use timing::{bench_ns_per_iter, median};

#[macro_export]
macro_rules! items { ($($i:item)*) => {$($i)*}; }
macro_rules! ensure { ($c:expr, $($a:tt)+) => { if !($c) { return Err(format!($($a)+)); } }; }
macro_rules! eager_len { ($($n:ident, $c:ty, $f:ident);*) => {$(#[inline] pub fn $n(w: &[u8], cfg: &$c) -> usize { let mut n = 0; $f(black_box(w), cfg, |s| n += s.len()).unwrap(); n })*}; }
macro_rules! pub_structs { ($($n:ident: $($f:ident: $t:ty),+);* $(;)?) => {$(#[derive(Debug, Clone, PartialEq)] pub struct $n { $(pub $f: $t),+ })*}; }
macro_rules! impl_sd {
    ($($ty:ty => $a:expr $(, $e:tt)?);* $(;)?) => {$(impl StepDecoder for $ty { const ADVANCE_ON_DATA_BOUNDARY: bool = $a; #[inline] fn step_slice<'a>(&mut self, b: &'a [u8]) -> Step<'a> { self.step(b).unwrap() } $(impl_sd!(@e $e);)? })*};
    (@e eof) => { #[inline] fn finish_eof_ok(&mut self) { self.finish_eof().unwrap(); } #[inline] fn is_done_ok(&self) -> bool { self.is_done() } };
}

items! {
    pub const SCHEMA_VERSION: u32 = 1;
    pub const DEFAULT_MAX_REGRESSION_PCT: f64 = 5.0;
    pub const DEFAULT_MIN_DELTA_NS: f64 = 1.5;
    pub const REQ_B430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";
    pub trait DiffReport { fn has_failures(&self) -> bool; fn exit_code(&self) -> ExitCode { [ExitCode::SUCCESS, ExitCode::FAILURE][usize::from(self.has_failures())] } }
    pub trait StepDecoder { const ADVANCE_ON_DATA_BOUNDARY: bool; fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a>; #[inline] fn finish_eof_ok(&mut self) {} #[inline] fn is_done_ok(&self) -> bool { true } }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum BenchRole { #[default] Gated, Reference }
    impl BenchRole { pub const fn as_str(self) -> &'static str { ["reference", "gated"][self.is_gated() as usize] } pub const fn is_gated(self) -> bool { matches!(self, Self::Gated) } }
    impl BenchReport { pub fn new(binary: impl Into<String>) -> Self { Self { binary: binary.into(), schema_version: SCHEMA_VERSION, results: Vec::new() } } pub fn push_with_role(&mut self, k: impl Into<String>, pb: usize, ns: f64, role: BenchRole) { self.results.push(BenchEntry { key: k.into(), payload_bytes: pb, ns_per_iter: ns, role }); } }
    impl Default for BaselineCli { fn default() -> Self { Self { json: false, save_baseline: None, compare_baseline: None, max_regression_pct: DEFAULT_MAX_REGRESSION_PCT, min_delta_ns: DEFAULT_MIN_DELTA_NS, gate_all: false, help: false } } }
    pub struct TableRunner { pub print_table: bool, label_w: usize, wu: Duration, rd: Duration, rounds: usize, batch: usize, pub report: BenchReport }
    impl TableRunner {
        pub fn new(bin: &str, print_table: bool, label_w: usize, wu: Duration, rd: Duration, rounds: usize, batch: usize) -> Self { Self { print_table, label_w, wu, rd, rounds, batch, report: BenchReport::new(bin) } }
        pub fn banner(&self, title: &str, width: usize) { if self.print_table { println!("{title}\n{}", "-".repeat(width)); } }
        pub fn run(&mut self, key: &str, label: &str, bytes: usize, mult: usize, f: impl FnMut() -> usize) {
            let ns = bench_ns_per_iter(self.wu, self.rd, self.rounds, (self.batch * mult).max(1), f);
            if self.print_table { let (g, o, w) = (gib_per_sec(bytes, ns), if ns > 0.0 { 1000.0 / ns } else { 0.0 }, self.label_w); println!("{label:<w$} {bytes:>6} B | {ns:>8.1} ns/op | {o:>7.2} Mops/s | {g:>6.2} GiB/s"); }
            self.report.push_with_role(key, bytes, ns, BenchRole::Gated);
        }
    }
    pub const fn is_tchar(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~') }
    pub fn gib_per_sec(bytes: usize, ns: f64) -> f64 { if ns > 0.0 { bytes as f64 / (ns * 1.073_741_824) } else { 0.0 } }
    pub fn die_arg<T>(e: impl std::fmt::Display) -> T { eprintln!("error: {e}"); std::process::exit(2); }
    #[inline] pub fn parse_marb_normal(b: &[u8], o: &mut marbhttp_header::span::Request) -> usize { marbhttp_header::span::parse_request(b, o).map_or(0, |n| n + o.count) }
    #[inline] pub fn parse_marb_secure(b: &[u8], o: &mut marbhttp_header::span::Request) -> usize { if let Ok(marbhttp_header::span::SecureStatus::Complete(s)) = marbhttp_header::span::parse_request_secure_default(b, o) { s.consumed + s.header_count } else { 0 } }
    #[inline] pub fn parse_marb_lazy(b: &[u8]) -> usize { marbhttp_header::lazy::parse_head(b).map_or(0, |(h, n)| n + h.headers_end as usize) }
    #[inline] pub fn parse_marb_lazy_host(b: &[u8]) -> usize { marbhttp_header::lazy::parse_head(b).map_or(0, |(h, n)| n + marbhttp_header::lazy::get_header(b, &h, b"Host").map_or(0, |s| s.len as usize)) }
    #[inline] pub fn parse_marb_range(v: &[u8]) -> usize { let mut sp = [marbhttp_header::range::ByteRangeSpec::From(0); 8]; marbhttp_header::range::parse_byte_ranges_into(v, &mut sp).map_or(0, |n| { let _ = black_box(&sp[..n]); n }) }
    #[inline] pub fn parse_httparse(b: &[u8]) -> usize { let mut hs = [httparse::EMPTY_HEADER; 64]; let mut r = httparse::Request::new(&mut hs); if let Ok(httparse::Status::Complete(n)) = r.parse(b) { n + r.headers.len() } else { 0 } }
    #[inline] pub fn run_step_full<D: StepDecoder>(mut d: D, b: &[u8]) -> (usize, usize, &[u8]) { run_step_full_mut::<false, D>(&mut d, b) }
    #[inline] pub fn run_step_full_mut<'a, const E: bool, D: StepDecoder>(d: &mut D, b: &'a [u8]) -> (usize, usize, &'a [u8]) {
        let (mut p, mut n) = (0, 0);
        loop { match d.step_slice(&b[p..]) { Step::Data { data, consumed } => (p, n) = (p + consumed, n + black_box(data).len()), Step::End { trailers, consumed } => return (d.finish_eof_ok(), (n, p + consumed, black_box(trailers))).1, Step::Incomplete { consumed } if E && p + consumed == b.len() => return (d.finish_eof_ok(), (n, p + consumed, &[][..])).1, Step::Incomplete { .. } => panic!("unexpected Incomplete on full buffer") } }
    }
    pub fn build_chunked_payload(nchunks: usize, size: usize) -> (Vec<u8>, usize) {
        let mut v = Vec::new();
        for c in 0..nchunks { let _ = write!(v, "{size:x}{}\r\n", if c == 0 { ";ext=1" } else { "" }); v.extend((0..size).map(|i| b'a' + ((i + c) % 26) as u8).chain(*b"\r\n")); }
        v.extend_from_slice(b"0\r\n\r\n"); (v, nchunks * size)
    }
    pub fn build_chunked_payload_with_trailers(n: usize, sz: usize, tr: &[u8]) -> (Vec<u8>, usize) { let (mut v, body) = build_chunked_payload(n, sz); v.truncate(v.len() - 2); v.extend(tr.iter().chain(b"\r\n")); (v, body) }
    pub fn build_http_request_payloads(med: &'static str, pico: bool) -> Vec<(&'static str, Vec<u8>)> {
        let mut hdr40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
        (0..38).for_each(|i| _ = write!(hdr40, "X-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n"));
        hdr40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");
        let (mut big, rep) = (b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\n".to_vec(), "abcdefghijklmnopqrstuvwxyz0123456789".repeat(12));
        (0..8).for_each(|i| _ = write!(big, "Cookie: c{i}={rep}\r\n"));
        big.extend_from_slice(b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n");
        let mut out = vec![
            ("tiny", b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()),
            ("small", b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n".to_vec()),
            (med, b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n".to_vec()),
            ("b430", REQ_B430.to_vec()),
            ("browser", b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\nX-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n".to_vec()),
        ];
        if pico { out.push(("pico", b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.kittyhell.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: wp_ozh_wsa_visits=2; wp_ozh_wsa_visit_lasttime=xxxxxxxxxx; __utma=xxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.x; __utmz=xxxxxxxxx.xxxxxxxxxx.x.x.utmccn=(referral)|utmcsr=reader.livedoor.com|utmcct=/reader/|utmcmd=referral\r\n\r\n".to_vec())); }
        out.extend([("hdr40", hdr40), ("big", big)]); out
    }
    impl BaselineCli {
        pub fn has_baseline_flags(&self) -> bool { self.json || self.save_baseline.is_some() || self.compare_baseline.is_some() || self.gate_all }
        pub fn try_consume_flag(&mut self, args: &[String], idx: &mut usize) -> Result<bool, String> {
            let a = args[*idx].as_str();
            let (fl, inl) = a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)));
            let mut val = || inl.map(Ok).unwrap_or_else(|| { *idx += 1; args.get(*idx).map(String::as_str).ok_or_else(|| format!("{fl} requires a value")) });
            let path = |v: &str| (!v.is_empty()).then(|| PathBuf::from(v)).ok_or_else(|| format!("{fl} cannot be empty"));
            let num = |v: &str| v.parse::<f64>().ok().filter(|&x| x.is_finite() && x >= 0.0).ok_or_else(|| format!("{fl} expects a finite non-negative number, got '{v}'"));
            match fl {
                "--json" if inl.is_none() => self.json = true, "--gate-all" if inl.is_none() => self.gate_all = true, "--help" | "-h" if inl.is_none() => self.help = true,
                "--save-baseline" => self.save_baseline = Some(path(val()?)?), "--compare-baseline" => self.compare_baseline = Some(path(val()?)?),
                "--max-regression-pct" => self.max_regression_pct = num(val()?)?, "--min-delta-ns" => self.min_delta_ns = num(val()?)?,
                _ => return Ok(false),
            }
            Ok(true)
        }
    }
    pub fn baseline_usage_options() -> &'static str { "  --json                        Emit deterministic JSON results to stdout instead of tables.\n  --save-baseline <path>        Write deterministic JSON baseline snapshot to <path>.\n  --compare-baseline <path>     Compare current run against baseline JSON at <path>.\n  --max-regression-pct <f64>    Max allowed % slowdown before failing (default: 5.0).\n  --min-delta-ns <f64>          Min absolute ns slowdown floor before failing (default: 1.5).\n  --gate-all                    Also gate reference rows (competitors/synthetic) against thresholds.\n  -h, --help                    Print this help message and exit." }
    pub fn parse_baseline_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<BaselineCli, String> {
        let (args, mut cli, mut i): (Vec<String>, _, _) = (args.into_iter().map(|s| s.as_ref().to_string()).collect(), BaselineCli::default(), 0);
        while i < args.len() { ensure!(cli.try_consume_flag(&args, &mut i)?, "unknown argument '{}'", args[i]); i += 1; }
        Ok(cli)
    }
    pub fn init_baseline_cli(binary: &str) -> Option<(BaselineCli, Option<BenchReport>)> {
        let cli = parse_baseline_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
        if cli.help { return (println!("Usage: {binary} [OPTIONS]\n\nOptions:\n{}", baseline_usage_options()), None).1; }
        Some((cli.clone(), preload_baseline(&cli, binary).unwrap_or_else(die_arg)))
    }
    pub fn parse_help_only<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<bool, String> {
        let mut help = false;
        for a in args { match a.as_ref() { "-h" | "--help" => help = true, o => return Err(format!("unknown argument '{o}'")) } }
        Ok(help)
    }
    pub fn run_help_only_bin<R: DiffReport>(bin: &str, run: impl FnOnce() -> R) -> ExitCode {
        if parse_help_only(std::env::args().skip(1)).unwrap_or_else(die_arg) { println!("Usage: {bin} [OPTIONS]\n\nOptions:\n  -h, --help    Print this help message and exit."); return ExitCode::SUCCESS; }
        run().exit_code()
    }
    #[derive(Debug, Clone, Default)] pub struct ProtoCli { pub tsv: bool, pub export_payloads: Option<PathBuf>, pub base: BaselineCli }
    pub fn parse_proto_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> Result<ProtoCli, String> {
        let (args, mut cli, mut i): (Vec<String>, _, _) = (args.into_iter().map(|s| s.as_ref().to_string()).collect(), ProtoCli::default(), 0);
        while i < args.len() {
            let a = args[i].as_str();
            let (fl, inl) = a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)));
            match fl {
                "--tsv" if inl.is_none() => cli.tsv = true,
                "--export-payloads" => {
                    let v = inl.map(Ok).unwrap_or_else(|| { i += 1; args.get(i).map(String::as_str).ok_or("--export-payloads requires a non-empty directory") })?;
                    ensure!(!v.is_empty(), "--export-payloads cannot be empty");
                    cli.export_payloads = Some(PathBuf::from(v));
                }
                _ => ensure!(cli.base.try_consume_flag(&args, &mut i)?, "unknown argument '{}'", args[i]),
            }
            i += 1;
        }
        ensure!(!(cli.tsv && cli.base.json), "--tsv and --json are mutually exclusive");
        Ok(cli)
    }
    pub fn init_proto_cli(binary: &str) -> Option<(ProtoCli, Option<BenchReport>)> {
        let cli = parse_proto_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
        if cli.base.help { return (println!("Usage: {binary} [OPTIONS]\n\nOptions:\n  --tsv                         Emit tab-separated rows (workload\\tns_per_op\\tgibs) to stdout.\n  --export-payloads <dir>       Export binary wire payloads + manifest.tsv to <dir>.\n{}", baseline_usage_options()), None).1; }
        let pre = preload_baseline(&cli.base, binary).unwrap_or_else(die_arg);
        Some((cli, pre))
    }
    pub fn run_proto_bin<P>(binary: &str, label_w: usize, build: impl FnOnce() -> P, verify: impl FnOnce(&P), export: impl FnOnce(&Path, &P) -> Result<(), String>, run: impl FnOnce(&mut TableRunner, &P)) {
        let Some((cli, pre)) = init_proto_cli(binary) else { return };
        let (p, mut r) = (build(), TableRunner::new(binary, !cli.tsv && !cli.base.json, label_w, timing::EXT_WARMUP, timing::EXT_ROUND, timing::EXT_ROUNDS, timing::EXT_BATCH));
        verify(&p);
        if let Some(dir) = &cli.export_payloads {
            export(dir, &p).unwrap_or_else(die_arg);
            if !cli.tsv && !cli.base.has_baseline_flags() {
                return;
            }
        }
        run(&mut r, &p);
        let tsv = cli.tsv.then(|| format_tsv_simple(&r.report));
        finish_or_exit_ext(&cli.base, &r.report, pre.as_ref(), tsv.as_deref());
    }
    pub fn encode_kv_headers(headers: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.iter().map(|(k, v)| k.len() + v.len() + 2).sum());
        for &(k, v) in headers { out.extend_from_slice(k); out.push(b'\t'); out.extend_from_slice(v); out.push(b'\n'); }
        out
    }
    pub type ManifestPayload<'a> = (&'a str, &'a str, &'a str, &'a [u8], Option<&'a [u8]>, usize);
    pub fn export_manifest_payloads(dir: &Path, entries: &[ManifestPayload<'_>]) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir '{}': {e}", dir.display()))?;
        let mut man = String::from("kind\tname\tfilename\twire_bytes\texpected_count\n");
        for &(kind, name, file, wire, init, expected) in entries {
            std::fs::write(dir.join(file), wire).map_err(|e| format!("write '{file}': {e}"))?;
            if let Some(init_bytes) = init { std::fs::write(dir.join(format!("{file}.init")), init_bytes).map_err(|e| format!("write '{file}.init': {e}"))?; }
            let _ = writeln!(man, "{kind}\t{name}\t{file}\t{}\t{expected}", wire.len());
        }
        std::fs::write(dir.join("manifest.tsv"), man).map_err(|e| format!("write manifest: {e}"))
    }
    pub fn assert_bench_report_contract(report: &BenchReport, binary: &str, keys: &[&str]) {
        assert_eq!((report.binary.as_str(), report.schema_version, report.results.iter().map(|e| e.key.as_str()).collect::<Vec<_>>()), (binary, SCHEMA_VERSION, keys.to_vec()));
        report.results.iter().for_each(|e| assert!(e.ns_per_iter.is_finite() && e.ns_per_iter > 0.0 && e.payload_bytes > 0 && e.role == BenchRole::Gated, "bad entry {}", e.key));
        let parsed = parse_json(&format_json(report).expect("valid JSON")).expect("round-trip JSON");
        assert_eq!((parsed.binary.as_str(), parsed.results.len()), (binary, report.results.len()));
        assert!(compare_reports_with_gate_all(&parsed, report, 5.0, 1.5, false).expect("compare ok").passed());
        let mut reg = report.clone(); reg.results[0].ns_per_iter = parsed.results[0].ns_per_iter * 2.0 + 10.0;
        let cf = compare_reports_with_gate_all(&parsed, &reg, 5.0, 1.5, false).expect("compare fail");
        assert!(!cf.passed() && cf.regressed_rows().len() == 1 && cf.regressed_rows()[0].key == keys[0]);
    }
    pub fn save_report(path: &Path, report: &BenchReport) -> Result<(), String> {
        let json = format_json(report)?;
        path.parent().filter(|p| !p.as_os_str().is_empty()).map_or(Ok(()), |p| std::fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}")))?;
        std::fs::write(path, json).map_err(|e| format!("write: {e}"))
    }
    pub fn load_report(path: &Path) -> Result<BenchReport, String> { parse_json(&std::fs::read_to_string(path).map_err(|e| format!("read: {e}"))?).map_err(|e| format!("malformed '{}': {e}", path.display())) }
    pub fn preload_baseline(cli: &BaselineCli, bin: &str) -> Result<Option<BenchReport>, String> { let Some(p) = &cli.compare_baseline else { return Ok(None) }; let r = load_report(p)?; ensure!(r.binary == bin, "binary mismatch: expected '{bin}', got '{}'", r.binary); Ok(Some(r)) }
    pub fn format_tsv_simple(rep: &BenchReport) -> String { let mut o = String::from("workload\tns_per_op\tgibs\n"); rep.results.iter().for_each(|e| _ = writeln!(o, "{}\t{:.3}\t{:.4}", e.key, e.ns_per_iter, gib_per_sec(e.payload_bytes, e.ns_per_iter))); o }
    pub fn finish_benchmark(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>) -> i32 { finish_benchmark_ext(cli, rep, pre, None) }
    pub fn finish_or_exit(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>) { finish_or_exit_ext(cli, rep, pre, None); }
    pub fn finish_or_exit_ext(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>, tsv: Option<&str>) { let c = finish_benchmark_ext(cli, rep, pre, tsv); if c != 0 { std::process::exit(c); } }
    pub fn finish_benchmark_ext(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>, tsv: Option<&str>) -> i32 {
        (|| -> Result<i32, String> {
            if let Some(t) = tsv { print!("{t}"); } else if cli.json { print!("{}", format_json(rep)?); }
            if let Some(p) = &cli.save_baseline { save_report(p, rep)?; eprintln!("Saved {} baseline ({} workloads) to {}", rep.binary, rep.results.len(), p.display()); }
            if let Some(p) = &cli.compare_baseline {
                let owned = if pre.is_none() { Some(load_report(p)?) } else { None };
                let cmp = compare_reports_with_gate_all(pre.or(owned.as_ref()).unwrap(), rep, cli.max_regression_pct, cli.min_delta_ns, cli.gate_all)?;
                let s = cmp.format_summary();
                if tsv.is_some() || cli.json { eprint!("{s}"); } else { print!("{s}"); }
                return Ok(i32::from(!cmp.passed()));
            }
            Ok(0)
        })().unwrap_or_else(|e| (eprintln!("error: {e}"), 2).1)
    }
    fn set1<T>(slot: &mut Option<T>, v: T) -> Result<(), String> { ensure!(slot.is_none(), "dup"); *slot = Some(v); Ok(()) }
    pub fn format_json(r: &BenchReport) -> Result<String, String> {
        ensure!(!r.binary.is_empty(), "empty binary");
        let (mut seen, mut o) = (HashSet::with_capacity(r.results.len()), String::with_capacity(128 + r.results.len() * 96));
        for e in &r.results { ensure!(!e.key.is_empty() && seen.insert(e.key.as_str()), "bad/dup key '{}'", e.key); ensure!(e.ns_per_iter.is_finite() && e.ns_per_iter >= 0.0, "bad ns '{}'", e.key); }
        o.push_str("{\n  \"binary\": "); push_jstr(&mut o, &r.binary); let _ = write!(o, ",\n  \"schema_version\": {},\n  \"results\": [", r.schema_version);
        for (i, e) in r.results.iter().enumerate() { o.push_str(if i == 0 { "\n    {\n      \"key\": " } else { ",\n    {\n      \"key\": " }); push_jstr(&mut o, &e.key); let _ = write!(o, ",\n      \"payload_bytes\": {},\n      \"ns_per_iter\": {:.3},\n      \"role\": \"{}\"\n    }}", e.payload_bytes, e.ns_per_iter, e.role.as_str()); }
        o.push_str(if r.results.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" }); Ok(o)
    }
    fn push_jstr(o: &mut String, s: &str) {
        o.push('"');
        for c in s.chars() { if let Some(k) = (c as u32 <= 0x7f).then(|| b"\"\\\x08\x0c\n\r\t".iter().position(|&x| x == c as u8)).flatten() { o.extend(['\\', b"\"\\bfnrt"[k] as char]); } else if (c as u32) < 0x20 { let _ = write!(o, "\\u{:04x}", c as u32); } else { o.push(c); } }
        o.push('"');
    }
    struct Json<'a>(&'a str);
    impl<'a> Json<'a> {
        fn ws(&mut self) { self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']); }
        fn eat(&mut self, c: char) -> Result<(), String> { self.ws(); self.0 = self.0.strip_prefix(c).ok_or_else(|| format!("expected '{c}'"))?; Ok(()) }
        fn seq(&mut self, op: char, cl: char, ne: bool, mut f: impl FnMut(&mut Self) -> Result<(), String>) -> Result<(), String> {
            self.eat(op)?; self.ws();
            if let Some(r) = self.0.strip_prefix(cl) { self.0 = r; return (!ne).then_some(()).ok_or_else(|| "empty".into()); }
            loop { f(self)?; self.ws(); if let Some(r) = self.0.strip_prefix(',') { self.0 = r; } else if let Some(r) = self.0.strip_prefix(cl) { return (self.0 = r, Ok(())).1; } else { return Err(format!("expected '{cl}'")); } }
        }
        fn str(&mut self) -> Result<String, String> {
            self.eat('"')?; let mut out = String::new();
            while !self.0.is_empty() {
                let n = self.0.bytes().position(|c| c < 0x20 || c == b'"' || c == b'\\').ok_or("eof")?;
                out.push_str(&self.0[..n]); self.0 = &self.0[n..];
                match self.0.as_bytes()[0] {
                    b'"' => return (self.0 = &self.0[1..], Ok(out)).1,
                    b'\\' => {
                        let e = *self.0.as_bytes().get(1).ok_or("esc")?; self.0 = &self.0[2..];
                        if let Some(k) = b"\"\\/bfnrt".iter().position(|&x| x == e) { out.push(b"\"\\/\x08\x0c\n\r\t"[k] as char); }
                        else if e == b'u' { let h = self.0.get(..4).ok_or("u")?; self.0 = &self.0[4..]; out.push(char::from_u32(u32::from_str_radix(h, 16).map_err(|_| "hex")?).ok_or("cp")?); }
                        else { return Err("esc".into()); }
                    }
                    _ => return Err("ctrl".into()),
                }
            }
            Err("eof".into())
        }
        fn num(&mut self) -> Result<&'a str, String> { self.ws(); let n = self.0.bytes().take_while(|b| b.is_ascii_digit() || b"-+.eE".contains(b)).count(); let s = &self.0[..n]; ensure!(!s.is_empty() && !s.starts_with(['+', '.']) && !s.ends_with(['.', 'e', 'E', '+', '-']), "num"); (self.0 = &self.0[n..], Ok(s)).1 }
        fn kv(&mut self, mut f: impl FnMut(&mut Self, &str) -> Result<(), String>) -> Result<(), String> { self.seq('{', '}', true, |p| { let k = p.str()?; p.eat(':')?; f(p, &k) }) }
    }
    pub fn parse_json(input: &str) -> Result<BenchReport, String> {
        let (mut p, mut bin, mut ver, mut res) = (Json(input), None, None, None);
        p.kv(|p, f| match f {
            "binary" => set1(&mut bin, p.str().and_then(|v| (!v.is_empty()).then_some(v).ok_or_else(|| "bin".into()))?),
            "schema_version" => set1(&mut ver, p.num()?.parse::<u32>().ok().filter(|&v| v == SCHEMA_VERSION).ok_or("ver")?),
            "results" => {
                let (mut es, mut seen) = (Vec::new(), HashSet::new());
                p.seq('[', ']', false, |p| {
                    let (mut k, mut pb, mut ns, mut rl) = (None, None, None, None);
                    p.kv(|p, f| match f {
                        "key" => set1(&mut k, p.str().and_then(|v| (!v.is_empty()).then_some(v).ok_or_else(|| "key".into()))?),
                        "payload_bytes" => set1(&mut pb, p.num()?.parse().map_err(|_| "pb")?),
                        "ns_per_iter" => set1(&mut ns, p.num()?.parse::<f64>().ok().filter(|&v| v.is_finite() && v >= 0.0).ok_or("ns")?),
                        "role" => match p.str()?.as_str() { "gated" => set1(&mut rl, BenchRole::Gated), "reference" => set1(&mut rl, BenchRole::Reference), o => Err(format!("role '{o}'")) },
                        o => Err(format!("unknown '{o}'")),
                    })?;
                    let (key, payload_bytes, ns_per_iter) = (k.ok_or("k")?, pb.ok_or("pb")?, ns.ok_or("ns")?);
                    ensure!(seen.insert(key.clone()), "dup '{key}'"); es.push(BenchEntry { key, payload_bytes, ns_per_iter, role: rl.unwrap_or(BenchRole::Gated) }); Ok(())
                })?;
                set1(&mut res, es)
            }
            o => Err(format!("unknown '{o}'")),
        })?;
        p.ws(); ensure!(p.0.is_empty(), "trailing"); Ok(BenchReport { binary: bin.ok_or("bin")?, schema_version: ver.ok_or("ver")?, results: res.ok_or("res")? })
    }
    impl ComparisonReport {
        pub fn gated_count(&self) -> usize { self.rows.iter().filter(|r| self.gate_all || r.role.is_gated()).count() }
        pub fn regressed_rows(&self) -> Vec<&ComparisonRow> { self.rows.iter().filter(|r| r.regressed).collect() }
        pub fn passed(&self) -> bool { self.gated_count() > 0 && self.rows.iter().all(|r| !r.regressed) }
        pub fn format_summary(&self) -> String {
            let (mut o, m) = (String::new(), if self.gate_all { ", gate_all=true" } else { "" });
            let _ = write!(o, "\n### Baseline Comparison ({}; max_regression_pct={:.2}%, min_delta_ns={:.2}ns{m})\n| {:<42} | {:>10} | {:>10} | {:>10} | {:>9} | {:<10} |\n|{:-<44}|{:-<12}|{:-<12}|{:-<12}|{:-<11}|{:-<12}|\n", self.binary, self.max_regression_pct, self.min_delta_ns, "Workload", "Base (ns)", "Curr (ns)", "Delta (ns)", "Delta %", "Status", "", "", "", "", "", "");
            for r in &self.rows { let (st, pct) = (if r.regressed { "REGRESSION" } else if !self.gate_all && !r.role.is_gated() { "REF" } else { "OK" }, if r.delta_pct.is_finite() { format!("{:+.2}%", r.delta_pct) } else { "+inf%".into() }); let _ = writeln!(o, "| {:<42} | {:>10.3} | {:>10.3} | {:>+10.3} | {pct:>9} | {st:<10} |", r.key, r.baseline_ns, r.current_ns, r.delta_ns); }
            [(&self.missing_in_baseline, "not in baseline"), (&self.missing_in_current, "not in current")].iter().filter(|(l, _)| !l.is_empty()).for_each(|(l, d)| _ = writeln!(o, "Note: {} workload(s) {d}: {}", l.len(), l.join(", ")));
            let (g, reg, n) = (self.gated_count(), self.regressed_rows(), self.rows.len()); let rc = n.saturating_sub(g);
            if n == 0 || g == 0 { let _ = writeln!(o, "Baseline check FAILED ({g} gated, {rc} ref, {n} compared)."); }
            else if reg.is_empty() { let _ = writeln!(o, "Baseline check PASSED ({n} compared, {g} gated, {rc} ref, 0 regressions)."); }
            else { let _ = writeln!(o, "Baseline check FAILED ({} regression(s) out of {g} gated; {n} compared):", reg.len()); reg.iter().for_each(|r| _ = writeln!(o, "  - {}: {:.3}ns -> {:.3}ns ({:+.3}ns, {:+.2}%)", r.key, r.baseline_ns, r.current_ns, r.delta_ns, r.delta_pct)); }
            o
        }
    }
    pub fn compare_reports_with_gate_all(base: &BenchReport, curr: &BenchReport, max_pct: f64, min_ns: f64, gate_all: bool) -> Result<ComparisonReport, String> {
        ensure!(base.binary == curr.binary, "binary mismatch: '{}' vs '{}'", curr.binary, base.binary);
        let (bmap, ckeys): (HashMap<&str, &BenchEntry>, HashSet<&str>) = (base.results.iter().map(|e| (e.key.as_str(), e)).collect(), curr.results.iter().map(|e| e.key.as_str()).collect());
        let (mut rows, mut miss_b) = (Vec::with_capacity(curr.results.len()), Vec::new());
        for c in &curr.results {
            let Some(b) = bmap.get(c.key.as_str()) else { miss_b.push(c.key.clone()); continue; };
            ensure!(b.payload_bytes == c.payload_bytes, "pb '{}': {} vs {}", c.key, b.payload_bytes, c.payload_bytes);
            let d_ns = c.ns_per_iter - b.ns_per_iter;
            let d_pct = if b.ns_per_iter > 0.0 { d_ns / b.ns_per_iter * 100.0 } else if d_ns > 0.0 { f64::INFINITY } else { 0.0 };
            rows.push(ComparisonRow { key: c.key.clone(), payload_bytes: c.payload_bytes, baseline_ns: b.ns_per_iter, current_ns: c.ns_per_iter, delta_ns: d_ns, delta_pct: d_pct, role: c.role, regressed: (gate_all || c.role.is_gated()) && d_pct > max_pct && d_ns > min_ns });
        }
        ensure!(!rows.is_empty(), "zero overlapping workloads for '{}'", curr.binary);
        ensure!(gate_all || rows.iter().any(|r| r.role.is_gated()), "zero overlapping gated workloads for '{}'", curr.binary);
        let miss_c = base.results.iter().filter(|b| !ckeys.contains(b.key.as_str())).map(|b| b.key.clone()).collect();
        Ok(ComparisonReport { binary: curr.binary.clone(), max_regression_pct: max_pct, min_delta_ns: min_ns, gate_all, rows, missing_in_baseline: miss_b, missing_in_current: miss_c })
    }
}
eager_len!(eager_chunked_len, BodyConfig, decode_chunked_with; eager_secure_chunked_len, SecureBodyConfig, decode_secure_chunked_with);
impl_sd!(ChunkedDecoder => false; SecureChunkedDecoder => false; ClDecoder => true; SecureClDecoder => true; BodyDecoder => true, eof; SecureBodyDecoder => true, eof; CloseDelimitedDecoder => true, eof; SecureCloseDelimitedDecoder => true, eof);
pub_structs! {
    BenchEntry: key: String, payload_bytes: usize, ns_per_iter: f64, role: BenchRole;
    BenchReport: binary: String, schema_version: u32, results: Vec<BenchEntry>;
    BaselineCli: json: bool, save_baseline: Option<PathBuf>, compare_baseline: Option<PathBuf>, max_regression_pct: f64, min_delta_ns: f64, gate_all: bool, help: bool;
    ComparisonRow: key: String, payload_bytes: usize, baseline_ns: f64, current_ns: f64, delta_ns: f64, delta_pct: f64, role: BenchRole, regressed: bool;
    ComparisonReport: binary: String, max_regression_pct: f64, min_delta_ns: f64, gate_all: bool, rows: Vec<ComparisonRow>, missing_in_baseline: Vec<String>, missing_in_current: Vec<String>;
}

pub mod diff_oracle {
    items! {
        use marbhttp_body::{decode_chunked_in_place, decode_chunked_with_trailers, parse_chunk_size_line, BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, Framing, InPlaceChunkedDecoder, InPlaceStep, Step};
        use marbhttp_body_secure::{decode_secure_chunked_in_place, decode_secure_chunked_with_trailers, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureFraming, SecureInPlaceChunkedDecoder};
        use marbhttp_header::{lazy, span::{self, Error as SpanError, Header as SpanHeader, ParseCursor, Request as SpanReq, Response as SpanResp, SecureConfig, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus}};
        pub const ORACLE_MAX_HEADERS: usize = 48;
        pub type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;
        #[derive(Debug, Clone, PartialEq, Eq)] pub struct MsgSnapshot { pub consumed: usize, pub version: u8, pub code: u16, pub a: Vec<u8>, pub b: Vec<u8>, pub headers: HeaderPairs }
        impl MsgSnapshot { fn new(consumed: usize, version: u8, code: u16, a: &[u8], b: &[u8], headers: HeaderPairs) -> Self { Self { consumed, version, code, a: a.to_vec(), b: b.to_vec(), headers } } }
        #[derive(Debug, Clone, PartialEq, Eq)] pub enum ParseVerdict<T> { Complete(T), Partial, Error(String) }
        #[derive(Debug, Clone, PartialEq, Eq)] pub struct ChunkedOutcome { pub body: Vec<u8>, pub trailers: Vec<u8>, pub consumed: usize }
        #[derive(Debug, Clone, PartialEq, Eq)] pub enum ReferenceChunkedVerdict { Complete(ChunkedOutcome), Incomplete, Invalid }
        pub struct RequestOracle; pub struct ResponseOracle;
        fn trim_ows(s: &[u8]) -> &[u8] { let a = s.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(s.len()); &s[a..s.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(a, |i| i + 1)] }
        pub fn log_capped(cnt: &mut usize, shown: &mut usize, lim: usize, msg: impl FnOnce() -> String) { *cnt += 1; if *shown < lim { *shown += 1; println!("{}", msg()); } }
        pub fn record_capped(cnt: &mut usize, lim: usize, msg: impl FnOnce() -> String) { *cnt += 1; if *cnt <= lim { println!("{}", msg()); } }
        fn ceq<T: PartialEq + std::fmt::Debug + ?Sized>(ctx: &str, a: &T, b: &T) -> Result<(), String> { (a == b).then_some(()).ok_or_else(|| format!("{ctx} mismatch: {a:?} vs {b:?}")) }
        fn cbytes(ctx: &str, a: &[u8], b: &[u8]) -> Result<(), String> { (a == b).then_some(()).ok_or_else(|| format!("{ctx}: {:?} vs {:?}", String::from_utf8_lossy(a), String::from_utf8_lossy(b))) }
        fn ntex_hdrs(buf: &[u8], st: Result<ntex_httparse::Status<usize>, ntex_httparse::Error>) -> Result<(usize, HeaderPairs), ParseVerdict<MsgSnapshot>> {
            use ntex_httparse::{HeaderParsed, Status};
            let (mut p, mut hs) = (match st { Ok(Status::Complete(n)) => n, Ok(Status::Partial) => return Err(ParseVerdict::Partial), Err(e) => return Err(ParseVerdict::Error(format!("{e:?}"))) }, Vec::new());
            loop {
                let mut h = ntex_httparse::Header::default();
                match h.parse(&buf[p..]) {
                    Ok(Status::Complete(HeaderParsed::Header(_))) if hs.len() >= ORACLE_MAX_HEADERS => return Err(ParseVerdict::Error("TooManyHeaders".into())),
                    Ok(Status::Complete(HeaderParsed::Header(n))) => { hs.push((buf[p + h.name.start..p + h.name.end].to_vec(), buf[p + h.value.start..p + h.value.end].to_vec())); p += n; }
                    Ok(Status::Complete(HeaderParsed::Eof(n))) => return Ok((p + n, hs)), Ok(Status::Partial) => return Err(ParseVerdict::Partial), Err(e) => return Err(ParseVerdict::Error(format!("{e:?}"))),
                }
            }
        }
        fn drive_res<T>(len: usize, seed: usize, mut res: T, mut step: impl FnMut(usize) -> T, pend: impl Fn(&T) -> bool) -> T {
            let pts: Vec<usize> = if len == 0 { vec![0] } else if len <= 96 { (1..=len).collect() } else { let st = (len / 12).max(1); (1 + (seed % st)..len).step_by(st).chain(std::iter::once(len)).collect() };
            for k in pts { res = step(k); if !pend(&res) { break; } } res
        }
        fn verify_hdrs_resume(hb: &[u8], exp: &[(&[u8], &[u8])], seed: usize) -> Result<(), String> {
            let (mut oh, mut rh, mut cur) = ([SpanHeader::default(); ORACLE_MAX_HEADERS], [SpanHeader::default(); ORACLE_MAX_HEADERS], ParseCursor::default());
            let (one, res) = (span::parse_headers(hb, &mut oh), drive_res(hb.len(), seed.wrapping_add(3), Err(SpanError::Incomplete), |k| span::parse_headers_resume(&hb[..k], &mut rh, &mut cur), |r| *r == Err(SpanError::Incomplete)));
            ceq("headers resume", &one, &res)?;
            if let Ok((_, c1)) = one { ceq("headers count", &c1, &exp.len())?; exp.iter().enumerate().try_for_each(|(i, &(en, ev))| ceq("hdr span", &oh[i], &rh[i]).and_then(|_| cbytes("hdr name", oh[i].name.as_slice(hb), en)).and_then(|_| cbytes("hdr value", oh[i].value.as_slice(hb), ev)))?; }
            Ok(())
        }
        pub trait HttpMessageOracle {
            const TAG: &'static str; const IS_RESPONSE: bool;
            fn parse_strict(buf: &[u8]) -> ParseVerdict<MsgSnapshot>; fn parse_httparse(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
            fn parse_span(buf: &[u8]) -> Result<MsgSnapshot, SpanError>; fn parse_ntex(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
            fn parse_secure_info(buf: &[u8]) -> Option<(usize, usize, usize, u16)>; fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String>;
            fn secure_monotonic_ok(buf: &[u8], sr: &Result<MsgSnapshot, SpanError>) -> bool { Self::parse_secure_info(buf).is_none_or(|(c, hc, _, code)| matches!(sr, Ok(s) if s.consumed == c && s.headers.len() == hc && (!Self::IS_RESPONSE || s.code == code))) }
            fn matches_ntex(m: &MsgSnapshot, n: &MsgSnapshot) -> Result<(), String> {
                ceq("ntex core", &(m.consumed, m.version, m.code), &(n.consumed, n.version, n.code))?;
                if Self::IS_RESPONSE { if m.b.iter().all(|&b| b < 0x80) { cbytes("ntex reason", m.b.iter().position(|&b| b != b' ').map_or(&[][..], |i| &m.b[i..]), &n.b)?; } } else { cbytes("ntex method", &m.a, &n.a)?; cbytes("ntex path", &m.b, &n.b)?; }
                ceq("ntex hdr count", &m.headers.len(), &n.headers.len())?;
                m.headers.iter().zip(&n.headers).try_for_each(|((mn, mv), (nn, nv))| cbytes("ntex hdr name", mn, nn).and_then(|_| cbytes("ntex hdr val", trim_ows(mv), trim_ows(nv))))
            }
            fn span_matches_httparse(s: &MsgSnapshot, h: &MsgSnapshot) -> Result<(), String> {
                if !Self::IS_RESPONSE { return ceq("span vs hp", s, h); }
                ceq("hp resp core", &(s.consumed, s.version, s.code), &(h.consumed, h.version, h.code))?;
                if s.b.iter().all(|&b| b < 0x80) { cbytes("hp resp reason", &s.b, &h.b)?; } else { ensure!(h.b.is_empty(), "hp obs-text reason: {:?} vs {:?}", s.b, h.b); }
                ceq("hp resp headers", &s.headers, &h.headers)
            }
            fn verify_lazy(_buf: &[u8], _snap: &MsgSnapshot) -> Result<(), String> { Ok(()) }
            fn lazy_consumed(_buf: &[u8]) -> Option<usize> { None }
            fn verify_framing_parity(buf: &[u8]) -> Result<(), String> { if Self::IS_RESPONSE { verify_response_framing_parity(buf) } else { verify_request_framing_parity(buf) } }
        }
        macro_rules! hp_call { ($k:ident, $ty:ident, $b:expr, |$m:ident| $e:expr) => {{ let mut h = [$k::EMPTY_HEADER; ORACLE_MAX_HEADERS]; let mut $m = $k::$ty::new(&mut h); match $m.parse($b) { Ok($k::Status::Complete(c)) => { let (code, a, bb) = $e; ParseVerdict::Complete(MsgSnapshot::new(c, $m.version.unwrap_or(0), code, a, bb, $m.headers.iter().map(|x| (x.name.as_bytes().to_vec(), x.value.to_vec())).collect())) } Ok($k::Status::Partial) => ParseVerdict::Partial, Err(e) => ParseVerdict::Error(format!("{e:?}")) } }}; }
        macro_rules! impl_oracle {
            ($name:ident, $tag:literal, $is_resp:literal, $ty:ident, $st:ty, $off:literal, $sp:path, $sr:path, $secp:path, $secr:path, $secd:path, $sst:ident, $so:ident,
             |$m:ident| $hp_e:expr, |$b1:ident, $o1:ident, $c1:ident| $sp_e:expr, |$b2:ident, $r2:ident, $c2:ident, $h2:ident| $nx_e:expr, |$s3:ident| $code_e:expr; $($extra:tt)*) => {
                impl HttpMessageOracle for $name {
                    const TAG: &'static str = $tag; const IS_RESPONSE: bool = $is_resp;
                    fn parse_strict(b: &[u8]) -> ParseVerdict<MsgSnapshot> { hp_call!(marbhttp_header, $ty, b, |$m| $hp_e) }
                    fn parse_httparse(b: &[u8]) -> ParseVerdict<MsgSnapshot> { hp_call!(httparse, $ty, b, |$m| $hp_e) }
                    fn parse_span($b1: &[u8]) -> Result<MsgSnapshot, SpanError> { let mut $o1 = <$st>::default(); let $c1 = $sp($b1, &mut $o1)?; Ok($sp_e) }
                    fn parse_ntex($b2: &[u8]) -> ParseVerdict<MsgSnapshot> { let mut $r2 = ntex_httparse::$ty::default(); match ntex_hdrs($b2, $r2.parse($b2)) { Ok(($c2, $h2)) => ParseVerdict::Complete($nx_e), Err(v) => v } }
                    fn parse_secure_info(b: &[u8]) -> Option<(usize, usize, usize, u16)> { let mut o = <$st>::default(); if let Ok($sst::Complete($s3)) = $secd(b, &mut o) { Some(($s3.consumed, $s3.header_count, o.count, $code_e)) } else { None } }
                    fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String> {
                        let (snap, mut o1, mut o2, mut c) = (|$b1: &[u8], $o1: &$st, $c1: usize| $sp_e, <$st>::default(), <$st>::default(), ParseCursor::default());
                        let (one, res) = ($sp(buf, &mut o1), drive_res(buf.len(), seed, Err(SpanError::Incomplete), |k| $sr(&buf[..k], &mut o2, &mut c), |r| *r == Err(SpanError::Incomplete)));
                        match (one, res) { (Ok(n1), Ok(n2)) => ceq("resume snap", &snap(buf, &o1, n1), &snap(buf, &o2, n2))?, (Err(e1), Err(e2)) if e1 == e2 => {} (a, b) => return Err(format!("resume: {a:?} vs {b:?}")) }
                        let (cfg, mut s1, mut s2, mut sc) = (SecureConfig::default(), <$st>::default(), <$st>::default(), ParseCursor::default());
                        let (one_s, res_s) = ($secp(buf, &mut s1, &cfg), drive_res(buf.len(), seed.wrapping_add($off), Ok($sst::Partial), |k| $secr(&buf[..k], &mut s2, &mut sc, &cfg), |r| matches!(r, Ok($sst::Partial))));
                        ceq("secure resume", &one_s, &res_s)?;
                        if let Ok($sst::Complete($so { consumed, .. })) = one_s { ceq("sec resume spans", &snap(buf, &s1, consumed), &snap(buf, &s2, consumed))?; }
                        if let Some(nl) = one.ok().and_then(|n| buf[..n].iter().position(|&b| b == b'\n')) { verify_hdrs_resume(&buf[nl + 1..], &o1.headers_iter(buf).collect::<Vec<_>>(), seed)?; }
                        Ok(())
                    }
                    $($extra)*
                }
            };
        }
        impl_oracle! {
            RequestOracle, "REQ", false, Request, SpanReq, 7, span::parse_request, span::parse_request_resume, span::parse_request_secure, span::parse_request_secure_resume, span::parse_request_secure_default, SecureStatus, SecureOutcome,
            |m| (0, m.method.unwrap_or("").as_bytes(), m.path.unwrap_or("").as_bytes()),
            |b, o, c| MsgSnapshot::new(c, o.version, 0, o.method_slice(b), o.path_slice(b), o.headers_iter(b).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()),
            |b, r, c, h| MsgSnapshot::new(c, r.version, 0, &b[r.method.start..r.method.end], &b[r.path.start..r.path.end], h), |_s| 0;
            fn verify_lazy(b: &[u8], s: &MsgSnapshot) -> Result<(), String> {
                use marbhttp_header::{classify_known_header, HeaderIndex, KnownHeader};
                let (h, ln) = lazy::parse_head(b).map_err(|e| format!("lazy: {e:?}"))?;
                ceq("lazy core", &(ln, h.version), &(s.consumed, s.version))?; cbytes("lazy method", h.method.as_slice(b), &s.a)?; cbytes("lazy path", h.path.as_slice(b), &s.b)?;
                let mut sreq = SpanReq::default();
                span::parse_request(b, &mut sreq).map_err(|e| format!("span reparse: {e:?}"))?;
                let (sidx, lidx) = (HeaderIndex::from_headers(b, sreq.headers_slice()), lazy::build_header_index(b, &h));
                let mut ihdrs = [SpanHeader::default(); ORACLE_MAX_HEADERS];
                let (iidx, islice) = lazy::index_headers(b, &h, &mut ihdrs).map_err(|e| format!("lazy index_headers: {e:?}"))?;
                ceq("lazy index_headers slice", islice, sreq.headers_slice())?;
                ceq("lazy index_headers idx", &iidx, &sidx)?;
                ensure!(!lazy::has_folded_line(b, &h), "valid parsed head must not report obs-fold");
                for kh in KnownHeader::ALL {
                    ceq("lazy idx contains", &lidx.contains(kh), &sidx.contains(kh))?;
                    ceq("lazy idx multi", &lidx.has_multiple(kh), &sidx.has_multiple(kh))?;
                    if sidx.contains(kh) {
                        let exp_all: Vec<&[u8]> = sreq.get_all(b, kh.as_bytes()).collect();
                        let idx_all: Vec<&[u8]> = sidx.get_all(kh, b, sreq.headers_slice()).collect();
                        let lzy_all: Vec<&[u8]> = lazy::get_all(b, &h, kh.as_bytes()).map(|sp| sp.as_slice(b)).collect();
                        ceq("idx get_all", &idx_all, &exp_all)?; ceq("lazy get_all", &lzy_all, &exp_all)?;
                    }
                }
                for (nm, _) in &s.headers {
                    let (exp, fl): (_, Vec<u8>) = (s.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(nm)).map(|(_, v)| &v[..]), nm.iter().map(|&x| if x.is_ascii_alphabetic() { x ^ 0x20 } else { x }).collect());
                    for q in [&nm[..], &fl[..]] { ceq("lazy get", &lazy::get_header(b, &h, q).map(|x| x.as_slice(b)), &exp)?; ceq("lazy chk", &lazy::get_header_checked(b, &h, q).map_err(|e| format!("chk {e:?}"))?.map(|x| x.as_slice(b)), &exp)?; }
                    if let Some(kh) = classify_known_header(nm) { ceq("known idx get", &sidx.get(kh, b, sreq.headers_slice()), &exp)?; }
                }
                let abs = b"X-Marb-Diff-Oracle-Absent-Header";
                ensure!(s.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(abs)) || (lazy::get_header(b, &h, abs).is_none() && matches!(lazy::get_header_checked(b, &h, abs), Ok(None)) && lazy::get_all(b, &h, abs).next().is_none()), "lazy absent");
                Ok(())
            }
            fn lazy_consumed(b: &[u8]) -> Option<usize> { lazy::parse_head(b).ok().map(|(_, n)| n) }
        }
        impl_oracle! {
            ResponseOracle, "RESP", true, Response, SpanResp, 11, span::parse_response, span::parse_response_resume, span::parse_response_secure, span::parse_response_secure_resume, span::parse_response_secure_default, SecureResponseStatus, SecureResponseOutcome,
            |m| (m.code.unwrap_or(0), &b""[..], m.reason.unwrap_or("").as_bytes()),
            |b, o, c| MsgSnapshot::new(c, o.version, o.code, &[], o.reason_slice(b), o.headers_iter(b).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()),
            |b, r, c, h| MsgSnapshot::new(c, r.version, r.code, &[], &b[r.reason.start..r.reason.end], h), |s| s.code;
        }
        macro_rules! step_c { ($d:expr, $b:expr, $c:expr, $e:ident) => { run_step_c($d, $b, $c, $e::Incomplete, $e::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof()) }; }
        macro_rules! eager_ip { ($b:expr, $cfg:expr, $ef:ident, $ipf:ident) => {{ let (mut body, mut ib) = (Vec::new(), $b.to_vec()); ($ef($b, &$cfg, |s| body.extend_from_slice(s)).map(|d| ChunkedOutcome { body, trailers: d.trailers.to_vec(), consumed: d.consumed }), $ipf(&mut ib, &$cfg).map(|d| ChunkedOutcome { body: d.body(&ib).to_vec(), trailers: d.trailers(&ib).to_vec(), consumed: d.consumed })) }}; }
        fn ntex_known_diff<M: HttpMessageOracle>(buf: &[u8], marb_ok: bool) -> bool {
            let line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
            let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(buf.len(), |i| i + 4);
            let head = &buf[..head_end];
            let has_bare_lf = head.iter().enumerate().any(|(i, &b)| b == b'\n' && (i == 0 || head[i - 1] != b'\r'));
            let has_obs_text = head.iter().any(|&b| b >= 0x80);
            let has_bare_status = M::IS_RESPONSE && line_end >= 12 && matches!(buf.get(12), Some(b'\r' | b'\n'));
            if marb_ok {
                has_bare_lf || has_obs_text || has_bare_status || head.windows(2).any(|w| w == b"\r\r")
            } else {
                // ntex-httparse is intentionally more lenient than strict RFC 9112 on certain whitespace/obs-fold/control cases
                has_bare_lf || has_obs_text || head[..line_end].contains(&b'\t') || head[..line_end].windows(2).any(|w| w == b"  ")
                    || head.windows(2).any(|w| w == b"\n " || w == b"\n\t")
                    || head.iter().any(|&b| b == 0 || b == 0x7f || (b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')))
            }
        }
        pub fn verify_ntex_two_way<M: HttpMessageOracle>(buf: &[u8], a: &ParseVerdict<MsgSnapshot>, nx: &ParseVerdict<MsgSnapshot>) -> Result<(), String> {
            match (a, nx) {
                (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) => M::matches_ntex(ms, ns),
                (ParseVerdict::Complete(_), ParseVerdict::Partial | ParseVerdict::Error(_)) => {
                    ensure!(ntex_known_diff::<M>(buf, true), "two-way ntex reject mismatch: marb=Complete ntex={nx:?}");
                    Ok(())
                }
                (ParseVerdict::Partial | ParseVerdict::Error(_), ParseVerdict::Complete(_)) => {
                    ensure!(ntex_known_diff::<M>(buf, false), "two-way ntex accept mismatch: marb={a:?} ntex=Complete");
                    Ok(())
                }
                _ => Ok(()),
            }
        }
        pub fn check_strict_and_ntex<M: HttpMessageOracle>(buf: &[u8], ctx: &str, lim: usize, mism: &mut usize, ntex_mism: &mut usize) {
            let (a, b, nx) = (M::parse_strict(buf), M::parse_httparse(buf), M::parse_ntex(buf));
            if a != b { record_capped(mism, lim, || format!("{}-{ctx} marb={a:?} up={b:?}", M::TAG)); }
            if let Err(e) = verify_ntex_two_way::<M>(buf, &a, &nx) { record_capped(ntex_mism, lim, || format!("{}-NTEX-{ctx} {e}", M::TAG)); }
        }
        fn ref_chunk_ext(buf: &[u8], mut i: usize, max_ext: usize) -> Result<usize, ReferenceChunkedVerdict> {
            use ReferenceChunkedVerdict::{Incomplete, Invalid};
            let n = buf.len();
            if i >= n { return Err(Incomplete); }
            if matches!(buf[i], b'\r' | b'\n') { return Ok(i); }
            if matches!(buf[i], b' ' | b'\t') {
                let end = n.min(i.saturating_add(max_ext));
                while i < end && matches!(buf[i], b' ' | b'\t') { i += 1; }
                if i >= n { return Err(Incomplete); }
            }
            if buf[i] != b';' { return Err(Invalid); }
            let lim = n.min((i + 1).saturating_add(max_ext));
            let next_b = |p: usize| if p < lim { Ok(buf[p]) } else if p >= n { Err(Incomplete) } else { Err(Invalid) };
            let scan = |p: &mut usize, pred: fn(u8) -> bool| -> Result<bool, ReferenceChunkedVerdict> {
                let st = *p;
                while *p < lim && pred(buf[*p]) { *p += 1; }
                if *p >= lim && *p < n && pred(buf[*p]) { return Err(Invalid); }
                Ok(*p > st)
            };
            let bws = |p: &mut usize| scan(p, |c| matches!(c, b' ' | b'\t'));
            let tok = |p: &mut usize| -> Result<(), ReferenceChunkedVerdict> { if scan(p, super::is_tchar)? { Ok(()) } else { next_b(*p)?; Err(Invalid) } };
            let mut pos = i;
            loop {
                pos += 1; bws(&mut pos)?; tok(&mut pos)?;
                let mut had = bws(&mut pos)?;
                let b = if pos < n && matches!(buf[pos], b'\r' | b'\n') { buf[pos] } else { next_b(pos)? };
                if b == b'=' {
                    pos += 1; bws(&mut pos)?;
                    if next_b(pos)? == b'"' {
                        pos += 1;
                        loop {
                            let q = next_b(pos)?; pos += 1;
                            if q == b'"' { break; }
                            let c = if q == b'\\' { let e = next_b(pos)?; pos += 1; e } else { q };
                            if !(c == b'\t' || (0x20..0x7f).contains(&c) || c >= 0x80) { return Err(Invalid); }
                        }
                    } else { tok(&mut pos)?; }
                    had = bws(&mut pos)?;
                }
                match *buf.get(pos).ok_or(Incomplete)? { b';' if pos < lim => continue, b'\r' | b'\n' if !had => return Ok(pos), _ => return Err(Invalid) }
            }
        }
        pub fn reference_decode_chunked(buf: &[u8], cfg: &BodyConfig) -> ReferenceChunkedVerdict {
            use ReferenceChunkedVerdict::{Complete, Incomplete, Invalid};
            macro_rules! chk { ($c:expr, $e:expr) => { if !($c) { return Err($e); } }; }
            let eol = |p: usize| match (buf.get(p), buf.get(p + 1)) { (None, _) | (Some(b'\r'), None) => Err(Incomplete), (Some(b'\r'), Some(b'\n')) => Ok(p + 2), (Some(b'\n'), _) if !cfg.strict_crlf => Ok(p + 1), _ => Err(Invalid) };
            let find_eol = |s: usize, max: usize| match buf[s..].iter().position(|&b| b == b'\r' || b == b'\n') { Some(r) if r <= max => Ok(s + r), Some(_) => Err(Invalid), None => Err(if buf.len() - s > max { Invalid } else { Incomplete }) };
            (|| -> Result<ChunkedOutcome, ReferenceChunkedVerdict> {
                let (mut pos, mut body, mut tot) = (0usize, Vec::new(), 0u64);
                loop {
                    chk!(pos < buf.len(), Incomplete);
                    let (mut sz, mut dig) = (0u64, 0usize);
                    while let Some(v) = buf.get(pos).and_then(|&b| (b as char).to_digit(16)) { (dig, pos) = (dig + 1, pos + 1); chk!(dig <= 16, Invalid); sz = sz.checked_mul(16).and_then(|s| s.checked_add(u64::from(v))).ok_or(Invalid)?; }
                    chk!(dig > 0, Invalid);
                    pos = eol(ref_chunk_ext(buf, pos, cfg.max_extension)?)?;
                    if sz == 0 {
                        let (ts, mut tc) = (pos, 0);
                        loop {
                            match buf.get(pos) { None => return Err(Incomplete), Some(b'\r' | b'\n') => return Ok(ChunkedOutcome { body, trailers: buf[ts..pos].to_vec(), consumed: eol(pos)? }), Some(_) => {} }
                            let le = find_eol(pos, cfg.max_trailer_line)?; tc += 1;
                            chk!(tc <= cfg.max_trailers && matches!(buf[pos..le].iter().position(|&b| b == b':'), Some(c) if c > 0), Invalid);
                            pos = eol(le)?;
                        }
                    }
                    tot = tot.checked_add(sz).filter(|&t| t <= cfg.max_body).ok_or(Invalid)?;
                    let n = usize::try_from(sz).map_err(|_| Invalid)?; chk!(buf.len() - pos >= n, Incomplete);
                    body.extend_from_slice(&buf[pos..pos + n]); pos = eol(pos + n)?;
                }
            })().map_or_else(|v| v, Complete)
        }
        fn run_step_c<D, E>(mut d: D, buf: &[u8], cap: usize, inc: E, ovh: E, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, E>, mut eof: impl FnMut(&mut D) -> Result<(), E>) -> Result<ChunkedOutcome, E> {
            let (mut pos, mut av, mut body) = (0, cap.min(buf.len()), Vec::new());
            for _ in 0..buf.len().saturating_mul(4) + 64 {
                match step(&mut d, &buf[pos..av])? {
                    Step::Data { data, consumed } => { body.extend_from_slice(data); pos += consumed; }
                    Step::End { trailers, consumed } => { let t = trailers.to_vec(); eof(&mut d)?; return Ok(ChunkedOutcome { body, trailers: t, consumed: pos + consumed }); }
                    Step::Incomplete { consumed } => { pos += consumed; if av < buf.len() { av = (av + cap).min(buf.len()); } else if consumed == 0 || pos >= buf.len() { return Err(inc); } }
                }
            }
            Err(ovh)
        }
        fn run_ip<D, E>(mut d: D, buf: &[u8], win: usize, inc: E, mut step: impl FnMut(&mut D, &mut [u8]) -> Result<InPlaceStep, E>, mut eof: impl FnMut(&mut D) -> Result<(), E>) -> Result<ChunkedOutcome, E> {
            let (mut body, mut wire, mut inp, mut tc) = (Vec::new(), Vec::new(), 0, 0);
            loop {
                let tk = (buf.len() - inp).min(win); wire.extend_from_slice(&buf[inp..inp + tk]); inp += tk;
                match step(&mut d, &mut wire)? {
                    InPlaceStep::Incomplete { written, consumed } => { body.extend_from_slice(&wire[..written]); wire.drain(..consumed); tc += consumed; if inp >= buf.len() && tk == 0 { return Err(inc); } }
                    InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => { body.extend_from_slice(&wire[..written]); let trailers = wire[ts..te].to_vec(); eof(&mut d)?; return Ok(ChunkedOutcome { body, trailers, consumed: tc + consumed }); }
                }
            }
        }
        pub fn verify_chunked_parity(buf: &[u8]) -> Result<(), String> {
            let (cfg, full) = (BodyConfig::default(), buf.len().max(1));
            let cs_res = parse_chunk_size_line(buf, 0, &cfg);
            let hp_cs = httparse::parse_chunk_size(buf);
            let nx_cs = ntex_httparse::parse_chunk_size(buf);
            let cs_strict_reject = |c: usize| {
                let line = &buf[..c.min(buf.len())];
                !line.ends_with(b"\r\n")
                    || line.contains(&b';')
                    || (line.len() >= 3 && matches!(line[line.len() - 3], b' ' | b'\t'))
                    || line.iter().take_while(|b| b.is_ascii_hexdigit()).count() > 16
                    || line.first().is_some_and(|b| !b.is_ascii_hexdigit())
            };
            match cs_res {
                Ok((ms, mc)) => {
                    ensure!(mc > 0 && mc <= buf.len(), "bad cs: {mc}");
                    if let Ok(httparse::Status::Complete((c, s))) = hp_cs { ceq("cs hp", &(ms, mc), &(s, c))?; }
                    if let Ok(ntex_httparse::Status::Complete((c, s))) = nx_cs { ceq("cs nx", &(ms, mc), &(s, c))?; }
                }
                Err(err) => {
                    if let Ok(httparse::Status::Complete((c, s))) = hp_cs {
                        ensure!(cs_strict_reject(c), "two-way cs hp accepted ({s}, {c}) but marb rejected {err:?}");
                    }
                    if let Ok(ntex_httparse::Status::Complete((c, s))) = nx_cs {
                        ensure!(cs_strict_reject(c), "two-way cs nx accepted ({s}, {c}) but marb rejected {err:?}");
                    }
                }
            }
            let ((eager, ip), u, ips) = (eager_ip!(buf, cfg, decode_chunked_with_trailers, decode_chunked_in_place), BodyDecoder::new(Framing::Chunked, cfg).and_then(|d| step_c!(d, buf, full, BodyError)), run_ip(InPlaceChunkedDecoder::new(cfg), buf, 5, BodyError::Incomplete, |d, w| d.step(w), |d| d.finish_eof()));
            [("pull", step_c!(ChunkedDecoder::new(cfg), buf, full, BodyError)), ("trickle", step_c!(ChunkedDecoder::new(cfg), buf, 7, BodyError)), ("unified", u), ("in_place", ip), ("ip_stream", ips)].iter().try_for_each(|(l, o)| ceq(l, &eager, o))?;
            let rv = reference_decode_chunked(buf, &cfg);
            match (&eager, &rv) {
                (Ok(m), ReferenceChunkedVerdict::Complete(r)) => {
                    ceq("chunked vs ref", m, r)?;
                    for t in marbhttp_body::TrailerIter::new(&m.trailers, cfg) {
                        let t = t.map_err(|e| format!("TrailerIter rejected decoded trailer: {e:?}"))?;
                        ensure!(!t.name.is_empty(), "TrailerIter yielded empty name");
                    }
                }
                (Err(BodyError::Incomplete), ReferenceChunkedVerdict::Incomplete) => {}
                (Err(e), ReferenceChunkedVerdict::Invalid) if *e != BodyError::Incomplete => {}
                (Ok(_), _) => return Err(format!("marb accepted ref-rejected: {eager:?} vs {rv:?}")),
                (Err(_), ReferenceChunkedVerdict::Complete(_)) => return Err(format!("marb rejected ref-valid: {eager:?} vs {rv:?}")),
                _ => {}
            }
            let scfg = SecureBodyConfig::default();
            let ((se, sip), sips, su) = (eager_ip!(buf, scfg, decode_secure_chunked_with_trailers, decode_secure_chunked_in_place), run_ip(SecureInPlaceChunkedDecoder::new(scfg), buf, full, SecureBodyError::Incomplete, |d, w| d.step(w), |_| Ok(())), SecureBodyDecoder::new(SecureFraming::Chunked, scfg).and_then(|d| step_c!(d, buf, full, SecureBodyError)));
            [("sec_pull", step_c!(SecureChunkedDecoder::new(scfg), buf, full, SecureBodyError)), ("sec_uni", su), ("sec_ip", sip), ("sec_ip_s", sips)].iter().try_for_each(|(l, o)| ceq(l, &se, o))?;
            if let Ok(ok) = se { ensure!(matches!(&eager, Ok(n) if *n == ok), "sec > norm"); }
            Ok(())
        }
        pub fn verify_range_parity(input: &[u8]) -> Result<(), String> {
            use marbhttp_header::range::{parse_byte_ranges_into, parse_range_header, resolve_byte_ranges, ByteRangeSpec, RangeError, ResolvedByteRange};
            let mut specs = [ByteRangeSpec::From(0); 32];
            let slice_res = parse_byte_ranges_into(input, &mut specs);
            let iter_res: Result<Vec<ByteRangeSpec>, RangeError> = parse_range_header(input).and_then(|it| it.collect());
            let canonical_for_hrh = |s: &str, count: usize| {
                s.trim() == s
                    && !s.contains('\t')
                    && !s.contains(" ,")
                    && !s.contains(" -")
                    && !s.contains("- ")
                    && count <= 100
                    && s.split(|c: char| !c.is_ascii_digit()).all(|d| d.len() <= 30)
            };
            match (&slice_res, &iter_res) {
                (Ok(n), Ok(v)) => {
                    ceq("range iter vs slice", &specs[..*n], &v[..])?;
                    for &elen in &[0u64, 1, 100, 10_000] {
                        let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 32];
                        let rn = resolve_byte_ranges(&specs[..*n], elen, &mut resolved).map_err(|e| format!("resolve {e:?}"))?;
                        for &r in &resolved[..rn] { ensure!(elen > 0 && r.start <= r.end && r.end < elen && r.len() == r.end - r.start + 1 && !r.is_empty(), "bad resolved range {r:?} for {elen}"); }
                        if elen == 0 { ensure!(rn == 0, "non-empty resolve for len=0"); }
                        let mut coal = [ResolvedByteRange { start: 0, end: 0 }; 32];
                        if let Ok(cn) = marbhttp_header::range::resolve_byte_ranges_coalesced(&specs[..*n], elen, 32, &mut coal) {
                            ensure!(cn <= rn, "coalesced count {cn} > resolved {rn}");
                            for w in coal[..cn].windows(2) { ensure!(w[0].end + 1 < w[1].start, "coalesced not disjoint/sorted: {:?} vs {:?}", w[0], w[1]); }
                        }
                    }
                    if let Ok(s) = std::str::from_utf8(input) {
                        let mut resolved = [ResolvedByteRange { start: 0, end: 0 }; 32];
                        let rn = resolve_byte_ranges(&specs[..*n], 10_000, &mut resolved).map_err(|e| format!("resolve {e:?}"))?;
                        let ours: Vec<(u64, u64)> = resolved[..rn].iter().map(|r| (r.start, r.end)).collect();
                        match http_range_header::parse_range_header(s) {
                            Ok(hr) => match hr.validate(10_000) {
                                Ok(vr) => {
                                    let theirs: Vec<(u64, u64)> = vr.iter().map(|r| (*r.start(), *r.end())).collect();
                                    ceq("range vs http-range-header", &ours, &theirs)?;
                                }
                                Err(e) => {
                                    let has_overlap = ours.iter().enumerate().any(|(i, a)| ours[i + 1..].iter().any(|b| a.0 <= b.1 && b.0 <= a.1));
                                    let has_unsat = rn < *n;
                                    ensure!(rn == 0 || has_overlap || has_unsat, "range one-way validate mismatch: marb resolved {ours:?}, http-range-header rejected {e:?}");
                                }
                            },
                            Err(e) => ensure!(!canonical_for_hrh(s, *n), "range one-way parse mismatch: marb accepted {v:?}, http-range-header rejected {e:?}"),
                        }
                    }
                }
                (Err(RangeError::TooManyRanges), Ok(v)) => ensure!(v.len() > specs.len(), "spurious TooManyRanges"),
                (Err(e), Err(_)) => {
                    if let Ok(s) = std::str::from_utf8(input) {
                        if let Ok(vr) = http_range_header::parse_range_header(s).and_then(|hr| hr.validate(10_000)) {
                            let known_diff = *e == RangeError::Overflow
                                || (*e == RangeError::InvalidSyntax && s.get(6..).is_some_and(|rest| rest.split(',').any(|p| p.trim().is_empty())));
                            ensure!(known_diff, "range one-way mismatch: marb rejected {e:?}, http-range-header accepted {vr:?}");
                        }
                    }
                }
                (a, b) => return Err(format!("range slice vs iter mismatch: {a:?} vs {b:?}")),
            }
            if let Ok(cr) = marbhttp_header::range::parse_content_range(input) {
                if let marbhttp_header::range::ContentRange::Bytes { start, end, complete_len } = cr {
                    ensure!(start <= end && complete_len.is_none_or(|l| end < l), "bad ContentRange bounds: {cr:?}");
                }
                let mut fbuf = [0u8; 96];
                let s = cr.format_into(&mut fbuf).ok_or("ContentRange format_into failed")?;
                ceq("content_range display", s, &cr.to_string())?;
                ceq("content_range rt", &marbhttp_header::range::parse_content_range(s.as_bytes()), &Ok(cr))?;
            }
            if let Ok(ir) = marbhttp_header::range::parse_if_range(input) {
                match ir {
                    marbhttp_header::range::IfRange::EntityTag(b) => {
                        let et = marbhttp_header::cond::parse_etag(b).map_err(|e| format!("IfRange etag: {e:?}"))?;
                        ensure!(!et.weak, "IfRange accepted weak ETag: {b:?}");
                    }
                    marbhttp_header::range::IfRange::HttpDate(b) => {
                        marbhttp_header::cond::parse_http_date(b).map_err(|e| format!("IfRange date: {e:?}"))?;
                    }
                }
            }
            Ok(())
        }
        pub fn verify_uri_invariants(input: &[u8]) -> Result<(), String> {
            use marbhttp_header::uri::{parse_authority_bytes, parse_path_and_query, parse_target_bytes, parse_target_with_browser, TargetForm};
            use marbhttp_header_secure::{uri as sec_uri, Span};
            if let Ok(len) = u32::try_from(input.len()) {
                let sp = Span { off: 0, len };
                let strict = parse_target_bytes(input);
                ceq("uri target fast vs sec", &strict, &sec_uri::parse_target_bytes(input))?;
                let browser = parse_target_with_browser(input, sp, true);
                ceq("uri browser fast vs sec", &browser, &sec_uri::parse_target_with_browser(input, sp, true))?;
                if let Ok(t) = strict {
                    ceq("uri browser monotonic", &browser, &Ok(t))?;
                    match t.form() {
                        TargetForm::Origin => ensure!(t.scheme_slice(input).is_none() && t.authority().is_none() && t.path_slice(input).is_some_and(|p| p.starts_with(b"/")), "bad origin form"),
                        TargetForm::Absolute => ensure!(t.scheme_slice(input).is_some_and(|s| !s.is_empty()) && t.authority().is_some(), "bad absolute form"),
                        TargetForm::Authority => ensure!(t.authority().is_some() && t.path_slice(input).is_none(), "bad authority form"),
                        TargetForm::Asterisk => ensure!(input == b"*" && t.authority().is_none() && t.path_slice(input).is_none(), "bad asterisk form"),
                    }
                    if let Some(a) = t.authority() {
                        ensure!(!a.host_unbracketed(input).is_empty(), "empty target host");
                    }
                    if let Some(q) = t.query_slice(input) {
                        let pairs: Vec<_> = t.query_pairs(input).collect();
                        ensure!(pairs.iter().all(|(k, v)| k.len() + v.len() <= q.len()), "bad query pair len");
                    }
                } else if let Ok(bt) = browser {
                    let _ = bt.query_pairs(input).count();
                }
                let pq_res = parse_path_and_query(input, sp);
                ceq("uri pq fast vs sec", &pq_res, &sec_uri::parse_path_and_query(input, sp))?;
                if let Ok(pq) = pq_res {
                    ensure!(!input.is_empty() && pq.query_slice(input).map_or_else(|| pq.path_slice(input) == input, |q| pq.path_slice(input).len() + 1 + q.len() == input.len()), "bad path_and_query");
                    let _ = pq.query_pairs(input).count();
                }
            }
            let auth_res = parse_authority_bytes(input);
            ceq("uri auth fast vs sec", &auth_res, &sec_uri::parse_authority_bytes(input))?;
            if let Ok(auth) = auth_res {
                ensure!(!auth.host_slice(input).is_empty() && !auth.host_unbracketed(input).is_empty(), "empty authority host");
            }
            Ok(())
        }
        fn run_close<D, E: std::fmt::Debug>(mut d: D, buf: &[u8], split: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, E>, finish: impl FnOnce(&mut D) -> Result<(), E>) -> Result<Vec<u8>, String> {
            let (mut p, mut out) = (0, Vec::with_capacity(buf.len()));
            while p < buf.len() { let e = (p + split).min(buf.len()); if let Step::Data { data, consumed } = step(&mut d, &buf[p..e]).map_err(|e| format!("{e:?}"))? { out.extend_from_slice(data); p += consumed; } else { break; } }
            finish(&mut d).map_err(|e| format!("{e:?}"))?; Ok(out)
        }
        fn check_slice_sink<E: std::fmt::Debug>(ctx: &str, expected: &[u8], f: impl Fn(&mut marbhttp_header_secure::SliceSink<'_>) -> Result<usize, E>) -> Result<(), String> {
            use marbhttp_header_secure::SliceSink;
            let mut exact = vec![0u8; expected.len()];
            let mut sink = SliceSink::new(&mut exact);
            let n = f(&mut sink).map_err(|e| format!("{ctx} slice sink exact: {e:?}"))?;
            ceq(&format!("{ctx} slice sink len"), &n, &expected.len())?;
            cbytes(&format!("{ctx} slice sink bytes"), sink.as_slice(), expected)?;
            if !expected.is_empty() {
                let mut short = vec![0u8; expected.len() - 1];
                let mut short_sink = SliceSink::new(&mut short);
                ensure!(f(&mut short_sink).is_err(), "{ctx} slice sink did not overflow on 1-byte-short buffer");
            }
            Ok(())
        }
        pub fn verify_cond_invariants(input: &[u8]) -> Result<(), String> {
            use marbhttp_header::cond::{if_match, if_none_match, parse_cache_control, parse_etag, parse_etag_list, parse_http_date, CacheControl, EntityTag, HttpDate};
            let d = parse_http_date(input);
            ceq("cond date parse", &d, &HttpDate::parse(input))?;
            if let Ok(dt) = d {
                let mut small = [0u8; 28];
                ensure!(dt.format_into(&mut small).is_none(), "cond date short buf should fail");
                let mut buf29 = [0u8; 29];
                let fmt_s = dt.format_into(&mut buf29).ok_or("cond date format_into failed")?;
                ceq("cond date display", fmt_s, &dt.to_string())?;
                let rt = parse_http_date(fmt_s.as_bytes()).map_err(|e| format!("cond date rt: {e:?}"))?;
                ceq("cond date rt", &(rt, rt.to_unix_secs()), &(dt, dt.to_unix_secs()))?;
            }
            let e = parse_etag(input);
            ceq("cond etag parse", &e, &EntityTag::parse(input))?;
            if let Ok(et) = e {
                ensure!(et.weak_eq(&et) && et.strong_eq(&et) == !et.weak, "cond etag eq invariants");
                let listed: Result<Vec<_>, _> = parse_etag_list(input).collect();
                ceq("cond etag list single", &listed, &Ok(vec![et]))?;
                ceq("cond if_match self", &if_match(input, Some(&et)), &Ok(!et.weak))?;
                ceq("cond if_none_match self", &if_none_match(input, Some(&et)), &Ok(false))?;
                ceq("cond if_match star", &if_match(b"*", Some(&et)), &Ok(true))?;
                ceq("cond if_none_match star", &if_none_match(b"*", Some(&et)), &Ok(false))?;
            }
            for et in parse_etag_list(input).take(16).flatten() {
                ensure!(et.weak_eq(&et) && et.strong_eq(&et) == !et.weak, "cond etag list eq");
            }
            ensure!(!matches!(if_match(input, None), Ok(true)), "if_match(None) must never match");
            ensure!(!matches!(if_none_match(input, None), Ok(false)), "if_none_match(None) must never reject");
            let c = parse_cache_control(input);
            ceq("cond cc parse", &c, &CacheControl::parse(input))?;
            if let Ok(cc) = c {
                let (mut m1, mut m2) = (cc, CacheControl::default());
                m1.merge(cc); m2.merge(cc);
                ceq("cond cc merge self", &m1, &cc)?; ceq("cond cc merge default", &m2, &cc)?;
            }
            Ok(())
        }
        pub fn verify_request_framing_parity(buf: &[u8]) -> Result<(), String> {
            use marbhttp_body::{framing_from_request, framing_from_request_headers, framing_from_span_headers};
            use marbhttp_body_secure::{framing_from_secure_outcome, framing_from_secure_request_headers};
            let mut sreq = SpanReq::default();
            if span::parse_request(buf, &mut sreq).is_ok() {
                let f_req = framing_from_request(buf, &sreq);
                let f_span = framing_from_span_headers(buf, sreq.headers_slice(), sreq.version, Framing::NoBody);
                ceq("req framing vs span_headers", &f_req, &f_span)?;
                if let Ok(sh) = sreq.headers_iter(buf).map(|(n, v)| std::str::from_utf8(n).map(|name| marbhttp_header::Header { name, value: v })).collect::<Result<Vec<_>, _>>() {
                    ceq("req framing vs slice_headers", &f_req, &framing_from_request_headers(&sh, sreq.version))?;
                }
                let (mut sec_req, sec_cfg) = (SpanReq::default(), SecureBodyConfig::default());
                if let Ok(SecureStatus::Complete(o)) = span::parse_request_secure_default(buf, &mut sec_req) {
                    let f_out = framing_from_secure_outcome(&o);
                    let f_hdr = framing_from_secure_request_headers(sec_req.headers_iter(buf), sec_req.version, &sec_cfg);
                    ceq("req sec framing outcome vs headers", &f_out, &f_hdr)?;
                    if let Ok(sf) = f_out { ceq("req sec framing vs normal", &f_req, &Ok(sf))?; }
                }
            }
            Ok(())
        }
        pub fn verify_response_framing_parity(buf: &[u8]) -> Result<(), String> {
            use marbhttp_body::{framing_from_response, framing_from_response_headers, RequestMethod};
            use marbhttp_body_secure::{framing_from_secure_response_headers, framing_from_secure_response_outcome};
            let mut sresp = SpanResp::default();
            if span::parse_response(buf, &mut sresp).is_ok() {
                let sh_opt = sresp.headers_iter(buf).map(|(n, v)| std::str::from_utf8(n).map(|name| marbhttp_header::Header { name, value: v })).collect::<Result<Vec<_>, _>>().ok();
                let (mut sec_resp, sec_cfg) = (SpanResp::default(), SecureBodyConfig::default());
                let sec_done = match span::parse_response_secure_default(buf, &mut sec_resp) { Ok(SecureResponseStatus::Complete(o)) => Some(o), _ => None };
                for method in [RequestMethod::Other, RequestMethod::Head, RequestMethod::Connect] {
                    let f_resp = framing_from_response(buf, &sresp, method);
                    if let Some(sh) = &sh_opt { ceq("resp framing vs slice_headers", &f_resp, &framing_from_response_headers(sh, sresp.version, sresp.code, method))?; }
                    if let Some(o) = &sec_done {
                        let f_out = framing_from_secure_response_outcome(o, method);
                        let f_hdr = framing_from_secure_response_headers(sec_resp.headers_iter(buf), sec_resp.version, sec_resp.code, method, &sec_cfg);
                        ceq("resp sec framing outcome vs headers", &f_out, &f_hdr)?;
                        if let Ok(sf) = f_out { ceq("resp sec framing vs normal", &f_resp, &Ok(sf))?; }
                    }
                }
            }
            Ok(())
        }
        pub fn verify_body_framing_parity(buf: &[u8]) -> Result<(), String> {
            use marbhttp_body::{decode_cl, BodyEncoder, ChunkedEncoder, ClDecoder, ClEncoder, CloseDelimitedDecoder};
            use marbhttp_body_secure::{decode_secure_cl, SecureBodyEncoder, SecureChunkedEncoder, SecureClDecoder, SecureCloseDelimitedDecoder};
            use marbhttp_header_secure::{encode_http1_request_head, encode_http1_response_head};
            let (fc, sc, n) = (BodyConfig::default(), SecureBodyConfig::default(), buf.len() as u64);
            let split = (buf.len() / 3).max(1);
            cbytes("cl slice", decode_cl(buf, n, &fc).map_err(|e| format!("cl: {e:?}"))?, buf)?;
            cbytes("sec cl slice", decode_secure_cl(buf, n, &sc).map_err(|e| format!("sec cl: {e:?}"))?, buf)?;
            let run_cl = |d: &mut ClDecoder, cap: usize| -> Result<(Vec<u8>, usize), String> {
                let (mut p, mut av, mut out) = (0, cap.min(buf.len()), Vec::with_capacity(buf.len()));
                loop { match d.step(&buf[p..av]).map_err(|e| format!("cl step: {e:?}"))? { Step::Data { data, consumed } => { out.extend_from_slice(data); p += consumed; if p == av && av < buf.len() { av = (av + cap).min(buf.len()); } } Step::End { consumed, .. } => return Ok((out, p + consumed)), Step::Incomplete { consumed } => { p += consumed; if av < buf.len() { av = (av + cap).min(buf.len()); } else { return Err("cl incomplete".to_string()); } } } }
            };
            let (o1, c1) = run_cl(&mut ClDecoder::new(n, fc).map_err(|e| format!("{e:?}"))?, split)?;
            ceq("cl split", &(o1.as_slice(), c1), &(buf, buf.len()))?;
            let (sbd, bd) = (SecureBodyDecoder::new(SecureFraming::ContentLength(n), sc).map_err(|e| format!("{e:?}"))?, BodyDecoder::new(Framing::ContentLength(n), fc).map_err(|e| format!("{e:?}"))?);
            let (a, b) = (step_c!(bd, buf, split, BodyError).map_err(|e| format!("{e:?}"))?, step_c!(sbd, buf, split, SecureBodyError).map_err(|e| format!("{e:?}"))?);
            ceq("body cl", &(a.body.as_slice(), a.consumed), &(buf, buf.len()))?; ceq("sec body cl", &(b.body.as_slice(), b.consumed), &(buf, buf.len()))?;
            cbytes("close delim", &run_close(CloseDelimitedDecoder::new(fc), buf, split, |d, s| d.step(s), |d| d.finish_eof())?, buf)?;
            cbytes("sec close delim", &run_close(SecureCloseDelimitedDecoder::new(sc), buf, split, |d, s| d.step(s), |d| d.finish_eof())?, buf)?;
            let mut scl = SecureClDecoder::new(n, sc).map_err(|e| format!("{e:?}"))?;
            let (mut p, mut cl_out) = (0, Vec::with_capacity(buf.len()));
            loop { match scl.step(&buf[p..]).map_err(|e| format!("{e:?}"))? { Step::Data { data, consumed } => { cl_out.extend_from_slice(data); p += consumed; } Step::End { consumed, .. } => { p += consumed; break; } Step::Incomplete { .. } => return Err("sec cl incomplete".into()), } }
            ceq("sec cl full", &(cl_out.as_slice(), p), &(buf, buf.len()))?;
            let (p0, p1) = buf.split_at(buf.len() / 2);
            macro_rules! chk_cenc {
                ($lbl:literal, $enc:expr, $dec:ident, $cfg:expr) => {{
                    let mut w = Vec::new();
                    let mut e = $enc;
                    e.write_chunk(p0, &mut w).and_then(|_| e.write_chunk(p1, &mut w)).and_then(|_| e.finish(&mut w)).map_err(|e| format!("{}: {e:?}", $lbl))?;
                    check_slice_sink($lbl, &w, |s| { let mut e = $enc; Ok::<_, marbhttp_body::EncodeError>(e.write_chunk(p0, s)? + e.write_chunk(p1, s)? + e.finish(s)?) })?;
                    let mut db = Vec::new();
                    let dc = $dec(&w, &$cfg, |s| db.extend_from_slice(s)).map_err(|e| format!("{} rt: {e:?}", $lbl))?;
                    ceq(concat!($lbl, " rt"), &(db.as_slice(), dc.consumed), &(buf, w.len()))?;
                }};
            }
            chk_cenc!("chunked enc", ChunkedEncoder::new(), decode_chunked_with_trailers, fc);
            chk_cenc!("sec chunked enc", SecureChunkedEncoder::new(), decode_secure_chunked_with_trailers, sc);
            let (mut clw, mut cle) = (Vec::new(), ClEncoder::new(n));
            cle.write(buf, &mut clw).and_then(|_| cle.finish()).map_err(|e| format!("cle: {e:?}"))?;
            check_slice_sink("cl enc", &clw, |s| { let mut e = ClEncoder::new(n); let w = e.write(buf, s)?; e.finish()?; Ok::<_, marbhttp_body::EncodeError>(w) })?;
            cbytes("cl enc rt", &clw, buf)?;
            let (mut bw, mut be, mut sbw, mut sbe) = (Vec::new(), BodyEncoder::new(Framing::Chunked), Vec::new(), SecureBodyEncoder::new(SecureFraming::Chunked));
            be.write(buf, &mut bw).and_then(|_| be.finish(&mut bw)).map_err(|e| format!("be: {e:?}"))?;
            sbe.write(buf, &mut sbw).and_then(|_| sbe.finish(&mut sbw)).map_err(|e| format!("sbe: {e:?}"))?;
            cbytes("body enc vs sec body enc", &bw, &sbw)?;
            let sec_cfg = SecureConfig::default();
            let mut req_wire = Vec::new();
            let req_hdrs: [(&[u8], &[u8]); 2] = [(b"host", b"example.com"), (b"x-val", buf)];
            if let Ok(rn) = encode_http1_request_head(b"GET", b"/v", &req_hdrs, &sec_cfg, &mut req_wire) {
                ceq("h1 req enc len", &rn, &req_wire.len())?;
                check_slice_sink("h1 req enc", &req_wire, |s| encode_http1_request_head(b"GET", b"/v", &req_hdrs, &sec_cfg, s))?;
                let mut pr = SpanReq::default();
                ensure!(matches!(span::parse_request_secure_default(&req_wire, &mut pr), Ok(SecureStatus::Complete(o)) if o.consumed == req_wire.len()), "h1 req enc rt parse failed");
            }
            let mut resp_wire = Vec::new();
            let resp_hdrs: [(&[u8], &[u8]); 2] = [(b"content-length", b"0"), (b"x-val", buf)];
            if let Ok(rn) = encode_http1_response_head(200, &resp_hdrs, &sec_cfg, &mut resp_wire) {
                ceq("h1 resp enc len", &rn, &resp_wire.len())?;
                check_slice_sink("h1 resp enc", &resp_wire, |s| encode_http1_response_head(200, &resp_hdrs, &sec_cfg, s))?;
                let mut ps = SpanResp::default();
                ensure!(matches!(span::parse_response_secure_default(&resp_wire, &mut ps), Ok(SecureResponseStatus::Complete(o)) if o.consumed == resp_wire.len()), "h1 resp enc rt parse failed");
            }
            Ok(())
        }
        fn hpack_pairs(s: &marbhttp_h2::HeaderBlockScratch) -> HeaderPairs { s.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect() }
        fn qpack_pairs(s: &marbhttp_h3::QpackScratch) -> HeaderPairs { let b = s.buffer(); s.headers().iter().map(|h| (h.name.as_slice(b).to_vec(), h.value.as_slice(b).to_vec())).collect() }
        macro_rules! check_enc_rt {
            ($ctx:literal, $exp:expr, $enc_v:expr, $enc_s:expr, $dec:expr) => {{
                let mut enc = Vec::new();
                if ($enc_v)(&mut enc).is_ok() {
                    check_slice_sink($ctx, &enc, $enc_s)?;
                    let (got, n) = ($dec)(&enc).map_err(|e| format!("{} rt: {e:?}", $ctx))?;
                    ceq(concat!($ctx, " rt"), &(got, n), &($exp, enc.len()))?;
                }
            }};
        }
        fn check_head_mutually_exclusive(tag: &str, req: Option<(&[u8], Option<u64>)>, resp: Option<(u16, Option<u64>)>, trl_ok: bool, max_cl: u64) -> Result<(), String> {
            if let Some((method, cl)) = req { ensure!(!method.is_empty() && cl.is_none_or(|v| v <= max_cl) && !trl_ok, "bad {tag} req head"); }
            if let Some((status, cl)) = resp { ensure!((100..=599).contains(&status) && cl.is_none_or(|v| v <= max_cl) && !trl_ok, "bad {tag} resp head"); }
            ensure!(!(trl_ok && (req.is_some() || resp.is_some())), "{tag} trailers accepted as req/resp");
            Ok(())
        }
        pub fn verify_h2_invariants(buf: &[u8]) -> Result<(), String> {
            use marbhttp_h2::{detect_cleartext_protocol, encode_frame, huffman_decode, huffman_encode, parse_frame, validate_h2_request, validate_h2_response, validate_h2_trailers, FrameHeader, H2Config, H2Connection, HeaderBlockScratch, HpackDecoder, HpackEncoder, MIN_MAX_FRAME_SIZE};
            let _proto = detect_cleartext_protocol(buf);
            if let Ok((_, _, n)) = H2Connection::from_h2c_upgrade(H2Config::new(), buf) { ensure!(n <= buf.len(), "h2c upgrade bad consumed {n} > {}", buf.len()); }
            if let Ok(h) = FrameHeader::decode(buf) {
                let mut out = [0u8; 9];
                h.encode(&mut out).map_err(|e| format!("h2 hdr re-encode: {e:?}"))?;
                ensure!(out[..5] == buf[..5] && (out[5] & 0x7f) == (buf[5] & 0x7f) && out[6..] == buf[6..9], "h2 hdr rt mismatch");
            }
            let (mut huf_enc, mut huf_dec) = (Vec::new(), Vec::new());
            huffman_encode(buf, &mut huf_enc);
            huffman_decode(&huf_enc, &mut huf_dec, buf.len().saturating_add(16)).map_err(|e| format!("h2 huffman rt: {e:?}"))?;
            cbytes("h2 huffman rt", &huf_dec, buf)?;
            huf_dec.clear();
            if let Err(e) = huffman_decode(buf, &mut huf_dec, 65_536) { let _ = e.scope(); }
            let parsed_frame = parse_frame(buf, MIN_MAX_FRAME_SIZE);
            if let Ok((ref f, c)) = parsed_frame {
                ensure!(c >= 9 && c <= buf.len(), "h2 frame bad consumed {c} > {}", buf.len());
                check_enc_rt!("h2 frame", *f, |v| encode_frame(f, v), |s| encode_frame(f, s), |b| parse_frame(b, MIN_MAX_FRAME_SIZE));
            }
            let (mut dec, mut scratch, sec_cfg) = (HpackDecoder::default(), HeaderBlockScratch::new(), SecureConfig::new());
            if dec.decode_into(buf, &mut scratch, 65_536).is_ok() {
                let (vreq, vresp, vtrl) = (validate_h2_request(&scratch, &sec_cfg), validate_h2_response(&scratch, &sec_cfg), validate_h2_trailers(&scratch, &sec_cfg));
                check_head_mutually_exclusive("h2", vreq.as_ref().ok().map(|h| (h.method(&scratch), h.content_length)), vresp.as_ref().ok().map(|h| (h.status, h.content_length)), vtrl.is_ok(), sec_cfg.max_content_length)?;
                let pairs = hpack_pairs(&scratch);
                let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                let (mut enc, mut enc0, mut enc_buf, mut dec2, mut scratch2) = (HpackEncoder::default(), HpackEncoder::new(0), Vec::new(), HpackDecoder::default(), HeaderBlockScratch::new());
                enc0.encode_into(&refs, &mut enc_buf);
                HpackDecoder::default().decode_into(&enc_buf, &mut scratch2, 65_536).map_err(|e| format!("hpack static rt decode: {e:?}"))?;
                ceq("hpack static rt pairs", &pairs, &hpack_pairs(&scratch2))?;
                for pass in 0..2 {
                    enc_buf.clear();
                    enc.encode_into(&refs, &mut enc_buf);
                    dec2.decode_into(&enc_buf, &mut scratch2, 65_536).map_err(|e| format!("hpack rt pass {pass} decode: {e:?}"))?;
                    ceq("hpack rt pairs", &pairs, &hpack_pairs(&scratch2))?;
                }
            }
            let (mut warm_enc, mut warm_buf, mut warm_dec) = (HpackEncoder::default(), Vec::new(), HpackDecoder::default());
            warm_enc.encode_into(&[(b":authority", b"api.example.com"), (b"x-trace", b"dyn-1")], &mut warm_buf);
            warm_dec.decode_into(&warm_buf, &mut scratch, 65_536).map_err(|e| format!("hpack warm seed: {e:?}"))?;
            if let Err(e) = warm_dec.decode_into(buf, &mut scratch, 65_536) { let _ = e.scope(); }
            for mut conn in [H2Connection::new(H2Config::new().with_enable_connect_protocol(true)), H2Connection::new_client(H2Config::new())] {
                match conn.feed_frame(buf) {
                    Ok((_, n)) => {
                        ensure!(n <= buf.len(), "h2 conn bad consumed {n} > {}", buf.len());
                        if let Ok((_, c)) = parsed_frame { ceq("h2 conn vs frame consumed", &n, &c)?; }
                    }
                    Err(e) => { let _ = e.scope(); }
                }
            }
            // Stateful multi-frame H2 connection loop (server after client preface + SETTINGS, and client after SETTINGS)
            let mut srv_est = H2Connection::new(H2Config::new().with_enable_connect_protocol(true));
            let _ = srv_est.feed_preface(marbhttp_h2::CLIENT_PREFACE);
            let mut empty_settings = Vec::new();
            let _ = encode_frame(&marbhttp_h2::Frame::Settings { ack: false, payload: &[] }, &mut empty_settings);
            let _ = srv_est.feed_frame(&empty_settings);
            let mut cli_est = H2Connection::new_client(H2Config::new());
            let _ = cli_est.feed_frame(&empty_settings);
            for mut conn in [srv_est, cli_est] {
                let mut pos = 0usize;
                for _ in 0..8 {
                    if pos >= buf.len() { break; }
                    match conn.feed_frame(&buf[pos..]) {
                        Ok((_, n)) => {
                            ensure!(n > 0 && pos + n <= buf.len(), "h2 stateful bad consumed {n} at {pos}/{}", buf.len());
                            pos += n;
                        }
                        Err(e) => { let _ = e.scope(); break; }
                    }
                }
            }
            Ok(())
        }
        pub fn verify_h3_invariants(buf: &[u8]) -> Result<(), String> {
            use marbhttp_h3::{decode_h3_datagram, decode_varint, decode_varint_minimal, encode_h3_datagram, encode_h3_frame, encode_h3_settings, encode_quic_packet_header, encode_varint, parse_h3_frame, parse_quic_packet_header, validate_h3_request, validate_h3_response, validate_h3_trailers, H3Config, H3Connection, H3Frame, H3SettingsIter, QpackDecoder, QpackEncoder, QpackScratch, UniStreamType};
            if let Ok((v, n)) = decode_varint(buf) {
                ensure!(matches!(n, 1 | 2 | 4 | 8) && n <= buf.len() && v < (1u64 << 62), "varint bounds v={v} n={n}");
                let mut tmp = [0u8; 8];
                let m = encode_varint(v, &mut tmp).map_err(|e| format!("varint enc: {e:?}"))?;
                ensure!(m <= n, "varint non-minimal enc {m} > {n}");
                ceq("varint rt", &decode_varint(&tmp[..m]).map_err(|e| format!("varint rt: {e:?}"))?, &(v, m))?;
                ceq("varint minimal", &decode_varint_minimal(buf).is_ok(), &(m == n))?;
            }
            if let Ok((ust, n)) = UniStreamType::decode(buf) {
                ensure!(n <= buf.len(), "uni stream bad consumed {n} > {}", buf.len());
                check_enc_rt!("h3 uni stream", ust, |v| ust.encode(v), |s| ust.encode(s), UniStreamType::decode);
            }
            if let Ok((sid, payload)) = decode_h3_datagram(buf) {
                let mut denc = Vec::new();
                if encode_h3_datagram(sid, payload, &mut denc).is_ok() {
                    check_slice_sink("h3 dgram", &denc, |s| encode_h3_datagram(sid, payload, s))?;
                    ceq("h3 dgram rt", &decode_h3_datagram(&denc).map_err(|e| format!("h3 dgram rt: {e:?}"))?, &(sid, payload))?;
                }
            }
            if let Ok((qh, n)) = parse_quic_packet_header(buf, 8) {
                ensure!(n <= buf.len(), "quic hdr bad consumed {n} > {}", buf.len());
                check_enc_rt!("quic hdr", qh, |v| encode_quic_packet_header(&qh, v), |s| encode_quic_packet_header(&qh, s), |b| parse_quic_packet_header(b, 8));
            }
            let parsed_h3 = parse_h3_frame(buf, 65_536);
            if let Ok((ref f, c)) = parsed_h3 {
                ensure!(c > 0 && c <= buf.len(), "h3 frame bad consumed {c} > {}", buf.len());
                if let H3Frame::Settings { payload } = *f {
                    if let Ok(settings) = H3SettingsIter::new(payload).collect::<Result<Vec<_>, _>>() {
                        let mut senc = Vec::new();
                        encode_h3_settings(&settings, &mut senc).map_err(|e| format!("h3 settings enc: {e:?}"))?;
                        let (H3Frame::Settings { payload: rp }, _) = parse_h3_frame(&senc, 65_536).map_err(|e| format!("h3 settings rt: {e:?}"))? else { return Err("h3 settings rt not Settings".into()); };
                        let rt: Vec<_> = H3SettingsIter::new(rp).collect::<Result<Vec<_>, _>>().map_err(|e| format!("h3 settings iter rt: {e:?}"))?;
                        ceq("h3 settings rt", &rt, &settings)?;
                    }
                }
                check_enc_rt!("h3 frame", *f, |v| encode_h3_frame(f, v), |s| encode_h3_frame(f, s), |b| parse_h3_frame(b, 65_536));
            }
            if let Err(e) = QpackDecoder::new(4096, 0).feed_encoder_stream(buf) { let _ = e.scope(); }
            let (mut dec, mut scratch, sec_cfg) = (QpackDecoder::new(4096, 0), QpackScratch::new(), SecureConfig::new());
            if dec.decode_field_section(buf, &mut scratch, 65_536).is_ok() {
                let (vreq, vresp, vtrl) = (validate_h3_request(&scratch, &sec_cfg), validate_h3_response(&scratch, &sec_cfg), validate_h3_trailers(&scratch, &sec_cfg));
                check_head_mutually_exclusive("h3", vreq.as_ref().ok().map(|h| (h.method(&scratch), h.content_length)), vresp.as_ref().ok().map(|h| (h.status, h.content_length)), vtrl.is_ok(), sec_cfg.max_content_length)?;
                let pairs = qpack_pairs(&scratch);
                let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                let (mut enc_buf, mut dec2, mut scratch2) = (Vec::new(), QpackDecoder::new(4096, 0), QpackScratch::new());
                QpackEncoder::new(0, true).encode_field_section(&refs, &mut enc_buf, None);
                dec2.decode_field_section(&enc_buf, &mut scratch2, 65_536).map_err(|e| format!("qpack rt decode: {e:?}"))?;
                ceq("qpack rt pairs", &pairs, &qpack_pairs(&scratch2))?;
                let (mut enc_stream, mut dyn_buf, mut dec_dyn) = (Vec::new(), Vec::new(), QpackDecoder::new(4096, 0));
                QpackEncoder::new(4096, true).encode_field_section(&refs, &mut dyn_buf, Some(&mut enc_stream));
                dec_dyn.feed_encoder_stream(&enc_stream).map_err(|e| format!("qpack dyn enc stream: {e:?}"))?;
                dec_dyn.decode_field_section(&dyn_buf, &mut scratch2, 65_536).map_err(|e| format!("qpack dyn rt decode: {e:?}"))?;
                ceq("qpack dyn rt pairs", &pairs, &qpack_pairs(&scratch2))?;
            }
            let (mut warm_stream, mut warm_blk, mut warm_dec) = (Vec::new(), Vec::new(), QpackDecoder::new(4096, 0));
            QpackEncoder::new(4096, true).encode_field_section(&[(b":authority", b"api.example.com"), (b"x-qpack", b"dyn-1")], &mut warm_blk, Some(&mut warm_stream));
            warm_dec.feed_encoder_stream(&warm_stream).map_err(|e| format!("qpack warm seed: {e:?}"))?;
            if let Err(e) = warm_dec.decode_field_section(buf, &mut scratch, 65_536) { let _ = e.scope(); }
            if let Ok((_, n)) = H3Connection::new(H3Config::new()).feed_control_frame(buf) { ensure!(n <= buf.len(), "h3 ctrl bad consumed {n} > {}", buf.len()); }
            if let Ok((_, n)) = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true)).feed_request_frame(0, buf, true) {
                ensure!(n <= buf.len(), "h3 conn bad consumed {n} > {}", buf.len());
                if let Ok((_, c)) = parsed_h3 { ceq("h3 conn vs frame consumed", &n, &c)?; }
            }
            if let Ok((_, n)) = H3Connection::new_client_established(H3Config::new()).feed_response_frame(0, buf, true) {
                ensure!(n <= buf.len(), "h3 client conn bad consumed {n} > {}", buf.len());
                if let Ok((_, c)) = parsed_h3 { ceq("h3 client conn vs frame consumed", &n, &c)?; }
            }
            // Stateful multi-frame H3 loops (control stream, server request stream, client response stream)
            let mut h3_ctrl = H3Connection::new(H3Config::new());
            let mut h3_srv = H3Connection::new_established(H3Config::new().with_enable_connect_protocol(true));
            let mut h3_cli = H3Connection::new_client_established(H3Config::new());
            let (mut p_ctrl, mut p_srv, mut p_cli) = (0usize, 0usize, 0usize);
            for _ in 0..8 {
                if p_ctrl < buf.len() {
                    match h3_ctrl.feed_control_frame(&buf[p_ctrl..]) {
                        Ok((_, n)) => { ensure!(n > 0 && p_ctrl + n <= buf.len(), "h3 stateful ctrl bad consumed {n}"); p_ctrl += n; }
                        Err(e) => { let _ = e.scope(); p_ctrl = buf.len(); }
                    }
                }
                if p_srv < buf.len() {
                    match h3_srv.feed_request_frame(0, &buf[p_srv..], false) {
                        Ok((_, n)) => { ensure!(n > 0 && p_srv + n <= buf.len(), "h3 stateful srv bad consumed {n}"); p_srv += n; }
                        Err(e) => { let _ = e.scope(); p_srv = buf.len(); }
                    }
                }
                if p_cli < buf.len() {
                    match h3_cli.feed_response_frame(0, &buf[p_cli..], false) {
                        Ok((_, n)) => { ensure!(n > 0 && p_cli + n <= buf.len(), "h3 stateful cli bad consumed {n}"); p_cli += n; }
                        Err(e) => { let _ = e.scope(); p_cli = buf.len(); }
                    }
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::diff_oracle::{
        verify_body_framing_parity, verify_chunked_parity, verify_h2_invariants, verify_h3_invariants, verify_range_parity, HeaderPairs, HttpMessageOracle, MsgSnapshot, ParseVerdict, RequestOracle, ResponseOracle,
    };
    use crate::*;
    items! {
        fn assert_oracle<M: HttpMessageOracle>(b: &[u8]) {
            let (st, hp, sp, ParseVerdict::Complete(ns)) = (M::parse_strict(b), M::parse_httparse(b), M::parse_span(b).expect("span"), M::parse_ntex(b)) else { panic!("expected ntex Complete"); };
            assert_eq!((&st, &st), (&hp, &ParseVerdict::Complete(sp.clone())));
            M::matches_ntex(&sp, &ns).and_then(|_| M::verify_lazy(b, &sp)).and_then(|_| M::verify_resume(b, 0)).unwrap();
        }
        fn snap(consumed: usize, version: u8, code: u16, a: &[u8], b: &[u8], headers: HeaderPairs) -> MsgSnapshot { MsgSnapshot { consumed, version, code, a: a.to_vec(), b: b.to_vec(), headers } }
        fn mk(bin: &str, es: &[(&str, usize, f64, BenchRole)]) -> BenchReport { let mut r = BenchReport::new(bin); es.iter().for_each(|&(k, b, ns, role)| r.push_with_role(k, b, ns, role)); r }
        fn cmp(b: &BenchReport, c: &BenchReport, all: bool) -> Result<ComparisonReport, String> { compare_reports_with_gate_all(b, c, 5.0, 1.5, all) }
        fn ccli(gate_all: bool) -> BaselineCli { BaselineCli { compare_baseline: Some(PathBuf::from("u.json")), gate_all, ..Default::default() } }
        fn inc(c: &mut usize) -> usize { *c += 1; *c }

        #[test] fn http_oracles_agree_on_standard_messages() {
            assert_oracle::<RequestOracle>(REQ_B430);
            assert_oracle::<ResponseOracle>(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nX-Trace: abc\r\n\r\n");
        }
        #[test] fn chunked_oracle_agrees_with_all_decoders() {
            [
                &b"0\r\n\r\n"[..],
                b"5\r\nhe;lo\r\n6;ext=\"a;b\\\"c\"\r\n world\r\n0\r\n\r\n",
                b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Checksum: a;b=1\r\n\r\n",
                b"4;bad ext\r\nWiki\r\n0\r\n\r\n",
                b"4;a=\"unterminated\r\nWiki\r\n0\r\n\r\n",
                b"5\r\nhel",
                b"ZZ\r\n",
                b"0\r\nContent-Length: 5\r\n\r\n",
            ].iter().for_each(|c| verify_chunked_parity(c).unwrap());
            for u in [&b"/v1/items?a=1&b=2"[..], b"https://api.example.com:8443/x?q=1", b"[::1]:443", b"*", b"bad host"] {
                crate::diff_oracle::verify_uri_invariants(u).unwrap();
            }
        }
        #[test] fn ntex_matchers_detect_field_mismatches() {
            let rq = snap(27, 1, 0, b"GET", b"/", vec![(b"Host".into(), b"example.com".into())]);
            assert!(RequestOracle::matches_ntex(&rq, &rq).is_ok());
            [MsgSnapshot { consumed: 26, ..rq.clone() }, MsgSnapshot { a: b"POST".into(), ..rq.clone() }, MsgSnapshot { headers: vec![(b"Host".into(), b"evil.com".into())], ..rq.clone() }].iter().for_each(|b| assert!(RequestOracle::matches_ntex(&rq, b).is_err()));
            let rp = snap(30, 1, 200, &[], b"OK", vec![(b"Server".into(), b"mh".into())]);
            assert!(ResponseOracle::matches_ntex(&rp, &rp).is_ok());
            [MsgSnapshot { code: 404, ..rp.clone() }, MsgSnapshot { b: b"Not Found".into(), ..rp.clone() }].iter().for_each(|b| assert!(ResponseOracle::matches_ntex(&rp, b).is_err()));
        }
        #[test] fn payload_lengths_match_spec() {
            assert_eq!(build_http_request_payloads("med", true).iter().map(|(n, b)| (*n, b.len())).collect::<Vec<_>>(), [("tiny", 41), ("small", 68), ("med", 144), ("b430", 430), ("browser", 534), ("pico", 703), ("hdr40", 2197), ("big", 3886)]);
        }
        #[test] fn json_round_trip_roles_and_validation() {
            let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
            let rep = mk("competitors", &[("request/tiny/marb-normal", 41, 12.345, g), ("chunked/quote\"slash\\tab\t", 512, 0.0, rf), ("range/marb-lazy+range", 142, 987.654, g)]);
            let json = format_json(&rep).unwrap();
            let p = parse_json(&json).unwrap();
            assert!(json.contains("\"role\": \"gated\"") && json.contains("\"role\": \"reference\"") && p == rep && format_json(&p).unwrap() == json);
            let leg = parse_json(r#"{"binary":"allbench","schema_version":1,"results":[{"key":"tiny/marb-norm","payload_bytes":41,"ns_per_iter":10.5},{"key":"tiny/httparse","payload_bytes":41,"ns_per_iter":18.25}]}"#).unwrap();
            assert!(leg.results.len() == 2 && leg.results.iter().all(|e| e.role == g));
            [
                "", "{}", r#"{"binary":"a","schema_version":2,"results":[]}"#, r#"{"binary":"","schema_version":1,"results":[]}"#,
                r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":-1.0}]}"#,
                r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0},{"key":"k","payload_bytes":10,"ns_per_iter":2.0}]}"#,
                r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0,"role":"other"}]}"#,
                r#"{"binary":"a","schema_version":1,"results":[]} trailing"#,
            ].iter().for_each(|bad| assert!(parse_json(bad).is_err(), "{bad}"));
        }
        #[test] fn comparison_thresholds_missing_keys_and_roles() {
            let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
            let b = mk("allbench", &[("exact", 100, 100.0, g), ("reg", 100, 100.0, g), ("noise", 41, 10.0, g), ("imp", 100, 100.0, g)]);
            let c = mk("allbench", &[("exact", 100, 105.0, g), ("reg", 100, 105.1, g), ("noise", 41, 11.4, g), ("imp", 100, 90.0, g)]);
            let r = cmp(&b, &c, false).unwrap();
            let s = r.format_summary();
            assert!(!r.passed() && r.regressed_rows().len() == 1 && r.regressed_rows()[0].key == "reg" && r.missing_in_baseline.is_empty() && r.missing_in_current.is_empty() && s.contains("reg") && s.contains("REGRESSION") && s.contains("FAILED"));
            let r2 = cmp(&mk("bodybench", &[("shared", 512, 200.0, g), ("rem", 512, 50.0, g)]), &mk("bodybench", &[("shared", 512, 202.0, g), ("new", 1024, 300.0, g)]), false).unwrap();
            assert!(r2.passed() && r2.rows.len() == 1 && r2.missing_in_baseline == ["new"] && r2.missing_in_current == ["rem"]);
            let (rb, rc, rg) = (mk("allbench", &[("m", 41, 10.0, g), ("h", 41, 20.0, rf)]), mk("allbench", &[("m", 41, 10.2, g), ("h", 41, 30.0, rf)]), mk("allbench", &[("m", 41, 20.0, g), ("h", 41, 20.0, rf)]));
            let (rd, ra) = (cmp(&rb, &rc, false).unwrap(), cmp(&rb, &rc, true).unwrap());
            assert!(rd.passed() && rd.gated_count() == 1 && rd.format_summary().contains("REF") && rd.format_summary().contains("Baseline check PASSED"));
            assert!(!ra.passed() && ra.gated_count() == 2 && ra.regressed_rows()[0].key == "h" && ra.format_summary().contains("Baseline check FAILED"));
            assert_eq!((finish_benchmark(&ccli(false), &rc, Some(&rb)), finish_benchmark(&ccli(true), &rc, Some(&rb)), finish_benchmark(&ccli(false), &rg, Some(&rb))), (0, 1, 1));
        }
        #[test] fn comparison_rejects_invalid_and_empty_overlaps() {
            let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
            assert!(cmp(&BenchReport::new("competitors"), &BenchReport::new("bodybench"), false).is_err());
            let (empty, curr, disj) = (BenchReport::new("allbench"), mk("allbench", &[("a", 41, 10.0, g)]), mk("allbench", &[("b", 41, 10.0, g)]));
            [(&empty, &empty), (&empty, &curr), (&disj, &curr)].iter().for_each(|(b, c)| assert!(cmp(b, c, false).unwrap_err().contains("zero overlapping workloads")));
            assert_eq!((finish_benchmark(&ccli(false), &curr, Some(&empty)), finish_benchmark(&ccli(false), &curr, Some(&disj))), (2, 2));
            let ro = mk("allbench", &[("h", 41, 20.0, rf)]);
            assert!(cmp(&ro, &ro, false).unwrap_err().contains("zero overlapping gated workloads") && cmp(&ro, &ro, true).unwrap().passed());
            let row = ComparisonRow { key: "h".into(), payload_bytes: 41, baseline_ns: 20.0, current_ns: 20.0, delta_ns: 0.0, delta_pct: 0.0, role: rf, regressed: false };
            [vec![], vec![row]].into_iter().for_each(|rows| {
                let d = ComparisonReport { binary: "allbench".into(), max_regression_pct: 5.0, min_delta_ns: 1.5, gate_all: false, rows, missing_in_baseline: vec![], missing_in_current: vec![] };
                let s = d.format_summary();
                assert!(!d.passed() && !s.contains("PASSED") && s.contains("FAILED"));
            });
            let (p1, p2) = (mk("competitors", &[("k", 41, 10.0, g)]), mk("competitors", &[("k", 42, 10.0, g)]));
            let err = cmp(&p1, &p2, false).unwrap_err();
            assert!(err.contains("k") && err.contains("41") && err.contains("42") && finish_benchmark(&ccli(false), &p2, Some(&p1)) == 2);
        }
        #[test] fn cli_arg_parsing_handles_valid_and_invalid_flags() {
            let cli = parse_baseline_args(["--json", "--save-baseline", "/tmp/a.json", "--compare-baseline=/tmp/b.json", "--max-regression-pct", "3.5", "--min-delta-ns=2.0", "--gate-all"]).unwrap();
            assert!(cli.json && cli.gate_all && cli.save_baseline == Some(PathBuf::from("/tmp/a.json")) && cli.compare_baseline == Some(PathBuf::from("/tmp/b.json")) && (cli.max_regression_pct - 3.5).abs() < 1e-12 && (cli.min_delta_ns - 2.0).abs() < 1e-12);
            let bads: &[&[&str]] = &[&["--unknown"], &["--save-baseline"], &["--max-regression-pct", "-1.0"], &["--min-delta-ns", "NaN"], &["--min-delta-ns", "inf"]];
            bads.iter().for_each(|bad| assert!(parse_baseline_args(bad.iter().copied()).is_err()));
        }
        #[test] fn bench_ns_per_iter_warmup_and_batching() {
            let (mut c1, mut c2, mut ex, mut ba, ms2) = (0, 0, 0, 0, Duration::from_millis(2));
            let (ns1, _, ns0, nsb) = (bench_ns_per_iter(ms2, ms2, 3, 16, || inc(&mut c1)), bench_ns_per_iter(ms2, Duration::ZERO, 2, 8, || inc(&mut c2)), bench_ns_per_iter(Duration::ZERO, Duration::ZERO, 3, 16, || inc(&mut ex)), bench_ns_per_iter(Duration::ZERO, ms2, 3, 16, || inc(&mut ba)));
            assert!(ns1.is_finite() && ns1 > 0.0 && c1 >= 48 && c2 > 16 && ns0.is_finite() && ns0 >= 0.0 && ex == 48 && nsb > 0.0 && ba >= 48 && nsb.is_finite() && ba.is_multiple_of(16));
        }
        #[test] #[should_panic(expected = "batch_size and rounds must both be at least 1")] fn bench_ns_per_iter_panics_on_zero_batch_size() { let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 1, 0, || 1); }
        #[test] #[should_panic(expected = "batch_size and rounds must both be at least 1")] fn bench_ns_per_iter_panics_on_zero_rounds() { let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 0, 1, || 1); }
        #[test] fn proto_cli_parses_tsv_export_and_rejects_conflicts() {
            let cli = parse_proto_args(["--tsv", "--export-payloads", "/tmp/p", "--compare-baseline", "/tmp/b.json"]).unwrap();
            assert!(cli.tsv && !cli.base.json && cli.export_payloads == Some(PathBuf::from("/tmp/p")) && cli.base.compare_baseline == Some(PathBuf::from("/tmp/b.json")));
            let cli2 = parse_proto_args(["--export-payloads=/tmp/q", "--json"]).unwrap();
            assert!(cli2.base.json && cli2.export_payloads == Some(PathBuf::from("/tmp/q")));
            [&["--tsv", "--json"][..], &["--export-payloads"], &["--export-payloads="], &["--unknown"]].iter().for_each(|bad| assert!(parse_proto_args(bad.iter().copied()).is_err()));
        }
        #[test] fn range_h2_h3_oracles_pass_on_valid_and_malformed_inputs() {
            [&b"bytes=0-499, 500-999, -200, 9000-"[..], b"bytes=0-0", b"bytes=-0", b"bytes=10-5", b"bytes=0-9, 5-15, 10-20", b"bytes=20000-20005", b"items=0-1", b""].iter().for_each(|b| verify_range_parity(b).unwrap());
            [&b"\x00\x00\x05\x00\x01\x00\x00\x00\x01hello"[..], b"\x82\x87\x84\x85\x88\x90", b"\x88\x5f\x10application/json", b"\x3f\xe1\x1f\x40\x07x-trace\x05dyn-1\xbe", b"\x00\x00\x00\x04\x01\x00\x00\x00\x00", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", b""].iter().for_each(|b| verify_h2_invariants(b).unwrap());
            [&b"\x00\x05hello"[..], b"\x00\x00\xd1\xd7\xc1", b"\x00\x00\xd9\x5f\x04json", b"\x3f\xe1\x1f\xc0\x07api.com\x47x-qpack\x05dyn-1", b"\x02\x00\x80\x81", b"\x04\x02\x06\x40\x40", b"\x40\x40", b"\xff\xff\xff\xff\xff\xff\xff\xff", b""].iter().for_each(|b| verify_h3_invariants(b).unwrap());
            [&b""[..], b"x", b"0123456789abcdef\r\nbody"].iter().for_each(|b| verify_body_framing_parity(b).unwrap());
        }
        #[test] fn timing_load_manifest_reads_payloads_and_init() {
            let dir = std::env::temp_dir().join(format!("marb_timing_manifest_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            export_manifest_payloads(&dir, &[("h2", "sample", "sample.bin", b"hello", Some(b"init"), 3)]).unwrap();
            let ps = timing::load_manifest(&dir);
            assert_eq!(ps.len(), 1);
            assert_eq!((ps[0].kind.as_str(), ps[0].name.as_str(), ps[0].wire_bytes, ps[0].expected_count, ps[0].raw.as_slice(), ps[0].init.as_deref()), ("h2", "sample", 5, 3, &b"hello"[..], Some(&b"init"[..])));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
