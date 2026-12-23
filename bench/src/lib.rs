use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use marbhttp_body::{
    decode_chunked_with, BodyConfig, BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder,
    Step,
};
use marbhttp_body_secure::{
    decode_secure_chunked_with, SecureBodyConfig, SecureBodyDecoder, SecureChunkedDecoder,
    SecureClDecoder, SecureCloseDelimitedDecoder,
};

pub mod timing;
pub use timing::{bench_ns_per_iter, median};

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_REGRESSION_PCT: f64 = 5.0;
pub const DEFAULT_MIN_DELTA_NS: f64 = 1.5;

pub const REQ_B430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";

macro_rules! ensure {
    ($c:expr, $($a:tt)+) => { if !($c) { return Err(format!($($a)+)); } };
}

pub trait DiffReport {
    fn has_failures(&self) -> bool;
    fn exit_code(&self) -> ExitCode {
        if self.has_failures() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

#[inline]
pub fn parse_marb_normal(b: &[u8], o: &mut marbhttp_header::span::Request) -> usize {
    marbhttp_header::span::parse_request(b, o).map_or(0, |n| n + o.count)
}
#[inline]
pub fn parse_marb_secure(b: &[u8], o: &mut marbhttp_header::span::Request) -> usize {
    match marbhttp_header::span::parse_request_secure_default(b, o) {
        Ok(marbhttp_header::span::SecureStatus::Complete(s)) => s.consumed + s.header_count,
        _ => 0,
    }
}
#[inline]
pub fn parse_marb_lazy(b: &[u8]) -> usize {
    marbhttp_header::lazy::parse_head(b).map_or(0, |(h, n)| n + h.headers_end as usize)
}
#[inline]
pub fn parse_marb_lazy_host(b: &[u8]) -> usize {
    marbhttp_header::lazy::parse_head(b).map_or(0, |(h, n)| {
        n + marbhttp_header::lazy::get_header(b, &h, b"Host").map_or(0, |s| s.len as usize)
    })
}
#[inline]
pub fn parse_httparse(b: &[u8]) -> usize {
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Request::new(&mut hs);
    match r.parse(b) {
        Ok(httparse::Status::Complete(n)) => n + r.headers.len(),
        _ => 0,
    }
}
#[inline]
pub fn eager_chunked_len(w: &[u8], fc: &BodyConfig) -> usize {
    let mut n = 0;
    decode_chunked_with(black_box(w), fc, |s| n += s.len()).unwrap();
    n
}
#[inline]
pub fn eager_secure_chunked_len(w: &[u8], sc: &SecureBodyConfig) -> usize {
    let mut n = 0;
    decode_secure_chunked_with(black_box(w), sc, |s| n += s.len()).unwrap();
    n
}

pub fn build_chunked_payload(nchunks: usize, size: usize) -> (Vec<u8>, usize) {
    let mut v = Vec::new();
    for c in 0..nchunks {
        let _ = write!(v, "{size:x}{}\r\n", if c == 0 { ";ext=1" } else { "" });
        v.extend((0..size).map(|i| b'a' + ((i + c) % 26) as u8));
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(b"0\r\n\r\n");
    (v, nchunks * size)
}
pub fn build_chunked_payload_with_trailers(n: usize, sz: usize, tr: &[u8]) -> (Vec<u8>, usize) {
    let (mut v, body) = build_chunked_payload(n, sz);
    v.truncate(v.len() - 2);
    v.extend_from_slice(tr);
    v.extend_from_slice(b"\r\n");
    (v, body)
}
pub fn build_http_request_payloads(med: &'static str, pico: bool) -> Vec<(&'static str, Vec<u8>)> {
    let mut hdr40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
    for i in 0..38 {
        let _ = write!(hdr40, "X-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n");
    }
    hdr40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");
    let mut big =
        b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\n"
            .to_vec();
    let rep = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(12);
    for i in 0..8 {
        let _ = write!(big, "Cookie: c{i}={rep}\r\n");
    }
    big.extend_from_slice(b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n");
    let mut out = vec![
        ("tiny", b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec()),
        ("small", b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n".to_vec()),
        (med, b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n".to_vec()),
        ("b430", REQ_B430.to_vec()),
        ("browser", b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\nX-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n".to_vec()),
    ];
    if pico {
        out.push(("pico", b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.kittyhell.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: wp_ozh_wsa_visits=2; wp_ozh_wsa_visit_lasttime=xxxxxxxxxx; __utma=xxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.x; __utmz=xxxxxxxxx.xxxxxxxxxx.x.x.utmccn=(referral)|utmcsr=reader.livedoor.com|utmcct=/reader/|utmcmd=referral\r\n\r\n".to_vec()));
    }
    out.extend([("hdr40", hdr40), ("big", big)]);
    out
}

pub trait StepDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool;
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a>;
    #[inline]
    fn finish_eof_ok(&mut self) {}
    #[inline]
    fn is_done_ok(&self) -> bool {
        true
    }
}
macro_rules! impl_sd {
    ($($ty:ty => $a:expr $(, $e:tt)?);* $(;)?) => {$(
        impl StepDecoder for $ty {
            const ADVANCE_ON_DATA_BOUNDARY: bool = $a;
            #[inline] fn step_slice<'a>(&mut self, b: &'a [u8]) -> Step<'a> { self.step(b).unwrap() }
            $(impl_sd!(@e $e);)?
        }
    )*};
    (@e eof) => {
        #[inline] fn finish_eof_ok(&mut self) { self.finish_eof().unwrap(); }
        #[inline] fn is_done_ok(&self) -> bool { self.is_done() }
    };
}
impl_sd!(
    ChunkedDecoder => false; SecureChunkedDecoder => false;
    ClDecoder => true; SecureClDecoder => true;
    BodyDecoder => true, eof; SecureBodyDecoder => true, eof;
    CloseDelimitedDecoder => true, eof; SecureCloseDelimitedDecoder => true, eof;
);

#[inline]
pub fn run_step_full_mut<'a, const E: bool, D: StepDecoder>(
    d: &mut D,
    b: &'a [u8],
) -> (usize, usize, &'a [u8]) {
    let (mut p, mut n) = (0, 0);
    loop {
        match d.step_slice(&b[p..]) {
            Step::Data { data, consumed } => {
                p += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                d.finish_eof_ok();
                return (n, p + consumed, black_box(trailers));
            }
            Step::Incomplete { consumed } if E && p + consumed == b.len() => {
                d.finish_eof_ok();
                return (n, p + consumed, &[]);
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full buffer"),
        }
    }
}
#[inline]
pub fn run_step_full<D: StepDecoder>(mut d: D, b: &[u8]) -> (usize, usize, &[u8]) {
    run_step_full_mut::<false, D>(&mut d, b)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BenchRole {
    #[default]
    Gated,
    Reference,
}
impl BenchRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gated => "gated",
            Self::Reference => "reference",
        }
    }
    pub const fn is_gated(self) -> bool {
        matches!(self, Self::Gated)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BenchEntry {
    pub key: String,
    pub payload_bytes: usize,
    pub ns_per_iter: f64,
    pub role: BenchRole,
}
#[derive(Debug, Clone, PartialEq)]
pub struct BenchReport {
    pub binary: String,
    pub schema_version: u32,
    pub results: Vec<BenchEntry>,
}
impl BenchReport {
    pub fn new(binary: impl Into<String>) -> Self {
        Self { binary: binary.into(), schema_version: SCHEMA_VERSION, results: Vec::new() }
    }
    pub fn push_with_role(&mut self, k: impl Into<String>, pb: usize, ns: f64, role: BenchRole) {
        self.results.push(BenchEntry { key: k.into(), payload_bytes: pb, ns_per_iter: ns, role });
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BaselineCli {
    pub json: bool,
    pub save_baseline: Option<PathBuf>,
    pub compare_baseline: Option<PathBuf>,
    pub max_regression_pct: f64,
    pub min_delta_ns: f64,
    pub gate_all: bool,
    pub help: bool,
}
impl Default for BaselineCli {
    fn default() -> Self {
        Self {
            json: false,
            save_baseline: None,
            compare_baseline: None,
            max_regression_pct: DEFAULT_MAX_REGRESSION_PCT,
            min_delta_ns: DEFAULT_MIN_DELTA_NS,
            gate_all: false,
            help: false,
        }
    }
}
impl BaselineCli {
    pub fn has_baseline_flags(&self) -> bool {
        self.json
            || self.save_baseline.is_some()
            || self.compare_baseline.is_some()
            || self.gate_all
    }
    pub fn try_consume_flag(&mut self, args: &[String], idx: &mut usize) -> Result<bool, String> {
        let a = args[*idx].as_str();
        let (fl, inl) = a.split_once('=').map_or((a, None), |(f, v)| (f, Some(v)));
        let mut val = || {
            inl.map(Ok).unwrap_or_else(|| {
                *idx += 1;
                args.get(*idx).map(String::as_str).ok_or_else(|| format!("{fl} needs val"))
            })
        };
        let path = |v: &str| {
            (!v.is_empty()).then(|| PathBuf::from(v)).ok_or_else(|| format!("{fl} empty"))
        };
        let num = |v: &str| {
            v.parse::<f64>()
                .ok()
                .filter(|&x| x.is_finite() && x >= 0.0)
                .ok_or_else(|| format!("{fl} bad '{v}'"))
        };
        match fl {
            "--json" if inl.is_none() => self.json = true,
            "--gate-all" if inl.is_none() => self.gate_all = true,
            "--help" | "-h" if inl.is_none() => self.help = true,
            "--save-baseline" => self.save_baseline = Some(path(val()?)?),
            "--compare-baseline" => self.compare_baseline = Some(path(val()?)?),
            "--max-regression-pct" => self.max_regression_pct = num(val()?)?,
            "--min-delta-ns" => self.min_delta_ns = num(val()?)?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

pub fn baseline_usage_options() -> &'static str {
    "  --json                        Emit deterministic JSON results to stdout instead of tables.\n\
       --save-baseline <path>        Write deterministic JSON baseline snapshot to <path>.\n\
       --compare-baseline <path>     Compare current run against baseline JSON at <path>.\n\
       --max-regression-pct <f64>    Max allowed % slowdown before failing (default: 5.0).\n\
       --min-delta-ns <f64>          Min absolute ns slowdown floor before failing (default: 1.5).\n\
       --gate-all                    Also gate reference rows (competitors/synthetic) against thresholds.\n\
       -h, --help                    Print this help message and exit."
}
pub fn parse_baseline_args<I: IntoIterator<Item = S>, S: AsRef<str>>(
    args: I,
) -> Result<BaselineCli, String> {
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let (mut cli, mut i) = (BaselineCli::default(), 0);
    while i < args.len() {
        ensure!(cli.try_consume_flag(&args, &mut i)?, "unknown argument '{}'", args[i]);
        i += 1;
    }
    Ok(cli)
}
pub fn init_baseline_cli(binary: &str) -> Option<(BaselineCli, Option<BenchReport>)> {
    let cli = parse_baseline_args(std::env::args().skip(1)).unwrap_or_else(die_arg);
    if cli.help {
        eprintln!("Usage: {binary} [OPTIONS]\n\nOptions:\n{}", baseline_usage_options());
        return None;
    }
    Some((cli.clone(), preload_baseline(&cli, binary).unwrap_or_else(die_arg)))
}
fn die_arg<T>(e: String) -> T {
    eprintln!("error: {e}");
    std::process::exit(2);
}

pub fn format_json(r: &BenchReport) -> Result<String, String> {
    ensure!(!r.binary.is_empty(), "empty binary");
    let mut seen = HashSet::with_capacity(r.results.len());
    for e in &r.results {
        ensure!(!e.key.is_empty() && seen.insert(e.key.as_str()), "bad/dup key '{}'", e.key);
        ensure!(e.ns_per_iter.is_finite() && e.ns_per_iter >= 0.0, "bad ns '{}'", e.key);
    }
    let mut o = String::with_capacity(128 + r.results.len() * 96);
    o.push_str("{\n  \"binary\": ");
    push_jstr(&mut o, &r.binary);
    let _ = write!(o, ",\n  \"schema_version\": {},\n  \"results\": [", r.schema_version);
    for (i, e) in r.results.iter().enumerate() {
        o.push_str(if i == 0 { "\n    {\n      \"key\": " } else { ",\n    {\n      \"key\": " });
        push_jstr(&mut o, &e.key);
        let (pb, ns, rl) = (e.payload_bytes, e.ns_per_iter, e.role.as_str());
        let _ = write!(o, ",\n      \"payload_bytes\": {pb},\n      \"ns_per_iter\": {ns:.3},\n      \"role\": \"{rl}\"\n    }}");
    }
    o.push_str(if r.results.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" });
    Ok(o)
}
fn push_jstr(o: &mut String, s: &str) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0C}' => o.push_str("\\f"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
}

fn set1<T>(slot: &mut Option<T>, v: T) -> Result<(), String> {
    ensure!(slot.is_none(), "dup");
    *slot = Some(v);
    Ok(())
}
struct Json<'a>(&'a str);
impl<'a> Json<'a> {
    fn ws(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }
    fn eat(&mut self, c: char) -> Result<(), String> {
        self.ws();
        self.0 = self.0.strip_prefix(c).ok_or_else(|| format!("expected '{c}'"))?;
        Ok(())
    }
    fn seq(
        &mut self,
        op: char,
        cl: char,
        ne: bool,
        mut f: impl FnMut(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        self.eat(op)?;
        self.ws();
        if let Some(r) = self.0.strip_prefix(cl) {
            self.0 = r;
            return if ne { Err("empty".into()) } else { Ok(()) };
        }
        loop {
            f(self)?;
            self.ws();
            if let Some(r) = self.0.strip_prefix(',') {
                self.0 = r;
            } else if let Some(r) = self.0.strip_prefix(cl) {
                self.0 = r;
                return Ok(());
            } else {
                return Err(format!("expected '{cl}'"));
            }
        }
    }
    fn str(&mut self) -> Result<String, String> {
        self.eat('"')?;
        let mut out = String::new();
        while !self.0.is_empty() {
            let n =
                self.0.bytes().position(|c| c < 0x20 || c == b'"' || c == b'\\').ok_or("eof")?;
            out.push_str(&self.0[..n]);
            self.0 = &self.0[n..];
            match self.0.as_bytes()[0] {
                b'"' => {
                    self.0 = &self.0[1..];
                    return Ok(out);
                }
                b'\\' => {
                    let e = *self.0.as_bytes().get(1).ok_or("esc")?;
                    self.0 = &self.0[2..];
                    if let Some(k) = b"\"\\/bfnrt".iter().position(|&x| x == e) {
                        out.push(b"\"\\/\x08\x0c\n\r\t"[k] as char);
                    } else if e == b'u' {
                        let h = self.0.get(..4).ok_or("u")?;
                        self.0 = &self.0[4..];
                        let cp = u32::from_str_radix(h, 16).map_err(|_| "hex")?;
                        out.push(char::from_u32(cp).ok_or("cp")?);
                    } else {
                        return Err("esc".into());
                    }
                }
                _ => return Err("ctrl".into()),
            }
        }
        Err("eof".into())
    }
    fn num(&mut self) -> Result<&'a str, String> {
        self.ws();
        let n = self.0.bytes().take_while(|b| b.is_ascii_digit() || b"-+.eE".contains(b)).count();
        let s = &self.0[..n];
        ensure!(
            !s.is_empty() && !s.starts_with(['+', '.']) && !s.ends_with(['.', 'e', 'E', '+', '-']),
            "num"
        );
        self.0 = &self.0[n..];
        Ok(s)
    }
    fn kv(
        &mut self,
        mut f: impl FnMut(&mut Self, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        self.seq('{', '}', true, |p| {
            let k = p.str()?;
            p.eat(':')?;
            f(p, &k)
        })
    }
}

pub fn parse_json(input: &str) -> Result<BenchReport, String> {
    let (mut p, mut bin, mut ver, mut res) = (Json(input), None, None, None);
    p.kv(|p, f| match f {
        "binary" => {
            let v = p.str()?;
            ensure!(!v.is_empty(), "bin");
            set1(&mut bin, v)
        }
        "schema_version" => {
            let v: u32 = p.num()?.parse().map_err(|_| "ver")?;
            ensure!(v == SCHEMA_VERSION, "ver {v}");
            set1(&mut ver, v)
        }
        "results" => {
            let (mut es, mut seen) = (Vec::new(), HashSet::new());
            p.seq('[', ']', false, |p| {
                let (mut k, mut pb, mut ns, mut rl) = (None, None, None, None);
                p.kv(|p, f| match f {
                    "key" => {
                        let v = p.str()?;
                        ensure!(!v.is_empty(), "key");
                        set1(&mut k, v)
                    }
                    "payload_bytes" => set1(&mut pb, p.num()?.parse().map_err(|_| "pb")?),
                    "ns_per_iter" => {
                        let v: f64 = p.num()?.parse().map_err(|_| "ns")?;
                        ensure!(v.is_finite() && v >= 0.0, "ns");
                        set1(&mut ns, v)
                    }
                    "role" => match p.str()?.as_str() {
                        "gated" => set1(&mut rl, BenchRole::Gated),
                        "reference" => set1(&mut rl, BenchRole::Reference),
                        o => Err(format!("role '{o}'")),
                    },
                    o => Err(format!("unknown '{o}'")),
                })?;
                let (key, payload_bytes, ns_per_iter) =
                    (k.ok_or("k")?, pb.ok_or("pb")?, ns.ok_or("ns")?);
                ensure!(seen.insert(key.clone()), "dup '{key}'");
                es.push(BenchEntry {
                    key,
                    payload_bytes,
                    ns_per_iter,
                    role: rl.unwrap_or(BenchRole::Gated),
                });
                Ok(())
            })?;
            set1(&mut res, es)
        }
        o => Err(format!("unknown '{o}'")),
    })?;
    p.ws();
    ensure!(p.0.is_empty(), "trailing");
    let (binary, schema_version, results) =
        (bin.ok_or("bin")?, ver.ok_or("ver")?, res.ok_or("res")?);
    Ok(BenchReport { binary, schema_version, results })
}

pub fn save_report(path: &Path, report: &BenchReport) -> Result<(), String> {
    let json = format_json(report)?;
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
    }
    std::fs::write(path, json).map_err(|e| format!("write: {e}"))
}
pub fn load_report(path: &Path) -> Result<BenchReport, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("read: {e}"))?;
    parse_json(&s).map_err(|e| format!("malformed '{}': {e}", path.display()))
}
pub fn preload_baseline(cli: &BaselineCli, bin: &str) -> Result<Option<BenchReport>, String> {
    let Some(p) = &cli.compare_baseline else { return Ok(None) };
    let r = load_report(p)?;
    ensure!(r.binary == bin, "binary mismatch: expected '{bin}', got '{}'", r.binary);
    Ok(Some(r))
}

#[derive(Debug, Clone, PartialEq)]
pub struct ComparisonRow {
    pub key: String,
    pub payload_bytes: usize,
    pub baseline_ns: f64,
    pub current_ns: f64,
    pub delta_ns: f64,
    pub delta_pct: f64,
    pub role: BenchRole,
    pub regressed: bool,
}
#[derive(Debug, Clone, PartialEq)]
pub struct ComparisonReport {
    pub binary: String,
    pub max_regression_pct: f64,
    pub min_delta_ns: f64,
    pub gate_all: bool,
    pub rows: Vec<ComparisonRow>,
    pub missing_in_baseline: Vec<String>,
    pub missing_in_current: Vec<String>,
}
impl ComparisonReport {
    pub fn gated_count(&self) -> usize {
        if self.gate_all {
            self.rows.len()
        } else {
            self.rows.iter().filter(|r| r.role.is_gated()).count()
        }
    }
    pub fn regressed_rows(&self) -> Vec<&ComparisonRow> {
        self.rows.iter().filter(|r| r.regressed).collect()
    }
    pub fn passed(&self) -> bool {
        self.gated_count() > 0 && self.rows.iter().all(|r| !r.regressed)
    }
    pub fn format_summary(&self) -> String {
        let (mut o, m) = (String::new(), if self.gate_all { ", gate_all=true" } else { "" });
        let _ = write!(o, "\n### Baseline Comparison ({}; max_regression_pct={:.2}%, min_delta_ns={:.2}ns{m})\n| {:<42} | {:>10} | {:>10} | {:>10} | {:>9} | {:<10} |\n|{:-<44}|{:-<12}|{:-<12}|{:-<12}|{:-<11}|{:-<12}|\n",
            self.binary, self.max_regression_pct, self.min_delta_ns, "Workload", "Base (ns)", "Curr (ns)", "Delta (ns)", "Delta %", "Status", "", "", "", "", "", "");
        for r in &self.rows {
            let st = if r.regressed {
                "REGRESSION"
            } else if !self.gate_all && !r.role.is_gated() {
                "REF"
            } else {
                "OK"
            };
            let pct = if r.delta_pct.is_finite() {
                format!("{:+.2}%", r.delta_pct)
            } else {
                "+inf%".into()
            };
            let (k, b, c, d) = (&r.key, r.baseline_ns, r.current_ns, r.delta_ns);
            let _ = writeln!(
                o,
                "| {k:<42} | {b:>10.3} | {c:>10.3} | {d:>+10.3} | {pct:>9} | {st:<10} |"
            );
        }
        for (l, d) in [
            (&self.missing_in_baseline, "not in baseline"),
            (&self.missing_in_current, "not in current"),
        ] {
            if !l.is_empty() {
                let _ = writeln!(o, "Note: {} workload(s) {d}: {}", l.len(), l.join(", "));
            }
        }
        let (g, reg, n) = (self.gated_count(), self.regressed_rows(), self.rows.len());
        let rc = n.saturating_sub(g);
        if n == 0 || g == 0 {
            let _ = writeln!(o, "Baseline check FAILED ({g} gated, {rc} ref, {n} compared).");
        } else if reg.is_empty() {
            let _ = writeln!(
                o,
                "Baseline check PASSED ({n} compared, {g} gated, {rc} ref, 0 regressions)."
            );
        } else {
            let _ = writeln!(
                o,
                "Baseline check FAILED ({} regression(s) out of {g} gated; {n} compared):",
                reg.len()
            );
            for r in reg {
                let (k, b, c, d, p) =
                    (&r.key, r.baseline_ns, r.current_ns, r.delta_ns, r.delta_pct);
                let _ = writeln!(o, "  - {k}: {b:.3}ns -> {c:.3}ns ({d:+.3}ns, {p:+.2}%)");
            }
        }
        o
    }
}

pub fn compare_reports_with_gate_all(
    base: &BenchReport,
    curr: &BenchReport,
    max_pct: f64,
    min_ns: f64,
    gate_all: bool,
) -> Result<ComparisonReport, String> {
    ensure!(base.binary == curr.binary, "binary mismatch: '{}' vs '{}'", curr.binary, base.binary);
    let bmap: HashMap<&str, &BenchEntry> =
        base.results.iter().map(|e| (e.key.as_str(), e)).collect();
    let ckeys: HashSet<&str> = curr.results.iter().map(|e| e.key.as_str()).collect();
    let (mut rows, mut miss_b) = (Vec::with_capacity(curr.results.len()), Vec::new());
    for c in &curr.results {
        let Some(b) = bmap.get(c.key.as_str()) else {
            miss_b.push(c.key.clone());
            continue;
        };
        ensure!(
            b.payload_bytes == c.payload_bytes,
            "pb '{}': {} vs {}",
            c.key,
            b.payload_bytes,
            c.payload_bytes
        );
        let d_ns = c.ns_per_iter - b.ns_per_iter;
        let d_pct = if b.ns_per_iter > 0.0 {
            d_ns / b.ns_per_iter * 100.0
        } else if d_ns > 0.0 {
            f64::INFINITY
        } else {
            0.0
        };
        let reg = (gate_all || c.role.is_gated()) && d_pct > max_pct && d_ns > min_ns;
        rows.push(ComparisonRow {
            key: c.key.clone(),
            payload_bytes: c.payload_bytes,
            baseline_ns: b.ns_per_iter,
            current_ns: c.ns_per_iter,
            delta_ns: d_ns,
            delta_pct: d_pct,
            role: c.role,
            regressed: reg,
        });
    }
    ensure!(!rows.is_empty(), "zero overlapping workloads for '{}'", curr.binary);
    let g = if gate_all { rows.len() } else { rows.iter().filter(|r| r.role.is_gated()).count() };
    ensure!(g > 0, "zero overlapping gated workloads for '{}'", curr.binary);
    let miss_c = base
        .results
        .iter()
        .filter(|b| !ckeys.contains(b.key.as_str()))
        .map(|b| b.key.clone())
        .collect();
    Ok(ComparisonReport {
        binary: curr.binary.clone(),
        max_regression_pct: max_pct,
        min_delta_ns: min_ns,
        gate_all,
        rows,
        missing_in_baseline: miss_b,
        missing_in_current: miss_c,
    })
}

pub fn finish_benchmark(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>) -> i32 {
    let run = || -> Result<i32, String> {
        if cli.json {
            print!("{}", format_json(rep)?);
        }
        if let Some(p) = &cli.save_baseline {
            save_report(p, rep)?;
            eprintln!(
                "Saved {} baseline ({} workloads) to {}",
                rep.binary,
                rep.results.len(),
                p.display()
            );
        }
        if let Some(p) = &cli.compare_baseline {
            let owned;
            let base = match pre {
                Some(b) => b,
                None => {
                    owned = load_report(p)?;
                    &owned
                }
            };
            let (mp, mn, ga) = (cli.max_regression_pct, cli.min_delta_ns, cli.gate_all);
            let cmp = compare_reports_with_gate_all(base, rep, mp, mn, ga)?;
            let s = cmp.format_summary();
            if cli.json {
                eprint!("{s}");
            } else {
                print!("{s}");
            }
            if !cmp.passed() {
                return Ok(1);
            }
        }
        Ok(0)
    };
    run().unwrap_or_else(|e| {
        eprintln!("error: {e}");
        2
    })
}
pub fn finish_or_exit(cli: &BaselineCli, rep: &BenchReport, pre: Option<&BenchReport>) {
    let code = finish_benchmark(cli, rep, pre);
    if code != 0 {
        std::process::exit(code);
    }
}

pub mod diff_oracle {
    use marbhttp_body::{
        decode_chunked_in_place, decode_chunked_with_trailers, parse_chunk_size_line, BodyConfig,
        BodyDecoder, BodyError, ChunkedDecoder, Framing, InPlaceChunkedDecoder, InPlaceStep, Step,
    };
    use marbhttp_body_secure::{
        decode_secure_chunked_in_place, decode_secure_chunked_with_trailers, SecureBodyConfig,
        SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder, SecureFraming,
        SecureInPlaceChunkedDecoder,
    };
    use marbhttp_header::lazy;
    use marbhttp_header::span::{
        self, Error as SpanError, Header as SpanHeader, ParseCursor, Request as SpanReq,
        Response as SpanResp, SecureConfig, SecureOutcome, SecureResponseOutcome,
        SecureResponseStatus, SecureStatus,
    };

    pub const ORACLE_MAX_HEADERS: usize = 48;
    pub type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MsgSnapshot {
        pub consumed: usize,
        pub version: u8,
        pub code: u16,
        pub a: Vec<u8>,
        pub b: Vec<u8>,
        pub headers: HeaderPairs,
    }
    impl MsgSnapshot {
        fn new(
            consumed: usize,
            version: u8,
            code: u16,
            a: &[u8],
            b: &[u8],
            headers: HeaderPairs,
        ) -> Self {
            Self { consumed, version, code, a: a.to_vec(), b: b.to_vec(), headers }
        }
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ParseVerdict<T> {
        Complete(T),
        Partial,
        Error(String),
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ChunkedOutcome {
        pub body: Vec<u8>,
        pub trailers: Vec<u8>,
        pub consumed: usize,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ReferenceChunkedVerdict {
        Complete(ChunkedOutcome),
        Incomplete,
        Invalid,
    }

    fn trim_ows(s: &[u8]) -> &[u8] {
        let a = s.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(s.len());
        let z = s.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(a, |i| i + 1);
        &s[a..z]
    }
    pub fn log_capped(
        cnt: &mut usize,
        shown: &mut usize,
        lim: usize,
        msg: impl FnOnce() -> String,
    ) {
        *cnt += 1;
        if *shown < lim {
            *shown += 1;
            println!("{}", msg());
        }
    }
    pub fn record_capped(cnt: &mut usize, lim: usize, msg: impl FnOnce() -> String) {
        *cnt += 1;
        if *cnt <= lim {
            println!("{}", msg());
        }
    }
    fn ceq<T: PartialEq + std::fmt::Debug>(ctx: &str, a: &T, b: &T) -> Result<(), String> {
        (a == b).then_some(()).ok_or_else(|| format!("{ctx} mismatch: {a:?} vs {b:?}"))
    }
    fn cbytes(ctx: &str, a: &[u8], b: &[u8]) -> Result<(), String> {
        (a == b).then_some(()).ok_or_else(|| {
            format!("{ctx}: {:?} vs {:?}", String::from_utf8_lossy(a), String::from_utf8_lossy(b))
        })
    }
    fn ntex_hdrs(
        buf: &[u8],
        st: Result<ntex_httparse::Status<usize>, ntex_httparse::Error>,
    ) -> Result<(usize, HeaderPairs), ParseVerdict<MsgSnapshot>> {
        use ntex_httparse::{HeaderParsed, Status};
        let mut p = match st {
            Ok(Status::Complete(n)) => n,
            Ok(Status::Partial) => return Err(ParseVerdict::Partial),
            Err(e) => return Err(ParseVerdict::Error(format!("{e:?}"))),
        };
        let mut hs = Vec::new();
        loop {
            let mut h = ntex_httparse::Header::default();
            match h.parse(&buf[p..]) {
                Ok(Status::Complete(HeaderParsed::Header(n))) => {
                    if hs.len() >= ORACLE_MAX_HEADERS {
                        return Err(ParseVerdict::Error("TooManyHeaders".into()));
                    }
                    hs.push((
                        buf[p + h.name.start..p + h.name.end].to_vec(),
                        buf[p + h.value.start..p + h.value.end].to_vec(),
                    ));
                    p += n;
                }
                Ok(Status::Complete(HeaderParsed::Eof(n))) => return Ok((p + n, hs)),
                Ok(Status::Partial) => return Err(ParseVerdict::Partial),
                Err(e) => return Err(ParseVerdict::Error(format!("{e:?}"))),
            }
        }
    }
    fn drive_res<T>(
        len: usize,
        seed: usize,
        mut res: T,
        mut step: impl FnMut(usize) -> T,
        pend: impl Fn(&T) -> bool,
    ) -> T {
        let pts: Vec<usize> = if len == 0 {
            vec![0]
        } else if len <= 96 {
            (1..=len).collect()
        } else {
            let st = (len / 12).max(1);
            (1 + (seed % st)..len).step_by(st).chain(std::iter::once(len)).collect()
        };
        for k in pts {
            res = step(k);
            if !pend(&res) {
                break;
            }
        }
        res
    }
    fn verify_hdrs_resume(hb: &[u8], exp: &[(&[u8], &[u8])], seed: usize) -> Result<(), String> {
        let (mut oh, mut rh) = (
            [SpanHeader::default(); ORACLE_MAX_HEADERS],
            [SpanHeader::default(); ORACLE_MAX_HEADERS],
        );
        let (mut cur, one) = (ParseCursor::default(), span::parse_headers(hb, &mut oh));
        let res = drive_res(
            hb.len(),
            seed.wrapping_add(3),
            Err(SpanError::Incomplete),
            |k| span::parse_headers_resume(&hb[..k], &mut rh, &mut cur),
            |r| *r == Err(SpanError::Incomplete),
        );
        ceq("headers resume", &one, &res)?;
        if let Ok((_, c1)) = one {
            ceq("headers count", &c1, &exp.len())?;
            for (i, &(en, ev)) in exp.iter().enumerate() {
                ceq("hdr span", &oh[i], &rh[i])?;
                cbytes("hdr name", oh[i].name.as_slice(hb), en)?;
                cbytes("hdr value", oh[i].value.as_slice(hb), ev)?;
            }
        }
        Ok(())
    }

    pub trait HttpMessageOracle {
        const TAG: &'static str;
        const IS_RESPONSE: bool;
        fn parse_strict(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
        fn parse_httparse(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
        fn parse_span(buf: &[u8]) -> Result<MsgSnapshot, SpanError>;
        fn parse_ntex(buf: &[u8]) -> ParseVerdict<MsgSnapshot>;
        fn parse_secure_info(buf: &[u8]) -> Option<(usize, usize, usize, u16)>;
        fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String>;
        fn secure_monotonic_ok(buf: &[u8], sr: &Result<MsgSnapshot, SpanError>) -> bool {
            let Some((c, hc, _, code)) = Self::parse_secure_info(buf) else { return true };
            matches!(sr, Ok(s) if s.consumed == c && s.headers.len() == hc && (!Self::IS_RESPONSE || s.code == code))
        }
        fn matches_ntex(m: &MsgSnapshot, n: &MsgSnapshot) -> Result<(), String> {
            ceq("ntex core", &(m.consumed, m.version, m.code), &(n.consumed, n.version, n.code))?;
            if Self::IS_RESPONSE {
                if m.b.iter().all(|&b| b < 0x80) {
                    let tr = m.b.iter().position(|&b| b != b' ').map_or(&[][..], |i| &m.b[i..]);
                    cbytes("ntex reason", tr, &n.b)?;
                }
            } else {
                cbytes("ntex method", &m.a, &n.a)?;
                cbytes("ntex path", &m.b, &n.b)?;
            }
            ceq("ntex hdr count", &m.headers.len(), &n.headers.len())?;
            for ((mn, mv), (nn, nv)) in m.headers.iter().zip(&n.headers) {
                cbytes("ntex hdr name", mn, nn)?;
                cbytes("ntex hdr val", trim_ows(mv), trim_ows(nv))?;
            }
            Ok(())
        }
        fn span_matches_httparse(s: &MsgSnapshot, h: &MsgSnapshot) -> Result<(), String> {
            if !Self::IS_RESPONSE {
                return ceq("span vs hp", s, h);
            }
            ceq(
                "hp resp core",
                &(s.consumed, s.version, s.code),
                &(h.consumed, h.version, h.code),
            )?;
            if s.b.iter().all(|&b| b < 0x80) {
                cbytes("hp resp reason", &s.b, &h.b)?;
            } else {
                ensure!(h.b.is_empty(), "hp obs-text reason: {:?} vs {:?}", s.b, h.b);
            }
            ceq("hp resp headers", &s.headers, &h.headers)
        }
        fn verify_lazy(_buf: &[u8], _snap: &MsgSnapshot) -> Result<(), String> {
            Ok(())
        }
        fn lazy_consumed(_buf: &[u8]) -> Option<usize> {
            None
        }
    }

    pub struct RequestOracle;
    pub struct ResponseOracle;

    macro_rules! hp_call {
        ($k:ident, $ty:ident, $b:expr, |$m:ident| $e:expr) => {{
            let mut h = [$k::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut $m = $k::$ty::new(&mut h);
            match $m.parse($b) {
                Ok($k::Status::Complete(c)) => {
                    let (code, a, bb) = $e;
                    let hs = $m
                        .headers
                        .iter()
                        .map(|x| (x.name.as_bytes().to_vec(), x.value.to_vec()))
                        .collect();
                    ParseVerdict::Complete(MsgSnapshot::new(
                        c,
                        $m.version.unwrap_or(0),
                        code,
                        a,
                        bb,
                        hs,
                    ))
                }
                Ok($k::Status::Partial) => ParseVerdict::Partial,
                Err(e) => ParseVerdict::Error(format!("{e:?}")),
            }
        }};
    }
    macro_rules! impl_oracle {
        ($name:ident, $tag:literal, $is_resp:literal, $ty:ident, $st:ty, $off:literal,
         $sp:path, $sr:path, $secp:path, $secr:path, $secd:path, $sst:ident, $so:ident,
         |$m:ident| $hp_e:expr, |$b1:ident, $o1:ident, $c1:ident| $sp_e:expr,
         |$b2:ident, $r2:ident, $c2:ident, $h2:ident| $nx_e:expr, |$s3:ident| $code_e:expr;
         $($extra:tt)*) => {
            impl HttpMessageOracle for $name {
                const TAG: &'static str = $tag;
                const IS_RESPONSE: bool = $is_resp;
                fn parse_strict(b: &[u8]) -> ParseVerdict<MsgSnapshot> { hp_call!(marbhttp_header, $ty, b, |$m| $hp_e) }
                fn parse_httparse(b: &[u8]) -> ParseVerdict<MsgSnapshot> { hp_call!(httparse, $ty, b, |$m| $hp_e) }
                fn parse_span($b1: &[u8]) -> Result<MsgSnapshot, SpanError> {
                    let mut $o1 = <$st>::default();
                    let $c1 = $sp($b1, &mut $o1)?;
                    Ok($sp_e)
                }
                fn parse_ntex($b2: &[u8]) -> ParseVerdict<MsgSnapshot> {
                    let mut $r2 = ntex_httparse::$ty::default();
                    match ntex_hdrs($b2, $r2.parse($b2)) { Ok(($c2, $h2)) => ParseVerdict::Complete($nx_e), Err(v) => v }
                }
                fn parse_secure_info(b: &[u8]) -> Option<(usize, usize, usize, u16)> {
                    let mut o = <$st>::default();
                    match $secd(b, &mut o) { Ok($sst::Complete($s3)) => Some(($s3.consumed, $s3.header_count, o.count, $code_e)), _ => None }
                }
                fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String> {
                    let snap = |$b1: &[u8], $o1: &$st, $c1: usize| $sp_e;
                    let (mut o1, mut o2, mut c) = (<$st>::default(), <$st>::default(), ParseCursor::default());
                    let one = $sp(buf, &mut o1);
                    let res = drive_res(buf.len(), seed, Err(SpanError::Incomplete), |k| $sr(&buf[..k], &mut o2, &mut c), |r| *r == Err(SpanError::Incomplete));
                    match (one, res) {
                        (Ok(n1), Ok(n2)) => ceq("resume snap", &snap(buf, &o1, n1), &snap(buf, &o2, n2))?,
                        (Err(e1), Err(e2)) if e1 == e2 => {}
                        (a, b) => return Err(format!("resume: {a:?} vs {b:?}")),
                    }
                    let (cfg, mut s1, mut s2, mut sc) = (SecureConfig::default(), <$st>::default(), <$st>::default(), ParseCursor::default());
                    let one_s = $secp(buf, &mut s1, &cfg);
                    let res_s = drive_res(buf.len(), seed.wrapping_add($off), Ok($sst::Partial), |k| $secr(&buf[..k], &mut s2, &mut sc, &cfg), |r| matches!(r, Ok($sst::Partial)));
                    ceq("secure resume", &one_s, &res_s)?;
                    if let Ok($sst::Complete($so { consumed, .. })) = one_s {
                        ceq("sec resume spans", &snap(buf, &s1, consumed), &snap(buf, &s2, consumed))?;
                    }
                    if let Ok(n) = one {
                        if let Some(nl) = buf[..n].iter().position(|&b| b == b'\n') {
                            verify_hdrs_resume(&buf[nl + 1..], &o1.headers_iter(buf).collect::<Vec<_>>(), seed)?;
                        }
                    }
                    Ok(())
                }
                $($extra)*
            }
        };
    }

    impl_oracle!(
        RequestOracle, "REQ", false, Request, SpanReq, 7,
        span::parse_request, span::parse_request_resume, span::parse_request_secure,
        span::parse_request_secure_resume, span::parse_request_secure_default, SecureStatus, SecureOutcome,
        |m| (0, m.method.unwrap_or("").as_bytes(), m.path.unwrap_or("").as_bytes()),
        |b, o, c| MsgSnapshot::new(c, o.version, 0, o.method_slice(b), o.path_slice(b), o.headers_iter(b).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()),
        |b, r, c, h| MsgSnapshot::new(c, r.version, 0, &b[r.method.start..r.method.end], &b[r.path.start..r.path.end], h),
        |_s| 0;
        fn verify_lazy(b: &[u8], s: &MsgSnapshot) -> Result<(), String> {
            let (h, ln) = lazy::parse_head(b).map_err(|e| format!("lazy: {e:?}"))?;
            ceq("lazy core", &(ln, h.version), &(s.consumed, s.version))?;
            cbytes("lazy method", h.method.as_slice(b), &s.a)?;
            cbytes("lazy path", h.path.as_slice(b), &s.b)?;
            for (nm, _) in &s.headers {
                let exp = s.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(nm)).map(|(_, v)| &v[..]);
                let fl: Vec<u8> = nm.iter().map(|&x| if x.is_ascii_alphabetic() { x ^ 0x20 } else { x }).collect();
                for q in [&nm[..], &fl[..]] {
                    ceq("lazy get", &lazy::get_header(b, &h, q).map(|x| x.as_slice(b)), &exp)?;
                    let chk = lazy::get_header_checked(b, &h, q).map_err(|e| format!("chk {e:?}"))?.map(|x| x.as_slice(b));
                    ceq("lazy chk", &chk, &exp)?;
                }
            }
            let abs = b"X-Marb-Diff-Oracle-Absent-Header";
            if !s.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(abs)) {
                ensure!(lazy::get_header(b, &h, abs).is_none(), "lazy absent");
                ensure!(matches!(lazy::get_header_checked(b, &h, abs), Ok(None)), "lazy chk absent");
            }
            Ok(())
        }
        fn lazy_consumed(b: &[u8]) -> Option<usize> { lazy::parse_head(b).ok().map(|(_, n)| n) }
    );
    impl_oracle!(
        ResponseOracle, "RESP", true, Response, SpanResp, 11,
        span::parse_response, span::parse_response_resume, span::parse_response_secure,
        span::parse_response_secure_resume, span::parse_response_secure_default, SecureResponseStatus, SecureResponseOutcome,
        |m| (m.code.unwrap_or(0), &b""[..], m.reason.unwrap_or("").as_bytes()),
        |b, o, c| MsgSnapshot::new(c, o.version, o.code, &[], o.reason_slice(b), o.headers_iter(b).map(|(k, v)| (k.to_vec(), v.to_vec())).collect()),
        |b, r, c, h| MsgSnapshot::new(c, r.version, r.code, &[], &b[r.reason.start..r.reason.end], h),
        |s| s.code;
    );

    pub fn check_strict_and_ntex<M: HttpMessageOracle>(
        buf: &[u8],
        ctx: &str,
        lim: usize,
        mism: &mut usize,
        ntex_mism: &mut usize,
    ) {
        let (a, b) = (M::parse_strict(buf), M::parse_httparse(buf));
        if a != b {
            record_capped(mism, lim, || format!("{}-{ctx} marb={a:?} up={b:?}", M::TAG));
        }
        if let (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) = (&a, M::parse_ntex(buf)) {
            if let Err(e) = M::matches_ntex(ms, &ns) {
                record_capped(ntex_mism, lim, || format!("{}-NTEX-{ctx} {e}", M::TAG));
            }
        }
    }

    pub fn reference_decode_chunked(buf: &[u8], cfg: &BodyConfig) -> ReferenceChunkedVerdict {
        use ReferenceChunkedVerdict::{Complete, Incomplete, Invalid};
        let eol = |p: usize| match (buf.get(p), buf.get(p + 1)) {
            (None, _) | (Some(b'\r'), None) => Err(Incomplete),
            (Some(b'\r'), Some(b'\n')) => Ok(p + 2),
            (Some(b'\n'), _) if !cfg.strict_crlf => Ok(p + 1),
            _ => Err(Invalid),
        };
        let find_eol =
            |s: usize, max: usize| match buf[s..].iter().position(|&b| b == b'\r' || b == b'\n') {
                Some(r) if r <= max => Ok(s + r),
                Some(_) => Err(Invalid),
                None if buf.len() - s > max => Err(Invalid),
                None => Err(Incomplete),
            };
        (|| -> Result<ChunkedOutcome, ReferenceChunkedVerdict> {
            let (mut pos, mut body, mut tot) = (0usize, Vec::new(), 0u64);
            loop {
                if pos >= buf.len() { return Err(Incomplete); }
                let (mut sz, mut dig) = (0u64, 0usize);
                while let Some(v) = buf.get(pos).and_then(|&b| (b as char).to_digit(16)) {
                    dig += 1;
                    sz = sz.checked_mul(16).and_then(|s| s.checked_add(u64::from(v))).ok_or(Invalid)?;
                    pos += 1;
                }
                if dig == 0 { return Err(Invalid); }
                let e = find_eol(pos, cfg.max_extension)?;
                let ext = &buf[pos..e];
                if !ext.is_empty() && !matches!(ext.iter().position(|&b| b != b' ' && b != b'\t'), Some(j) if ext[j] == b';' && !ext[j..].iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F)) {
                    return Err(Invalid);
                }
                pos = eol(e)?;
                if sz == 0 {
                    let (ts, mut tc) = (pos, 0);
                    loop {
                        match buf.get(pos) {
                            None => return Err(Incomplete),
                            Some(b'\r' | b'\n') => return Ok(ChunkedOutcome { body, trailers: buf[ts..pos].to_vec(), consumed: eol(pos)? }),
                            Some(_) => {}
                        }
                        let le = find_eol(pos, cfg.max_trailer_line)?;
                        tc += 1;
                        if tc > cfg.max_trailers || !matches!(buf[pos..le].iter().position(|&b| b == b':'), Some(c) if c > 0) {
                            return Err(Invalid);
                        }
                        pos = eol(le)?;
                    }
                }
                tot = tot.checked_add(sz).filter(|&t| t <= cfg.max_body).ok_or(Invalid)?;
                let n = usize::try_from(sz).map_err(|_| Invalid)?;
                if buf.len() - pos < n { return Err(Incomplete); }
                body.extend_from_slice(&buf[pos..pos + n]);
                pos = eol(pos + n)?;
            }
        })().map_or_else(|v| v, Complete)
    }

    fn run_step_c<D, E>(
        mut d: D,
        buf: &[u8],
        cap: usize,
        inc: E,
        ovh: E,
        mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, E>,
        mut eof: impl FnMut(&mut D) -> Result<(), E>,
    ) -> Result<ChunkedOutcome, E> {
        let (mut pos, mut av, mut body) = (0, cap.min(buf.len()), Vec::new());
        for _ in 0..buf.len().saturating_mul(4) + 64 {
            match step(&mut d, &buf[pos..av])? {
                Step::Data { data, consumed } => {
                    body.extend_from_slice(data);
                    pos += consumed;
                }
                Step::End { trailers, consumed } => {
                    let trailers = trailers.to_vec();
                    eof(&mut d)?;
                    return Ok(ChunkedOutcome { body, trailers, consumed: pos + consumed });
                }
                Step::Incomplete { consumed } => {
                    pos += consumed;
                    if av < buf.len() {
                        av = (av + cap).min(buf.len());
                    } else if consumed == 0 || pos >= buf.len() {
                        return Err(inc);
                    }
                }
            }
        }
        Err(ovh)
    }
    fn run_ip<D, E>(
        mut d: D,
        buf: &[u8],
        win: usize,
        inc: E,
        mut step: impl FnMut(&mut D, &mut [u8]) -> Result<InPlaceStep, E>,
        mut eof: impl FnMut(&mut D) -> Result<(), E>,
    ) -> Result<ChunkedOutcome, E> {
        let (mut body, mut wire, mut inp, mut tc) = (Vec::new(), Vec::new(), 0, 0);
        loop {
            let tk = (buf.len() - inp).min(win);
            wire.extend_from_slice(&buf[inp..inp + tk]);
            inp += tk;
            match step(&mut d, &mut wire)? {
                InPlaceStep::Incomplete { written, consumed } => {
                    body.extend_from_slice(&wire[..written]);
                    wire.drain(..consumed);
                    tc += consumed;
                    if inp >= buf.len() && tk == 0 {
                        return Err(inc);
                    }
                }
                InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => {
                    body.extend_from_slice(&wire[..written]);
                    let trailers = wire[ts..te].to_vec();
                    eof(&mut d)?;
                    return Ok(ChunkedOutcome { body, trailers, consumed: tc + consumed });
                }
            }
        }
    }

    macro_rules! step_c {
        ($d:expr, $b:expr, $c:expr, $e:ident) => {
            run_step_c(
                $d,
                $b,
                $c,
                $e::Incomplete,
                $e::OverheadTooLarge,
                |d, s| d.step(s),
                |d| d.finish_eof(),
            )
        };
    }
    macro_rules! eager_ip {
        ($b:expr, $cfg:expr, $ef:ident, $ipf:ident) => {{
            let mut body = Vec::new();
            let eager = $ef($b, &$cfg, |s| body.extend_from_slice(s)).map(|d| ChunkedOutcome {
                body,
                trailers: d.trailers.to_vec(),
                consumed: d.consumed,
            });
            let mut ib = $b.to_vec();
            let ip = $ipf(&mut ib, &$cfg).map(|d| ChunkedOutcome {
                body: d.body(&ib).to_vec(),
                trailers: d.trailers(&ib).to_vec(),
                consumed: d.consumed,
            });
            (eager, ip)
        }};
    }

    pub fn verify_chunked_parity(buf: &[u8]) -> Result<(), String> {
        let (cfg, full) = (BodyConfig::default(), buf.len().max(1));
        if let Ok((ms, mc)) = parse_chunk_size_line(buf, 0, &cfg) {
            ensure!(mc > 0 && mc <= buf.len(), "bad cs: {mc}");
            if let Ok(httparse::Status::Complete((c, s))) = httparse::parse_chunk_size(buf) {
                ceq("cs hp", &(ms, mc), &(s, c))?;
            }
            if let Ok(ntex_httparse::Status::Complete((c, s))) =
                ntex_httparse::parse_chunk_size(buf)
            {
                ceq("cs nx", &(ms, mc), &(s, c))?;
            }
        }
        let (eager, ip) =
            eager_ip!(buf, cfg, decode_chunked_with_trailers, decode_chunked_in_place);
        let u =
            BodyDecoder::new(Framing::Chunked, cfg).and_then(|d| step_c!(d, buf, full, BodyError));
        let ips = run_ip(
            InPlaceChunkedDecoder::new(cfg),
            buf,
            5,
            BodyError::Incomplete,
            |d, w| d.step(w),
            |d| d.finish_eof(),
        );
        for (l, o) in [
            ("pull", step_c!(ChunkedDecoder::new(cfg), buf, full, BodyError)),
            ("trickle", step_c!(ChunkedDecoder::new(cfg), buf, 7, BodyError)),
            ("unified", u),
            ("in_place", ip),
            ("ip_stream", ips),
        ] {
            ceq(l, &eager, &o)?;
        }
        let rv = reference_decode_chunked(buf, &cfg);
        match (&eager, &rv) {
            (Ok(m), ReferenceChunkedVerdict::Complete(r)) => ceq("chunked vs ref", m, r)?,
            (Err(BodyError::Incomplete), ReferenceChunkedVerdict::Incomplete) => {}
            (Err(e), ReferenceChunkedVerdict::Invalid) if *e != BodyError::Incomplete => {}
            (Ok(_), _) => return Err(format!("marb accepted ref-rejected: {eager:?} vs {rv:?}")),
            (Err(_), ReferenceChunkedVerdict::Complete(_)) if !buf.contains(&b';') => {
                return Err(format!("marb rejected ref-valid: {eager:?} vs {rv:?}"))
            }
            _ => {}
        }
        let scfg = SecureBodyConfig::default();
        let (se, sip) = eager_ip!(
            buf,
            scfg,
            decode_secure_chunked_with_trailers,
            decode_secure_chunked_in_place
        );
        let sips = run_ip(
            SecureInPlaceChunkedDecoder::new(scfg),
            buf,
            full,
            SecureBodyError::Incomplete,
            |d, w| d.step(w),
            |_| Ok(()),
        );
        let su = SecureBodyDecoder::new(SecureFraming::Chunked, scfg)
            .and_then(|d| step_c!(d, buf, full, SecureBodyError));
        for (l, o) in [
            ("sec_pull", step_c!(SecureChunkedDecoder::new(scfg), buf, full, SecureBodyError)),
            ("sec_uni", su),
            ("sec_ip", sip),
            ("sec_ip_s", sips),
        ] {
            ceq(l, &se, &o)?;
        }
        if let Ok(ok) = se {
            ensure!(matches!(&eager, Ok(n) if *n == ok), "sec > norm");
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn assert_oracle<M: HttpMessageOracle>(b: &[u8]) {
            let (st, hp, nx) = (M::parse_strict(b), M::parse_httparse(b), M::parse_ntex(b));
            let sp = M::parse_span(b).expect("span");
            let ParseVerdict::Complete(ns) = nx else { panic!("expected ntex Complete") };
            assert_eq!((&st, &st), (&hp, &ParseVerdict::Complete(sp.clone())));
            M::matches_ntex(&sp, &ns).unwrap();
            M::verify_lazy(b, &sp).unwrap();
            M::verify_resume(b, 0).unwrap();
        }
        #[test]
        fn http_oracles_agree_on_standard_messages() {
            assert_oracle::<RequestOracle>(crate::REQ_B430);
            assert_oracle::<ResponseOracle>(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nX-Trace: abc\r\n\r\n");
        }
        #[test]
        fn chunked_oracle_agrees_with_all_decoders() {
            let cs: &[&[u8]] = &[
                b"0\r\n\r\n", b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n",
                b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Checksum: abc\r\n\r\n",
                b"5\r\nhel", b"ZZ\r\n", b"0\r\nContent-Length: 5\r\n\r\n",
            ];
            for &c in cs {
                verify_chunked_parity(c).unwrap();
            }
        }
        #[test]
        fn ntex_matchers_detect_field_mismatches() {
            let rq = MsgSnapshot::new(
                27,
                1,
                0,
                b"GET",
                b"/",
                vec![(b"Host".into(), b"example.com".into())],
            );
            assert!(RequestOracle::matches_ntex(&rq, &rq).is_ok());
            for b in [
                MsgSnapshot { consumed: 26, ..rq.clone() },
                MsgSnapshot { a: b"POST".into(), ..rq.clone() },
                MsgSnapshot { headers: vec![(b"Host".into(), b"evil.com".into())], ..rq.clone() },
            ] {
                assert!(RequestOracle::matches_ntex(&rq, &b).is_err());
            }
            let rp =
                MsgSnapshot::new(30, 1, 200, &[], b"OK", vec![(b"Server".into(), b"mh".into())]);
            assert!(ResponseOracle::matches_ntex(&rp, &rp).is_ok());
            for b in [
                MsgSnapshot { code: 404, ..rp.clone() },
                MsgSnapshot { b: b"Not Found".into(), ..rp.clone() },
            ] {
                assert!(ResponseOracle::matches_ntex(&rp, &b).is_err());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn mk(bin: &str, es: &[(&str, usize, f64, BenchRole)]) -> BenchReport {
        let mut r = BenchReport::new(bin);
        for &(k, b, ns, role) in es {
            r.push_with_role(k, b, ns, role);
        }
        r
    }
    fn cmp(b: &BenchReport, c: &BenchReport, all: bool) -> Result<ComparisonReport, String> {
        compare_reports_with_gate_all(b, c, 5.0, 1.5, all)
    }
    fn ccli(gate_all: bool) -> BaselineCli {
        BaselineCli {
            compare_baseline: Some(PathBuf::from("u.json")),
            gate_all,
            ..Default::default()
        }
    }

    #[test]
    fn json_round_trip_roles_and_validation() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        let rep = mk(
            "competitors",
            &[
                ("request/tiny/marb-normal", 41, 12.345, g),
                ("chunked/quote\"slash\\tab\t", 512, 0.0, rf),
                ("range/marb-lazy+range", 142, 987.654, g),
            ],
        );
        let json = format_json(&rep).unwrap();
        assert!(json.contains("\"role\": \"gated\"") && json.contains("\"role\": \"reference\""));
        let p = parse_json(&json).unwrap();
        assert_eq!((&p, &json), (&rep, &format_json(&p).unwrap()));
        let leg = parse_json(r#"{"binary":"allbench","schema_version":1,"results":[{"key":"tiny/marb-norm","payload_bytes":41,"ns_per_iter":10.5},{"key":"tiny/httparse","payload_bytes":41,"ns_per_iter":18.25}]}"#).unwrap();
        assert!(leg.results.len() == 2 && leg.results.iter().all(|e| e.role == g));
        for bad in [
            "",
            "{}",
            r#"{"binary":"a","schema_version":2,"results":[]}"#,
            r#"{"binary":"","schema_version":1,"results":[]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":-1.0}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0},{"key":"k","payload_bytes":10,"ns_per_iter":2.0}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0,"role":"other"}]}"#,
            r#"{"binary":"a","schema_version":1,"results":[]} trailing"#,
        ] {
            assert!(parse_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn comparison_thresholds_missing_keys_and_roles() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        let b = mk(
            "allbench",
            &[
                ("exact", 100, 100.0, g),
                ("reg", 100, 100.0, g),
                ("noise", 41, 10.0, g),
                ("imp", 100, 100.0, g),
            ],
        );
        let c = mk(
            "allbench",
            &[
                ("exact", 100, 105.0, g),
                ("reg", 100, 105.1, g),
                ("noise", 41, 11.4, g),
                ("imp", 100, 90.0, g),
            ],
        );
        let r = cmp(&b, &c, false).unwrap();
        assert!(!r.passed() && r.regressed_rows().len() == 1 && r.regressed_rows()[0].key == "reg");
        assert!(r.missing_in_baseline.is_empty() && r.missing_in_current.is_empty());
        let s = r.format_summary();
        assert!(s.contains("reg") && s.contains("REGRESSION") && s.contains("FAILED"));
        let b2 = mk("bodybench", &[("shared", 512, 200.0, g), ("rem", 512, 50.0, g)]);
        let c2 = mk("bodybench", &[("shared", 512, 202.0, g), ("new", 1024, 300.0, g)]);
        let r2 = cmp(&b2, &c2, false).unwrap();
        assert!(r2.passed() && r2.rows.len() == 1 && r2.missing_in_baseline == ["new"]);
        assert_eq!(r2.missing_in_current, ["rem"]);
        let rb = mk("allbench", &[("m", 41, 10.0, g), ("h", 41, 20.0, rf)]);
        let rc = mk("allbench", &[("m", 41, 10.2, g), ("h", 41, 30.0, rf)]);
        let (rd, ra) = (cmp(&rb, &rc, false).unwrap(), cmp(&rb, &rc, true).unwrap());
        assert!(rd.passed() && rd.gated_count() == 1 && rd.format_summary().contains("REF"));
        assert!(rd.format_summary().contains("Baseline check PASSED"));
        assert!(!ra.passed() && ra.gated_count() == 2 && ra.regressed_rows()[0].key == "h");
        assert!(ra.format_summary().contains("Baseline check FAILED"));
        let rg = mk("allbench", &[("m", 41, 20.0, g), ("h", 41, 20.0, rf)]);
        assert_eq!(finish_benchmark(&ccli(false), &rc, Some(&rb)), 0);
        assert_eq!(finish_benchmark(&ccli(true), &rc, Some(&rb)), 1);
        assert_eq!(finish_benchmark(&ccli(false), &rg, Some(&rb)), 1);
    }

    #[test]
    fn comparison_rejects_invalid_and_empty_overlaps() {
        let (g, rf) = (BenchRole::Gated, BenchRole::Reference);
        assert!(
            cmp(&BenchReport::new("competitors"), &BenchReport::new("bodybench"), false).is_err()
        );
        let (empty, curr) = (BenchReport::new("allbench"), mk("allbench", &[("a", 41, 10.0, g)]));
        let disj = mk("allbench", &[("b", 41, 10.0, g)]);
        for (b, c) in [(&empty, &empty), (&empty, &curr), (&disj, &curr)] {
            assert!(cmp(b, c, false).unwrap_err().contains("zero overlapping workloads"));
        }
        assert_eq!(finish_benchmark(&ccli(false), &curr, Some(&empty)), 2);
        assert_eq!(finish_benchmark(&ccli(false), &curr, Some(&disj)), 2);
        let ro = mk("allbench", &[("h", 41, 20.0, rf)]);
        assert!(cmp(&ro, &ro, false).unwrap_err().contains("zero overlapping gated workloads"));
        assert!(cmp(&ro, &ro, true).unwrap().passed());
        let row = ComparisonRow {
            key: "h".into(),
            payload_bytes: 41,
            baseline_ns: 20.0,
            current_ns: 20.0,
            delta_ns: 0.0,
            delta_pct: 0.0,
            role: rf,
            regressed: false,
        };
        for rows in [vec![], vec![row]] {
            let d = ComparisonReport {
                binary: "allbench".into(),
                max_regression_pct: 5.0,
                min_delta_ns: 1.5,
                gate_all: false,
                rows,
                missing_in_baseline: vec![],
                missing_in_current: vec![],
            };
            let s = d.format_summary();
            assert!(!d.passed() && !s.contains("PASSED") && s.contains("FAILED"));
        }
        let p1 = mk("competitors", &[("k", 41, 10.0, g)]);
        let p2 = mk("competitors", &[("k", 42, 10.0, g)]);
        let err = cmp(&p1, &p2, false).unwrap_err();
        assert!(err.contains("k") && err.contains("41") && err.contains("42"));
        assert_eq!(finish_benchmark(&ccli(false), &p2, Some(&p1)), 2);
    }

    #[test]
    fn cli_arg_parsing_handles_valid_and_invalid_flags() {
        let args = [
            "--json",
            "--save-baseline",
            "/tmp/a.json",
            "--compare-baseline=/tmp/b.json",
            "--max-regression-pct",
            "3.5",
            "--min-delta-ns=2.0",
            "--gate-all",
        ];
        let cli = parse_baseline_args(args).unwrap();
        assert!(
            cli.json && cli.gate_all && cli.save_baseline == Some(PathBuf::from("/tmp/a.json"))
        );
        assert_eq!(cli.compare_baseline, Some(PathBuf::from("/tmp/b.json")));
        assert!(
            (cli.max_regression_pct - 3.5).abs() < 1e-12 && (cli.min_delta_ns - 2.0).abs() < 1e-12
        );
        let bads: &[&[&str]] = &[
            &["--unknown"],
            &["--save-baseline"],
            &["--max-regression-pct", "-1.0"],
            &["--min-delta-ns", "NaN"],
            &["--min-delta-ns", "inf"],
        ];
        for bad in bads {
            assert!(parse_baseline_args(bad.iter().copied()).is_err());
        }
    }

    #[test]
    fn bench_ns_per_iter_warmup_and_batching() {
        let (mut c1, mut c2, mut ex, mut ba, ms2) = (0, 0, 0, 0, Duration::from_millis(2));
        let ns1 = bench_ns_per_iter(ms2, ms2, 3, 16, || {
            c1 += 1;
            c1
        });
        let _ = bench_ns_per_iter(ms2, Duration::ZERO, 2, 8, || {
            c2 += 1;
            c2
        });
        let ns0 = bench_ns_per_iter(Duration::ZERO, Duration::ZERO, 3, 16, || {
            ex += 1;
            ex
        });
        let nsb = bench_ns_per_iter(Duration::ZERO, ms2, 3, 16, || {
            ba += 1;
            ba
        });
        assert!(ns1.is_finite() && ns1 > 0.0 && c1 >= 48 && c2 > 16);
        assert!(ns0.is_finite() && ns0 >= 0.0 && ex == 48 && nsb > 0.0 && ba >= 48);
        assert!(nsb.is_finite() && ba.is_multiple_of(16));
    }

    #[test]
    #[should_panic(expected = "batch_size and rounds must both be at least 1")]
    fn bench_ns_per_iter_panics_on_zero_batch_size() {
        let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 1, 0, || 1);
    }
    #[test]
    #[should_panic(expected = "batch_size and rounds must both be at least 1")]
    fn bench_ns_per_iter_panics_on_zero_rounds() {
        let _ = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(1), 0, 1, || 1);
    }
}
