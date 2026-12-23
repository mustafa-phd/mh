use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use marbhttp_body::{BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder, Step};
use marbhttp_body_secure::{
    SecureBodyDecoder, SecureChunkedDecoder, SecureClDecoder, SecureCloseDelimitedDecoder,
};

pub mod timing;
pub use timing::{bench_ns_per_iter, median};

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_REGRESSION_PCT: f64 = 5.0;
pub const DEFAULT_MIN_DELTA_NS: f64 = 1.5;

pub const REQ_B430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";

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
pub fn parse_marb_normal(buf: &[u8], out: &mut marbhttp_header::span::Request) -> usize {
    marbhttp_header::span::parse_request(buf, out).map_or(0, |n| n + out.count)
}

#[inline]
pub fn parse_marb_secure(buf: &[u8], out: &mut marbhttp_header::span::Request) -> usize {
    match marbhttp_header::span::parse_request_secure_default(buf, out) {
        Ok(marbhttp_header::span::SecureStatus::Complete(o)) => o.consumed + o.header_count,
        _ => 0,
    }
}

#[inline]
pub fn parse_marb_lazy(buf: &[u8]) -> usize {
    marbhttp_header::lazy::parse_head(buf).map_or(0, |(h, n)| n + h.headers_end as usize)
}

#[inline]
pub fn parse_marb_lazy_host(buf: &[u8]) -> usize {
    marbhttp_header::lazy::parse_head(buf).map_or(0, |(h, n)| {
        n + marbhttp_header::lazy::get_header(buf, &h, b"Host").map_or(0, |s| s.len as usize)
    })
}

#[inline]
pub fn parse_httparse(buf: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n + req.headers.len(),
        _ => 0,
    }
}

pub fn build_chunked_payload(nchunks: usize, size: usize) -> (Vec<u8>, usize) {
    let mut v = Vec::new();
    for c in 0..nchunks {
        let ext = if c == 0 { ";ext=1" } else { "" };
        v.extend_from_slice(format!("{size:x}{ext}\r\n").as_bytes());
        v.extend((0..size).map(|i| b'a' + ((i + c) % 26) as u8));
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(b"0\r\n\r\n");
    (v, nchunks * size)
}

pub fn build_chunked_payload_with_trailers(
    nchunks: usize,
    size: usize,
    trailers: &[u8],
) -> (Vec<u8>, usize) {
    let (mut v, body) = build_chunked_payload(nchunks, size);
    v.truncate(v.len() - 2);
    v.extend_from_slice(trailers);
    v.extend_from_slice(b"\r\n");
    (v, body)
}

pub fn build_http_request_payloads(
    med_label: &'static str,
    include_pico: bool,
) -> Vec<(&'static str, Vec<u8>)> {
    let t41 = b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let t68 =
        b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n".to_vec();
    let t144 = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n".to_vec();
    let b534 = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\nX-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n".to_vec();
    let pico703 = concat!(
        "GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n",
        "Host: www.kittyhell.com\r\n",
        "User-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\n",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n",
        "Accept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\n",
        "Accept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\n",
        "Cookie: wp_ozh_wsa_visits=2; wp_ozh_wsa_visit_lasttime=xxxxxxxxxx; __utma=xxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.x; __utmz=xxxxxxxxx.xxxxxxxxxx.x.x.utmccn=(referral)|utmcsr=reader.livedoor.com|utmcct=/reader/|utmcmd=referral\r\n\r\n",
    ).as_bytes().to_vec();

    let mut hdr40 = b"GET /api/v1/users HTTP/1.1\r\nHost: api.example.com\r\n".to_vec();
    for i in 0..38 {
        hdr40.extend_from_slice(
            format!("X-Header-{i:02}: value-{i:02}-padding-padding-padding-padding\r\n").as_bytes(),
        );
    }
    hdr40.extend_from_slice(b"Cookie: session=abcdefghijklmnopqrstuvwxyz0123456789\r\n\r\n");

    let mut big =
        b"GET /search?q=hello+world&lang=en&sort=date HTTP/1.1\r\nHost: www.example.com\r\n"
            .to_vec();
    let rep = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(12);
    for i in 0..8 {
        big.extend_from_slice(format!("Cookie: c{i}={rep}\r\n").as_bytes());
    }
    big.extend_from_slice(
        b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n",
    );

    let mut payloads = vec![
        ("tiny", t41),
        ("small", t68),
        (med_label, t144),
        ("b430", REQ_B430.to_vec()),
        ("browser", b534),
    ];
    if include_pico {
        payloads.push(("pico", pico703));
    }
    payloads.extend([("hdr40", hdr40), ("big", big)]);
    payloads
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

macro_rules! impl_step_decoder {
    ($($ty:ty => $adv:expr $(, eof: $eof:tt)?);* $(;)?) => {$(
        impl StepDecoder for $ty {
            const ADVANCE_ON_DATA_BOUNDARY: bool = $adv;
            #[inline] fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> { self.step(buf).unwrap() }
            $(impl_step_decoder!(@eof $eof);)?
        }
    )*};
    (@eof true) => {
        #[inline] fn finish_eof_ok(&mut self) { self.finish_eof().unwrap(); }
        #[inline] fn is_done_ok(&self) -> bool { self.is_done() }
    };
}

impl_step_decoder!(
    ChunkedDecoder => false; SecureChunkedDecoder => false;
    ClDecoder => true; SecureClDecoder => true;
    BodyDecoder => true, eof: true; SecureBodyDecoder => true, eof: true;
    CloseDelimitedDecoder => true, eof: true; SecureCloseDelimitedDecoder => true, eof: true;
);

#[inline]
pub fn run_step_full_mut_with_trailers<'a, const CALL_EOF: bool, D: StepDecoder>(
    d: &mut D,
    buf: &'a [u8],
) -> (usize, usize, &'a [u8]) {
    let (mut pos, mut n) = (0usize, 0usize);
    loop {
        match d.step_slice(&buf[pos..]) {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                d.finish_eof_ok();
                return (n, pos, black_box(trailers));
            }
            Step::Incomplete { consumed } if CALL_EOF && pos + consumed == buf.len() => {
                d.finish_eof_ok();
                return (n, pos + consumed, &[]);
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full buffer"),
        }
    }
}

#[inline]
pub fn run_step_full_mut<const CALL_EOF: bool, D: StepDecoder>(
    d: &mut D,
    buf: &[u8],
) -> (usize, usize, usize) {
    let (n, pos, trailers) = run_step_full_mut_with_trailers::<CALL_EOF, D>(d, buf);
    (n, pos, trailers.len())
}

#[inline]
pub fn run_step_full_with_trailers<D: StepDecoder>(mut d: D, buf: &[u8]) -> (usize, usize, &[u8]) {
    run_step_full_mut_with_trailers::<false, D>(&mut d, buf)
}

#[inline]
pub fn run_step_full<D: StepDecoder>(mut d: D, buf: &[u8]) -> (usize, usize, usize) {
    run_step_full_mut::<false, D>(&mut d, buf)
}

pub fn init_baseline_cli(binary: &str) -> Option<(BaselineCli, Option<BenchReport>)> {
    let cli = parse_baseline_args(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if cli.help {
        eprintln!("Usage: {binary} [OPTIONS]\n\nOptions:\n{}", baseline_usage_options());
        return None;
    }
    let preloaded = preload_baseline(&cli, binary).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    Some((cli, preloaded))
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
            BenchRole::Gated => "gated",
            BenchRole::Reference => "reference",
        }
    }
    pub const fn is_gated(self) -> bool {
        matches!(self, BenchRole::Gated)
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
    pub fn push_with_role(
        &mut self,
        key: impl Into<String>,
        payload_bytes: usize,
        ns_per_iter: f64,
        role: BenchRole,
    ) {
        self.results.push(BenchEntry { key: key.into(), payload_bytes, ns_per_iter, role });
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
        let arg = args[*idx].as_str();
        match arg {
            "--json" => {
                self.json = true;
                return Ok(true);
            }
            "--gate-all" => {
                self.gate_all = true;
                return Ok(true);
            }
            "--help" | "-h" => {
                self.help = true;
                return Ok(true);
            }
            _ => {}
        }
        let (flag, inline) = arg.split_once('=').map_or((arg, None), |(f, v)| (f, Some(v)));
        let mut get_val = || -> Result<&str, String> {
            match inline {
                Some(v) => Ok(v),
                None => {
                    *idx += 1;
                    args.get(*idx)
                        .map(String::as_str)
                        .ok_or_else(|| format!("{flag} requires a value"))
                }
            }
        };
        let non_empty = |v: &str| {
            (!v.is_empty())
                .then(|| PathBuf::from(v))
                .ok_or_else(|| format!("{flag} path cannot be empty"))
        };
        let non_neg = |v: &str| {
            v.parse::<f64>()
                .ok()
                .filter(|&x| x.is_finite() && x >= 0.0)
                .ok_or_else(|| format!("{flag} expects a finite non-negative number, got '{v}'"))
        };
        match flag {
            "--save-baseline" => self.save_baseline = Some(non_empty(get_val()?)?),
            "--compare-baseline" => self.compare_baseline = Some(non_empty(get_val()?)?),
            "--max-regression-pct" => self.max_regression_pct = non_neg(get_val()?)?,
            "--min-delta-ns" => self.min_delta_ns = non_neg(get_val()?)?,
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

pub fn parse_baseline_args<I, S>(args: I) -> Result<BaselineCli, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let collected: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let (mut cli, mut idx) = (BaselineCli::default(), 0usize);
    while idx < collected.len() {
        if !cli.try_consume_flag(&collected, &mut idx)? {
            return Err(format!("unknown argument '{}'", collected[idx]));
        }
        idx += 1;
    }
    Ok(cli)
}

pub fn format_json(report: &BenchReport) -> Result<String, String> {
    if report.binary.is_empty() {
        return Err("report binary name cannot be empty".into());
    }
    let mut seen = HashSet::with_capacity(report.results.len());
    for e in &report.results {
        if e.key.is_empty() {
            return Err("benchmark entry key cannot be empty".into());
        }
        if !seen.insert(e.key.as_str()) {
            return Err(format!("duplicate benchmark key '{}'", e.key));
        }
        if !e.ns_per_iter.is_finite() || e.ns_per_iter < 0.0 {
            return Err(format!("invalid ns_per_iter for '{}': {}", e.key, e.ns_per_iter));
        }
    }
    let mut out = String::with_capacity(128 + report.results.len() * 96);
    out.push_str("{\n  \"binary\": ");
    push_json_string(&mut out, &report.binary);
    let _ = write!(out, ",\n  \"schema_version\": {},\n  \"results\": [", report.schema_version);
    for (i, e) in report.results.iter().enumerate() {
        out.push_str(if i == 0 { "\n    {\n      \"key\": " } else { ",\n    {\n      \"key\": " });
        push_json_string(&mut out, &e.key);
        let _ = write!(
            out, ",\n      \"payload_bytes\": {},\n      \"ns_per_iter\": {:.3},\n      \"role\": \"{}\"\n    }}",
            e.payload_bytes, e.ns_per_iter, e.role.as_str()
        );
    }
    out.push_str(if report.results.is_empty() { "]\n}\n" } else { "\n  ]\n}\n" });
    Ok(out)
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn parse_json(input: &str) -> Result<BenchReport, String> {
    let mut p = JsonReader { s: input, i: 0 };
    let (mut binary, mut schema_version, mut results) = (None, None, None);
    p.delim(b'{', b'}', true, |p| {
        let field = p.string()?;
        p.eat(b':')?;
        match field.as_str() {
            "binary" => {
                let v = p.string()?;
                if v.is_empty() {
                    return Err("field 'binary' cannot be empty".into());
                }
                set_once(&mut binary, "binary", v)
            }
            "schema_version" => {
                let v: u32 = p.num()?.parse().map_err(|_| "invalid schema_version")?;
                if v != SCHEMA_VERSION {
                    return Err(format!(
                        "unsupported schema_version {v} (expected {SCHEMA_VERSION})"
                    ));
                }
                set_once(&mut schema_version, "schema_version", v)
            }
            "results" => {
                let (mut entries, mut seen) = (Vec::new(), HashSet::new());
                p.delim(b'[', b']', false, |p| {
                    let e = p.entry()?;
                    if !seen.insert(e.key.clone()) {
                        return Err(format!("duplicate benchmark key '{}'", e.key));
                    }
                    entries.push(e);
                    Ok(())
                })?;
                set_once(&mut results, "results", entries)
            }
            other => Err(format!("unknown top-level field '{other}'")),
        }
    })?;
    p.ws();
    if p.i != p.s.len() {
        return Err(format!("unexpected trailing content at byte offset {}", p.i));
    }
    Ok(BenchReport {
        binary: binary.ok_or("missing required field 'binary'")?,
        schema_version: schema_version.ok_or("missing required field 'schema_version'")?,
        results: results.ok_or("missing required field 'results'")?,
    })
}

fn set_once<T>(slot: &mut Option<T>, name: &str, val: T) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate field '{name}'"));
    }
    *slot = Some(val);
    Ok(())
}

struct JsonReader<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> JsonReader<'a> {
    fn bytes(&self) -> &'a [u8] {
        self.s.as_bytes()
    }
    fn ws(&mut self) {
        while matches!(self.bytes().get(self.i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, ch: u8) -> Result<(), String> {
        self.ws();
        if self.bytes().get(self.i) == Some(&ch) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte offset {}", ch as char, self.i))
        }
    }

    fn eat_digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.bytes().get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    fn delim(
        &mut self,
        open: u8,
        close: u8,
        non_empty: bool,
        mut f: impl FnMut(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        self.eat(open)?;
        self.ws();
        if self.bytes().get(self.i) == Some(&close) {
            self.i += 1;
            return if non_empty { Err("empty JSON object".into()) } else { Ok(()) };
        }
        loop {
            f(self)?;
            self.ws();
            match self.bytes().get(self.i) {
                Some(&b',') => self.i += 1,
                Some(&b) if b == close => {
                    self.i += 1;
                    return Ok(());
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '{}' at byte offset {}",
                        close as char, self.i
                    ))
                }
            }
        }
    }

    fn entry(&mut self) -> Result<BenchEntry, String> {
        let (mut key, mut payload_bytes, mut ns_per_iter, mut role) = (None, None, None, None);
        self.delim(b'{', b'}', true, |p| {
            let field = p.string()?;
            p.eat(b':')?;
            match field.as_str() {
                "key" => {
                    let v = p.string()?;
                    if v.is_empty() {
                        return Err("result entry 'key' cannot be empty".into());
                    }
                    set_once(&mut key, "key", v)
                }
                "payload_bytes" => set_once(
                    &mut payload_bytes,
                    "payload_bytes",
                    p.num()?.parse().map_err(|_| "invalid payload_bytes")?,
                ),
                "ns_per_iter" => {
                    let v: f64 = p.num()?.parse().map_err(|_| "invalid ns_per_iter")?;
                    if !v.is_finite() || v < 0.0 {
                        return Err(format!("invalid ns_per_iter value: {v}"));
                    }
                    set_once(&mut ns_per_iter, "ns_per_iter", v)
                }
                "role" => {
                    let v = match p.string()?.as_str() {
                        "gated" => BenchRole::Gated,
                        "reference" => BenchRole::Reference,
                        other => return Err(format!("invalid role '{other}' in result entry")),
                    };
                    set_once(&mut role, "role", v)
                }
                other => Err(format!("unknown field '{other}' in result entry")),
            }
        })?;
        Ok(BenchEntry {
            key: key.ok_or("missing field 'key' in result entry")?,
            payload_bytes: payload_bytes.ok_or("missing field 'payload_bytes' in result entry")?,
            ns_per_iter: ns_per_iter.ok_or("missing field 'ns_per_iter' in result entry")?,
            role: role.unwrap_or(BenchRole::Gated),
        })
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let (b, mut out) = (self.bytes(), String::new());
        while let Some(&c) = b.get(self.i) {
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let esc = *b.get(self.i).ok_or("unterminated escape")?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let h = self
                                .s
                                .get(self.i..self.i + 4)
                                .ok_or("incomplete \\uXXXX escape")?;
                            self.i += 4;
                            let cp = u32::from_str_radix(h, 16)
                                .map_err(|_| format!("invalid hex escape '\\u{h}'"))?;
                            out.push(char::from_u32(cp).ok_or("invalid unicode escape")?);
                        }
                        other => return Err(format!("invalid escape '\\{}'", other as char)),
                    }
                }
                0x00..=0x1F => return Err(format!("unescaped control byte 0x{c:02x}")),
                _ => {
                    let start = self.i;
                    while matches!(b.get(self.i), Some(&x) if x >= 0x20 && x != b'"' && x != b'\\')
                    {
                        self.i += 1;
                    }
                    out.push_str(&self.s[start..self.i]);
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn num(&mut self) -> Result<&'a str, String> {
        self.ws();
        let start = self.i;
        if self.bytes().get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.bytes().get(self.i) {
            Some(&b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.eat_digits();
            }
            _ => return Err(format!("expected number at byte offset {start}")),
        }
        if self.bytes().get(self.i) == Some(&b'.') {
            self.i += 1;
            if self.eat_digits() == 0 {
                return Err(format!("invalid fractional number at byte offset {start}"));
            }
        }
        if matches!(self.bytes().get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.bytes().get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.eat_digits() == 0 {
                return Err(format!("invalid exponent at byte offset {start}"));
            }
        }
        Ok(&self.s[start..self.i])
    }
}

pub fn save_report(path: &Path, report: &BenchReport) -> Result<(), String> {
    let json = format_json(report)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!("failed to create parent directory '{}': {e}", parent.display())
        })?;
    }
    std::fs::write(path, json)
        .map_err(|e| format!("failed to write baseline '{}': {e}", path.display()))
}

pub fn load_report(path: &Path) -> Result<BenchReport, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline '{}': {e}", path.display()))?;
    parse_json(&content).map_err(|e| format!("malformed baseline '{}': {e}", path.display()))
}

pub fn preload_baseline(cli: &BaselineCli, binary: &str) -> Result<Option<BenchReport>, String> {
    let Some(path) = &cli.compare_baseline else {
        return Ok(None);
    };
    let report = load_report(path)?;
    if report.binary != binary {
        return Err(format!(
            "baseline binary mismatch in '{}': expected '{}', found '{}'",
            path.display(),
            binary,
            report.binary
        ));
    }
    Ok(Some(report))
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
        let mut out = String::new();
        let mode = if self.gate_all { ", gate_all=true" } else { "" };
        let _ = writeln!(
            out,
            "\n### Baseline Comparison ({}; max_regression_pct={:.2}%, min_delta_ns={:.2}ns{})",
            self.binary, self.max_regression_pct, self.min_delta_ns, mode
        );
        let _ = writeln!(
            out,
            "| {:<42} | {:>10} | {:>10} | {:>10} | {:>9} | {:<10} |",
            "Workload", "Base (ns)", "Curr (ns)", "Delta (ns)", "Delta %", "Status"
        );
        let _ = writeln!(
            out,
            "|{:-<44}|{:-<12}|{:-<12}|{:-<12}|{:-<11}|{:-<12}|",
            "", "", "", "", "", ""
        );
        for r in &self.rows {
            let status = if r.regressed {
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
            let _ = writeln!(
                out,
                "| {:<42} | {:>10.3} | {:>10.3} | {:>+10.3} | {:>9} | {:<10} |",
                r.key, r.baseline_ns, r.current_ns, r.delta_ns, pct, status
            );
        }
        for (list, desc) in [
            (&self.missing_in_baseline, "workload(s) not present in baseline"),
            (&self.missing_in_current, "baseline workload(s) not present in current run"),
        ] {
            if !list.is_empty() {
                let _ = writeln!(out, "Note: {} {desc}: {}", list.len(), list.join(", "));
            }
        }
        let (gated, regressed) = (self.gated_count(), self.regressed_rows());
        let ref_count = self.rows.len().saturating_sub(gated);
        if self.rows.is_empty() {
            let _ = writeln!(out, "Baseline check FAILED (0 compared; no overlapping workloads).");
        } else if gated == 0 {
            let _ = writeln!(
                out,
                "Baseline check FAILED (0 gated workloads compared; {ref_count} reference-only)."
            );
        } else if regressed.is_empty() {
            let _ = writeln!(out, "Baseline check PASSED ({} compared, {gated} gated, {ref_count} ref, 0 regressions).", self.rows.len());
        } else {
            let _ = writeln!(
                out,
                "Baseline check FAILED ({} regression(s) out of {gated} gated; {} compared):",
                regressed.len(),
                self.rows.len()
            );
            for r in regressed {
                let _ = writeln!(
                    out,
                    "  - {}: {:.3}ns -> {:.3}ns ({:+.3}ns, {:+.2}%)",
                    r.key, r.baseline_ns, r.current_ns, r.delta_ns, r.delta_pct
                );
            }
        }
        out
    }
}

pub fn compare_reports_with_gate_all(
    baseline: &BenchReport,
    current: &BenchReport,
    max_regression_pct: f64,
    min_delta_ns: f64,
    gate_all: bool,
) -> Result<ComparisonReport, String> {
    if baseline.binary != current.binary {
        return Err(format!(
            "baseline binary mismatch: expected '{}', found '{}'",
            current.binary, baseline.binary
        ));
    }
    let base_map: HashMap<&str, &BenchEntry> =
        baseline.results.iter().map(|e| (e.key.as_str(), e)).collect();
    let curr_keys: HashSet<&str> = current.results.iter().map(|e| e.key.as_str()).collect();
    let (mut rows, mut missing_in_baseline) =
        (Vec::with_capacity(current.results.len()), Vec::new());

    for curr in &current.results {
        let Some(base) = base_map.get(curr.key.as_str()) else {
            missing_in_baseline.push(curr.key.clone());
            continue;
        };
        if base.payload_bytes != curr.payload_bytes {
            return Err(format!(
                "payload_bytes mismatch for workload '{}': baseline={} bytes, current={} bytes",
                curr.key, base.payload_bytes, curr.payload_bytes
            ));
        }
        let delta_ns = curr.ns_per_iter - base.ns_per_iter;
        let delta_pct = if base.ns_per_iter > 0.0 {
            (delta_ns / base.ns_per_iter) * 100.0
        } else if delta_ns > 0.0 {
            f64::INFINITY
        } else {
            0.0
        };
        let regressed = (gate_all || curr.role.is_gated())
            && delta_pct > max_regression_pct
            && delta_ns > min_delta_ns;
        rows.push(ComparisonRow {
            key: curr.key.clone(),
            payload_bytes: curr.payload_bytes,
            baseline_ns: base.ns_per_iter,
            current_ns: curr.ns_per_iter,
            delta_ns,
            delta_pct,
            role: curr.role,
            regressed,
        });
    }
    if rows.is_empty() {
        return Err(format!("baseline comparison for '{}' matched zero overlapping workloads (baseline={}, current={})", current.binary, baseline.results.len(), current.results.len()));
    }
    let gated_overlap =
        if gate_all { rows.len() } else { rows.iter().filter(|r| r.role.is_gated()).count() };
    if gated_overlap == 0 {
        return Err(format!("baseline comparison for '{}' matched zero overlapping gated workloads ({} reference-only)", current.binary, rows.len()));
    }
    let missing_in_current = baseline
        .results
        .iter()
        .filter(|b| !curr_keys.contains(b.key.as_str()))
        .map(|b| b.key.clone())
        .collect();
    Ok(ComparisonReport {
        binary: current.binary.clone(),
        max_regression_pct,
        min_delta_ns,
        gate_all,
        rows,
        missing_in_baseline,
        missing_in_current,
    })
}

pub fn finish_benchmark(
    cli: &BaselineCli,
    report: &BenchReport,
    preloaded_baseline: Option<&BenchReport>,
) -> i32 {
    let run = || -> Result<i32, String> {
        if cli.json {
            print!("{}", format_json(report)?);
        }
        if let Some(path) = &cli.save_baseline {
            save_report(path, report)?;
            eprintln!(
                "Saved {} baseline ({} workloads) to {}",
                report.binary,
                report.results.len(),
                path.display()
            );
        }
        if let Some(path) = &cli.compare_baseline {
            let owned;
            let baseline = match preloaded_baseline {
                Some(b) => b,
                None => {
                    owned = load_report(path)?;
                    &owned
                }
            };
            let cmp = compare_reports_with_gate_all(
                baseline,
                report,
                cli.max_regression_pct,
                cli.min_delta_ns,
                cli.gate_all,
            )?;
            let summary = cmp.format_summary();
            if cli.json {
                eprint!("{summary}");
            } else {
                print!("{summary}");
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
        self, Error as SpanError, Header as SpanHeader, ParseCursor, Request as SpanRequest,
        Response as SpanResponse, SecureConfig, SecureOutcome, SecureResponseOutcome,
        SecureResponseStatus, SecureStatus,
    };

    pub const ORACLE_MAX_HEADERS: usize = 48;
    pub type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RequestSnapshot {
        pub consumed: usize,
        pub method: Vec<u8>,
        pub path: Vec<u8>,
        pub version: u8,
        pub headers: HeaderPairs,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ResponseSnapshot {
        pub consumed: usize,
        pub version: u8,
        pub code: u16,
        pub reason: Vec<u8>,
        pub headers: HeaderPairs,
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

    #[inline]
    fn trim_ows(mut s: &[u8]) -> &[u8] {
        while let Some(&b' ' | &b'\t') = s.first() {
            s = &s[1..];
        }
        while let Some(&b' ' | &b'\t') = s.last() {
            s = &s[..s.len() - 1];
        }
        s
    }

    pub fn log_capped(
        counter: &mut usize,
        shown: &mut usize,
        limit: usize,
        msg: impl FnOnce() -> String,
    ) {
        *counter += 1;
        if *shown < limit {
            *shown += 1;
            println!("{}", msg());
        }
    }

    pub fn record_capped(counter: &mut usize, limit: usize, msg: impl FnOnce() -> String) {
        *counter += 1;
        if *counter <= limit {
            println!("{}", msg());
        }
    }

    fn check_eq<T: PartialEq + std::fmt::Debug>(ctx: &str, a: &T, b: &T) -> Result<(), String> {
        (a == b).then_some(()).ok_or_else(|| format!("{ctx} mismatch: {a:?} vs {b:?}"))
    }

    fn check_bytes_eq(ctx: &str, a: &[u8], b: &[u8]) -> Result<(), String> {
        (a == b).then_some(()).ok_or_else(|| {
            format!(
                "{ctx} mismatch: {:?} vs {:?}",
                String::from_utf8_lossy(a),
                String::from_utf8_lossy(b)
            )
        })
    }

    fn check_ntex_headers(
        kind: &str,
        marb: &HeaderPairs,
        ntex: &HeaderPairs,
    ) -> Result<(), String> {
        check_eq(&format!("ntex {kind} header count"), &marb.len(), &ntex.len())?;
        for (i, ((mn, mv), (nn, nv))) in marb.iter().zip(ntex.iter()).enumerate() {
            check_bytes_eq(&format!("ntex {kind} header[{i}] name"), mn, nn)?;
            check_bytes_eq(&format!("ntex {kind} header[{i}] value"), trim_ows(mv), trim_ows(nv))?;
        }
        Ok(())
    }

    fn parse_ntex_with<T>(
        buf: &[u8],
        status: Result<ntex_httparse::Status<usize>, ntex_httparse::Error>,
        build: impl FnOnce(usize, HeaderPairs) -> T,
    ) -> ParseVerdict<T> {
        let mut pos = match status {
            Ok(ntex_httparse::Status::Complete(n)) => n,
            Ok(ntex_httparse::Status::Partial) => return ParseVerdict::Partial,
            Err(e) => return ParseVerdict::Error(format!("{e:?}")),
        };
        let mut headers = Vec::new();
        loop {
            let mut hdr = ntex_httparse::Header::default();
            match hdr.parse(&buf[pos..]) {
                Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Header(n))) => {
                    if headers.len() >= ORACLE_MAX_HEADERS {
                        return ParseVerdict::Error("TooManyHeaders".into());
                    }
                    headers.push((
                        buf[pos + hdr.name.start..pos + hdr.name.end].to_vec(),
                        buf[pos + hdr.value.start..pos + hdr.value.end].to_vec(),
                    ));
                    pos += n;
                }
                Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Eof(n))) => {
                    return ParseVerdict::Complete(build(pos + n, headers))
                }
                Ok(ntex_httparse::Status::Partial) => return ParseVerdict::Partial,
                Err(e) => return ParseVerdict::Error(format!("{e:?}")),
            }
        }
    }

    fn split_schedule(len: usize, seed: usize) -> Vec<usize> {
        if len == 0 {
            return vec![0];
        }
        if len <= 96 {
            return (1..=len).collect();
        }
        let step = (len / 12).max(1);
        let mut points: Vec<usize> = (1 + (seed % step)..len).step_by(step).collect();
        points.push(len);
        points
    }

    fn drive_resume<T>(
        len: usize,
        seed: usize,
        mut res: T,
        mut step: impl FnMut(usize) -> T,
        is_pending: impl Fn(&T) -> bool,
    ) -> T {
        for k in split_schedule(len, seed) {
            res = step(k);
            if !is_pending(&res) {
                break;
            }
        }
        res
    }

    fn verify_headers_resume_parity(
        hdr_block: &[u8],
        expected: &[(&[u8], &[u8])],
        seed: usize,
    ) -> Result<(), String> {
        let (mut one_hdrs, mut res_hdrs, mut cursor) = (
            [SpanHeader::default(); ORACLE_MAX_HEADERS],
            [SpanHeader::default(); ORACLE_MAX_HEADERS],
            ParseCursor::default(),
        );
        let one = span::parse_headers(hdr_block, &mut one_hdrs);
        let res = drive_resume(
            hdr_block.len(),
            seed.wrapping_add(3),
            Err(SpanError::Incomplete),
            |k| span::parse_headers_resume(&hdr_block[..k], &mut res_hdrs, &mut cursor),
            |r| *r == Err(SpanError::Incomplete),
        );
        check_eq("headers resume verdict", &one, &res)?;
        if let Ok((_, c1)) = one {
            check_eq("headers count vs message", &c1, &expected.len())?;
            for (i, &(en, ev)) in expected.iter().enumerate() {
                check_eq(&format!("headers resume span[{i}]"), &one_hdrs[i], &res_hdrs[i])?;
                check_bytes_eq(
                    &format!("headers name[{i}]"),
                    one_hdrs[i].name.as_slice(hdr_block),
                    en,
                )?;
                check_bytes_eq(
                    &format!("headers value[{i}]"),
                    one_hdrs[i].value.as_slice(hdr_block),
                    ev,
                )?;
            }
        }
        Ok(())
    }

    pub trait HttpMessageOracle {
        type Snapshot: PartialEq + std::fmt::Debug;
        const TAG: &'static str;
        const IS_RESPONSE: bool;

        fn parse_strict(buf: &[u8]) -> ParseVerdict<Self::Snapshot>;
        fn parse_httparse(buf: &[u8]) -> ParseVerdict<Self::Snapshot>;
        fn parse_span(buf: &[u8]) -> Result<Self::Snapshot, SpanError>;
        fn parse_ntex(buf: &[u8]) -> ParseVerdict<Self::Snapshot>;
        fn matches_ntex(marb: &Self::Snapshot, ntex: &Self::Snapshot) -> Result<(), String>;
        fn span_matches_httparse(span: &Self::Snapshot, hp: &Self::Snapshot) -> Result<(), String>;
        fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String>;
        fn consumed(snap: &Self::Snapshot) -> usize;
        fn parse_span_counts(buf: &[u8]) -> Option<(usize, usize)>;
        fn parse_secure_counts(buf: &[u8]) -> Option<(usize, usize, usize)>;
        fn secure_monotonic_ok(buf: &[u8], span: &Result<Self::Snapshot, SpanError>) -> bool;
        fn verify_lazy(_buf: &[u8], _snap: &Self::Snapshot) -> Result<(), String> {
            Ok(())
        }
        fn lazy_consumed(_buf: &[u8]) -> Option<usize> {
            None
        }
    }

    pub struct RequestOracle;
    pub struct ResponseOracle;

    macro_rules! parse_strict_msg {
        (req, $krate:ident, $buf:expr) => {{
            let mut hdrs = [$krate::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut req = $krate::Request::new(&mut hdrs);
            match req.parse($buf) {
                Ok($krate::Status::Complete(consumed)) => ParseVerdict::Complete(RequestSnapshot {
                    consumed,
                    method: req.method.unwrap_or("").as_bytes().to_vec(),
                    path: req.path.unwrap_or("").as_bytes().to_vec(),
                    version: req.version.unwrap_or(0),
                    headers: req
                        .headers
                        .iter()
                        .map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec()))
                        .collect(),
                }),
                Ok($krate::Status::Partial) => ParseVerdict::Partial,
                Err(e) => ParseVerdict::Error(format!("{e:?}")),
            }
        }};
        (resp, $krate:ident, $buf:expr) => {{
            let mut hdrs = [$krate::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut resp = $krate::Response::new(&mut hdrs);
            match resp.parse($buf) {
                Ok($krate::Status::Complete(consumed)) => {
                    ParseVerdict::Complete(ResponseSnapshot {
                        consumed,
                        version: resp.version.unwrap_or(0),
                        code: resp.code.unwrap_or(0),
                        reason: resp.reason.unwrap_or("").as_bytes().to_vec(),
                        headers: resp
                            .headers
                            .iter()
                            .map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec()))
                            .collect(),
                    })
                }
                Ok($krate::Status::Partial) => ParseVerdict::Partial,
                Err(e) => ParseVerdict::Error(format!("{e:?}")),
            }
        }};
    }

    macro_rules! impl_http_oracle {
        (
            $oracle:ident, $kind_tag:ident, $kind:literal, $snap:ty, $tag:literal, $is_resp:expr,
            $span_ty:ty, $span_snap:expr, $ntex_parse:expr, $m_ntex:expr, $span_hp:expr,
            $span_parse:path, $span_res:path, $sec_parse:path, $sec_res:path, $sec_def:path,
            $sec_st:ident, $sec_out:ident, $seed_off:expr, $mono_check:expr $(, $extra:item)*
        ) => {
            impl HttpMessageOracle for $oracle {
                type Snapshot = $snap;
                const TAG: &'static str = $tag;
                const IS_RESPONSE: bool = $is_resp;
                fn parse_strict(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_strict_msg!($kind_tag, marbhttp_header, buf) }
                fn parse_httparse(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_strict_msg!($kind_tag, httparse, buf) }
                fn parse_span(buf: &[u8]) -> Result<Self::Snapshot, SpanError> {
                    let mut out = <$span_ty>::default();
                    let n = $span_parse(buf, &mut out)?;
                    Ok(($span_snap)(buf, &out, n))
                }
                fn parse_ntex(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { ($ntex_parse)(buf) }
                fn matches_ntex(m: &Self::Snapshot, n: &Self::Snapshot) -> Result<(), String> { ($m_ntex)(m, n) }
                fn span_matches_httparse(s: &Self::Snapshot, h: &Self::Snapshot) -> Result<(), String> { ($span_hp)(s, h) }
                fn consumed(s: &Self::Snapshot) -> usize { s.consumed }
                fn parse_span_counts(buf: &[u8]) -> Option<(usize, usize)> {
                    let mut out = <$span_ty>::default();
                    $span_parse(buf, &mut out).ok().map(|n| (n, out.count))
                }
                fn parse_secure_counts(buf: &[u8]) -> Option<(usize, usize, usize)> {
                    let mut out = <$span_ty>::default();
                    match $sec_parse(buf, &mut out, &SecureConfig::default()) {
                        Ok($sec_st::Complete(o)) => Some((o.consumed, o.header_count, out.count)),
                        _ => None,
                    }
                }
                fn secure_monotonic_ok(buf: &[u8], span_res: &Result<Self::Snapshot, SpanError>) -> bool {
                    let mut out = <$span_ty>::default();
                    !matches!($sec_def(buf, &mut out), Ok($sec_st::Complete(o)) if !($mono_check)(span_res, &o))
                }
                fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String> {
                    let snap = $span_snap;
                    let (mut one_out, mut res_out, mut cursor) = (<$span_ty>::default(), <$span_ty>::default(), ParseCursor::default());
                    let one = $span_parse(buf, &mut one_out);
                    let res = drive_resume(buf.len(), seed, Err(SpanError::Incomplete), |k| $span_res(&buf[..k], &mut res_out, &mut cursor), |r| *r == Err(SpanError::Incomplete));
                    match (one, res) {
                        (Ok(n1), Ok(n2)) => check_eq(concat!($kind, " resume snapshot"), &snap(buf, &one_out, n1), &snap(buf, &res_out, n2))?,
                        (Err(e1), Err(e2)) if e1 == e2 => {}
                        (a, b) => return Err(format!("{} resume verdict mismatch: one={a:?} res={b:?}", $kind)),
                    }
                    let cfg = SecureConfig::default();
                    let (mut one_sec_out, mut res_sec_out, mut sec_cursor) = (<$span_ty>::default(), <$span_ty>::default(), ParseCursor::default());
                    let one_sec = $sec_parse(buf, &mut one_sec_out, &cfg);
                    let res_sec = drive_resume(buf.len(), seed.wrapping_add($seed_off), Ok($sec_st::Partial), |k| $sec_res(&buf[..k], &mut res_sec_out, &mut sec_cursor, &cfg), |r| matches!(r, Ok($sec_st::Partial)));
                    check_eq(concat!("secure ", $kind, " resume"), &one_sec, &res_sec)?;
                    if let Ok($sec_st::Complete($sec_out { consumed, .. })) = one_sec {
                        check_eq(concat!("secure ", $kind, " resume spans"), &snap(buf, &one_sec_out, consumed), &snap(buf, &res_sec_out, consumed))?;
                    }
                    if let Ok(n) = one {
                        if let Some(nl) = buf[..n].iter().position(|&b| b == b'\n') {
                            verify_headers_resume_parity(&buf[nl + 1..], &one_out.headers_iter(buf).collect::<Vec<_>>(), seed)?;
                        }
                    }
                    Ok(())
                }
                $($extra)*
            }
        };
    }

    impl_http_oracle!(
        RequestOracle,
        req,
        "request",
        RequestSnapshot,
        "REQ",
        false,
        SpanRequest,
        |buf: &[u8], out: &SpanRequest, consumed: usize| RequestSnapshot {
            consumed,
            method: out.method_slice(buf).to_vec(),
            path: out.path_slice(buf).to_vec(),
            version: out.version,
            headers: out.headers_iter(buf).map(|(k, v)| (k.to_vec(), v.to_vec())).collect(),
        },
        |buf: &[u8]| {
            let mut req = ntex_httparse::Request::default();
            let st = req.parse(buf);
            parse_ntex_with(buf, st, |consumed, headers| RequestSnapshot {
                consumed,
                method: buf[req.method.start..req.method.end].to_vec(),
                path: buf[req.path.start..req.path.end].to_vec(),
                version: req.version,
                headers,
            })
        },
        |m: &RequestSnapshot, n: &RequestSnapshot| {
            check_eq("ntex request consumed", &m.consumed, &n.consumed)?;
            check_bytes_eq("ntex request method", &m.method, &n.method)?;
            check_bytes_eq("ntex request path", &m.path, &n.path)?;
            check_eq("ntex request version", &m.version, &n.version)?;
            check_ntex_headers("request", &m.headers, &n.headers)
        },
        |s, h| check_eq("span vs hp", s, h),
        span::parse_request,
        span::parse_request_resume,
        span::parse_request_secure,
        span::parse_request_secure_resume,
        span::parse_request_secure_default,
        SecureStatus,
        SecureOutcome,
        7,
        |sr: &Result<RequestSnapshot, SpanError>, o: &SecureOutcome| matches!(sr, Ok(s) if s.consumed == o.consumed && s.headers.len() == o.header_count),
        fn verify_lazy(buf: &[u8], snap: &Self::Snapshot) -> Result<(), String> {
            let (head, lazy_n) = lazy::parse_head(buf)
                .map_err(|e| format!("lazy::parse_head failed on valid span request: {e:?}"))?;
            check_eq("lazy consumed", &lazy_n, &snap.consumed)?;
            check_bytes_eq("lazy method", head.method.as_slice(buf), &snap.method)?;
            check_bytes_eq("lazy path", head.path.as_slice(buf), &snap.path)?;
            check_eq("lazy version", &head.version, &snap.version)?;
            for (name, _) in &snap.headers {
                let expected = snap
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_slice());
                let flipped: Vec<u8> = name
                    .iter()
                    .map(|&b| if b.is_ascii_alphabetic() { b ^ 0x20 } else { b })
                    .collect();
                for query in [name.as_slice(), flipped.as_slice()] {
                    check_eq(
                        "lazy::get_header",
                        &lazy::get_header(buf, &head, query).map(|s| s.as_slice(buf)),
                        &expected,
                    )?;
                    let checked = lazy::get_header_checked(buf, &head, query)
                        .map_err(|e| format!("lazy::get_header_checked Err({e:?})"))?
                        .map(|s| s.as_slice(buf));
                    check_eq("lazy::get_header_checked", &checked, &expected)?;
                }
            }
            let absent = b"X-Marb-Diff-Oracle-Absent-Header";
            if !snap.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(absent)) {
                if lazy::get_header(buf, &head, absent).is_some() {
                    return Err("lazy::get_header found absent header".into());
                }
                if !matches!(lazy::get_header_checked(buf, &head, absent), Ok(None)) {
                    return Err(
                        "lazy::get_header_checked unexpected result for absent header".into()
                    );
                }
            }
            Ok(())
        },
        fn lazy_consumed(buf: &[u8]) -> Option<usize> {
            lazy::parse_head(buf).ok().map(|(_, n)| n)
        }
    );

    impl_http_oracle!(
        ResponseOracle,
        resp,
        "response",
        ResponseSnapshot,
        "RESP",
        true,
        SpanResponse,
        |buf: &[u8], out: &SpanResponse, consumed: usize| ResponseSnapshot {
            consumed,
            version: out.version,
            code: out.code,
            reason: out.reason_slice(buf).to_vec(),
            headers: out.headers_iter(buf).map(|(k, v)| (k.to_vec(), v.to_vec())).collect(),
        },
        |buf: &[u8]| {
            let mut resp = ntex_httparse::Response::default();
            let st = resp.parse(buf);
            parse_ntex_with(buf, st, |consumed, headers| ResponseSnapshot {
                consumed,
                version: resp.version,
                code: resp.code,
                reason: buf[resp.reason.start..resp.reason.end].to_vec(),
                headers,
            })
        },
        |m: &ResponseSnapshot, n: &ResponseSnapshot| {
            check_eq(
                "ntex response core",
                &(m.consumed, m.version, m.code),
                &(n.consumed, n.version, n.code),
            )?;
            if m.reason.iter().all(|&b| b < 0x80) {
                let trimmed =
                    m.reason.iter().position(|&b| b != b' ').map_or(&[][..], |i| &m.reason[i..]);
                check_bytes_eq("ntex response reason", trimmed, &n.reason)?;
            }
            check_ntex_headers("response", &m.headers, &n.headers)
        },
        |span: &ResponseSnapshot, hp: &ResponseSnapshot| {
            check_eq(
                "httparse response core",
                &(span.consumed, span.version, span.code),
                &(hp.consumed, hp.version, hp.code),
            )?;
            if span.reason.iter().all(|&b| b < 0x80) {
                check_bytes_eq("httparse response reason", &span.reason, &hp.reason)?;
            } else if !hp.reason.is_empty() {
                return Err(format!(
                    "httparse response obs-text reason mismatch: {:?} vs {:?}",
                    span.reason, hp.reason
                ));
            }
            check_eq("httparse response headers", &span.headers, &hp.headers)
        },
        span::parse_response,
        span::parse_response_resume,
        span::parse_response_secure,
        span::parse_response_secure_resume,
        span::parse_response_secure_default,
        SecureResponseStatus,
        SecureResponseOutcome,
        11,
        |sr: &Result<ResponseSnapshot, SpanError>, o: &SecureResponseOutcome| matches!(sr, Ok(s) if s.consumed == o.consumed && s.code == o.code && s.headers.len() == o.header_count)
    );

    pub fn check_strict_and_ntex<M: HttpMessageOracle>(
        buf: &[u8],
        ctx: &str,
        limit: usize,
        mism: &mut usize,
        ntex_mism: &mut usize,
    ) {
        let (a, b) = (M::parse_strict(buf), M::parse_httparse(buf));
        if a != b {
            record_capped(mism, limit, || format!("{}-{ctx} marb={a:?} up={b:?}", M::TAG));
        }
        if let (ParseVerdict::Complete(ms), ParseVerdict::Complete(ns)) = (&a, M::parse_ntex(buf)) {
            if let Err(err) = M::matches_ntex(ms, &ns) {
                record_capped(ntex_mism, limit, || format!("{}-NTEX-{ctx} {err}", M::TAG));
            }
        }
    }

    fn consume_ref_eol(
        buf: &[u8],
        pos: usize,
        strict_crlf: bool,
    ) -> Result<usize, ReferenceChunkedVerdict> {
        match (buf.get(pos), buf.get(pos + 1)) {
            (None, _) | (Some(b'\r'), None) => Err(ReferenceChunkedVerdict::Incomplete),
            (Some(b'\r'), Some(b'\n')) => Ok(pos + 2),
            (Some(b'\n'), _) if !strict_crlf => Ok(pos + 1),
            _ => Err(ReferenceChunkedVerdict::Invalid),
        }
    }

    fn find_ref_eol(
        buf: &[u8],
        start: usize,
        max_len: usize,
    ) -> Result<usize, ReferenceChunkedVerdict> {
        match buf[start..].iter().position(|&b| b == b'\r' || b == b'\n') {
            Some(rel) if rel <= max_len => Ok(start + rel),
            Some(_) => Err(ReferenceChunkedVerdict::Invalid),
            None if buf.len() - start > max_len => Err(ReferenceChunkedVerdict::Invalid),
            None => Err(ReferenceChunkedVerdict::Incomplete),
        }
    }

    fn reference_decode_chunked_inner(
        buf: &[u8],
        config: &BodyConfig,
    ) -> Result<ChunkedOutcome, ReferenceChunkedVerdict> {
        let (mut pos, mut body, mut total) = (0usize, Vec::new(), 0u64);
        loop {
            if pos >= buf.len() {
                return Err(ReferenceChunkedVerdict::Incomplete);
            }
            let (mut size, mut digits) = (0u64, 0usize);
            while let Some(val) =
                buf.get(pos).and_then(|&b| (b as char).to_digit(16)).map(u64::from)
            {
                digits += 1;
                size = size
                    .checked_mul(16)
                    .and_then(|s| s.checked_add(val))
                    .ok_or(ReferenceChunkedVerdict::Invalid)?;
                pos += 1;
            }
            if digits == 0 {
                return Err(ReferenceChunkedVerdict::Invalid);
            }
            let eol = find_ref_eol(buf, pos, config.max_extension)?;
            let ext = &buf[pos..eol];
            if !ext.is_empty() {
                match ext.iter().position(|&b| b != b' ' && b != b'\t') {
                    Some(j)
                        if ext[j] == b';'
                            && !ext[j..].iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F) => {
                    }
                    _ => return Err(ReferenceChunkedVerdict::Invalid),
                }
            }
            pos = consume_ref_eol(buf, eol, config.strict_crlf)?;
            if size == 0 {
                let (trailers_start, mut trailer_count) = (pos, 0usize);
                loop {
                    match buf.get(pos) {
                        None => return Err(ReferenceChunkedVerdict::Incomplete),
                        Some(b'\r' | b'\n') => {
                            let consumed = consume_ref_eol(buf, pos, config.strict_crlf)?;
                            return Ok(ChunkedOutcome {
                                body,
                                trailers: buf[trailers_start..pos].to_vec(),
                                consumed,
                            });
                        }
                        Some(_) => {}
                    }
                    let line_eol = find_ref_eol(buf, pos, config.max_trailer_line)?;
                    trailer_count += 1;
                    if trailer_count > config.max_trailers
                        || !matches!(buf[pos..line_eol].iter().position(|&b| b == b':'), Some(c) if c > 0)
                    {
                        return Err(ReferenceChunkedVerdict::Invalid);
                    }
                    pos = consume_ref_eol(buf, line_eol, config.strict_crlf)?;
                }
            }
            total = total
                .checked_add(size)
                .filter(|&t| t <= config.max_body)
                .ok_or(ReferenceChunkedVerdict::Invalid)?;
            let size_usize = usize::try_from(size).map_err(|_| ReferenceChunkedVerdict::Invalid)?;
            if buf.len() - pos < size_usize {
                return Err(ReferenceChunkedVerdict::Incomplete);
            }
            body.extend_from_slice(&buf[pos..pos + size_usize]);
            pos = consume_ref_eol(buf, pos + size_usize, config.strict_crlf)?;
        }
    }

    pub fn reference_decode_chunked(buf: &[u8], config: &BodyConfig) -> ReferenceChunkedVerdict {
        reference_decode_chunked_inner(buf, config)
            .map_or_else(|v| v, ReferenceChunkedVerdict::Complete)
    }

    fn run_step_chunked<D, E>(
        mut dec: D,
        buf: &[u8],
        step_cap: usize,
        incomplete: E,
        overhead: E,
        mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, E>,
        mut finish_eof: impl FnMut(&mut D) -> Result<(), E>,
    ) -> Result<ChunkedOutcome, E> {
        let (mut pos, mut available, mut body) = (0usize, step_cap.min(buf.len()), Vec::new());
        for _ in 0..buf.len().saturating_mul(4) + 64 {
            match step(&mut dec, &buf[pos..available])? {
                Step::Data { data, consumed } => {
                    body.extend_from_slice(data);
                    pos += consumed;
                }
                Step::End { trailers, consumed } => {
                    let trailers = trailers.to_vec();
                    finish_eof(&mut dec)?;
                    return Ok(ChunkedOutcome { body, trailers, consumed: pos + consumed });
                }
                Step::Incomplete { consumed } => {
                    pos += consumed;
                    if available < buf.len() {
                        available = (available + step_cap).min(buf.len());
                    } else if consumed == 0 || pos >= buf.len() {
                        return Err(incomplete);
                    }
                }
            }
        }
        Err(overhead)
    }

    fn run_in_place_streaming_chunked(
        buf: &[u8],
        config: BodyConfig,
        chunk_window: usize,
    ) -> Result<ChunkedOutcome, BodyError> {
        let (mut dec, mut body, mut wire, mut in_pos, mut total_consumed) =
            (InPlaceChunkedDecoder::new(config), Vec::new(), Vec::new(), 0, 0);
        loop {
            let take = (buf.len() - in_pos).min(chunk_window);
            wire.extend_from_slice(&buf[in_pos..in_pos + take]);
            in_pos += take;
            match dec.step(&mut wire)? {
                InPlaceStep::Incomplete { written, consumed } => {
                    body.extend_from_slice(&wire[..written]);
                    wire.drain(..consumed);
                    total_consumed += consumed;
                    if in_pos >= buf.len() && take == 0 {
                        return Err(BodyError::Incomplete);
                    }
                }
                InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                    body.extend_from_slice(&wire[..written]);
                    let trailers = wire[trailers_start..trailers_end].to_vec();
                    dec.finish_eof()?;
                    return Ok(ChunkedOutcome {
                        body,
                        trailers,
                        consumed: total_consumed + consumed,
                    });
                }
            }
        }
    }

    macro_rules! step_chunked {
        ($dec:expr, $buf:expr, $cap:expr, $err:ident) => {
            run_step_chunked(
                $dec,
                $buf,
                $cap,
                $err::Incomplete,
                $err::OverheadTooLarge,
                |d, s| d.step(s),
                |d| d.finish_eof(),
            )
        };
    }

    macro_rules! run_eager_and_in_place {
        ($buf:expr, $cfg:expr, $eager_fn:ident, $in_place_fn:ident) => {{
            let mut eager_body = Vec::new();
            let eager = $eager_fn($buf, &$cfg, |s| eager_body.extend_from_slice(s)).map(|d| {
                ChunkedOutcome {
                    body: eager_body,
                    trailers: d.trailers.to_vec(),
                    consumed: d.consumed,
                }
            });
            let mut ip_buf = $buf.to_vec();
            let in_place = $in_place_fn(&mut ip_buf, &$cfg).map(|d| ChunkedOutcome {
                body: d.body(&ip_buf).to_vec(),
                trailers: d.trailers(&ip_buf).to_vec(),
                consumed: d.consumed,
            });
            (eager, in_place)
        }};
    }

    pub fn verify_chunked_parity(buf: &[u8]) -> Result<(), String> {
        let (cfg, full) = (BodyConfig::default(), buf.len().max(1));
        if let Ok((m_size, m_consumed)) = parse_chunk_size_line(buf, 0, &cfg) {
            if m_consumed == 0 || m_consumed > buf.len() {
                return Err(format!(
                    "parse_chunk_size_line bad consumed: {m_consumed} > {}",
                    buf.len()
                ));
            }
            if let Ok(httparse::Status::Complete((c, s))) = httparse::parse_chunk_size(buf) {
                check_eq("chunk_size vs httparse", &(m_size, m_consumed), &(s, c))?;
            }
            if let Ok(ntex_httparse::Status::Complete((c, s))) =
                ntex_httparse::parse_chunk_size(buf)
            {
                check_eq("chunk_size vs ntex", &(m_size, m_consumed), &(s, c))?;
            }
        }

        let (eager, in_place) = run_eager_and_in_place!(
            buf,
            cfg,
            decode_chunked_with_trailers,
            decode_chunked_in_place
        );
        for (label, other) in [
            ("pull_full", step_chunked!(ChunkedDecoder::new(cfg), buf, full, BodyError)),
            ("pull_trickle", step_chunked!(ChunkedDecoder::new(cfg), buf, 7, BodyError)),
            (
                "unified",
                BodyDecoder::new(Framing::Chunked, cfg)
                    .and_then(|d| step_chunked!(d, buf, full, BodyError)),
            ),
            ("in_place", in_place),
            ("in_place_stream", run_in_place_streaming_chunked(buf, cfg, 5)),
        ] {
            check_eq(&format!("chunked eager vs {label}"), &eager, &other)?;
        }

        let ref_verdict = reference_decode_chunked(buf, &cfg);
        match (&eager, &ref_verdict) {
            (Ok(m), ReferenceChunkedVerdict::Complete(r)) => {
                check_eq("chunked marb vs reference oracle", m, r)?
            }
            (Err(BodyError::Incomplete), ReferenceChunkedVerdict::Incomplete) => {}
            (Err(e), ReferenceChunkedVerdict::Invalid) if *e != BodyError::Incomplete => {}
            (Ok(_), _) => {
                return Err(format!(
                "chunked marb accepted what reference rejected: marb={eager:?} ref={ref_verdict:?}"
            ))
            }
            (Err(_), ReferenceChunkedVerdict::Complete(_)) if !buf.contains(&b';') => {
                return Err(format!("chunked marb rejected clean reference-valid body: marb={eager:?} ref={ref_verdict:?}"));
            }
            _ => {}
        }

        let scfg = SecureBodyConfig::default();
        let (sec_eager, sec_in_place) = run_eager_and_in_place!(
            buf,
            scfg,
            decode_secure_chunked_with_trailers,
            decode_secure_chunked_in_place
        );
        let mut sec_ip_buf = buf.to_vec();
        let sec_in_place_step =
            SecureInPlaceChunkedDecoder::new(scfg).step(&mut sec_ip_buf).and_then(|st| match st {
                InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                    Ok(ChunkedOutcome {
                        body: sec_ip_buf[..written].to_vec(),
                        trailers: sec_ip_buf[trailers_start..trailers_end].to_vec(),
                        consumed,
                    })
                }
                InPlaceStep::Incomplete { .. } => Err(SecureBodyError::Incomplete),
            });
        for (label, other) in [
            ("pull", step_chunked!(SecureChunkedDecoder::new(scfg), buf, full, SecureBodyError)),
            (
                "unified",
                SecureBodyDecoder::new(SecureFraming::Chunked, scfg)
                    .and_then(|d| step_chunked!(d, buf, full, SecureBodyError)),
            ),
            ("in_place", sec_in_place),
            ("in_place_step", sec_in_place_step),
        ] {
            check_eq(&format!("secure chunked eager vs {label}"), &sec_eager, &other)?;
        }
        if let Ok(sec_ok) = sec_eager {
            if !matches!(&eager, Ok(norm_ok) if *norm_ok == sec_ok) {
                return Err(format!("secure chunked accepted what normal rejected/mismatched: sec={sec_ok:?} norm={eager:?}"));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn assert_oracle_agrees<M: HttpMessageOracle>(buf: &[u8]) {
            let (strict, hp, ntex) =
                (M::parse_strict(buf), M::parse_httparse(buf), M::parse_ntex(buf));
            let span = M::parse_span(buf).expect("span parse");
            assert_eq!(strict, hp);
            let ParseVerdict::Complete(ntex_snap) = ntex else {
                panic!("expected ntex Complete");
            };
            M::matches_ntex(&span, &ntex_snap).expect("ntex match");
            M::verify_lazy(buf, &span).expect("lazy match");
            M::verify_resume(buf, 0).expect("resume match");
            assert_eq!(strict, ParseVerdict::Complete(span));
        }

        #[test]
        fn http_oracles_agree_on_standard_messages() {
            assert_oracle_agrees::<RequestOracle>(crate::REQ_B430);
            assert_oracle_agrees::<ResponseOracle>(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nX-Trace: abc\r\n\r\n");
        }

        #[test]
        fn chunked_oracle_agrees_with_all_decoders() {
            for &case in &[
                &b"0\r\n\r\n"[..],
                b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n",
                b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Checksum: abc\r\n\r\n",
                b"5\r\nhel", b"ZZ\r\n", b"0\r\nContent-Length: 5\r\n\r\n",
            ] {
                verify_chunked_parity(case).unwrap_or_else(|e| panic!("chunked parity failed for {:?}: {e}", String::from_utf8_lossy(case)));
            }
        }

        #[test]
        fn ntex_matchers_detect_field_mismatches() {
            let req = RequestSnapshot {
                consumed: 27,
                method: b"GET".to_vec(),
                path: b"/".to_vec(),
                version: 1,
                headers: vec![(b"Host".to_vec(), b"example.com".to_vec())],
            };
            assert!(RequestOracle::matches_ntex(&req, &req).is_ok());
            for bad in [
                RequestSnapshot { consumed: 26, ..req.clone() },
                RequestSnapshot { method: b"POST".to_vec(), ..req.clone() },
                RequestSnapshot {
                    headers: vec![(b"Host".to_vec(), b"evil.com".to_vec())],
                    ..req.clone()
                },
            ] {
                assert!(RequestOracle::matches_ntex(&req, &bad).is_err());
            }

            let resp = ResponseSnapshot {
                consumed: 30,
                version: 1,
                code: 200,
                reason: b"OK".to_vec(),
                headers: vec![(b"Server".to_vec(), b"mh".to_vec())],
            };
            assert!(ResponseOracle::matches_ntex(&resp, &resp).is_ok());
            for bad in [
                ResponseSnapshot { code: 404, ..resp.clone() },
                ResponseSnapshot { reason: b"Not Found".to_vec(), ..resp.clone() },
            ] {
                assert!(ResponseOracle::matches_ntex(&resp, &bad).is_err());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn mk_report(bin: &str, entries: &[(&str, usize, f64, BenchRole)]) -> BenchReport {
        let mut r = BenchReport::new(bin);
        for &(k, b, ns, role) in entries {
            r.push_with_role(k, b, ns, role);
        }
        r
    }

    fn cmp(
        base: &BenchReport,
        curr: &BenchReport,
        gate_all: bool,
    ) -> Result<ComparisonReport, String> {
        compare_reports_with_gate_all(base, curr, 5.0, 1.5, gate_all)
    }

    fn cmp_cli(gate_all: bool) -> BaselineCli {
        BaselineCli {
            compare_baseline: Some(PathBuf::from("unused.json")),
            gate_all,
            ..BaselineCli::default()
        }
    }

    #[test]
    fn json_round_trip_roles_and_validation() {
        let report = mk_report(
            "competitors",
            &[
                ("request/tiny/marb-normal", 41, 12.345, BenchRole::Gated),
                ("chunked/quote\"slash\\tab\t", 512, 0.0, BenchRole::Reference),
                ("range/marb-lazy+range", 142, 987.654, BenchRole::Gated),
            ],
        );
        let json = format_json(&report).expect("format_json");
        assert!(json.contains("\"role\": \"gated\"") && json.contains("\"role\": \"reference\""));
        let parsed = parse_json(&json).expect("parse_json");
        assert_eq!(parsed, report);
        assert_eq!(json, format_json(&parsed).expect("deterministic repeat"));

        let legacy = r#"{"binary":"allbench","schema_version":1,"results":[{"key":"tiny/marb-norm","payload_bytes":41,"ns_per_iter":10.5},{"key":"tiny/httparse","payload_bytes":41,"ns_per_iter":18.25}]}"#;
        let legacy_parsed = parse_json(legacy).unwrap();
        assert_eq!(legacy_parsed.results.len(), 2);
        assert!(legacy_parsed.results.iter().all(|e| e.role == BenchRole::Gated));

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
            assert!(parse_json(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn comparison_thresholds_missing_keys_and_roles() {
        let base = mk_report(
            "allbench",
            &[
                ("exact-boundary", 100, 100.0, BenchRole::Gated),
                ("regressed", 100, 100.0, BenchRole::Gated),
                ("noise-floor-small", 41, 10.0, BenchRole::Gated),
                ("improved", 100, 100.0, BenchRole::Gated),
            ],
        );
        let curr = mk_report(
            "allbench",
            &[
                ("exact-boundary", 100, 105.0, BenchRole::Gated),
                ("regressed", 100, 105.1, BenchRole::Gated),
                ("noise-floor-small", 41, 11.4, BenchRole::Gated),
                ("improved", 100, 90.0, BenchRole::Gated),
            ],
        );
        let r = cmp(&base, &curr, false).unwrap();
        assert!(
            !r.passed()
                && r.regressed_rows().len() == 1
                && r.regressed_rows()[0].key == "regressed"
        );
        assert!(r.missing_in_baseline.is_empty() && r.missing_in_current.is_empty());
        let s = r.format_summary();
        assert!(
            s.contains("regressed")
                && s.contains("REGRESSION")
                && s.contains("Baseline check FAILED")
        );

        let b2 = mk_report(
            "bodybench",
            &[
                ("shared", 512, 200.0, BenchRole::Gated),
                ("removed-workload", 512, 50.0, BenchRole::Gated),
            ],
        );
        let c2 = mk_report(
            "bodybench",
            &[
                ("shared", 512, 202.0, BenchRole::Gated),
                ("new-workload", 1024, 300.0, BenchRole::Gated),
            ],
        );
        let r2 = cmp(&b2, &c2, false).unwrap();
        assert!(
            r2.passed()
                && r2.rows.len() == 1
                && r2.missing_in_baseline == ["new-workload"]
                && r2.missing_in_current == ["removed-workload"]
        );

        let rb = mk_report(
            "allbench",
            &[
                ("tiny/marb-norm", 41, 10.0, BenchRole::Gated),
                ("tiny/httparse", 41, 20.0, BenchRole::Reference),
            ],
        );
        let rc = mk_report(
            "allbench",
            &[
                ("tiny/marb-norm", 41, 10.2, BenchRole::Gated),
                ("tiny/httparse", 41, 30.0, BenchRole::Reference),
            ],
        );
        let r_def = cmp(&rb, &rc, false).unwrap();
        assert!(r_def.passed() && r_def.gated_count() == 1 && r_def.regressed_rows().is_empty());
        assert!(
            r_def.format_summary().contains("REF")
                && r_def.format_summary().contains("Baseline check PASSED")
        );
        let r_all = cmp(&rb, &rc, true).unwrap();
        assert!(
            !r_all.passed()
                && r_all.gated_count() == 2
                && r_all.regressed_rows().len() == 1
                && r_all.regressed_rows()[0].key == "tiny/httparse"
        );
        assert!(
            r_all.format_summary().contains("REGRESSION")
                && r_all.format_summary().contains("Baseline check FAILED")
        );
        assert_eq!(finish_benchmark(&cmp_cli(false), &rc, Some(&rb)), 0);
        assert_eq!(finish_benchmark(&cmp_cli(true), &rc, Some(&rb)), 1);
        let reg_gated = mk_report(
            "allbench",
            &[
                ("tiny/marb-norm", 41, 20.0, BenchRole::Gated),
                ("tiny/httparse", 41, 20.0, BenchRole::Reference),
            ],
        );
        assert_eq!(finish_benchmark(&cmp_cli(false), &reg_gated, Some(&rb)), 1);
    }

    #[test]
    fn comparison_rejects_invalid_and_empty_overlaps() {
        assert!(
            cmp(&BenchReport::new("competitors"), &BenchReport::new("bodybench"), false).is_err()
        );
        let empty = BenchReport::new("allbench");
        let curr = mk_report("allbench", &[("tiny/marb-norm", 41, 10.0, BenchRole::Gated)]);
        let disjoint = mk_report("allbench", &[("other/marb-norm", 41, 10.0, BenchRole::Gated)]);
        for (b, c) in [(&empty, &empty), (&empty, &curr), (&disjoint, &curr)] {
            assert!(cmp(b, c, false).unwrap_err().contains("zero overlapping workloads"));
        }
        assert_eq!(finish_benchmark(&cmp_cli(false), &curr, Some(&empty)), 2);
        assert_eq!(finish_benchmark(&cmp_cli(false), &curr, Some(&disjoint)), 2);

        let ref_only = mk_report("allbench", &[("tiny/httparse", 41, 20.0, BenchRole::Reference)]);
        assert!(cmp(&ref_only, &ref_only, false)
            .unwrap_err()
            .contains("zero overlapping gated workloads"));
        assert!(cmp(&ref_only, &ref_only, true).unwrap().passed());

        for direct in [
            ComparisonReport {
                binary: "allbench".into(),
                max_regression_pct: 5.0,
                min_delta_ns: 1.5,
                gate_all: false,
                rows: Vec::new(),
                missing_in_baseline: vec!["tiny/marb-norm".into()],
                missing_in_current: Vec::new(),
            },
            ComparisonReport {
                binary: "allbench".into(),
                max_regression_pct: 5.0,
                min_delta_ns: 1.5,
                gate_all: false,
                rows: vec![ComparisonRow {
                    key: "tiny/httparse".into(),
                    payload_bytes: 41,
                    baseline_ns: 20.0,
                    current_ns: 20.0,
                    delta_ns: 0.0,
                    delta_pct: 0.0,
                    role: BenchRole::Reference,
                    regressed: false,
                }],
                missing_in_baseline: Vec::new(),
                missing_in_current: Vec::new(),
            },
        ] {
            let s = direct.format_summary();
            assert!(
                !direct.passed()
                    && !s.contains("Baseline check PASSED")
                    && s.contains("Baseline check FAILED")
            );
        }

        let pb_base =
            mk_report("competitors", &[("request/tiny/marb-normal", 41, 10.0, BenchRole::Gated)]);
        let pb_curr =
            mk_report("competitors", &[("request/tiny/marb-normal", 42, 10.0, BenchRole::Gated)]);
        let err = cmp(&pb_base, &pb_curr, false).unwrap_err();
        assert!(
            err.contains("request/tiny/marb-normal") && err.contains("41") && err.contains("42")
        );
        assert_eq!(finish_benchmark(&cmp_cli(false), &pb_curr, Some(&pb_base)), 2);
    }

    #[test]
    fn cli_arg_parsing_handles_valid_and_invalid_flags() {
        let cli = parse_baseline_args([
            "--json",
            "--save-baseline",
            "/tmp/a.json",
            "--compare-baseline=/tmp/b.json",
            "--max-regression-pct",
            "3.5",
            "--min-delta-ns=2.0",
            "--gate-all",
        ])
        .unwrap();
        assert!(
            cli.json
                && cli.gate_all
                && cli.save_baseline == Some(PathBuf::from("/tmp/a.json"))
                && cli.compare_baseline == Some(PathBuf::from("/tmp/b.json"))
        );
        assert!(
            (cli.max_regression_pct - 3.5).abs() < 1e-12 && (cli.min_delta_ns - 2.0).abs() < 1e-12
        );
        for bad in [
            &["--unknown"][..],
            &["--save-baseline"][..],
            &["--max-regression-pct", "-1.0"][..],
            &["--min-delta-ns", "NaN"][..],
            &["--min-delta-ns", "inf"][..],
        ] {
            assert!(parse_baseline_args(bad.iter().copied()).is_err(), "expected err for {bad:?}");
        }
    }

    #[test]
    fn bench_ns_per_iter_warmup_and_batching() {
        let mut c1 = 0usize;
        let ns1 =
            bench_ns_per_iter(Duration::from_millis(2), Duration::from_millis(2), 3, 16, || {
                c1 += 1;
                c1
            });
        assert!(ns1.is_finite() && ns1 > 0.0 && c1 >= 48);
        let mut c2 = 0usize;
        let _ = bench_ns_per_iter(Duration::from_millis(2), Duration::ZERO, 2, 8, || {
            c2 += 1;
            c2
        });
        assert!(c2 > 16, "expected warmup calls beyond 16, got {c2}");
        let (mut exact, mut batched) = (0usize, 0usize);
        let ns0 = bench_ns_per_iter(Duration::ZERO, Duration::ZERO, 3, 16, || {
            exact += 1;
            exact
        });
        let nsb = bench_ns_per_iter(Duration::ZERO, Duration::from_millis(2), 3, 16, || {
            batched += 1;
            batched
        });
        assert!(ns0.is_finite() && ns0 >= 0.0 && exact == 48);
        assert!(nsb.is_finite() && nsb > 0.0 && batched >= 48 && batched.is_multiple_of(16));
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
