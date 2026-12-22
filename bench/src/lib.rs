use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use marbhttp_body::{BodyDecoder, ChunkedDecoder, ClDecoder, CloseDelimitedDecoder, Step};
use marbhttp_body_secure::{
    SecureBodyDecoder, SecureChunkedDecoder, SecureClDecoder, SecureCloseDelimitedDecoder,
};

pub mod diff_oracle;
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
        let v = marbhttp_header::lazy::get_header(buf, &h, b"Host");
        n + v.map_or(0, |s| s.len as usize)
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
    let mut body = 0usize;
    for c in 0..nchunks {
        if c == 0 {
            v.extend_from_slice(format!("{size:x};ext=1\r\n").as_bytes());
        } else {
            v.extend_from_slice(format!("{size:x}\r\n").as_bytes());
        }
        for i in 0..size {
            v.push(b'a' + ((i + c) % 26) as u8);
        }
        body += size;
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(b"0\r\n\r\n");
    (v, body)
}

pub fn build_chunked_payload_with_trailers(
    nchunks: usize,
    size: usize,
    trailers: &[u8],
) -> (Vec<u8>, usize) {
    let (mut v, body) = build_chunked_payload(nchunks, size);
    // Replace terminating "0\r\n\r\n" with "0\r\n<trailers>\r\n".
    v.truncate(v.len() - 2);
    v.extend_from_slice(trailers);
    v.extend_from_slice(b"\r\n");
    (v, body)
}

pub fn build_http_request_payloads(
    med_label: &'static str,
    include_pico: bool,
) -> Vec<(&'static str, Vec<u8>)> {
    let t41: &[u8] = b"GET /inde HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let t68: &[u8] = b"GET / HTTP/1.0\r\nHost: example.com\r\nCookie: session=60; user_id=1\r\n\r\n";
    let t144: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n";
    let b534: &[u8] = b"GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: ja,en-us;q=0.7,en;q=0.3\r\nAccept-Encoding: gzip,deflate\r\nAccept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\nKeep-Alive: 115\r\nConnection: keep-alive\r\nCookie: a=1; b=2\r\nX-Extra-Header: some-padding-value-to-reach-browser-size-0123456789\r\n\r\n";
    let pico703: &[u8] = concat!(
        "GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n",
        "Host: www.kittyhell.com\r\n",
        "User-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\n",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n",
        "Accept-Language: ja,en-us;q=0.7,en;q=0.3\r\n",
        "Accept-Encoding: gzip,deflate\r\n",
        "Accept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\n",
        "Keep-Alive: 115\r\n",
        "Connection: keep-alive\r\n",
        "Cookie: wp_ozh_wsa_visits=2; wp_ozh_wsa_visit_lasttime=xxxxxxxxxx; __utma=xxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.x; __utmz=xxxxxxxxx.xxxxxxxxxx.x.x.utmccn=(referral)|utmcsr=reader.livedoor.com|utmcct=/reader/|utmcmd=referral\r\n",
        "\r\n",
    )
    .as_bytes();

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
    for i in 0..8 {
        big.extend_from_slice(
            format!(
                "Cookie: c{i}={}\r\n",
                "abcdefghijklmnopqrstuvwxyz0123456789".repeat(12)
            )
            .as_bytes(),
        );
    }
    big.extend_from_slice(
        b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9,ar;q=0.8\r\n\r\n",
    );

    let mut payloads = vec![
        ("tiny", t41.to_vec()),
        ("small", t68.to_vec()),
        (med_label, t144.to_vec()),
        ("b430", REQ_B430.to_vec()),
        ("browser", b534.to_vec()),
    ];
    if include_pico {
        payloads.push(("pico", pico703.to_vec()));
    }
    payloads.push(("hdr40", hdr40));
    payloads.push(("big", big));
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
pub fn run_step_full_with_trailers<D: StepDecoder>(
    mut d: D,
    buf: &[u8],
) -> (usize, usize, &[u8]) {
    let mut pos = 0usize;
    let mut n = 0usize;
    loop {
        match d.step_slice(&buf[pos..]) {
            Step::Data { data, consumed } => {
                pos += consumed;
                n += black_box(data).len();
            }
            Step::End { trailers, consumed } => {
                pos += consumed;
                return (n, pos, black_box(trailers));
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on full buffer"),
        }
    }
}

#[inline]
pub fn run_step_full<D: StepDecoder>(d: D, buf: &[u8]) -> (usize, usize, usize) {
    let (n, pos, trailers) = run_step_full_with_trailers(d, buf);
    (n, pos, trailers.len())
}

pub fn init_baseline_cli(binary: &str) -> Option<(BaselineCli, Option<BenchReport>)> {
    let cli = parse_baseline_args(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if cli.help {
        eprintln!(
            "Usage: {binary} [OPTIONS]\n\nOptions:\n{}",
            baseline_usage_options()
        );
        return None;
    }
    let preloaded_baseline = preload_baseline(&cli, binary).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    Some((cli, preloaded_baseline))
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
        Self {
            binary: binary.into(),
            schema_version: SCHEMA_VERSION,
            results: Vec::new(),
        }
    }

    pub fn push(&mut self, key: impl Into<String>, payload_bytes: usize, ns_per_iter: f64) {
        self.push_with_role(key, payload_bytes, ns_per_iter, BenchRole::Gated);
    }

    pub fn push_reference(
        &mut self,
        key: impl Into<String>,
        payload_bytes: usize,
        ns_per_iter: f64,
    ) {
        self.push_with_role(key, payload_bytes, ns_per_iter, BenchRole::Reference);
    }

    pub fn push_with_role(
        &mut self,
        key: impl Into<String>,
        payload_bytes: usize,
        ns_per_iter: f64,
        role: BenchRole,
    ) {
        self.results.push(BenchEntry {
            key: key.into(),
            payload_bytes,
            ns_per_iter,
            role,
        });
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

        let (flag, inline_val) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg, None),
        };
        let mut get_val = || -> Result<&str, String> {
            match inline_val {
                Some(v) => Ok(v),
                None => next_arg_value(args, idx, flag),
            }
        };

        match flag {
            "--save-baseline" => {
                self.save_baseline = Some(parse_non_empty_path(flag, get_val()?)?);
                Ok(true)
            }
            "--compare-baseline" => {
                self.compare_baseline = Some(parse_non_empty_path(flag, get_val()?)?);
                Ok(true)
            }
            "--max-regression-pct" => {
                self.max_regression_pct = parse_non_negative_f64(flag, get_val()?)?;
                Ok(true)
            }
            "--min-delta-ns" => {
                self.min_delta_ns = parse_non_negative_f64(flag, get_val()?)?;
                Ok(true)
            }
            _ => Ok(false),
        }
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
    let mut cli = BaselineCli::default();
    let mut idx = 0usize;
    while idx < collected.len() {
        if !cli.try_consume_flag(&collected, &mut idx)? {
            return Err(format!("unknown argument '{}'", collected[idx]));
        }
        idx += 1;
    }
    Ok(cli)
}

fn next_arg_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    if *idx >= args.len() {
        return Err(format!("{flag} requires a value"));
    }
    Ok(args[*idx].as_str())
}

fn parse_non_empty_path(flag: &str, value: &str) -> Result<PathBuf, String> {
    if value.is_empty() {
        return Err(format!("{flag} path cannot be empty"));
    }
    Ok(PathBuf::from(value))
}

fn parse_non_negative_f64(flag: &str, value: &str) -> Result<f64, String> {
    let parsed: f64 = value
        .parse()
        .map_err(|_| format!("{flag} expects a finite non-negative number, got '{value}'"))?;
    if !parsed.is_finite() || parsed < 0.0 {
        return Err(format!(
            "{flag} expects a finite non-negative number, got '{value}'"
        ));
    }
    Ok(parsed)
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
            out,
            ",\n      \"payload_bytes\": {},\n      \"ns_per_iter\": {:.3},\n      \"role\": \"{}\"\n    }}",
            e.payload_bytes,
            e.ns_per_iter,
            e.role.as_str()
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
    let mut p = JsonReader { b: input.as_bytes(), i: 0 };
    let (mut binary, mut schema_version, mut results) = (None, None, None);
    p.delim(b'{', b'}', true, |p| {
        let field = p.string()?;
        p.eat(b':')?;
        match field.as_str() {
            "binary" => set_once(&mut binary, "binary", p.string().and_then(|v| {
                (!v.is_empty()).then_some(v).ok_or_else(|| "field 'binary' cannot be empty".into())
            })?),
            "schema_version" => {
                let v = p.num()?.parse::<u32>().map_err(|_| "invalid schema_version".to_string())?;
                if v != SCHEMA_VERSION {
                    return Err(format!("unsupported schema_version {v} (expected {SCHEMA_VERSION})"));
                }
                set_once(&mut schema_version, "schema_version", v)
            }
            "results" => {
                let (mut entries, mut seen) = (Vec::new(), HashSet::new());
                p.delim(b'[', b']', false, |p| {
                    let entry = p.entry()?;
                    if !seen.insert(entry.key.clone()) {
                        return Err(format!("duplicate benchmark key '{}'", entry.key));
                    }
                    entries.push(entry);
                    Ok(())
                })?;
                set_once(&mut results, "results", entries)
            }
            other => Err(format!("unknown top-level field '{other}'")),
        }
    })?;
    p.ws();
    if p.i != p.b.len() {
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
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonReader<'a> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, ch: u8) -> Result<(), String> {
        self.ws();
        if self.b.get(self.i) == Some(&ch) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte offset {}", ch as char, self.i))
        }
    }

    fn delim(&mut self, open: u8, close: u8, non_empty: bool, mut f: impl FnMut(&mut Self) -> Result<(), String>) -> Result<(), String> {
        self.eat(open)?;
        self.ws();
        if self.b.get(self.i) == Some(&close) {
            self.i += 1;
            return if non_empty { Err("empty JSON object".into()) } else { Ok(()) };
        }
        loop {
            f(self)?;
            self.ws();
            match self.b.get(self.i) {
                Some(&b',') => self.i += 1,
                Some(&b) if b == close => {
                    self.i += 1;
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or '{}' at byte offset {}", close as char, self.i)),
            }
        }
    }

    fn entry(&mut self) -> Result<BenchEntry, String> {
        let (mut key, mut payload_bytes, mut ns_per_iter, mut role) = (None, None, None, None);
        self.delim(b'{', b'}', true, |p| {
            let field = p.string()?;
            p.eat(b':')?;
            match field.as_str() {
                "key" => set_once(&mut key, "key", p.string().and_then(|v| {
                    (!v.is_empty()).then_some(v).ok_or_else(|| "result entry 'key' cannot be empty".into())
                })?),
                "payload_bytes" => {
                    let v = p.num()?.parse::<usize>().map_err(|_| "invalid payload_bytes".to_string())?;
                    set_once(&mut payload_bytes, "payload_bytes", v)
                }
                "ns_per_iter" => {
                    let v = p.num()?.parse::<f64>().map_err(|_| "invalid ns_per_iter".to_string())?;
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

    fn hex4(&mut self) -> Result<u16, String> {
        let s = self.b.get(self.i..self.i + 4).and_then(|x| std::str::from_utf8(x).ok())
            .ok_or("incomplete \\uXXXX escape")?;
        self.i += 4;
        u16::from_str_radix(s, 16).map_err(|_| format!("invalid hex escape '\\u{s}'"))
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.b.get(self.i) {
            match b {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let esc = *self.b.get(self.i).ok_or("unterminated escape")?;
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
                            let c = self.hex4()?;
                            let cp = if (0xD800..=0xDBFF).contains(&c) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err("unpaired high surrogate".into());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err("invalid low surrogate".into());
                                }
                                0x10000 + (((c as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00))
                            } else {
                                c as u32
                            };
                            out.push(char::from_u32(cp).ok_or("invalid unicode escape")?);
                        }
                        other => return Err(format!("invalid escape '\\{}'", other as char)),
                    }
                }
                0x00..=0x1F => return Err(format!("unescaped control byte 0x{b:02x}")),
                _ => {
                    let ch = std::str::from_utf8(&self.b[self.i..])
                        .map_err(|_| "invalid UTF-8 in JSON string")?
                        .chars()
                        .next()
                        .unwrap();
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn num(&mut self) -> Result<&'a str, String> {
        self.ws();
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(&b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(format!("expected number at byte offset {start}")),
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            let frac_start = self.i;
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if self.i == frac_start {
                return Err(format!("invalid fractional number at byte offset {start}"));
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let exp_start = self.i;
            while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if self.i == exp_start {
                return Err(format!("invalid exponent at byte offset {start}"));
            }
        }
        std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "invalid UTF-8 in number".into())
    }
}

pub fn save_report(path: &Path, report: &BenchReport) -> Result<(), String> {
    let json = format_json(report)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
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
        let mode_str = if self.gate_all { ", gate_all=true" } else { "" };
        let _ = writeln!(
            out,
            "\n### Baseline Comparison ({}; max_regression_pct={:.2}%, min_delta_ns={:.2}ns{})",
            self.binary, self.max_regression_pct, self.min_delta_ns, mode_str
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
        for row in &self.rows {
            let status = if row.regressed {
                "REGRESSION"
            } else if !self.gate_all && !row.role.is_gated() {
                "REF"
            } else {
                "OK"
            };
            let pct_str = if row.delta_pct.is_finite() {
                format!("{:+.2}%", row.delta_pct)
            } else {
                "+inf%".to_string()
            };
            let _ = writeln!(
                out,
                "| {:<42} | {:>10.3} | {:>10.3} | {:>+10.3} | {:>9} | {:<10} |",
                row.key, row.baseline_ns, row.current_ns, row.delta_ns, pct_str, status
            );
        }
        if !self.missing_in_baseline.is_empty() {
            let _ = writeln!(
                out,
                "Note: {} workload(s) not present in baseline: {}",
                self.missing_in_baseline.len(),
                self.missing_in_baseline.join(", ")
            );
        }
        if !self.missing_in_current.is_empty() {
            let _ = writeln!(
                out,
                "Note: {} baseline workload(s) not present in current run: {}",
                self.missing_in_current.len(),
                self.missing_in_current.join(", ")
            );
        }
        let gated_count = self.gated_count();
        let ref_count = self.rows.len().saturating_sub(gated_count);
        let regressed = self.regressed_rows();
        if self.rows.is_empty() {
            let _ = writeln!(
                out,
                "Baseline check FAILED (0 compared; no overlapping workloads)."
            );
        } else if gated_count == 0 {
            let _ = writeln!(
                out,
                "Baseline check FAILED (0 gated workloads compared; {} reference-only).",
                ref_count
            );
        } else if regressed.is_empty() {
            let _ = writeln!(
                out,
                "Baseline check PASSED ({} compared, {} gated, {} ref, 0 regressions).",
                self.rows.len(),
                gated_count,
                ref_count
            );
        } else {
            let _ = writeln!(
                out,
                "Baseline check FAILED ({} regression(s) out of {} gated; {} compared):",
                regressed.len(),
                gated_count,
                self.rows.len()
            );
            for row in regressed {
                let _ = writeln!(
                    out,
                    "  - {}: {:.3}ns -> {:.3}ns ({:+.3}ns, {:+.2}%)",
                    row.key, row.baseline_ns, row.current_ns, row.delta_ns, row.delta_pct
                );
            }
        }
        out
    }
}

pub fn compare_reports(
    baseline: &BenchReport,
    current: &BenchReport,
    max_regression_pct: f64,
    min_delta_ns: f64,
) -> Result<ComparisonReport, String> {
    compare_reports_with_gate_all(baseline, current, max_regression_pct, min_delta_ns, false)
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

    let base_map: HashMap<&str, &BenchEntry> = baseline
        .results
        .iter()
        .map(|entry| (entry.key.as_str(), entry))
        .collect();
    let curr_keys: HashSet<&str> = current
        .results
        .iter()
        .map(|entry| entry.key.as_str())
        .collect();

    let mut rows = Vec::with_capacity(current.results.len());
    let mut missing_in_baseline = Vec::new();
    for curr in &current.results {
        if let Some(base) = base_map.get(curr.key.as_str()) {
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
            let is_gated = gate_all || curr.role.is_gated();
            let regressed = is_gated && delta_pct > max_regression_pct && delta_ns > min_delta_ns;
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
        } else {
            missing_in_baseline.push(curr.key.clone());
        }
    }

    if rows.is_empty() {
        return Err(format!(
            "baseline comparison for '{}' matched zero overlapping workloads (baseline={}, current={})",
            current.binary,
            baseline.results.len(),
            current.results.len()
        ));
    }

    let gated_overlap = if gate_all {
        rows.len()
    } else {
        rows.iter().filter(|r| r.role.is_gated()).count()
    };
    if gated_overlap == 0 {
        return Err(format!(
            "baseline comparison for '{}' matched zero overlapping gated workloads ({} reference-only)",
            current.binary,
            rows.len()
        ));
    }

    let mut missing_in_current = Vec::new();
    for base in &baseline.results {
        if !curr_keys.contains(base.key.as_str()) {
            missing_in_current.push(base.key.clone());
        }
    }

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
    if cli.json {
        match format_json(report) {
            Ok(json) => print!("{json}"),
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        }
    }

    if let Some(path) = &cli.save_baseline {
        if let Err(e) = save_report(path, report) {
            eprintln!("error: {e}");
            return 2;
        }
        eprintln!(
            "Saved {} baseline ({} workloads) to {}",
            report.binary,
            report.results.len(),
            path.display()
        );
    }

    if let Some(path) = &cli.compare_baseline {
        let loaded_owned;
        let baseline = match preloaded_baseline {
            Some(b) => b,
            None => match load_report(path) {
                Ok(b) => {
                    loaded_owned = b;
                    &loaded_owned
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return 2;
                }
            },
        };
        let comparison = match compare_reports_with_gate_all(
            baseline,
            report,
            cli.max_regression_pct,
            cli.min_delta_ns,
            cli.gate_all,
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        };
        let summary = comparison.format_summary();
        if cli.json {
            eprint!("{summary}");
        } else {
            print!("{summary}");
        }
        if !comparison.passed() {
            return 1;
        }
    }

    0
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use super::*;

    #[test]
    fn json_round_trip_preserves_report_and_escapes() {
        let mut report = BenchReport::new("competitors");
        report.push("request/tiny/marb-normal", 41, 12.345);
        report.push("chunked/quote\"slash\\tab\t", 512, 0.0);
        report.push("range/marb-lazy+range", 142, 987.654);

        let json = format_json(&report).expect("format_json should succeed");
        let parsed = parse_json(&json).expect("parse_json should succeed");
        assert_eq!(parsed, report);

        // Deterministic serialization produces identical output on repeat.
        let json2 = format_json(&parsed).expect("second format_json should succeed");
        assert_eq!(json, json2);
    }

    #[test]
    fn parse_json_rejects_malformed_and_invalid_inputs() {
        assert!(parse_json("").is_err());
        assert!(parse_json("{}").is_err());
        assert!(parse_json(r#"{"binary":"a","schema_version":2,"results":[]}"#).is_err());
        assert!(parse_json(r#"{"binary":"","schema_version":1,"results":[]}"#).is_err());
        assert!(
            parse_json(
                r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":-1.0}]}"#
            )
            .is_err()
        );
        assert!(
            parse_json(
                r#"{"binary":"a","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0},{"key":"k","payload_bytes":10,"ns_per_iter":2.0}]}"#
            )
            .is_err()
        );
        assert!(
            parse_json(r#"{"binary":"a","schema_version":1,"results":[]} trailing"#).is_err()
        );
    }

    #[test]
    fn threshold_boundary_and_noise_floor_filtering() {
        let mut baseline = BenchReport::new("allbench");
        baseline.push("exact-boundary", 100, 100.0);
        baseline.push("regressed", 100, 100.0);
        baseline.push("noise-floor-small", 41, 10.0);
        baseline.push("improved", 100, 100.0);

        let mut current = BenchReport::new("allbench");
        // Exactly +5.0% and +5.0ns -> NOT strictly greater than 5.0% -> passes.
        current.push("exact-boundary", 100, 105.0);
        // +5.1% and +5.1ns -> exceeds both 5.0% and 1.5ns -> regresses.
        current.push("regressed", 100, 105.1);
        // +14.0% (+1.4ns) -> exceeds 5.0% but <= 1.5ns noise floor -> passes.
        current.push("noise-floor-small", 41, 11.4);
        // Faster -> passes.
        current.push("improved", 100, 90.0);

        let cmp = compare_reports(&baseline, &current, 5.0, 1.5).expect("compare should succeed");
        assert!(!cmp.passed());
        let regressed = cmp.regressed_rows();
        assert_eq!(regressed.len(), 1);
        assert_eq!(regressed[0].key, "regressed");
        assert!(cmp.missing_in_baseline.is_empty());
        assert!(cmp.missing_in_current.is_empty());

        let summary = cmp.format_summary();
        assert!(summary.contains("regressed"));
        assert!(summary.contains("REGRESSION"));
        assert!(summary.contains("Baseline check FAILED"));
    }

    #[test]
    fn missing_baseline_and_current_keys_are_tracked_without_false_failure() {
        let mut baseline = BenchReport::new("bodybench");
        baseline.push("shared", 512, 200.0);
        baseline.push("removed-workload", 512, 50.0);

        let mut current = BenchReport::new("bodybench");
        current.push("shared", 512, 202.0);
        current.push("new-workload", 1024, 300.0);

        let cmp = compare_reports(&baseline, &current, 5.0, 1.5).expect("compare should succeed");
        assert!(cmp.passed());
        assert_eq!(cmp.rows.len(), 1);
        assert_eq!(cmp.missing_in_baseline, vec!["new-workload".to_string()]);
        assert_eq!(cmp.missing_in_current, vec!["removed-workload".to_string()]);
    }

    #[test]
    fn binary_mismatch_is_rejected() {
        let baseline = BenchReport::new("competitors");
        let current = BenchReport::new("bodybench");
        assert!(compare_reports(&baseline, &current, 5.0, 1.5).is_err());
    }

    #[test]
    fn empty_and_disjoint_baselines_are_rejected() {
        let empty_base = BenchReport::new("allbench");
        let empty_curr = BenchReport::new("allbench");
        let err_both_empty = compare_reports(&empty_base, &empty_curr, 5.0, 1.5)
            .expect_err("both empty reports must fail");
        assert!(
            err_both_empty.contains("zero overlapping workloads"),
            "unexpected error: {err_both_empty}"
        );

        let mut curr = BenchReport::new("allbench");
        curr.push("tiny/marb-norm", 41, 10.0);
        let err_empty_base = compare_reports(&empty_base, &curr, 5.0, 1.5)
            .expect_err("empty baseline must fail");
        assert!(
            err_empty_base.contains("zero overlapping workloads"),
            "unexpected error: {err_empty_base}"
        );

        let mut disjoint_base = BenchReport::new("allbench");
        disjoint_base.push("other/marb-norm", 41, 10.0);
        let err_disjoint = compare_reports(&disjoint_base, &curr, 5.0, 1.5)
            .expect_err("disjoint keys must fail");
        assert!(
            err_disjoint.contains("zero overlapping workloads"),
            "unexpected error: {err_disjoint}"
        );

        let cli = BaselineCli {
            compare_baseline: Some(PathBuf::from("unused.json")),
            ..BaselineCli::default()
        };
        assert_eq!(finish_benchmark(&cli, &curr, Some(&empty_base)), 2);
        assert_eq!(finish_benchmark(&cli, &curr, Some(&disjoint_base)), 2);
    }

    #[test]
    fn comparison_report_empty_rows_fails_and_never_prints_passed() {
        let report = ComparisonReport {
            binary: "allbench".to_string(),
            max_regression_pct: 5.0,
            min_delta_ns: 1.5,
            gate_all: false,
            rows: Vec::new(),
            missing_in_baseline: vec!["tiny/marb-norm".to_string()],
            missing_in_current: Vec::new(),
        };
        assert!(!report.passed());
        let summary = report.format_summary();
        assert!(!summary.contains("Baseline check PASSED"));
        assert!(summary.contains("Baseline check FAILED"));
    }

    #[test]
    fn json_round_trip_preserves_roles_and_legacy_v1_defaults_to_gated() {
        let mut report = BenchReport::new("allbench");
        report.push("tiny/marb-norm", 41, 10.5);
        report.push_reference("tiny/httparse", 41, 18.25);

        let json = format_json(&report).expect("format_json should succeed");
        assert!(json.contains("\"role\": \"gated\""));
        assert!(json.contains("\"role\": \"reference\""));
        assert_eq!(parse_json(&json).expect("parse_json should succeed"), report);

        // Legacy schema_version 1 JSON omitting "role" defaults to BenchRole::Gated.
        let legacy = r#"{"binary":"allbench","schema_version":1,"results":[{"key":"tiny/marb-norm","payload_bytes":41,"ns_per_iter":10.5},{"key":"tiny/httparse","payload_bytes":41,"ns_per_iter":18.25}]}"#;
        let parsed_legacy = parse_json(legacy).expect("legacy JSON should parse");
        assert_eq!(parsed_legacy.results.len(), 2);
        assert!(parsed_legacy.results.iter().all(|e| e.role == BenchRole::Gated));

        // Invalid role value is rejected.
        let bad_role = r#"{"binary":"allbench","schema_version":1,"results":[{"key":"k","payload_bytes":10,"ns_per_iter":1.0,"role":"other"}]}"#;
        assert!(parse_json(bad_role).is_err());
    }

    #[test]
    fn reference_row_noise_passes_by_default_and_fails_with_gate_all() {
        let mut baseline = BenchReport::new("allbench");
        baseline.push("tiny/marb-norm", 41, 10.0);
        baseline.push_reference("tiny/httparse", 41, 20.0);

        let mut current = BenchReport::new("allbench");
        current.push("tiny/marb-norm", 41, 10.2);
        // +50% and +10ns slowdown on reference row.
        current.push_reference("tiny/httparse", 41, 30.0);

        // Default: reference noise is informational (REF) and passes.
        let cmp = compare_reports(&baseline, &current, 5.0, 1.5).expect("compare should succeed");
        assert!(cmp.passed());
        assert_eq!(cmp.gated_count(), 1);
        assert!(cmp.regressed_rows().is_empty());
        let summary = cmp.format_summary();
        assert!(summary.contains("REF"));
        assert!(summary.contains("Baseline check PASSED"));

        // With --gate-all: reference regression fails with exit code 1.
        let cmp_all = compare_reports_with_gate_all(&baseline, &current, 5.0, 1.5, true)
            .expect("compare --gate-all should succeed");
        assert!(!cmp_all.passed());
        assert_eq!(cmp_all.gated_count(), 2);
        assert_eq!(cmp_all.regressed_rows().len(), 1);
        assert_eq!(cmp_all.regressed_rows()[0].key, "tiny/httparse");
        let summary_all = cmp_all.format_summary();
        assert!(summary_all.contains("REGRESSION"));
        assert!(summary_all.contains("Baseline check FAILED"));

        let mut cli = BaselineCli {
            compare_baseline: Some(PathBuf::from("unused.json")),
            ..BaselineCli::default()
        };
        assert_eq!(finish_benchmark(&cli, &current, Some(&baseline)), 0);
        cli.gate_all = true;
        assert_eq!(finish_benchmark(&cli, &current, Some(&baseline)), 1);

        // Gated regression still fails with exit code 1 under default mode.
        let mut regressed_gated = BenchReport::new("allbench");
        regressed_gated.push("tiny/marb-norm", 41, 20.0);
        regressed_gated.push_reference("tiny/httparse", 41, 20.0);
        cli.gate_all = false;
        assert_eq!(finish_benchmark(&cli, &regressed_gated, Some(&baseline)), 1);
    }

    #[test]
    fn all_reference_overlap_is_rejected_without_gate_all() {
        let mut baseline = BenchReport::new("allbench");
        baseline.push_reference("tiny/httparse", 41, 20.0);

        let mut current = BenchReport::new("allbench");
        current.push_reference("tiny/httparse", 41, 20.0);

        let err = compare_reports(&baseline, &current, 5.0, 1.5)
            .expect_err("all-reference comparison must fail");
        assert!(err.contains("zero overlapping gated workloads"), "unexpected error: {err}");

        let cmp_all = compare_reports_with_gate_all(&baseline, &current, 5.0, 1.5, true)
            .expect("--gate-all should allow reference-only overlap");
        assert!(cmp_all.passed());

        let report_direct = ComparisonReport {
            binary: "allbench".to_string(),
            max_regression_pct: 5.0,
            min_delta_ns: 1.5,
            gate_all: false,
            rows: vec![ComparisonRow {
                key: "tiny/httparse".to_string(),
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
        };
        assert!(!report_direct.passed());
        assert!(report_direct.format_summary().contains("Baseline check FAILED"));
    }

    #[test]
    fn payload_bytes_mismatch_is_rejected_with_exit_code_2() {
        let mut baseline = BenchReport::new("competitors");
        baseline.push("request/tiny/marb-normal", 41, 10.0);

        let mut current = BenchReport::new("competitors");
        current.push("request/tiny/marb-normal", 42, 10.0);

        let err = compare_reports(&baseline, &current, 5.0, 1.5)
            .expect_err("payload_bytes mismatch must fail");
        assert!(err.contains("request/tiny/marb-normal"), "missing key: {err}");
        assert!(err.contains("41"), "missing baseline bytes: {err}");
        assert!(err.contains("42"), "missing current bytes: {err}");

        let cli = BaselineCli {
            compare_baseline: Some(PathBuf::from("unused.json")),
            ..BaselineCli::default()
        };
        assert_eq!(finish_benchmark(&cli, &current, Some(&baseline)), 2);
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
        .expect("valid flags should parse");
        assert!(cli.json);
        assert!(cli.gate_all);
        assert_eq!(cli.save_baseline, Some(PathBuf::from("/tmp/a.json")));
        assert_eq!(cli.compare_baseline, Some(PathBuf::from("/tmp/b.json")));
        assert!((cli.max_regression_pct - 3.5).abs() < 1e-12);
        assert!((cli.min_delta_ns - 2.0).abs() < 1e-12);

        assert!(parse_baseline_args(["--unknown"]).is_err());
        assert!(parse_baseline_args(["--save-baseline"]).is_err());
        assert!(parse_baseline_args(["--max-regression-pct", "-1.0"]).is_err());
        assert!(parse_baseline_args(["--min-delta-ns", "NaN"]).is_err());
        assert!(parse_baseline_args(["--min-delta-ns", "inf"]).is_err());
    }

    fn ref_get_header(
        buf: &[u8],
        hs: usize,
        he: usize,
        name: &[u8],
    ) -> Option<marbhttp_header::span::Span> {
        let mut pos = hs;
        while pos < he {
            let mut colon = pos;
            while colon < he && buf[colon] != b':' {
                colon += 1;
            }
            if colon >= he {
                return None;
            }
            if colon - pos == name.len() {
                let mut ok = true;
                for k in 0..name.len() {
                    if (buf[pos + k] | 0x20) != (name[k] | 0x20) {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    let mut vs = colon + 1;
                    if vs < he && (buf[vs] == b' ' || buf[vs] == b'\t') {
                        vs += 1;
                    }
                    let mut eol = vs;
                    while eol < he && buf[eol] != b'\r' && buf[eol] != b'\n' {
                        eol += 1;
                    }
                    return Some(marbhttp_header::span::Span {
                        off: vs as u32,
                        len: (eol - vs) as u32,
                    });
                }
            }
            while pos < he && buf[pos] != b'\n' {
                pos += 1;
            }
            if pos < he {
                pos += 1;
            }
        }
        None
    }

    fn ref_blank_line(buf: &[u8], hs: usize) -> Option<usize> {
        let mut j = hs;
        while j < buf.len() {
            if buf[j] == b'\r' && j + 1 < buf.len() && buf[j + 1] == b'\n' {
                return Some(j);
            }
            if buf[j] == b'\n' {
                return Some(j);
            }
            while j < buf.len() && buf[j] != b'\n' {
                j += 1;
            }
            if j < buf.len() {
                j += 1;
            }
        }
        None
    }

    #[test]
    fn lazy_get_header_matches_scalar_reference() {
        let (head, _) = marbhttp_header::lazy::parse_head(REQ_B430).unwrap();
        for name in [
            b"Host".as_slice(),
            b"host",
            b"HOST",
            b"Connection",
            b"Cookie",
            b"Accept",
            b"User-Agent",
            b"Missing",
            b"Ho",
            b"HostX",
        ] {
            let got = marbhttp_header::lazy::get_header(REQ_B430, &head, name);
            let expected = ref_get_header(
                REQ_B430,
                head.headers_start as usize,
                head.headers_end as usize,
                name,
            );
            assert_eq!(got, expected, "CRLF get_header mismatch for {:?}", name);
        }

        let lf: Vec<u8> = REQ_B430.iter().copied().filter(|&b| b != b'\r').collect();
        let (head_lf, _) = marbhttp_header::lazy::parse_head(&lf).unwrap();
        for name in [b"Host".as_slice(), b"Cookie", b"Missing"] {
            let got = marbhttp_header::lazy::get_header(&lf, &head_lf, name);
            let expected = ref_get_header(
                &lf,
                head_lf.headers_start as usize,
                head_lf.headers_end as usize,
                name,
            );
            assert_eq!(got, expected, "LF get_header mismatch for {:?}", name);
        }
    }

    #[test]
    fn lazy_parse_head_matches_scalar_reference() {
        let lf: Vec<u8> = REQ_B430.iter().copied().filter(|&b| b != b'\r').collect();
        for (kind, buf, headers_start, eol_len) in [
            ("CRLF", REQ_B430, 23usize, 2usize),
            ("LF", lf.as_slice(), 22usize, 1usize),
        ] {
            for cut in headers_start..=buf.len() {
                let inp = &buf[..cut];
                let expected = ref_blank_line(inp, headers_start);
                match (marbhttp_header::lazy::parse_head(inp), expected) {
                    (Ok((h, n)), Some(rb)) => {
                        assert_eq!(
                            (h.headers_end as usize, n),
                            (rb, rb + eol_len),
                            "{kind} truncation mismatch at cut={cut}"
                        );
                    }
                    (Err(_), None) => {}
                    (got, exp) => {
                        panic!("{kind} truncation mismatch at cut={cut}: got={got:?}, ref={exp:?}");
                    }
                }
            }
        }

        // Deterministic pseudo-random header layouts across block boundaries.
        let mut state: u64 = 0x123456789abcdef;
        let mut next_rand = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for trial in 0..200 {
            let nhdr = 1 + (next_rand() % 12) as usize;
            let mut v = Vec::new();
            v.extend_from_slice(b"GET /p HTTP/1.1\r\n");
            for hi in 0..nhdr {
                let nlen = 2 + (next_rand() % 10) as usize;
                let vlen = 1 + (next_rand() % 40) as usize;
                for k in 0..nlen {
                    v.push(b'A' + ((hi + k) % 26) as u8);
                }
                v.extend_from_slice(b": ");
                v.extend(std::iter::repeat_n(b'x', vlen));
                v.extend_from_slice(b"\r\n");
            }
            v.extend_from_slice(b"\r\n");

            let (h, n) = marbhttp_header::lazy::parse_head(&v)
                .unwrap_or_else(|e| panic!("random trial {trial} failed: {e:?}"));
            let rb = ref_blank_line(&v, h.headers_start as usize)
                .unwrap_or_else(|| panic!("random trial {trial}: ref_blank_line returned None"));
            assert_eq!(
                (h.headers_end as usize, n),
                (rb, rb + 2),
                "random trial {trial} mismatch (len={})",
                v.len()
            );
        }
    }

    #[test]
    fn bench_ns_per_iter_runs_warmup_and_returns_finite_positive_ns() {
        let mut calls = 0usize;
        let ns = bench_ns_per_iter(
            Duration::from_millis(2),
            Duration::from_millis(2),
            3,
            16,
            || {
                calls += 1;
                calls
            },
        );
        assert!(ns.is_finite() && ns > 0.0, "expected finite positive ns, got {ns}");
        assert!(calls >= 3 * 16, "expected at least rounds * batch_size calls, got {calls}");
    }

    #[test]
    fn bench_ns_per_iter_warmup_executes_before_timed_rounds() {
        let mut calls = 0usize;
        let rounds = 2;
        let batch_size = 8;
        let _ns = bench_ns_per_iter(
            Duration::from_millis(2),
            Duration::ZERO,
            rounds,
            batch_size,
            || {
                calls += 1;
                calls
            },
        );
        // With round_dur == 0, timed rounds contribute exactly rounds * batch_size calls;
        // any additional calls prove the warmup loop executed.
        assert!(
            calls > rounds * batch_size,
            "expected warmup to execute additional calls beyond {}, got {}",
            rounds * batch_size,
            calls
        );
    }

    #[test]
    fn bench_ns_per_iter_zero_warmup_and_batched_iteration_counts() {
        let mut exact_calls = 0usize;
        let rounds = 3;
        let batch_size = 16;
        let ns_zero_round = bench_ns_per_iter(
            Duration::ZERO,
            Duration::ZERO,
            rounds,
            batch_size,
            || {
                exact_calls += 1;
                exact_calls
            },
        );
        assert!(ns_zero_round.is_finite() && ns_zero_round >= 0.0);
        assert_eq!(
            exact_calls,
            rounds * batch_size,
            "with zero warmup and zero round duration, total calls must equal rounds * batch_size"
        );

        let mut batched_calls = 0usize;
        let ns = bench_ns_per_iter(
            Duration::ZERO,
            Duration::from_millis(2),
            3,
            batch_size,
            || {
                batched_calls += 1;
                batched_calls
            },
        );
        assert!(ns.is_finite() && ns > 0.0, "expected finite positive ns, got {ns}");
        assert!(batched_calls >= 3 * batch_size);
        assert_eq!(
            batched_calls % batch_size,
            0,
            "zero-warmup batched calls ({batched_calls}) must be a multiple of batch_size ({batch_size})"
        );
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
