use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use marbhttp_body::{ChunkedDecoder, ClDecoder, Step};
use marbhttp_body_secure::{SecureChunkedDecoder, SecureClDecoder};

pub mod diff_oracle;

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_REGRESSION_PCT: f64 = 5.0;
pub const DEFAULT_MIN_DELTA_NS: f64 = 1.5;

pub const REQ_B430: &[u8] = b"GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:8090\r\nConnection: keep-alive\r\nCache-Control: max-age=0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.17 (KHTML, like Gecko) Chrome/24.0.1312.56 Safari/537.17\r\nAccept-Encoding: gzip,deflate,sdch\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Charset: ISO-8859-1,utf-8;q=0.7,*;q=0.3\r\nCookie: name=wookie\r\n\r\n";

pub fn median(times: &mut [f64]) -> f64 {
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    times[times.len() / 2]
}

pub fn bench_ns_per_iter<F: FnMut() -> usize>(
    warmup: Duration,
    round_dur: Duration,
    rounds: usize,
    batch_size: usize,
    mut f: F,
) -> f64 {
    assert!(
        batch_size >= 1 && rounds >= 1,
        "batch_size and rounds must both be at least 1"
    );

    if !warmup.is_zero() {
        let warm_start = Instant::now();
        while warm_start.elapsed() < warmup {
            black_box(f());
        }
    }

    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let mut iters = 0u64;
        let mut acc = 0usize;
        let start = Instant::now();
        loop {
            for _ in 0..batch_size {
                acc = acc.wrapping_add(black_box(f()));
            }
            iters += batch_size as u64;
            if start.elapsed() >= round_dur {
                break;
            }
        }
        black_box(acc);
        let secs = start.elapsed().as_secs_f64();
        samples.push(secs / iters as f64 * 1e9);
    }

    median(&mut samples)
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
}

impl StepDecoder for ChunkedDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = false;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

impl StepDecoder for SecureChunkedDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = false;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

impl StepDecoder for ClDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = true;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

impl StepDecoder for SecureClDecoder {
    const ADVANCE_ON_DATA_BOUNDARY: bool = true;
    #[inline]
    fn step_slice<'a>(&mut self, buf: &'a [u8]) -> Step<'a> {
        self.step(buf).unwrap()
    }
}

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

#[derive(Debug, Clone, PartialEq)]
pub struct BenchEntry {
    pub key: String,
    pub payload_bytes: usize,
    pub ns_per_iter: f64,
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
        self.results.push(BenchEntry {
            key: key.into(),
            payload_bytes,
            ns_per_iter,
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
            help: false,
        }
    }
}

impl BaselineCli {
    pub fn has_baseline_flags(&self) -> bool {
        self.json || self.save_baseline.is_some() || self.compare_baseline.is_some()
    }

    pub fn try_consume_flag(&mut self, args: &[String], idx: &mut usize) -> Result<bool, String> {
        let arg = args[*idx].as_str();
        match arg {
            "--json" => {
                self.json = true;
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
        return Err("report binary name cannot be empty".to_string());
    }
    let mut seen = HashSet::with_capacity(report.results.len());
    for entry in &report.results {
        if entry.key.is_empty() {
            return Err("benchmark entry key cannot be empty".to_string());
        }
        if !seen.insert(entry.key.as_str()) {
            return Err(format!("duplicate benchmark key '{}'", entry.key));
        }
        if !entry.ns_per_iter.is_finite() || entry.ns_per_iter < 0.0 {
            return Err(format!(
                "invalid ns_per_iter for '{}': {}",
                entry.key, entry.ns_per_iter
            ));
        }
    }

    let mut out = String::with_capacity(128 + report.results.len() * 96);
    out.push_str("{\n");
    out.push_str("  \"binary\": ");
    push_json_string(&mut out, &report.binary);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"schema_version\": {},", report.schema_version);
    out.push_str("  \"results\": [");
    if !report.results.is_empty() {
        out.push('\n');
        for (i, entry) in report.results.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"key\": ");
            push_json_string(&mut out, &entry.key);
            out.push_str(",\n");
            let _ = writeln!(out, "      \"payload_bytes\": {},", entry.payload_bytes);
            let _ = writeln!(out, "      \"ns_per_iter\": {:.3}", entry.ns_per_iter);
            if i + 1 < report.results.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ]\n");
    } else {
        out.push_str("]\n");
    }
    out.push_str("}\n");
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
    let mut parser = JsonParser::new(input);
    let report = parser.parse_report()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing content at byte offset {}",
            parser.pos
        ));
    }
    Ok(report)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte offset {}, found '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!(
                "expected '{}' at byte offset {}, found EOF",
                expected as char, self.pos
            )),
        }
    }

    fn ensure_unset<T>(slot: &Option<T>, field: &str, context: &str) -> Result<(), String> {
        if slot.is_some() {
            return Err(if context.is_empty() {
                format!("duplicate field '{field}'")
            } else {
                format!("duplicate field '{field}' {context}")
            });
        }
        Ok(())
    }

    fn parse_delimited<F>(
        &mut self,
        open: u8,
        close: u8,
        empty_err: Option<&str>,
        mut on_item: F,
    ) -> Result<(), String>
    where
        F: FnMut(&mut Self) -> Result<(), String>,
    {
        self.expect_byte(open)?;
        self.skip_ws();
        if self.peek() == Some(close) {
            self.pos += 1;
            return match empty_err {
                Some(msg) => Err(msg.to_string()),
                None => Ok(()),
            };
        }

        loop {
            on_item(self)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '{}' at byte offset {}",
                        close as char, self.pos
                    ));
                }
            }
        }
    }

    fn parse_object<F>(&mut self, empty_err: &str, mut on_field: F) -> Result<(), String>
    where
        F: FnMut(&mut Self, &str) -> Result<(), String>,
    {
        self.parse_delimited(b'{', b'}', Some(empty_err), |p| {
            let field = p.parse_string()?;
            p.expect_byte(b':')?;
            on_field(p, field.as_str())
        })
    }

    fn parse_report(&mut self) -> Result<BenchReport, String> {
        let mut binary: Option<String> = None;
        let mut schema_version: Option<u32> = None;
        let mut results: Option<Vec<BenchEntry>> = None;

        self.parse_object("missing required fields in baseline JSON", |p, field| {
            match field {
                "binary" => {
                    Self::ensure_unset(&binary, "binary", "")?;
                    let val = p.parse_string()?;
                    if val.is_empty() {
                        return Err("field 'binary' cannot be empty".to_string());
                    }
                    binary = Some(val);
                }
                "schema_version" => {
                    Self::ensure_unset(&schema_version, "schema_version", "")?;
                    let v = p.parse_u64()?;
                    let ver = u32::try_from(v)
                        .map_err(|_| format!("schema_version out of range: {v}"))?;
                    if ver != SCHEMA_VERSION {
                        return Err(format!(
                            "unsupported schema_version {ver} (expected {SCHEMA_VERSION})"
                        ));
                    }
                    schema_version = Some(ver);
                }
                "results" => {
                    Self::ensure_unset(&results, "results", "")?;
                    results = Some(p.parse_results_array()?);
                }
                other => return Err(format!("unknown top-level field '{other}'")),
            }
            Ok(())
        })?;

        Ok(BenchReport {
            binary: binary.ok_or_else(|| "missing required field 'binary'".to_string())?,
            schema_version: schema_version
                .ok_or_else(|| "missing required field 'schema_version'".to_string())?,
            results: results.ok_or_else(|| "missing required field 'results'".to_string())?,
        })
    }

    fn parse_results_array(&mut self) -> Result<Vec<BenchEntry>, String> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        self.parse_delimited(b'[', b']', None, |p| {
            let entry = p.parse_entry()?;
            if !seen.insert(entry.key.clone()) {
                return Err(format!("duplicate benchmark key '{}'", entry.key));
            }
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    fn parse_entry(&mut self) -> Result<BenchEntry, String> {
        let mut key: Option<String> = None;
        let mut payload_bytes: Option<usize> = None;
        let mut ns_per_iter: Option<f64> = None;

        self.parse_object("empty benchmark result object", |p, field| {
            match field {
                "key" => {
                    Self::ensure_unset(&key, "key", "in result entry")?;
                    let val = p.parse_string()?;
                    if val.is_empty() {
                        return Err("result entry 'key' cannot be empty".to_string());
                    }
                    key = Some(val);
                }
                "payload_bytes" => {
                    Self::ensure_unset(&payload_bytes, "payload_bytes", "in result entry")?;
                    let v = p.parse_u64()?;
                    payload_bytes = Some(
                        usize::try_from(v)
                            .map_err(|_| format!("payload_bytes out of range: {v}"))?,
                    );
                }
                "ns_per_iter" => {
                    Self::ensure_unset(&ns_per_iter, "ns_per_iter", "in result entry")?;
                    let v = p.parse_f64()?;
                    if !v.is_finite() || v < 0.0 {
                        return Err(format!("invalid ns_per_iter value: {v}"));
                    }
                    ns_per_iter = Some(v);
                }
                other => return Err(format!("unknown field '{other}' in result entry")),
            }
            Ok(())
        })?;

        Ok(BenchEntry {
            key: key.ok_or_else(|| "missing field 'key' in result entry".to_string())?,
            payload_bytes: payload_bytes
                .ok_or_else(|| "missing field 'payload_bytes' in result entry".to_string())?,
            ns_per_iter: ns_per_iter
                .ok_or_else(|| "missing field 'ns_per_iter' in result entry".to_string())?,
        })
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated escape sequence in JSON string".to_string())?;
                    self.pos += 1;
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
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("unpaired high surrogate in JSON string".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in JSON string".to_string());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid unicode scalar value".to_string())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid unicode escape in JSON string".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(format!("invalid escape '\\{}' in JSON string", other as char));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!(
                        "unescaped control character 0x{:02x} in JSON string at byte offset {}",
                        b, self.pos
                    ));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = rest.chars().next().unwrap();
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("incomplete \\uXXXX escape in JSON string".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid \\uXXXX escape in JSON string".to_string())?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex escape '\\u{s}' in JSON string"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number_token(&mut self) -> Result<&'a str, String> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(format!("expected number at byte offset {start}"));
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fractional number at byte offset {start}"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent in number at byte offset {start}"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| format!("invalid UTF-8 in number at byte offset {start}"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let tok = self.parse_number_token()?;
        tok.parse::<u64>()
            .map_err(|_| format!("expected non-negative integer, got '{tok}'"))
    }

    fn parse_f64(&mut self) -> Result<f64, String> {
        let tok = self.parse_number_token()?;
        tok.parse::<f64>()
            .map_err(|_| format!("expected finite number, got '{tok}'"))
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
    pub regressed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ComparisonReport {
    pub binary: String,
    pub max_regression_pct: f64,
    pub min_delta_ns: f64,
    pub rows: Vec<ComparisonRow>,
    pub missing_in_baseline: Vec<String>,
    pub missing_in_current: Vec<String>,
}

impl ComparisonReport {
    pub fn regressed_rows(&self) -> Vec<&ComparisonRow> {
        self.rows.iter().filter(|r| r.regressed).collect()
    }

    pub fn passed(&self) -> bool {
        !self.rows.is_empty() && self.rows.iter().all(|r| !r.regressed)
    }

    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "\n### Baseline Comparison ({}; max_regression_pct={:.2}%, min_delta_ns={:.2}ns)",
            self.binary, self.max_regression_pct, self.min_delta_ns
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
            let status = if row.regressed { "REGRESSION" } else { "OK" };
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
        let regressed = self.regressed_rows();
        if self.rows.is_empty() {
            let _ = writeln!(
                out,
                "Baseline check FAILED (0 compared; no overlapping workloads)."
            );
        } else if regressed.is_empty() {
            let _ = writeln!(
                out,
                "Baseline check PASSED ({} compared, 0 regressions).",
                self.rows.len()
            );
        } else {
            let _ = writeln!(
                out,
                "Baseline check FAILED ({} regression(s) out of {} compared):",
                regressed.len(),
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
            let regressed = delta_pct > max_regression_pct && delta_ns > min_delta_ns;
            rows.push(ComparisonRow {
                key: curr.key.clone(),
                payload_bytes: curr.payload_bytes,
                baseline_ns: base.ns_per_iter,
                current_ns: curr.ns_per_iter,
                delta_ns,
                delta_pct,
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
        let comparison = match compare_reports(
            baseline,
            report,
            cli.max_regression_pct,
            cli.min_delta_ns,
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
        ])
        .expect("valid flags should parse");
        assert!(cli.json);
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
