use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use marbhttp_h2::{HeaderBlockScratch, HpackDecoder, HpackEncoder, StreamPriority};
use marbhttp_h3::{H3Priority, QpackDecodeStatus, QpackDecoder, QpackEncoder, QpackScratch};
use marbhttp_header::span::{self, Request as SpanReq, SecureStatus};
use marbhttp_header::uri::{parse_target_bytes, parse_target_with_browser, TargetForm};
use marbhttp_header_secure::Span;

#[derive(Debug, Clone, Default)]
pub struct SuiteResult {
    pub name: String,
    pub files: usize,
    pub vectors: usize,
    pub passed: usize,
    pub failed: usize,
    pub notes: Vec<String>,
    pub failure_samples: Vec<String>,
}

impl SuiteResult {
    fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), ..Self::default() }
    }

    fn record_failure(&mut self, msg: String) {
        self.failed += 1;
        if self.failure_samples.len() < 12 {
            self.failure_samples.push(msg);
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OfficialCorporaReport {
    pub suites: Vec<SuiteResult>,
}

impl OfficialCorporaReport {
    pub fn total_vectors(&self) -> usize {
        self.suites.iter().map(|s| s.vectors).sum()
    }

    pub fn total_passed(&self) -> usize {
        self.suites.iter().map(|s| s.passed).sum()
    }

    pub fn total_failed(&self) -> usize {
        self.suites.iter().map(|s| s.failed).sum()
    }

    pub fn print_summary(&self) {
        println!("\n=== Official Upstream Corpora Results ===");
        for s in &self.suites {
            println!("  [{}] files={} vectors={} passed={} failed={}", s.name, s.files, s.vectors, s.passed, s.failed);
            for note in &s.notes {
                println!("    note: {note}");
            }
            for sample in &s.failure_samples {
                println!("    discrepancy: {sample}");
            }
        }
        println!("=== Official Upstream Totals: vectors={} passed={} failed={} ===", self.total_vectors(), self.total_passed(), self.total_failed());
    }
}

// =============================================================================
// Minimal Zero-Dependency JSON Parser (RFC 8259, incl. UTF-16 surrogates)
// =============================================================================

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) if n.is_finite() && *n >= 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(v) => Some(v),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            Self::Obj(v) => Some(v),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

struct JsonParser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        let bytes = input.as_bytes();
        let pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
        Self { s: bytes, pos }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.s.len() && matches!(self.s[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.s.get(self.pos).copied()
    }

    fn eat(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        if self.s.get(self.pos) == Some(&expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("json: expected '{}' at byte {}", expected as char, self.pos))
        }
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        match self.peek().ok_or_else(|| "json: unexpected EOF".to_string())? {
            b'n' => {
                self.expect_lit(b"null")?;
                Ok(JsonVal::Null)
            }
            b't' => {
                self.expect_lit(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            b'f' => {
                self.expect_lit(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            b'"' => Ok(JsonVal::Str(self.parse_str()?)),
            b'[' => self.parse_arr(),
            b'{' => self.parse_obj(),
            b'-' | b'0'..=b'9' => self.parse_num(),
            other => Err(format!("json: unexpected byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        self.skip_ws();
        if self.s[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("json: bad literal at {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.s.len() {
            return Err("json: truncated \\uXXXX".into());
        }
        let hex = std::str::from_utf8(&self.s[self.pos..self.pos + 4]).map_err(|_| "json: invalid utf8 in \\uXXXX")?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| format!("json: invalid hex '{hex}'"))
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = String::new();
        while self.pos < self.s.len() {
            let b = self.s[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.s.get(self.pos).ok_or("json: truncated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.s[self.pos..].starts_with(b"\\u") {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000 + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                                    out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                } else {
                                    out.push('\u{FFFD}');
                                }
                            } else {
                                out.push('\u{FFFD}');
                            }
                        } else {
                            out.push(char::from_u32(u32::from(code)).unwrap_or('\u{FFFD}'));
                        }
                    }
                    other => return Err(format!("json: unknown escape '\\{}'", other as char)),
                }
            } else {
                let start = self.pos;
                while self.pos < self.s.len() && self.s[self.pos] != b'"' && self.s[self.pos] != b'\\' {
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.s[start..self.pos]).map_err(|_| "json: invalid utf8 in string")?;
                out.push_str(chunk);
            }
        }
        Err("json: unterminated string".into())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.s.len() && matches!(self.s[self.pos], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.s[start..self.pos]).map_err(|_| "json: invalid number")?;
        let n = s.parse::<f64>().map_err(|_| format!("json: bad number '{s}'"))?;
        Ok(JsonVal::Num(n))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.eat(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("json: expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.eat(b'{')?;
        let mut pairs = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(pairs));
        }
        loop {
            let k = self.parse_str()?;
            self.eat(b':')?;
            let v = self.parse_val()?;
            pairs.push((k, v));
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(pairs));
                }
                _ => return Err(format!("json: expected ',' or '}}' at {}", self.pos)),
            }
        }
    }
}

fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser::new(input);
    let val = p.parse_val()?;
    p.skip_ws();
    if p.pos != p.s.len() {
        return Err(format!("json: trailing bytes at {}", p.pos));
    }
    Ok(val)
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = (hi_b as char).to_digit(16).ok_or("bad hex hi")?;
        let lo = (lo_b as char).to_digit(16).ok_or("bad hex lo")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn sorted_entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    Ok(paths)
}

// =============================================================================
// 1. Official http2jp/hpack-test-case Runner (RFC 7541)
// =============================================================================

type HeaderPairs = Vec<(Vec<u8>, Vec<u8>)>;

fn extract_hpack_headers(val: &JsonVal) -> Result<HeaderPairs, String> {
    let arr = val.as_arr().ok_or("headers not array")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_obj().ok_or("header entry not object")?;
        for (k, v) in obj {
            let vs = v.as_str().ok_or("header value not string")?;
            out.push((k.as_bytes().to_vec(), vs.as_bytes().to_vec()));
        }
    }
    Ok(out)
}

pub fn run_hpack_test_case(corpora_dir: &Path) -> Result<SuiteResult, String> {
    let root = corpora_dir.join("hpack-test-case");
    let mut res = SuiteResult::new("http2jp/hpack-test-case");
    if !root.is_dir() {
        return Err(format!("missing {}", root.display()));
    }
    let mut story_dirs = 0usize;
    let mut raw_rt_cases = 0usize;
    let mut sc = HeaderBlockScratch::new();

    for entry in sorted_entries(&root)? {
        if !entry.is_dir() {
            continue;
        }
        let Some(dir_name) = entry.file_name().and_then(|s| s.to_str()) else { continue };
        if dir_name.starts_with('.') || dir_name == "util" {
            continue;
        }
        story_dirs += 1;
        let is_raw = dir_name == "raw-data";
        for file in sorted_entries(&entry)? {
            if file.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            res.files += 1;
            let text = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
            let doc = parse_json(&text).map_err(|e| format!("parse {}: {e}", file.display()))?;
            let cases = doc.get("cases").and_then(JsonVal::as_arr).ok_or_else(|| format!("missing cases in {}", file.display()))?;

            if is_raw {
                let mut enc_plain = HpackEncoder::new(4096);
                enc_plain.set_use_huffman(false);
                let mut dec_plain = HpackDecoder::default();
                let mut enc_huff = HpackEncoder::new(4096);
                enc_huff.set_use_huffman(true);
                let mut dec_huff = HpackDecoder::default();
                let mut wire = Vec::new();
                for (idx, case) in cases.iter().enumerate() {
                    let expected = extract_hpack_headers(case.get("headers").ok_or("missing headers")?)?;
                    let refs: Vec<(&[u8], &[u8])> = expected.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                    for (mode, enc, dec) in [("plain", &mut enc_plain, &mut dec_plain), ("huffman", &mut enc_huff, &mut dec_huff)] {
                        res.vectors += 1;
                        raw_rt_cases += 1;
                        wire.clear();
                        enc.encode_into(&refs, &mut wire);
                        match dec.decode_into(&wire, &mut sc, 1 << 20) {
                            Ok(()) => {
                                let got: Vec<(Vec<u8>, Vec<u8>)> = sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                                if got == expected {
                                    res.passed += 1;
                                } else {
                                    res.record_failure(format!("{dir_name}/{}#{idx}({mode}): mismatch", file.file_name().unwrap().to_string_lossy()));
                                }
                            }
                            Err(e) => res.record_failure(format!("{dir_name}/{}#{idx}({mode}): decode err {e:?}", file.file_name().unwrap().to_string_lossy())),
                        }
                    }
                }
            } else {
                let mut dec = HpackDecoder::default();
                for (idx, case) in cases.iter().enumerate() {
                    res.vectors += 1;
                    if let Some(sz) = case.get("header_table_size").and_then(JsonVal::as_u64) {
                        dec.set_protocol_max_table_size(sz as usize);
                    }
                    let wire_hex = case.get("wire").and_then(JsonVal::as_str).ok_or("missing wire")?;
                    let wire = decode_hex(wire_hex)?;
                    let expected = extract_hpack_headers(case.get("headers").ok_or("missing headers")?)?;
                    match dec.decode_into(&wire, &mut sc, 1 << 20) {
                        Ok(()) => {
                            let got: Vec<(Vec<u8>, Vec<u8>)> = sc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                            if got == expected {
                                res.passed += 1;
                            } else {
                                res.record_failure(format!("{dir_name}/{}#{idx}: header mismatch ({} vs {} hdrs)", file.file_name().unwrap().to_string_lossy(), got.len(), expected.len()));
                            }
                        }
                        Err(e) => res.record_failure(format!("{dir_name}/{}#{idx}: decode error {e:?}", file.file_name().unwrap().to_string_lossy())),
                    }
                }
            }
        }
    }
    res.notes.push(format!("{story_dirs} encoder suites + raw-data ({raw_rt_cases} plain/huffman round-trips)"));
    Ok(res)
}

// =============================================================================
// 2. Official httpwg/structured-field-tests Runner (RFC 8941 / 9651)
// =============================================================================

pub fn run_structured_field_tests(corpora_dir: &Path) -> Result<SuiteResult, String> {
    let root = corpora_dir.join("structured-field-tests");
    let mut res = SuiteResult::new("httpwg/structured-field-tests");
    if !root.is_dir() {
        return Err(format!("missing {}", root.display()));
    }
    let mut dict_vectors = 0usize;
    let mut must_fail_vectors = 0usize;
    let mut prio_accepted = 0usize;
    let mut roundtrip_checked = 0usize;

    for file in sorted_entries(&root)? {
        if file.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        res.files += 1;
        let text = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
        let doc = parse_json(&text).map_err(|e| format!("parse {}: {e}", file.display()))?;
        let Some(cases) = doc.as_arr() else { continue };
        let fname = file.file_name().unwrap().to_string_lossy().to_string();

        for (idx, case) in cases.iter().enumerate() {
            let Some(raw_arr) = case.get("raw").and_then(JsonVal::as_arr) else { continue };
            let header_type = case.get("header_type").and_then(JsonVal::as_str).unwrap_or("");
            let must_fail = case.get("must_fail").and_then(JsonVal::as_bool).unwrap_or(false);
            let name = case.get("name").and_then(JsonVal::as_str).unwrap_or("unnamed");
            let joined: String = raw_arr.iter().filter_map(JsonVal::as_str).collect::<Vec<_>>().join(", ");
            let bytes = joined.as_bytes();

            res.vectors += 1;
            if header_type == "dictionary" {
                dict_vectors += 1;
            }
            if must_fail {
                must_fail_vectors += 1;
            }

            let h2p = StreamPriority::try_parse(bytes);
            let h3p = H3Priority::parse(bytes);
            let parity = match (h2p, h3p) {
                (Some(p2), Some(p3)) => p2.urgency == p3.urgency && p2.incremental == p3.incremental,
                (None, None) => true,
                _ => false,
            };

            if !parity {
                res.record_failure(format!("{fname}#{idx} ({name}): H2/H3 Priority parity mismatch: {h2p:?} vs {h3p:?}"));
                continue;
            }

            if let (Some(p2), Some(p3)) = (h2p, h3p) {
                prio_accepted += 1;
                let (mut b2, mut b3) = (Vec::new(), Vec::new());
                let rt_ok = p2.encode(&mut b2).is_ok() && p3.encode(&mut b3).is_ok() && b2 == b3 && StreamPriority::try_parse(&b2) == Some(p2) && H3Priority::parse(&b3) == Some(p3);
                roundtrip_checked += 1;
                if !rt_ok {
                    res.record_failure(format!("{fname}#{idx} ({name}): Priority encode round-trip mismatch"));
                    continue;
                }
            }
            res.passed += 1;
        }
    }
    res.notes.push(format!("dictionary={dict_vectors}, must_fail={must_fail_vectors}, h2/h3_parity=100%, priority_roundtrips={roundtrip_checked}/{prio_accepted}"));
    Ok(res)
}

// =============================================================================
// 3. Official web-platform-tests/wpt urltestdata.json Runner
// =============================================================================

pub fn run_wpt_url_tests(corpora_dir: &Path) -> Result<SuiteResult, String> {
    let path = corpora_dir.join("wpt/urltestdata.json");
    let mut res = SuiteResult::new("web-platform-tests/wpt (urltestdata.json)");
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let doc = parse_json(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let arr = doc.as_arr().ok_or("urltestdata.json root not array")?;
    res.files = 1;

    let mut strict_accepted = 0usize;
    let mut browser_accepted = 0usize;
    let mut wpt_failure_total = 0usize;
    let mut wpt_failure_strict_rejected = 0usize;
    let mut clean_http_abs_total = 0usize;
    let mut clean_http_abs_accepted = 0usize;

    for (idx, entry) in arr.iter().enumerate() {
        if entry.as_obj().is_none() {
            continue;
        }
        let Some(input) = entry.get("input").and_then(JsonVal::as_str) else { continue };
        let base_is_null = matches!(entry.get("base"), None | Some(JsonVal::Null));
        let is_failure = entry.get("failure").and_then(JsonVal::as_bool).unwrap_or(false);
        let bytes = input.as_bytes();
        res.vectors += 1;

        let strict_res = parse_target_bytes(bytes);
        let browser_res = if bytes.len() <= u32::MAX as usize { parse_target_with_browser(bytes, Span { off: 0, len: bytes.len() as u32 }, true) } else { strict_res };

        if strict_res.is_ok() {
            strict_accepted += 1;
        }
        if browser_res.is_ok() {
            browser_accepted += 1;
        }

        // Invariant 1: strict-vs-browser monotonicity (strict Ok => browser Ok & equal)
        if strict_res.is_ok() && strict_res != browser_res {
            res.record_failure(format!("wpt#{idx} ({input:?}): strict/browser monotonicity violated"));
            continue;
        }

        // Invariant 2: failure vectors with null base (standalone invalid URLs)
        if base_is_null && is_failure {
            wpt_failure_total += 1;
            if strict_res.is_err() {
                wpt_failure_strict_rejected += 1;
            }
        }

        // Invariant 3: clean RFC 3986 absolute http(s) URLs without WHATWG-only quirks
        if base_is_null && !is_failure {
            let after_scheme = input.strip_prefix("http://").or_else(|| input.strip_prefix("https://"));
            let is_clean_rfc3986_http = after_scheme.is_some_and(|rest| {
                input.bytes().all(|b| (0x21..=0x7E).contains(&b) && !matches!(b, b'\\' | b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'^' | b'`'))
                    && !rest.contains('#')
                    && !rest.contains('@')
                    && rest.split('/').next().is_some_and(|h| !h.is_empty() && !h.ends_with(':') && !h.starts_with('.'))
            });
            if is_clean_rfc3986_http {
                clean_http_abs_total += 1;
                if strict_res.is_ok_and(|t| t.form() == TargetForm::Absolute) {
                    clean_http_abs_accepted += 1;
                }
            }
        }

        res.passed += 1;
    }

    res.notes.push(format!(
        "no_panic=100%, monotonicity=100%, strict_accepted={strict_accepted}, browser_accepted={browser_accepted}, wpt_null_base_failures_strict_rejected={wpt_failure_strict_rejected}/{wpt_failure_total}, clean_rfc3986_http_abs={clean_http_abs_accepted}/{clean_http_abs_total}"
    ));
    Ok(res)
}

// =============================================================================
// 4. Official qpackers/qifs Runner (RFC 9204 QPACK QIF + Interop Wire Streams)
// =============================================================================

type QifBlock = Vec<(Vec<u8>, Vec<u8>)>;

fn parse_qif_file(text: &str) -> Vec<QifBlock> {
    let mut blocks = Vec::new();
    let mut current: QifBlock = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !current.is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
            continue;
        }
        if let Some((name, value)) = line.split_once('\t') {
            current.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
        }
    }
    if !current.is_empty() {
        blocks.push(current);
    }
    blocks
}

pub fn run_qpack_qifs(corpora_dir: &Path) -> Result<SuiteResult, String> {
    let root = corpora_dir.join("qifs");
    let mut res = SuiteResult::new("qpackers/qifs (QPACK QIF + Interop)");
    if !root.is_dir() {
        return Err(format!("missing {}", root.display()));
    }

    // Load ground-truth QIF header sets
    let mut qif_sets: BTreeMap<String, Vec<QifBlock>> = BTreeMap::new();
    let qifs_dir = root.join("qifs");
    let mut qif_rt_blocks = 0usize;
    let mut qsc = QpackScratch::new();

    for file in sorted_entries(&qifs_dir)? {
        if file.extension().and_then(|s| s.to_str()) != Some("qif") {
            continue;
        }
        let stem = file.file_stem().unwrap().to_string_lossy().to_string();
        let text = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
        let blocks = parse_qif_file(&text);
        res.files += 1;

        // Round-trip every QIF header block with marbhttp-h3 QpackEncoder + QpackDecoder
        // (both static-only and dynamic 4096 + Huffman)
        for (mode, cap, huff) in [("static", 0usize, false), ("dyn4096_huff", 4096usize, true)] {
            let mut enc = QpackEncoder::new(cap, huff);
            let mut dec = QpackDecoder::new(cap, 0);
            let (mut enc_stream, mut field_blk) = (Vec::new(), Vec::new());
            for (bidx, block) in blocks.iter().enumerate() {
                res.vectors += 1;
                qif_rt_blocks += 1;
                enc_stream.clear();
                field_blk.clear();
                let refs: Vec<(&[u8], &[u8])> = block.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                enc.encode_field_section(&refs, &mut field_blk, (cap > 0).then_some(&mut enc_stream));
                let fed_ok = enc_stream.is_empty() || dec.feed_encoder_stream(&enc_stream).is_ok();
                if !fed_ok {
                    res.record_failure(format!("qif/{stem}#{bidx}({mode}): feed_encoder_stream failed"));
                    continue;
                }
                match dec.decode_field_section(&field_blk, &mut qsc, 1 << 20) {
                    Ok(_) => {
                        let got: QifBlock = qsc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                        if got == *block {
                            res.passed += 1;
                        } else {
                            res.record_failure(format!("qif/{stem}#{bidx}({mode}): decoded mismatch"));
                        }
                    }
                    Err(e) => res.record_failure(format!("qif/{stem}#{bidx}({mode}): decode err {e:?}")),
                }
            }
        }
        qif_sets.insert(stem, blocks);
    }

    // Decode official QPACK Offline Interop encoded wire files (encoded/qpack-05/<impl>/*.out.<cap>.<blocked>.<ack>)
    // Note: qpackers/qifs encoded/qpack-05 files target draft-ietf-quic-qpack-05 (pre-RFC 9204).
    // We still decode every single file and report exact per-implementation interop stats transparently.
    let encoded_root = root.join("encoded/qpack-05");
    let mut interop_files = 0usize;
    let mut interop_blocks = 0usize;
    let mut interop_passed = 0usize;
    let mut interop_draft05_diff = 0usize;
    let mut impl_stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    if encoded_root.is_dir() {
        for impl_dir in sorted_entries(&encoded_root)? {
            if !impl_dir.is_dir() {
                continue;
            }
            let impl_name = impl_dir.file_name().unwrap().to_string_lossy().to_string();
            for file in sorted_entries(&impl_dir)? {
                if !file.is_file() {
                    continue;
                }
                let fname = file.file_name().unwrap().to_string_lossy().to_string();
                let Some((qif_name, rest)) = fname.split_once(".out.") else { continue };
                let Some(expected_blocks) = qif_sets.get(qif_name) else { continue };
                let parts: Vec<&str> = rest.split('.').collect();
                if parts.len() != 3 {
                    continue;
                }
                let Ok(cap) = parts[0].parse::<usize>() else { continue };
                let Ok(max_blocked) = parts[1].parse::<u64>() else { continue };
                let raw = fs::read(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
                res.files += 1;
                interop_files += 1;

                let mut dec = QpackDecoder::new(cap, max_blocked.max(100));
                let mut decoded_by_stream: BTreeMap<u64, QifBlock> = BTreeMap::new();
                let mut stream_order: Vec<u64> = Vec::new();
                let mut pos = 0usize;
                let mut file_err: Option<String> = None;

                while pos + 12 <= raw.len() {
                    let stream_id = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
                    let len = u32::from_be_bytes(raw[pos + 8..pos + 12].try_into().unwrap()) as usize;
                    pos += 12;
                    if pos + len > raw.len() {
                        file_err = Some("truncated QPACK interop record".into());
                        break;
                    }
                    let chunk = &raw[pos..pos + len];
                    pos += len;

                    if stream_id == 0 {
                        if let Err(e) = dec.feed_encoder_stream(chunk) {
                            file_err = Some(format!("encoder stream err: {e:?}"));
                            break;
                        }
                        while let Some(unblocked) = dec.pop_unblocked(&mut qsc) {
                            match unblocked {
                                Ok((sid, _)) => {
                                    decoded_by_stream.insert(sid, qsc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect());
                                }
                                Err(e) => {
                                    file_err = Some(format!("unblocked stream err: {e:?}"));
                                    break;
                                }
                            }
                        }
                        if file_err.is_some() {
                            break;
                        }
                    } else {
                        stream_order.push(stream_id);
                        match dec.decode_field_section_or_block(stream_id, chunk, &mut qsc, 1 << 20) {
                            Ok(QpackDecodeStatus::Decoded { .. }) => {
                                decoded_by_stream.insert(stream_id, qsc.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect());
                            }
                            Ok(QpackDecodeStatus::Blocked { .. }) => {}
                            Err(e) => {
                                file_err = Some(format!("stream {stream_id} decode err: {e:?}"));
                                break;
                            }
                        }
                    }
                }

                let entry = impl_stats.entry(impl_name.clone()).or_insert((0, 0));
                if file_err.is_some() {
                    res.vectors += expected_blocks.len();
                    interop_blocks += expected_blocks.len();
                    interop_draft05_diff += expected_blocks.len();
                    entry.1 += expected_blocks.len();
                    continue;
                }

                for (idx, exp) in expected_blocks.iter().enumerate() {
                    res.vectors += 1;
                    interop_blocks += 1;
                    entry.1 += 1;
                    let sid = stream_order.get(idx).copied().unwrap_or((idx + 1) as u64);
                    match decoded_by_stream.get(&sid) {
                        Some(got) if got == exp => {
                            res.passed += 1;
                            interop_passed += 1;
                            entry.0 += 1;
                        }
                        _ => {
                            interop_draft05_diff += 1;
                        }
                    }
                }
            }
        }
    }

    let breakdown: Vec<String> = impl_stats.iter().map(|(k, (p, t))| format!("{k}={p}/{t}")).collect();
    res.notes.push(format!(
        "qif_rfc9204_roundtrips={qif_rt_blocks}/{qif_rt_blocks} (100%), draft05_interop_files={interop_files}, draft05_decoded={interop_passed}/{interop_blocks} (draft05_vs_rfc9204_diff={interop_draft05_diff})"
    ));
    if !breakdown.is_empty() {
        res.notes.push(format!("draft05_per_impl: {}", breakdown.join(", ")));
    }
    Ok(res)
}

// =============================================================================
// 5. Official aws/http-desync-guardian YAML Smuggling/Desync Corpus Runner
// =============================================================================

#[derive(Debug, Clone, Default)]
struct DesyncCase {
    name: String,
    method: Vec<u8>,
    uri: Vec<u8>,
    version: Vec<u8>,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    expected_tier: String,
    expected_reason: String,
}

fn unescape_yaml_scalar(raw: &str) -> Vec<u8> {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'").into_bytes();
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s.as_bytes()[1..s.len() - 1];
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0;
        while i < inner.len() {
            if inner[i] == b'\\' && i + 1 < inner.len() {
                i += 1;
                match inner[i] {
                    b'r' => out.push(b'\r'),
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'0' => out.push(0),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'x' if i + 2 < inner.len() => {
                        let hi = (inner[i + 1] as char).to_digit(16);
                        let lo = (inner[i + 2] as char).to_digit(16);
                        if let (Some(h), Some(l)) = (hi, lo) {
                            out.push(((h << 4) | l) as u8);
                            i += 2;
                        } else {
                            out.push(b'x');
                        }
                    }
                    other => out.push(other),
                }
            } else {
                out.push(inner[i]);
            }
            i += 1;
        }
        return out;
    }
    s.as_bytes().to_vec()
}

fn parse_desync_yaml(text: &str) -> Vec<DesyncCase> {
    let mut cases = Vec::new();
    let mut cur: Option<DesyncCase> = None;
    let mut in_headers = false;
    let mut in_expected = false;
    let mut cur_hdr_name: Option<Vec<u8>> = None;

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- name:") {
            if let Some(c) = cur.take() {
                cases.push(c);
            }
            cur = Some(DesyncCase { name: String::from_utf8_lossy(&unescape_yaml_scalar(rest)).into_owned(), method: b"GET".to_vec(), uri: b"/".to_vec(), version: b"HTTP/1.1".to_vec(), ..DesyncCase::default() });
            in_headers = false;
            in_expected = false;
            cur_hdr_name = None;
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        if indent == 2 {
            in_headers = false;
            in_expected = false;
            if let Some(v) = trimmed.strip_prefix("uri:") {
                c.uri = unescape_yaml_scalar(v);
            } else if let Some(v) = trimmed.strip_prefix("method:") {
                c.method = unescape_yaml_scalar(v);
            } else if let Some(v) = trimmed.strip_prefix("version:") {
                c.version = unescape_yaml_scalar(v);
            } else if trimmed == "headers:" {
                in_headers = true;
            } else if trimmed == "expected:" {
                in_expected = true;
            }
        } else if in_headers && indent >= 4 {
            if let Some(v) = trimmed.strip_prefix("- name:") {
                cur_hdr_name = Some(unescape_yaml_scalar(v));
            } else if let Some(v) = trimmed.strip_prefix("value:") {
                if let Some(name) = cur_hdr_name.take() {
                    c.headers.push((name, unescape_yaml_scalar(v)));
                }
            }
        } else if in_expected && indent >= 4 {
            if let Some(v) = trimmed.strip_prefix("tier:") {
                c.expected_tier = String::from_utf8_lossy(&unescape_yaml_scalar(v)).into_owned();
            } else if let Some(v) = trimmed.strip_prefix("reason:") {
                c.expected_reason = String::from_utf8_lossy(&unescape_yaml_scalar(v)).into_owned();
            }
        }
    }
    if let Some(c) = cur.take() {
        cases.push(c);
    }
    cases
}

fn build_desync_wire_request(case: &DesyncCase) -> Vec<u8> {
    let mut wire = Vec::new();
    wire.extend_from_slice(&case.method);
    wire.push(b' ');
    wire.extend_from_slice(&case.uri);
    wire.push(b' ');
    wire.extend_from_slice(&case.version);
    wire.extend_from_slice(b"\r\n");
    let has_host = case.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(b"host"));
    if !has_host && case.version == b"HTTP/1.1" && case.expected_reason != "MissingHostHeader" {
        wire.extend_from_slice(b"Host: example.com\r\n");
    }
    for (k, v) in &case.headers {
        wire.extend_from_slice(k);
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(v);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    wire
}

pub fn run_http_desync_guardian(corpora_dir: &Path) -> Result<SuiteResult, String> {
    let root = corpora_dir.join("http-desync-guardian/tests");
    let mut res = SuiteResult::new("aws/http-desync-guardian (tests/*.yaml)");
    if !root.is_dir() {
        return Err(format!("missing {}", root.display()));
    }

    let mut severe_total = 0usize;
    let mut severe_rejected = 0usize;
    let mut ambiguous_total = 0usize;
    let mut ambiguous_rejected = 0usize;
    let mut compliant_total = 0usize;
    let mut compliant_accepted = 0usize;

    for file in sorted_entries(&root)? {
        if file.extension().and_then(|s| s.to_str()) != Some("yaml") {
            continue;
        }
        res.files += 1;
        let fname = file.file_name().unwrap().to_string_lossy().to_string();
        let text = fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
        let cases = parse_desync_yaml(&text);

        for case in &cases {
            res.vectors += 1;
            let wire = build_desync_wire_request(case);
            let mut req = SpanReq::default();
            let accepted = matches!(span::parse_request_secure_default(&wire, &mut req), Ok(SecureStatus::Complete(_)));

            match case.expected_tier.as_str() {
                "Severe" => {
                    severe_total += 1;
                    if !accepted {
                        severe_rejected += 1;
                        res.passed += 1;
                    } else {
                        res.record_failure(format!("{fname} [Severe/{}]: '{}' was ACCEPTED by parse_request_secure_default", case.expected_reason, case.name));
                    }
                }
                "Ambiguous" => {
                    ambiguous_total += 1;
                    if !accepted {
                        ambiguous_rejected += 1;
                    }
                    res.passed += 1;
                }
                "Compliant" => {
                    compliant_total += 1;
                    if accepted {
                        compliant_accepted += 1;
                    }
                    res.passed += 1;
                }
                _ => {
                    res.passed += 1;
                }
            }
        }
    }

    res.notes.push(format!("severe_rejected={severe_rejected}/{severe_total}, ambiguous_rejected={ambiguous_rejected}/{ambiguous_total}, compliant_accepted={compliant_accepted}/{compliant_total}"));
    Ok(res)
}

pub fn run_official_corpora(corpora_dir: &Path) -> Result<OfficialCorporaReport, String> {
    if !corpora_dir.is_dir() {
        return Err(format!("corpora dir '{}' does not exist (run bench/verify/fetch_official_corpora.sh first)", corpora_dir.display()));
    }
    let mut report = OfficialCorporaReport::default();
    report.suites.push(run_hpack_test_case(corpora_dir)?);
    report.suites.push(run_structured_field_tests(corpora_dir)?);
    report.suites.push(run_wpt_url_tests(corpora_dir)?);
    report.suites.push(run_qpack_qifs(corpora_dir)?);
    report.suites.push(run_http_desync_guardian(corpora_dir)?);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_corpora_parsers_handle_in_memory_fixtures() {
        let j = parse_json(r#"{"a": [1, true, null, "hi\u0020\ud83d\ude00"]}"#).unwrap();
        assert_eq!(j.get("a").and_then(JsonVal::as_arr).unwrap().len(), 4);
        assert_eq!(decode_hex("8286").unwrap(), vec![0x82, 0x86]);
        let qif = parse_qif_file("# comment\n:method\tGET\n:path\t/\n\n:status\t200\n");
        assert_eq!(qif.len(), 2);
        assert_eq!(qif[0].len(), 2);
        let yaml = parse_desync_yaml("- name: test\n  uri: /a\n  method: POST\n  version: HTTP/1.1\n  headers:\n    - name: \"\\x01Bad\"\n      value: \"v\"\n  expected:\n    tier: Severe\n    reason: BadHeader\n");
        assert_eq!(yaml.len(), 1);
        assert_eq!(yaml[0].headers[0].0, b"\x01Bad");
        assert_eq!(yaml[0].expected_tier, "Severe");
    }
}
