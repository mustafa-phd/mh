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
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseSnapshot {
    pub consumed: usize,
    pub version: u8,
    pub code: u16,
    pub reason: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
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
pub fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

pub fn flip_ascii_case(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .map(|&b| match b {
            b'a'..=b'z' => b - 32,
            b'A'..=b'Z' => b + 32,
            other => other,
        })
        .collect()
}

macro_rules! impl_strict_parsers {
    ($req_fn:ident, $resp_fn:ident, $krate:ident) => {
        pub fn $req_fn(buf: &[u8]) -> ParseVerdict<RequestSnapshot> {
            let mut hdrs = [$krate::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut req = $krate::Request::new(&mut hdrs);
            match req.parse(buf) {
                Ok($krate::Status::Complete(n)) => ParseVerdict::Complete(RequestSnapshot {
                    consumed: n,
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
        }

        pub fn $resp_fn(buf: &[u8]) -> ParseVerdict<ResponseSnapshot> {
            let mut hdrs = [$krate::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut resp = $krate::Response::new(&mut hdrs);
            match resp.parse(buf) {
                Ok($krate::Status::Complete(n)) => ParseVerdict::Complete(ResponseSnapshot {
                    consumed: n,
                    version: resp.version.unwrap_or(0),
                    code: resp.code.unwrap_or(0),
                    reason: resp.reason.unwrap_or("").as_bytes().to_vec(),
                    headers: resp
                        .headers
                        .iter()
                        .map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec()))
                        .collect(),
                }),
                Ok($krate::Status::Partial) => ParseVerdict::Partial,
                Err(e) => ParseVerdict::Error(format!("{e:?}")),
            }
        }
    };
}

impl_strict_parsers!(parse_strict_marb_request, parse_strict_marb_response, marbhttp_header);
impl_strict_parsers!(parse_httparse_request, parse_httparse_response, httparse);

pub fn parse_span_marb_request(buf: &[u8]) -> Result<RequestSnapshot, SpanError> {
    let mut out = SpanRequest::default();
    let n = span::parse_request(buf, &mut out)?;
    Ok(snapshot_from_span_request(buf, &out, n))
}

pub fn snapshot_from_span_request(buf: &[u8], out: &SpanRequest, consumed: usize) -> RequestSnapshot {
    RequestSnapshot {
        consumed,
        method: out.method_slice(buf).to_vec(),
        path: out.path_slice(buf).to_vec(),
        version: out.version,
        headers: out.headers_iter(buf).map(|(k, v)| (k.to_vec(), v.to_vec())).collect(),
    }
}

fn parse_ntex_headers(buf: &[u8], mut pos: usize) -> ParseVerdict<(usize, HeaderPairs)> {
    let mut headers = Vec::new();
    loop {
        let mut hdr = ntex_httparse::Header::default();
        match hdr.parse(&buf[pos..]) {
            Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Header(n))) => {
                if headers.len() >= ORACLE_MAX_HEADERS {
                    return ParseVerdict::Error("TooManyHeaders".to_string());
                }
                headers.push((
                    buf[pos + hdr.name.start..pos + hdr.name.end].to_vec(),
                    buf[pos + hdr.value.start..pos + hdr.value.end].to_vec(),
                ));
                pos += n;
            }
            Ok(ntex_httparse::Status::Complete(ntex_httparse::HeaderParsed::Eof(n))) => {
                return ParseVerdict::Complete((pos + n, headers));
            }
            Ok(ntex_httparse::Status::Partial) => return ParseVerdict::Partial,
            Err(e) => return ParseVerdict::Error(format!("{e:?}")),
        }
    }
}

pub fn parse_ntex_request(buf: &[u8]) -> ParseVerdict<RequestSnapshot> {
    let mut req = ntex_httparse::Request::default();
    let pos = match req.parse(buf) {
        Ok(ntex_httparse::Status::Complete(n)) => n,
        Ok(ntex_httparse::Status::Partial) => return ParseVerdict::Partial,
        Err(e) => return ParseVerdict::Error(format!("{e:?}")),
    };
    match parse_ntex_headers(buf, pos) {
        ParseVerdict::Complete((consumed, headers)) => ParseVerdict::Complete(RequestSnapshot {
            consumed,
            method: buf[req.method.start..req.method.end].to_vec(),
            path: buf[req.path.start..req.path.end].to_vec(),
            version: req.version,
            headers,
        }),
        ParseVerdict::Partial => ParseVerdict::Partial,
        ParseVerdict::Error(e) => ParseVerdict::Error(e),
    }
}

pub fn parse_span_marb_response(buf: &[u8]) -> Result<ResponseSnapshot, SpanError> {
    let mut out = SpanResponse::default();
    let n = span::parse_response(buf, &mut out)?;
    Ok(snapshot_from_span_response(buf, &out, n))
}

pub fn snapshot_from_span_response(
    buf: &[u8],
    out: &SpanResponse,
    consumed: usize,
) -> ResponseSnapshot {
    ResponseSnapshot {
        consumed,
        version: out.version,
        code: out.code,
        reason: out.reason_slice(buf).to_vec(),
        headers: out.headers_iter(buf).map(|(k, v)| (k.to_vec(), v.to_vec())).collect(),
    }
}

pub fn parse_ntex_response(buf: &[u8]) -> ParseVerdict<ResponseSnapshot> {
    let mut resp = ntex_httparse::Response::default();
    let pos = match resp.parse(buf) {
        Ok(ntex_httparse::Status::Complete(n)) => n,
        Ok(ntex_httparse::Status::Partial) => return ParseVerdict::Partial,
        Err(e) => return ParseVerdict::Error(format!("{e:?}")),
    };
    match parse_ntex_headers(buf, pos) {
        ParseVerdict::Complete((consumed, headers)) => ParseVerdict::Complete(ResponseSnapshot {
            consumed,
            version: resp.version,
            code: resp.code,
            reason: buf[resp.reason.start..resp.reason.end].to_vec(),
            headers,
        }),
        ParseVerdict::Partial => ParseVerdict::Partial,
        ParseVerdict::Error(e) => ParseVerdict::Error(e),
    }
}

fn check_eq<T: PartialEq + std::fmt::Debug>(ctx: &str, a: &T, b: &T) -> Result<(), String> {
    (a == b).then_some(()).ok_or_else(|| format!("{ctx} mismatch: {a:?} vs {b:?}"))
}

fn check_bytes_eq(ctx: &str, a: &[u8], b: &[u8]) -> Result<(), String> {
    (a == b).then_some(()).ok_or_else(|| {
        format!("{ctx} mismatch: {:?} vs {:?}", String::from_utf8_lossy(a), String::from_utf8_lossy(b))
    })
}

fn check_ntex_headers(kind: &str, marb: &HeaderPairs, ntex: &HeaderPairs) -> Result<(), String> {
    check_eq(&format!("ntex {kind} header count"), &marb.len(), &ntex.len())?;
    for (i, ((mn, mv), (nn, nv))) in marb.iter().zip(ntex.iter()).enumerate() {
        check_bytes_eq(&format!("ntex {kind} header[{i}] name"), mn, nn)?;
        check_bytes_eq(&format!("ntex {kind} header[{i}] value"), trim_ows(mv), trim_ows(nv))?;
    }
    Ok(())
}

/// Compare two `RequestSnapshot`s allowing `ntex-httparse`'s documented
/// trailing-OWS trimming on header values.
pub fn request_matches_ntex(marb: &RequestSnapshot, ntex: &RequestSnapshot) -> Result<(), String> {
    check_eq("ntex request consumed", &marb.consumed, &ntex.consumed)?;
    check_bytes_eq("ntex request method", &marb.method, &ntex.method)?;
    check_bytes_eq("ntex request path", &marb.path, &ntex.path)?;
    check_eq("ntex request version", &marb.version, &ntex.version)?;
    check_ntex_headers("request", &marb.headers, &ntex.headers)
}

/// Compare a span `ResponseSnapshot` against `httparse`'s `ResponseSnapshot`.
/// `httparse::Response::reason` is `Option<&str>`, so it returns `""` when the
/// reason phrase contains non-ASCII obs-text (`>= 0x80`), whereas `span` keeps
/// the raw byte slice. All other fields must match identically.
pub fn response_span_matches_httparse(
    span: &ResponseSnapshot,
    hp: &ResponseSnapshot,
) -> Result<(), String> {
    check_eq("httparse response consumed", &span.consumed, &hp.consumed)?;
    check_eq("httparse response version", &span.version, &hp.version)?;
    check_eq("httparse response code", &span.code, &hp.code)?;
    if span.reason.iter().all(|&b| b < 0x80) {
        check_bytes_eq("httparse response reason", &span.reason, &hp.reason)?;
    } else if !hp.reason.is_empty() {
        return Err(format!("httparse response obs-text reason mismatch: {:?} vs {:?}", span.reason, hp.reason));
    }
    check_eq("httparse response headers", &span.headers, &hp.headers)
}

/// Compare two `ResponseSnapshot`s allowing `ntex-httparse`'s documented
/// trailing-OWS trimming, multiple-SP skipping before reason, and ASCII-only
/// reason behavior (returns empty reason when reason contains obs-text `>= 0x80`).
pub fn response_matches_ntex(
    marb: &ResponseSnapshot,
    ntex: &ResponseSnapshot,
) -> Result<(), String> {
    check_eq("ntex response consumed", &marb.consumed, &ntex.consumed)?;
    check_eq("ntex response version", &marb.version, &ntex.version)?;
    check_eq("ntex response code", &marb.code, &ntex.code)?;
    if marb.reason.iter().all(|&b| b < 0x80) {
        let mut marb_reason = marb.reason.as_slice();
        while let Some(rest) = marb_reason.strip_prefix(b" ") {
            marb_reason = rest;
        }
        check_bytes_eq("ntex response reason", marb_reason, &ntex.reason)?;
    }
    check_ntex_headers("response", &marb.headers, &ntex.headers)
}

/// Verify `lazy::parse_head`, `lazy::get_header`, and `lazy::get_header_checked`
/// against a completed `span::parse_request` snapshot.
pub fn verify_lazy_against_span(buf: &[u8], snap: &RequestSnapshot) -> Result<(), String> {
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
        for query in [name.as_slice(), flip_ascii_case(name).as_slice()] {
            let got = lazy::get_header(buf, &head, query).map(|s| s.as_slice(buf));
            check_eq("lazy::get_header", &got, &expected)?;
            let got_checked = lazy::get_header_checked(buf, &head, query)
                .map_err(|e| format!("lazy::get_header_checked Err({e:?})"))?
                .map(|s| s.as_slice(buf));
            check_eq("lazy::get_header_checked", &got_checked, &expected)?;
        }
    }

    let absent = b"X-Marb-Diff-Oracle-Absent-Header";
    if !snap.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(absent)) {
        if lazy::get_header(buf, &head, absent).is_some() {
            return Err("lazy::get_header found absent header".into());
        }
        if !matches!(lazy::get_header_checked(buf, &head, absent), Ok(None)) {
            return Err("lazy::get_header_checked unexpected result for absent header".into());
        }
    }
    Ok(())
}

/// Compute deterministic trickle-split prefix lengths ending at `len`.
pub fn split_schedule(len: usize, seed: usize) -> Vec<usize> {
    if len == 0 {
        return vec![0];
    }
    if len <= 96 {
        return (1..=len).collect();
    }
    let step = (len / 12).max(1);
    let mut points = Vec::new();
    let mut p = 1 + (seed % step);
    while p < len {
        points.push(p);
        p += step;
    }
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

pub fn verify_request_resume_parity(buf: &[u8], seed: usize) -> Result<(), String> {
    let mut one_out = SpanRequest::default();
    let one = span::parse_request(buf, &mut one_out);
    let mut res_out = SpanRequest::default();
    let mut cursor = ParseCursor::default();
    let res = drive_resume(
        buf.len(),
        seed,
        Err(SpanError::Incomplete),
        |k| span::parse_request_resume(&buf[..k], &mut res_out, &mut cursor),
        |r| *r == Err(SpanError::Incomplete),
    );
    match (one, res) {
        (Ok(n1), Ok(n2)) => check_eq(
            "request resume snapshot",
            &snapshot_from_span_request(buf, &one_out, n1),
            &snapshot_from_span_request(buf, &res_out, n2),
        )?,
        (Err(e1), Err(e2)) if e1 == e2 => {}
        (a, b) => return Err(format!("request resume verdict mismatch: one={a:?} res={b:?}")),
    }

    let cfg = SecureConfig::default();
    let mut one_sec_out = SpanRequest::default();
    let one_sec = span::parse_request_secure(buf, &mut one_sec_out, &cfg);
    let mut res_sec_out = SpanRequest::default();
    let mut sec_cursor = ParseCursor::default();
    let res_sec = drive_resume(
        buf.len(),
        seed.wrapping_add(7),
        Ok(SecureStatus::Partial),
        |k| span::parse_request_secure_resume(&buf[..k], &mut res_sec_out, &mut sec_cursor, &cfg),
        |r| matches!(r, Ok(SecureStatus::Partial)),
    );
    check_eq("secure request resume", &one_sec, &res_sec)?;
    if let Ok(SecureStatus::Complete(SecureOutcome { consumed, .. })) = one_sec {
        check_eq(
            "secure request resume spans",
            &snapshot_from_span_request(buf, &one_sec_out, consumed),
            &snapshot_from_span_request(buf, &res_sec_out, consumed),
        )?;
    }

    if let Ok(n) = one {
        if let Some(nl) = buf[..n].iter().position(|&b| b == b'\n') {
            verify_headers_resume_parity(&buf[nl + 1..], &one_out.headers_iter(buf).collect::<Vec<_>>(), seed)?;
        }
    }
    Ok(())
}

pub fn verify_response_resume_parity(buf: &[u8], seed: usize) -> Result<(), String> {
    let mut one_out = SpanResponse::default();
    let one = span::parse_response(buf, &mut one_out);
    let mut res_out = SpanResponse::default();
    let mut cursor = ParseCursor::default();
    let res = drive_resume(
        buf.len(),
        seed,
        Err(SpanError::Incomplete),
        |k| span::parse_response_resume(&buf[..k], &mut res_out, &mut cursor),
        |r| *r == Err(SpanError::Incomplete),
    );
    match (one, res) {
        (Ok(n1), Ok(n2)) => check_eq(
            "response resume snapshot",
            &snapshot_from_span_response(buf, &one_out, n1),
            &snapshot_from_span_response(buf, &res_out, n2),
        )?,
        (Err(e1), Err(e2)) if e1 == e2 => {}
        (a, b) => return Err(format!("response resume verdict mismatch: one={a:?} res={b:?}")),
    }

    let cfg = SecureConfig::default();
    let mut one_sec_out = SpanResponse::default();
    let one_sec = span::parse_response_secure(buf, &mut one_sec_out, &cfg);
    let mut res_sec_out = SpanResponse::default();
    let mut sec_cursor = ParseCursor::default();
    let res_sec = drive_resume(
        buf.len(),
        seed.wrapping_add(11),
        Ok(SecureResponseStatus::Partial),
        |k| span::parse_response_secure_resume(&buf[..k], &mut res_sec_out, &mut sec_cursor, &cfg),
        |r| matches!(r, Ok(SecureResponseStatus::Partial)),
    );
    check_eq("secure response resume", &one_sec, &res_sec)?;
    if let Ok(SecureResponseStatus::Complete(SecureResponseOutcome { consumed, .. })) = one_sec {
        check_eq(
            "secure response resume spans",
            &snapshot_from_span_response(buf, &one_sec_out, consumed),
            &snapshot_from_span_response(buf, &res_sec_out, consumed),
        )?;
    }

    if let Ok(n) = one {
        if let Some(nl) = buf[..n].iter().position(|&b| b == b'\n') {
            verify_headers_resume_parity(&buf[nl + 1..], &one_out.headers_iter(buf).collect::<Vec<_>>(), seed)?;
        }
    }
    Ok(())
}

pub fn verify_headers_resume_parity(
    hdr_block: &[u8],
    expected_headers: &[(&[u8], &[u8])],
    seed: usize,
) -> Result<(), String> {
    let mut one_hdrs = [SpanHeader::default(); ORACLE_MAX_HEADERS];
    let one = span::parse_headers(hdr_block, &mut one_hdrs);
    let mut res_hdrs = [SpanHeader::default(); ORACLE_MAX_HEADERS];
    let mut cursor = ParseCursor::default();
    let res = drive_resume(
        hdr_block.len(),
        seed.wrapping_add(3),
        Err(SpanError::Incomplete),
        |k| span::parse_headers_resume(&hdr_block[..k], &mut res_hdrs, &mut cursor),
        |r| *r == Err(SpanError::Incomplete),
    );
    check_eq("headers resume verdict", &one, &res)?;
    if let Ok((_, c1)) = one {
        check_eq("headers count vs message", &c1, &expected_headers.len())?;
        for (i, &(en, ev)) in expected_headers.iter().enumerate() {
            check_eq(&format!("headers resume span[{i}]"), &one_hdrs[i], &res_hdrs[i])?;
            check_bytes_eq(&format!("headers name[{i}]"), one_hdrs[i].name.as_slice(hdr_block), en)?;
            check_bytes_eq(&format!("headers value[{i}]"), one_hdrs[i].value.as_slice(hdr_block), ev)?;
        }
    }
    Ok(())
}

/// Independent reference RFC 9112 chunked body decoder oracle (strict CRLF).
pub fn reference_decode_chunked(buf: &[u8], config: &BodyConfig) -> ReferenceChunkedVerdict {
    let mut pos = 0usize;
    let mut body = Vec::new();
    let mut total = 0u64;

    loop {
        if pos >= buf.len() {
            return ReferenceChunkedVerdict::Incomplete;
        }
        // Parse hex chunk-size
        let mut size = 0u64;
        let mut digits = 0usize;
        while pos < buf.len() {
            let b = buf[pos];
            let d = match b {
                b'0'..=b'9' => Some((b - b'0') as u64),
                b'a'..=b'f' => Some((b - b'a' + 10) as u64),
                b'A'..=b'F' => Some((b - b'A' + 10) as u64),
                _ => None,
            };
            if let Some(val) = d {
                digits += 1;
                match size.checked_mul(16).and_then(|s| s.checked_add(val)) {
                    Some(next) => size = next,
                    None => return ReferenceChunkedVerdict::Invalid,
                }
                pos += 1;
            } else {
                break;
            }
        }
        if digits == 0 {
            return ReferenceChunkedVerdict::Invalid;
        }

        // Parse optional BWS / chunk-ext up to CRLF
        let ext_start = pos;
        let eol = match buf[pos..].iter().position(|&b| b == b'\r' || b == b'\n') {
            Some(rel) => pos + rel,
            None => {
                if buf.len() - ext_start > config.max_extension {
                    return ReferenceChunkedVerdict::Invalid;
                }
                return ReferenceChunkedVerdict::Incomplete;
            }
        };
        let ext = &buf[ext_start..eol];
        if ext.len() > config.max_extension {
            return ReferenceChunkedVerdict::Invalid;
        }
        if !ext.is_empty() {
            // Optional BWS before ';' or EOL
            let mut j = 0;
            while j < ext.len() && (ext[j] == b' ' || ext[j] == b'\t') {
                j += 1;
            }
            if j < ext.len() {
                if ext[j] != b';' {
                    return ReferenceChunkedVerdict::Invalid;
                }
                // Validate chunk-ext syntax minimally (no bare CR/LF/NUL/CTL except HTAB)
                for &b in &ext[j..] {
                    if b < 0x20 && b != b'\t' || b == 0x7F {
                        return ReferenceChunkedVerdict::Invalid;
                    }
                }
            }
        }

        // Consume line ending
        pos = match consume_ref_eol(buf, eol, config.strict_crlf) {
            RefEol::Ok(next) => next,
            RefEol::Incomplete => return ReferenceChunkedVerdict::Incomplete,
            RefEol::Invalid => return ReferenceChunkedVerdict::Invalid,
        };

        if size == 0 {
            // Parse trailer section up to empty line
            let trailers_start = pos;
            let mut trailer_count = 0usize;
            loop {
                if pos >= buf.len() {
                    return ReferenceChunkedVerdict::Incomplete;
                }
                if buf[pos] == b'\r' || buf[pos] == b'\n' {
                    let trailers_end = pos;
                    let consumed = match consume_ref_eol(buf, pos, config.strict_crlf) {
                        RefEol::Ok(next) => next,
                        RefEol::Incomplete => return ReferenceChunkedVerdict::Incomplete,
                        RefEol::Invalid => return ReferenceChunkedVerdict::Invalid,
                    };
                    return ReferenceChunkedVerdict::Complete(ChunkedOutcome {
                        body,
                        trailers: buf[trailers_start..trailers_end].to_vec(),
                        consumed,
                    });
                }
                let line_eol = match buf[pos..].iter().position(|&b| b == b'\r' || b == b'\n') {
                    Some(rel) => pos + rel,
                    None => {
                        if buf.len() - pos > config.max_trailer_line {
                            return ReferenceChunkedVerdict::Invalid;
                        }
                        return ReferenceChunkedVerdict::Incomplete;
                    }
                };
                if line_eol - pos > config.max_trailer_line {
                    return ReferenceChunkedVerdict::Invalid;
                }
                trailer_count += 1;
                if trailer_count > config.max_trailers {
                    return ReferenceChunkedVerdict::Invalid;
                }
                let line = &buf[pos..line_eol];
                match line.iter().position(|&b| b == b':') {
                    Some(col) if col > 0 => {}
                    _ => return ReferenceChunkedVerdict::Invalid,
                }
                pos = match consume_ref_eol(buf, line_eol, config.strict_crlf) {
                    RefEol::Ok(next) => next,
                    RefEol::Incomplete => return ReferenceChunkedVerdict::Incomplete,
                    RefEol::Invalid => return ReferenceChunkedVerdict::Invalid,
                };
            }
        }

        // Chunk data
        total = match total.checked_add(size) {
            Some(t) if t <= config.max_body => t,
            _ => return ReferenceChunkedVerdict::Invalid,
        };
        let size_usize = match usize::try_from(size) {
            Ok(s) => s,
            Err(_) => return ReferenceChunkedVerdict::Invalid,
        };
        if buf.len() - pos < size_usize {
            return ReferenceChunkedVerdict::Incomplete;
        }
        body.extend_from_slice(&buf[pos..pos + size_usize]);
        pos += size_usize;

        // Chunk data terminator
        if pos >= buf.len() {
            return ReferenceChunkedVerdict::Incomplete;
        }
        pos = match consume_ref_eol(buf, pos, config.strict_crlf) {
            RefEol::Ok(next) => next,
            RefEol::Incomplete => return ReferenceChunkedVerdict::Incomplete,
            RefEol::Invalid => return ReferenceChunkedVerdict::Invalid,
        };
    }
}

enum RefEol {
    Ok(usize),
    Incomplete,
    Invalid,
}

fn consume_ref_eol(buf: &[u8], pos: usize, strict_crlf: bool) -> RefEol {
    if pos >= buf.len() {
        return RefEol::Incomplete;
    }
    match buf[pos] {
        b'\r' => {
            if pos + 1 >= buf.len() {
                RefEol::Incomplete
            } else if buf[pos + 1] == b'\n' {
                RefEol::Ok(pos + 2)
            } else {
                RefEol::Invalid
            }
        }
        b'\n' => {
            if strict_crlf {
                RefEol::Invalid
            } else {
                RefEol::Ok(pos + 1)
            }
        }
        _ => RefEol::Invalid,
    }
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
    let mut pos = 0usize;
    let mut available = step_cap.min(buf.len());
    let mut body = Vec::new();
    let max_iters = buf.len().saturating_mul(4) + 64;
    for _ in 0..max_iters {
        match step(&mut dec, &buf[pos..available])? {
            Step::Data { data, consumed } => {
                body.extend_from_slice(data);
                pos += consumed;
            }
            Step::End { trailers, consumed } => {
                let trailers = trailers.to_vec();
                pos += consumed;
                finish_eof(&mut dec)?;
                return Ok(ChunkedOutcome { body, trailers, consumed: pos });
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
    let mut dec = InPlaceChunkedDecoder::new(config);
    let (mut body, mut wire, mut in_pos, mut total_consumed) = (Vec::new(), Vec::new(), 0, 0);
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
                return Ok(ChunkedOutcome { body, trailers, consumed: total_consumed + consumed });
            }
        }
    }
}

/// Full differential parity check for chunked bodies:
/// - `marbhttp_body::parse_chunk_size_line` vs `httparse::parse_chunk_size` & `ntex_httparse::parse_chunk_size`
/// - `marbhttp_body` eager vs pull (full + trickle) vs in-place (one-shot + streaming) vs unified `BodyDecoder`
/// - `marbhttp_body` vs independent `reference_decode_chunked` oracle
/// - `marbhttp_body_secure` eager vs pull vs in-place (one-shot + streaming) vs unified `SecureBodyDecoder`
/// - Monotonicity: if `marbhttp_body_secure` accepts, `marbhttp_body` must accept with identical outcome.
pub fn verify_chunked_parity(buf: &[u8]) -> Result<(), String> {
    let cfg = BodyConfig::default();

    // 1. Chunk-size line parity against httparse and ntex-httparse
    if let Ok((m_size, m_consumed)) = parse_chunk_size_line(buf, 0, &cfg) {
        if m_consumed == 0 || m_consumed > buf.len() {
            return Err(format!("parse_chunk_size_line bad consumed: {m_consumed} > {}", buf.len()));
        }
        if let Ok(httparse::Status::Complete((c, s))) = httparse::parse_chunk_size(buf) {
            check_eq("chunk_size vs httparse", &(m_size, m_consumed), &(s, c))?;
        }
        if let Ok(ntex_httparse::Status::Complete((c, s))) = ntex_httparse::parse_chunk_size(buf) {
            check_eq("chunk_size vs ntex", &(m_size, m_consumed), &(s, c))?;
        }
    }

    // 2. marbhttp-body eager vs pull vs in-place vs unified
    let mut eager_body = Vec::new();
    let eager = decode_chunked_with_trailers(buf, &cfg, |s| eager_body.extend_from_slice(s)).map(|d| {
        ChunkedOutcome { body: eager_body, trailers: d.trailers.to_vec(), consumed: d.consumed }
    });
    let pull_full = run_step_chunked(ChunkedDecoder::new(cfg), buf, buf.len().max(1), BodyError::Incomplete, BodyError::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof());
    let pull_trickle = run_step_chunked(ChunkedDecoder::new(cfg), buf, 7, BodyError::Incomplete, BodyError::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof());
    let unified = BodyDecoder::new(Framing::Chunked, cfg).and_then(|d| {
        run_step_chunked(d, buf, buf.len().max(1), BodyError::Incomplete, BodyError::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof())
    });
    let mut ip_buf = buf.to_vec();
    let in_place = decode_chunked_in_place(&mut ip_buf, &cfg).map(|d| ChunkedOutcome {
        body: d.body(&ip_buf).to_vec(),
        trailers: d.trailers(&ip_buf).to_vec(),
        consumed: d.consumed,
    });
    let in_place_stream = run_in_place_streaming_chunked(buf, cfg, 5);

    for (label, other) in [
        ("pull_full", &pull_full),
        ("pull_trickle", &pull_trickle),
        ("unified", &unified),
        ("in_place", &in_place),
        ("in_place_stream", &in_place_stream),
    ] {
        check_eq(&format!("chunked eager vs {label}"), &eager, other)?;
    }

    // 3. Independent reference chunked oracle parity
    let ref_verdict = reference_decode_chunked(buf, &cfg);
    match (&eager, &ref_verdict) {
        (Ok(m), ReferenceChunkedVerdict::Complete(r)) => check_eq("chunked marb vs reference oracle", m, r)?,
        (Err(BodyError::Incomplete), ReferenceChunkedVerdict::Incomplete) => {}
        (Err(e), ReferenceChunkedVerdict::Invalid) if *e != BodyError::Incomplete => {}
        (Ok(_), _) => {
            return Err(format!("chunked marb accepted what reference rejected: marb={eager:?} ref={ref_verdict:?}"));
        }
        (Err(_), ReferenceChunkedVerdict::Complete(_)) if !buf.contains(&b';') => {
            return Err(format!("chunked marb rejected clean reference-valid body: marb={eager:?} ref={ref_verdict:?}"));
        }
        _ => {}
    }

    // 4. marbhttp-body-secure cross-mode parity & monotonicity vs marbhttp-body
    let scfg = SecureBodyConfig::default();
    let mut sec_eager_body = Vec::new();
    let sec_eager = decode_secure_chunked_with_trailers(buf, &scfg, |s| sec_eager_body.extend_from_slice(s))
        .map(|d| ChunkedOutcome { body: sec_eager_body, trailers: d.trailers.to_vec(), consumed: d.consumed });
    let sec_pull = run_step_chunked(SecureChunkedDecoder::new(scfg), buf, buf.len().max(1), SecureBodyError::Incomplete, SecureBodyError::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof());
    let sec_unified = SecureBodyDecoder::new(SecureFraming::Chunked, scfg).and_then(|d| {
        run_step_chunked(d, buf, buf.len().max(1), SecureBodyError::Incomplete, SecureBodyError::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof())
    });
    let mut sec_ip_buf = buf.to_vec();
    let sec_in_place = decode_secure_chunked_in_place(&mut sec_ip_buf, &scfg).map(|d| ChunkedOutcome {
        body: d.body(&sec_ip_buf).to_vec(),
        trailers: d.trailers(&sec_ip_buf).to_vec(),
        consumed: d.consumed,
    });
    let mut sec_ip_stream_buf = buf.to_vec();
    let sec_in_place_step = match SecureInPlaceChunkedDecoder::new(scfg).step(&mut sec_ip_stream_buf) {
        Ok(InPlaceStep::End { written, consumed, trailers_start, trailers_end }) => Ok(ChunkedOutcome {
            body: sec_ip_stream_buf[..written].to_vec(),
            trailers: sec_ip_stream_buf[trailers_start..trailers_end].to_vec(),
            consumed,
        }),
        Ok(InPlaceStep::Incomplete { .. }) => Err(SecureBodyError::Incomplete),
        Err(e) => Err(e),
    };

    for (label, other) in [
        ("pull", &sec_pull),
        ("unified", &sec_unified),
        ("in_place", &sec_in_place),
        ("in_place_step", &sec_in_place_step),
    ] {
        check_eq(&format!("secure chunked eager vs {label}"), &sec_eager, other)?;
    }

    // Monotonicity: if secure chunked accepts, normal chunked MUST accept with identical outcome
    if let Ok(sec_ok) = sec_eager {
        match eager {
            Ok(norm_ok) if norm_ok == sec_ok => {}
            other => {
                return Err(format!(
                    "secure chunked accepted what normal rejected/mismatched: sec={sec_ok:?} norm={other:?}"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_oracles_agree_on_standard_request() {
        let req = crate::REQ_B430;
        let strict = parse_strict_marb_request(req);
        let hp = parse_httparse_request(req);
        let ntex = parse_ntex_request(req);
        let span = parse_span_marb_request(req).expect("span parse");

        assert_eq!(strict, hp);
        assert_eq!(strict, ParseVerdict::Complete(span.clone()));
        let ParseVerdict::Complete(ntex_snap) = ntex else {
            panic!("expected ntex Complete");
        };
        request_matches_ntex(&span, &ntex_snap).expect("ntex match");
        verify_lazy_against_span(req, &span).expect("lazy match");
        verify_request_resume_parity(req, 0).expect("resume match");
    }

    #[test]
    fn response_oracles_agree_on_standard_response() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nX-Trace: abc\r\n\r\n";
        let strict = parse_strict_marb_response(resp);
        let hp = parse_httparse_response(resp);
        let ntex = parse_ntex_response(resp);
        let span = parse_span_marb_response(resp).expect("span response parse");

        assert_eq!(strict, hp);
        assert_eq!(strict, ParseVerdict::Complete(span.clone()));
        let ParseVerdict::Complete(ntex_snap) = ntex else {
            panic!("expected ntex Complete");
        };
        response_matches_ntex(&span, &ntex_snap).expect("ntex response match");
        verify_response_resume_parity(resp, 0).expect("response resume match");
    }

    #[test]
    fn chunked_oracle_agrees_with_all_decoders() {
        let cases: &[&[u8]] = &[
            b"0\r\n\r\n",
            b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n",
            b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nX-Checksum: abc\r\n\r\n",
            b"5\r\nhel",
            b"ZZ\r\n",
            b"0\r\nContent-Length: 5\r\n\r\n",
        ];
        for &case in cases {
            verify_chunked_parity(case).unwrap_or_else(|e| {
                panic!("chunked parity failed for {:?}: {e}", String::from_utf8_lossy(case))
            });
        }
    }

    #[test]
    fn request_matches_ntex_detects_field_mismatches() {
        let base = RequestSnapshot {
            consumed: 27,
            method: b"GET".to_vec(),
            path: b"/".to_vec(),
            version: 1,
            headers: vec![(b"Host".to_vec(), b"example.com".to_vec())],
        };
        assert!(request_matches_ntex(&base, &base).is_ok());

        let mut bad_consumed = base.clone();
        bad_consumed.consumed = 26;
        assert!(request_matches_ntex(&base, &bad_consumed).is_err());

        let mut bad_method = base.clone();
        bad_method.method = b"POST".to_vec();
        assert!(request_matches_ntex(&base, &bad_method).is_err());

        let mut bad_header_val = base.clone();
        bad_header_val.headers[0].1 = b"evil.com".to_vec();
        assert!(request_matches_ntex(&base, &bad_header_val).is_err());
    }

    #[test]
    fn response_matches_ntex_detects_field_mismatches() {
        let base = ResponseSnapshot {
            consumed: 30,
            version: 1,
            code: 200,
            reason: b"OK".to_vec(),
            headers: vec![(b"Server".to_vec(), b"mh".to_vec())],
        };
        assert!(response_matches_ntex(&base, &base).is_ok());

        let mut bad_code = base.clone();
        bad_code.code = 404;
        assert!(response_matches_ntex(&base, &bad_code).is_err());

        let mut bad_reason = base.clone();
        bad_reason.reason = b"Not Found".to_vec();
        assert!(response_matches_ntex(&base, &bad_reason).is_err());
    }
}
