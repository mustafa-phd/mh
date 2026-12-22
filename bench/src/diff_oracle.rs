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
pub fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b' ' | &b'\t') = s.first() {
        s = &s[1..];
    }
    while let Some(&b' ' | &b'\t') = s.last() {
        s = &s[..s.len() - 1];
    }
    s
}

pub fn flip_ascii_case(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .map(|&b| if b.is_ascii_alphabetic() { b ^ 0x20 } else { b })
        .collect()
}

/// Increment `counter` and print `msg()` at most `limit` times according to `shown`.
pub fn log_capped(counter: &mut usize, shown: &mut usize, limit: usize, msg: impl FnOnce() -> String) {
    *counter += 1;
    if *shown < limit {
        *shown += 1;
        println!("{}", msg());
    }
}

/// Increment `counter` and print `msg()` while `*counter <= limit`.
pub fn record_capped(counter: &mut usize, limit: usize, msg: impl FnOnce() -> String) {
    *counter += 1;
    if *counter <= limit {
        println!("{}", msg());
    }
}

macro_rules! impl_strict_parsers {
    ($req_fn:ident, $resp_fn:ident, $krate:ident) => {
        pub fn $req_fn(buf: &[u8]) -> ParseVerdict<RequestSnapshot> {
            let mut hdrs = [$krate::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut req = $krate::Request::new(&mut hdrs);
            match req.parse(buf) {
                Ok($krate::Status::Complete(consumed)) => ParseVerdict::Complete(RequestSnapshot {
                    consumed,
                    method: req.method.unwrap_or("").as_bytes().to_vec(),
                    path: req.path.unwrap_or("").as_bytes().to_vec(),
                    version: req.version.unwrap_or(0),
                    headers: req.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect(),
                }),
                Ok($krate::Status::Partial) => ParseVerdict::Partial,
                Err(e) => ParseVerdict::Error(format!("{e:?}")),
            }
        }

        pub fn $resp_fn(buf: &[u8]) -> ParseVerdict<ResponseSnapshot> {
            let mut hdrs = [$krate::EMPTY_HEADER; ORACLE_MAX_HEADERS];
            let mut resp = $krate::Response::new(&mut hdrs);
            match resp.parse(buf) {
                Ok($krate::Status::Complete(consumed)) => ParseVerdict::Complete(ResponseSnapshot {
                    consumed,
                    version: resp.version.unwrap_or(0),
                    code: resp.code.unwrap_or(0),
                    reason: resp.reason.unwrap_or("").as_bytes().to_vec(),
                    headers: resp.headers.iter().map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec())).collect(),
                }),
                Ok($krate::Status::Partial) => ParseVerdict::Partial,
                Err(e) => ParseVerdict::Error(format!("{e:?}")),
            }
        }
    };
}

impl_strict_parsers!(parse_strict_marb_request, parse_strict_marb_response, marbhttp_header);
impl_strict_parsers!(parse_httparse_request, parse_httparse_response, httparse);

pub fn snapshot_from_span_request(buf: &[u8], out: &SpanRequest, consumed: usize) -> RequestSnapshot {
    RequestSnapshot {
        consumed,
        method: out.method_slice(buf).to_vec(),
        path: out.path_slice(buf).to_vec(),
        version: out.version,
        headers: out.headers_iter(buf).map(|(k, v)| (k.to_vec(), v.to_vec())).collect(),
    }
}

pub fn parse_span_marb_request(buf: &[u8]) -> Result<RequestSnapshot, SpanError> {
    let mut out = SpanRequest::default();
    let n = span::parse_request(buf, &mut out)?;
    Ok(snapshot_from_span_request(buf, &out, n))
}

pub fn snapshot_from_span_response(buf: &[u8], out: &SpanResponse, consumed: usize) -> ResponseSnapshot {
    ResponseSnapshot {
        consumed,
        version: out.version,
        code: out.code,
        reason: out.reason_slice(buf).to_vec(),
        headers: out.headers_iter(buf).map(|(k, v)| (k.to_vec(), v.to_vec())).collect(),
    }
}

pub fn parse_span_marb_response(buf: &[u8]) -> Result<ResponseSnapshot, SpanError> {
    let mut out = SpanResponse::default();
    let n = span::parse_response(buf, &mut out)?;
    Ok(snapshot_from_span_response(buf, &out, n))
}

fn parse_ntex_headers(buf: &[u8], mut pos: usize) -> ParseVerdict<(usize, HeaderPairs)> {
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
                return ParseVerdict::Complete((pos + n, headers));
            }
            Ok(ntex_httparse::Status::Partial) => return ParseVerdict::Partial,
            Err(e) => return ParseVerdict::Error(format!("{e:?}")),
        }
    }
}

fn parse_ntex_with<T>(
    buf: &[u8],
    status: Result<ntex_httparse::Status<usize>, ntex_httparse::Error>,
    build: impl FnOnce(usize, HeaderPairs) -> T,
) -> ParseVerdict<T> {
    let pos = match status {
        Ok(ntex_httparse::Status::Complete(n)) => n,
        Ok(ntex_httparse::Status::Partial) => return ParseVerdict::Partial,
        Err(e) => return ParseVerdict::Error(format!("{e:?}")),
    };
    match parse_ntex_headers(buf, pos) {
        ParseVerdict::Complete((consumed, headers)) => ParseVerdict::Complete(build(consumed, headers)),
        ParseVerdict::Partial => ParseVerdict::Partial,
        ParseVerdict::Error(e) => ParseVerdict::Error(e),
    }
}

pub fn parse_ntex_request(buf: &[u8]) -> ParseVerdict<RequestSnapshot> {
    let mut req = ntex_httparse::Request::default();
    let st = req.parse(buf);
    parse_ntex_with(buf, st, |consumed, headers| RequestSnapshot {
        consumed,
        method: buf[req.method.start..req.method.end].to_vec(),
        path: buf[req.path.start..req.path.end].to_vec(),
        version: req.version,
        headers,
    })
}

pub fn parse_ntex_response(buf: &[u8]) -> ParseVerdict<ResponseSnapshot> {
    let mut resp = ntex_httparse::Response::default();
    let st = resp.parse(buf);
    parse_ntex_with(buf, st, |consumed, headers| ResponseSnapshot {
        consumed,
        version: resp.version,
        code: resp.code,
        reason: buf[resp.reason.start..resp.reason.end].to_vec(),
        headers,
    })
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

fn check_response_core(label: &str, a: &ResponseSnapshot, b: &ResponseSnapshot) -> Result<(), String> {
    check_eq(&format!("{label} response consumed"), &a.consumed, &b.consumed)?;
    check_eq(&format!("{label} response version"), &a.version, &b.version)?;
    check_eq(&format!("{label} response code"), &a.code, &b.code)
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
pub fn response_span_matches_httparse(
    span: &ResponseSnapshot,
    hp: &ResponseSnapshot,
) -> Result<(), String> {
    check_response_core("httparse", span, hp)?;
    if span.reason.iter().all(|&b| b < 0x80) {
        check_bytes_eq("httparse response reason", &span.reason, &hp.reason)?;
    } else if !hp.reason.is_empty() {
        return Err(format!("httparse response obs-text reason mismatch: {:?} vs {:?}", span.reason, hp.reason));
    }
    check_eq("httparse response headers", &span.headers, &hp.headers)
}

/// Compare two `ResponseSnapshot`s allowing `ntex-httparse`'s documented
/// trailing-OWS trimming, multiple-SP skipping before reason, and ASCII-only
/// reason behavior.
pub fn response_matches_ntex(marb: &ResponseSnapshot, ntex: &ResponseSnapshot) -> Result<(), String> {
    check_response_core("ntex", marb, ntex)?;
    if marb.reason.iter().all(|&b| b < 0x80) {
        let trimmed = marb.reason.iter().position(|&b| b != b' ').map_or(&[][..], |i| &marb.reason[i..]);
        check_bytes_eq("ntex response reason", trimmed, &ntex.reason)?;
    }
    check_ntex_headers("response", &marb.headers, &ntex.headers)
}

/// Unified oracle trait for request & response differential harnesses.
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

impl HttpMessageOracle for RequestOracle {
    type Snapshot = RequestSnapshot;
    const TAG: &'static str = "REQ";
    const IS_RESPONSE: bool = false;

    fn parse_strict(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_strict_marb_request(buf) }
    fn parse_httparse(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_httparse_request(buf) }
    fn parse_span(buf: &[u8]) -> Result<Self::Snapshot, SpanError> { parse_span_marb_request(buf) }
    fn parse_ntex(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_ntex_request(buf) }
    fn matches_ntex(m: &Self::Snapshot, n: &Self::Snapshot) -> Result<(), String> { request_matches_ntex(m, n) }
    fn span_matches_httparse(s: &Self::Snapshot, h: &Self::Snapshot) -> Result<(), String> { check_eq("span vs hp", s, h) }
    fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String> { verify_request_resume_parity(buf, seed) }
    fn consumed(s: &Self::Snapshot) -> usize { s.consumed }
    fn parse_span_counts(buf: &[u8]) -> Option<(usize, usize)> {
        let mut out = SpanRequest::default();
        span::parse_request(buf, &mut out).ok().map(|n| (n, out.count))
    }
    fn parse_secure_counts(buf: &[u8]) -> Option<(usize, usize, usize)> {
        let mut out = SpanRequest::default();
        match span::parse_request_secure(buf, &mut out, &SecureConfig::default()) {
            Ok(SecureStatus::Complete(o)) => Some((o.consumed, o.header_count, out.count)),
            _ => None,
        }
    }
    fn secure_monotonic_ok(buf: &[u8], span_res: &Result<Self::Snapshot, SpanError>) -> bool {
        let mut out = SpanRequest::default();
        !matches!(
            span::parse_request_secure_default(buf, &mut out),
            Ok(SecureStatus::Complete(o)) if !matches!(span_res, Ok(s) if s.consumed == o.consumed && s.headers.len() == o.header_count)
        )
    }
    fn verify_lazy(buf: &[u8], snap: &Self::Snapshot) -> Result<(), String> { verify_lazy_against_span(buf, snap) }
    fn lazy_consumed(buf: &[u8]) -> Option<usize> { lazy::parse_head(buf).ok().map(|(_, n)| n) }
}

impl HttpMessageOracle for ResponseOracle {
    type Snapshot = ResponseSnapshot;
    const TAG: &'static str = "RESP";
    const IS_RESPONSE: bool = true;

    fn parse_strict(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_strict_marb_response(buf) }
    fn parse_httparse(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_httparse_response(buf) }
    fn parse_span(buf: &[u8]) -> Result<Self::Snapshot, SpanError> { parse_span_marb_response(buf) }
    fn parse_ntex(buf: &[u8]) -> ParseVerdict<Self::Snapshot> { parse_ntex_response(buf) }
    fn matches_ntex(m: &Self::Snapshot, n: &Self::Snapshot) -> Result<(), String> { response_matches_ntex(m, n) }
    fn span_matches_httparse(s: &Self::Snapshot, h: &Self::Snapshot) -> Result<(), String> { response_span_matches_httparse(s, h) }
    fn verify_resume(buf: &[u8], seed: usize) -> Result<(), String> { verify_response_resume_parity(buf, seed) }
    fn consumed(s: &Self::Snapshot) -> usize { s.consumed }
    fn parse_span_counts(buf: &[u8]) -> Option<(usize, usize)> {
        let mut out = SpanResponse::default();
        span::parse_response(buf, &mut out).ok().map(|n| (n, out.count))
    }
    fn parse_secure_counts(buf: &[u8]) -> Option<(usize, usize, usize)> {
        let mut out = SpanResponse::default();
        match span::parse_response_secure(buf, &mut out, &SecureConfig::default()) {
            Ok(SecureResponseStatus::Complete(o)) => Some((o.consumed, o.header_count, out.count)),
            _ => None,
        }
    }
    fn secure_monotonic_ok(buf: &[u8], span_res: &Result<Self::Snapshot, SpanError>) -> bool {
        let mut out = SpanResponse::default();
        !matches!(
            span::parse_response_secure_default(buf, &mut out),
            Ok(SecureResponseStatus::Complete(o)) if !matches!(span_res, Ok(s) if s.consumed == o.consumed && s.code == o.code && s.headers.len() == o.header_count)
        )
    }
}

/// Compare strict `marbhttp-header` against `httparse` and `ntex-httparse` for a single buffer.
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
        let expected = snap.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice());
        for query in [name.as_slice(), flip_ascii_case(name).as_slice()] {
            check_eq("lazy::get_header", &lazy::get_header(buf, &head, query).map(|s| s.as_slice(buf)), &expected)?;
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

macro_rules! impl_resume_parity {
    (
        $fn_name:ident, $kind:literal, $span_ty:ty,
        $parse_one:path, $parse_res:path,
        $parse_sec_one:path, $parse_sec_res:path,
        $sec_status:ident, $sec_outcome:ident, $snapshot:ident, $seed_off:expr
    ) => {
        pub fn $fn_name(buf: &[u8], seed: usize) -> Result<(), String> {
            let (mut one_out, mut res_out, mut cursor) = (<$span_ty>::default(), <$span_ty>::default(), ParseCursor::default());
            let one = $parse_one(buf, &mut one_out);
            let res = drive_resume(
                buf.len(), seed, Err(SpanError::Incomplete),
                |k| $parse_res(&buf[..k], &mut res_out, &mut cursor),
                |r| *r == Err(SpanError::Incomplete),
            );
            match (one, res) {
                (Ok(n1), Ok(n2)) => check_eq(
                    concat!($kind, " resume snapshot"),
                    &$snapshot(buf, &one_out, n1),
                    &$snapshot(buf, &res_out, n2),
                )?,
                (Err(e1), Err(e2)) if e1 == e2 => {}
                (a, b) => return Err(format!("{} resume verdict mismatch: one={a:?} res={b:?}", $kind)),
            }

            let cfg = SecureConfig::default();
            let (mut one_sec_out, mut res_sec_out, mut sec_cursor) =
                (<$span_ty>::default(), <$span_ty>::default(), ParseCursor::default());
            let one_sec = $parse_sec_one(buf, &mut one_sec_out, &cfg);
            let res_sec = drive_resume(
                buf.len(), seed.wrapping_add($seed_off), Ok($sec_status::Partial),
                |k| $parse_sec_res(&buf[..k], &mut res_sec_out, &mut sec_cursor, &cfg),
                |r| matches!(r, Ok($sec_status::Partial)),
            );
            check_eq(concat!("secure ", $kind, " resume"), &one_sec, &res_sec)?;
            if let Ok($sec_status::Complete($sec_outcome { consumed, .. })) = one_sec {
                check_eq(
                    concat!("secure ", $kind, " resume spans"),
                    &$snapshot(buf, &one_sec_out, consumed),
                    &$snapshot(buf, &res_sec_out, consumed),
                )?;
            }

            if let Ok(n) = one {
                if let Some(nl) = buf[..n].iter().position(|&b| b == b'\n') {
                    verify_headers_resume_parity(&buf[nl + 1..], &one_out.headers_iter(buf).collect::<Vec<_>>(), seed)?;
                }
            }
            Ok(())
        }
    };
}

impl_resume_parity!(
    verify_request_resume_parity, "request", SpanRequest,
    span::parse_request, span::parse_request_resume,
    span::parse_request_secure, span::parse_request_secure_resume,
    SecureStatus, SecureOutcome, snapshot_from_span_request, 7
);

impl_resume_parity!(
    verify_response_resume_parity, "response", SpanResponse,
    span::parse_response, span::parse_response_resume,
    span::parse_response_secure, span::parse_response_secure_resume,
    SecureResponseStatus, SecureResponseOutcome, snapshot_from_span_response, 11
);

pub fn verify_headers_resume_parity(
    hdr_block: &[u8],
    expected_headers: &[(&[u8], &[u8])],
    seed: usize,
) -> Result<(), String> {
    let (mut one_hdrs, mut res_hdrs) = ([SpanHeader::default(); ORACLE_MAX_HEADERS], [SpanHeader::default(); ORACLE_MAX_HEADERS]);
    let one = span::parse_headers(hdr_block, &mut one_hdrs);
    let mut cursor = ParseCursor::default();
    let res = drive_resume(
        hdr_block.len(), seed.wrapping_add(3), Err(SpanError::Incomplete),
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

fn consume_ref_eol(buf: &[u8], pos: usize, strict_crlf: bool) -> Result<usize, ReferenceChunkedVerdict> {
    match buf.get(pos) {
        None => Err(ReferenceChunkedVerdict::Incomplete),
        Some(b'\r') => match buf.get(pos + 1) {
            None => Err(ReferenceChunkedVerdict::Incomplete),
            Some(b'\n') => Ok(pos + 2),
            Some(_) => Err(ReferenceChunkedVerdict::Invalid),
        },
        Some(b'\n') if !strict_crlf => Ok(pos + 1),
        _ => Err(ReferenceChunkedVerdict::Invalid),
    }
}

fn find_ref_eol(buf: &[u8], start: usize, max_len: usize) -> Result<usize, ReferenceChunkedVerdict> {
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
        while let Some(val) = buf.get(pos).and_then(|&b| (b as char).to_digit(16)).map(u64::from) {
            digits += 1;
            size = size.checked_mul(16).and_then(|s| s.checked_add(val)).ok_or(ReferenceChunkedVerdict::Invalid)?;
            pos += 1;
        }
        if digits == 0 {
            return Err(ReferenceChunkedVerdict::Invalid);
        }

        let eol = find_ref_eol(buf, pos, config.max_extension)?;
        let ext = &buf[pos..eol];
        if let Some(j) = ext.iter().position(|&b| b != b' ' && b != b'\t') {
            if ext[j] != b';' || ext[j..].iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F) {
                return Err(ReferenceChunkedVerdict::Invalid);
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
                        return Ok(ChunkedOutcome { body, trailers: buf[trailers_start..pos].to_vec(), consumed });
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

        total = total.checked_add(size).filter(|&t| t <= config.max_body).ok_or(ReferenceChunkedVerdict::Invalid)?;
        let size_usize = usize::try_from(size).map_err(|_| ReferenceChunkedVerdict::Invalid)?;
        if buf.len() - pos < size_usize {
            return Err(ReferenceChunkedVerdict::Incomplete);
        }
        body.extend_from_slice(&buf[pos..pos + size_usize]);
        pos = consume_ref_eol(buf, pos + size_usize, config.strict_crlf)?;
    }
}

/// Independent reference RFC 9112 chunked body decoder oracle (strict CRLF).
pub fn reference_decode_chunked(buf: &[u8], config: &BodyConfig) -> ReferenceChunkedVerdict {
    match reference_decode_chunked_inner(buf, config) {
        Ok(outcome) => ReferenceChunkedVerdict::Complete(outcome),
        Err(verdict) => verdict,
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
    let (mut pos, mut available, mut body) = (0usize, step_cap.min(buf.len()), Vec::new());
    for _ in 0..buf.len().saturating_mul(4) + 64 {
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

macro_rules! step_chunked {
    ($dec:expr, $buf:expr, $cap:expr, $err:ident) => {
        run_step_chunked($dec, $buf, $cap, $err::Incomplete, $err::OverheadTooLarge, |d, s| d.step(s), |d| d.finish_eof())
    };
}

macro_rules! run_eager_and_in_place {
    ($buf:expr, $cfg:expr, $eager_fn:ident, $in_place_fn:ident) => {{
        let mut eager_body = Vec::new();
        let eager = $eager_fn($buf, &$cfg, |s| eager_body.extend_from_slice(s)).map(|d| {
            ChunkedOutcome { body: eager_body, trailers: d.trailers.to_vec(), consumed: d.consumed }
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

/// Full differential parity check for chunked bodies across `marbhttp-body`,
/// `marbhttp-body-secure`, `httparse`/`ntex-httparse`, and the reference oracle.
pub fn verify_chunked_parity(buf: &[u8]) -> Result<(), String> {
    let cfg = BodyConfig::default();
    let full = buf.len().max(1);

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

    let (eager, in_place) = run_eager_and_in_place!(buf, cfg, decode_chunked_with_trailers, decode_chunked_in_place);
    let pull_full = step_chunked!(ChunkedDecoder::new(cfg), buf, full, BodyError);
    let pull_trickle = step_chunked!(ChunkedDecoder::new(cfg), buf, 7, BodyError);
    let unified = BodyDecoder::new(Framing::Chunked, cfg).and_then(|d| step_chunked!(d, buf, full, BodyError));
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

    let scfg = SecureBodyConfig::default();
    let (sec_eager, sec_in_place) =
        run_eager_and_in_place!(buf, scfg, decode_secure_chunked_with_trailers, decode_secure_chunked_in_place);
    let sec_pull = step_chunked!(SecureChunkedDecoder::new(scfg), buf, full, SecureBodyError);
    let sec_unified =
        SecureBodyDecoder::new(SecureFraming::Chunked, scfg).and_then(|d| step_chunked!(d, buf, full, SecureBodyError));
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

    if let Ok(sec_ok) = sec_eager {
        if !matches!(&eager, Ok(norm_ok) if *norm_ok == sec_ok) {
            return Err(format!(
                "secure chunked accepted what normal rejected/mismatched: sec={sec_ok:?} norm={eager:?}"
            ));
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
