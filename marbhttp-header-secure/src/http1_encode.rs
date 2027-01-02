//! Outbound HTTP/1.1 request and response head validation and encoding.
//!
//! ```
//! use marbhttp_header_secure::{encode_http1_request_head, SecureConfig, SliceSink};
//! let mut buf = [0u8; 128];
//! let mut sink = SliceSink::new(&mut buf);
//! let n = encode_http1_request_head(b"GET", b"/", &[(b"host", b"example.com")], &SecureConfig::new(), &mut sink).unwrap();
//! assert_eq!(&sink.as_slice()[..n], b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n");
//! ```

use crate::sink::write_atomic;
use crate::validate::{validate_method_slice, FramingState, NameKind, FS_HOST};
use crate::{classify_name_kind, codec, doc_enum, ensure, host_valid, tchar_name_valid_no_us, trim_slice, uri, value_control_free, ByteSink, ParseError, SecureConfig, SecureError, SinkOverflow, Span};
doc_enum! { /// Error returned by outbound HTTP/1.1 head encoders.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum Http1EncodeError {
    Security(SecureError) => "Outbound head violated RFC 9112 / [`SecureConfig`] syntax, framing, or limit rules.";
    BufferTooSmall => "Destination [`ByteSink`] did not have enough capacity.";
} }
impl core::fmt::Display for Http1EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Security(e) => core::fmt::Display::fmt(e, f),
            Self::BufferTooSmall => f.write_str("destination byte sink overflow"),
        }
    }
}
impl core::error::Error for Http1EncodeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        if let Self::Security(e) = self {
            Some(e)
        } else {
            None
        }
    }
}
crate::impl_from!(SecureError => Http1EncodeError: |e| Self::Security(e));
crate::impl_from_sink_overflow!(Http1EncodeError => BufferTooSmall);
#[cold]
#[inline(never)]
const fn canonical_reason_rest(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "",
    }
}
#[doc = "Returns the canonical RFC 9110 reason phrase for standard HTTP status codes, or `\"\"` for unknown codes."]
#[inline(always)]
pub const fn canonical_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        304 => "Not Modified",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => canonical_reason_rest(status),
    }
}
#[inline(always)]
fn validate_one_header<'a, const PREVALIDATED: bool>(
    name: &'a [u8], value: &'a [u8], fr: &mut FramingState, cfg: &SecureConfig, (is_req, version, may_have_us): (bool, u8, bool), host_val: &mut Option<&'a [u8]>,
) -> Result<(), SecureError> {
    ensure!(name.len() <= cfg.max_name && value.len() <= cfg.max_value, SecureError::TooLarge);
    let us = if PREVALIDATED {
        may_have_us && name.contains(&b'_')
    } else {
        ensure!(!name.is_empty(), SecureError::MalformedHeaderName);
        let u = tchar_name_valid_no_us(name)?;
        ensure!(value_control_free(value), SecureError::MalformedHeaderValue);
        u
    };
    if us || crate::maybe_security_header_first_rt(name.len(), name[0]) {
        let kind = if us { NameKind::Other } else { classify_name_kind(name) };
        if us || kind != NameKind::Other {
            let vb = trim_slice(value, 0).0;
            if !us && kind == NameKind::Host && is_req {
                ensure!((fr.flags & FS_HOST) == 0, SecureError::DuplicateHost);
                ensure!(host_valid(vb), SecureError::MalformedHost);
                (fr.flags, *host_val) = (fr.flags | FS_HOST, Some(vb));
            } else if us || !fr.try_fast_slice(Span::default(), vb, version, kind) {
                fr.apply_cold(name, vb, Span::default(), version, (us, kind))?;
            }
        }
    }
    Ok(())
}
#[inline(always)]
pub(crate) const fn http1_status_prefix_version(version: u8, status: u16) -> [u8; 13] {
    [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'0' + version, b' ', b'0' + (status / 100) as u8, b'0' + ((status / 10) % 10) as u8, b'0' + (status % 10) as u8, b' ']
}
#[inline(always)]
pub(crate) const fn http1_status_prefix(status: u16) -> [u8; 13] {
    http1_status_prefix_version(1, status)
}
#[inline(always)]
fn http1_req_version_bytes(version: u8) -> Result<&'static [u8], Http1EncodeError> {
    match version {
        0 => Ok(b" HTTP/1.0\r\n"),
        1 => Ok(b" HTTP/1.1\r\n"),
        _ => Err(Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid))),
    }
}
#[inline(always)]
pub(crate) fn write_hdr_direct<S: ByteSink + ?Sized>(out: &mut S, n: &[u8], v: &[u8]) -> Result<(), SinkOverflow> {
    out.try_extend_from_slice(n)?;
    out.try_extend_from_slice(b": ")?;
    out.try_extend_from_slice(v)?;
    out.try_extend_from_slice(b"\r\n")
}
#[inline(always)]
pub(crate) const fn hdr_wire_step(name_len: usize, val_len: usize) -> Option<usize> {
    if let Some(n) = name_len.checked_add(val_len) {
        n.checked_add(4)
    } else {
        None
    }
}
#[inline(always)]
pub(crate) fn write_hdr_to(dst: &mut [u8], p: &mut usize, n: &[u8], v: &[u8]) {
    codec::copy_short_inline(&mut dst[*p..*p + n.len()], n);
    *p += n.len();
    (dst[*p], dst[*p + 1]) = (b':', b' ');
    *p += 2;
    codec::copy_short_inline(&mut dst[*p..*p + v.len()], v);
    *p += v.len();
    (dst[*p], dst[*p + 1]) = (b'\r', b'\n');
    *p += 2;
}
#[inline]
fn finish_req_checks(method: &[u8], target: &[u8], host_val: Option<&[u8]>, version: u8, cl: Option<u64>, te: bool, cfg: &SecureConfig) -> Result<(), Http1EncodeError> {
    if version == 1 {
        ensure!(host_val.is_some(), Http1EncodeError::Security(SecureError::MissingHost));
    }
    ensure!(!((cl.is_some() || te) && method == b"CONNECT"), Http1EncodeError::Security(SecureError::UnexpectedBody));
    ensure!(!target.is_empty(), Http1EncodeError::Security(SecureError::MalformedRequestTarget));
    ensure!(target.len() <= cfg.max_target, Http1EncodeError::Security(SecureError::TargetTooLarge));
    if target[0] == b'/' {
        ensure!(method != b"CONNECT" && uri::origin_target_valid(target, 0, target.len(), cfg.allow_browser_target), Http1EncodeError::Security(SecureError::MalformedRequestTarget));
    } else {
        let hv = host_val.unwrap_or(b"");
        uri::validate_target_non_origin(hv, method, target, host_val.map(|h| Span { off: 0, len: h.len() as u32 }), cfg.allow_browser_target)?;
    }
    Ok(())
}
#[inline(always)]
fn sum_headers_wire_len(base: usize, headers: &[(&[u8], &[u8])], max_head: usize) -> Result<usize, Http1EncodeError> {
    let mut total = base;
    for &(n, v) in headers {
        let step = hdr_wire_step(n.len(), v.len()).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
        total = total.checked_add(step).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
    }
    ensure!(total <= max_head, Http1EncodeError::Security(SecureError::TooLarge));
    Ok(total)
}
#[cold]
#[inline(never)]
fn encode_http1_stream_slow<'a, const PREVALIDATED: bool, I: IntoIterator<Item = (&'a [u8], &'a [u8])>, F: FnOnce(&FramingState, Option<&'a [u8]>) -> Result<(), Http1EncodeError>>(
    (start_line, base, known_total, hdr_count): (&[&[u8]], usize, Option<usize>, usize), headers: I, cfg: &SecureConfig, (is_req, version, may_have_us): (bool, u8, bool), out: &mut dyn ByteSink, finish: F,
) -> Result<usize, Http1EncodeError> {
    let use_claim = !out.claim_is_zero_fill() && out.try_claim_slice(0).is_some();
    if !use_claim && out.is_unbounded() {
        let hint = known_total.unwrap_or_else(|| base.saturating_add(hdr_count.saturating_mul(32)).min(cfg.max_head));
        out.reserve(hint);
    }
    write_atomic(out, |o| {
        let mut total = base;
        let mut fr = if is_req { FramingState::new(cfg) } else { FramingState::new_response(cfg) };
        let mut host_val = None;
        if use_claim {
            let sl_dst = o.try_claim_slice(base - 2).ok_or(Http1EncodeError::BufferTooSmall)?;
            let mut sl_p = 0usize;
            for s in start_line {
                codec::copy_short_inline(&mut sl_dst[sl_p..sl_p + s.len()], s);
                sl_p += s.len();
            }
        } else {
            for s in start_line {
                o.try_extend_from_slice(s)?;
            }
        }
        for (n, v) in headers {
            let step = hdr_wire_step(n.len(), v.len()).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
            total = total.checked_add(step).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
            ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
            validate_one_header::<PREVALIDATED>(n, v, &mut fr, cfg, (is_req, version, may_have_us), &mut host_val)?;
            if use_claim {
                let dst = o.try_claim_slice(step).ok_or(Http1EncodeError::BufferTooSmall)?;
                let mut p = 0usize;
                write_hdr_to(dst, &mut p, n, v);
            } else {
                write_hdr_direct(o, n, v)?;
            }
        }
        o.try_extend_from_slice(b"\r\n")?;
        finish(&fr, host_val)
    })
}
#[inline]
fn encode_http1_stream<'a, const PREVALIDATED: bool, I: IntoIterator<Item = (&'a [u8], &'a [u8])>, F: FnOnce(&FramingState, Option<&'a [u8]>) -> Result<(), Http1EncodeError>>(
    (start_line, base, known_total, hdr_count): (&[&[u8]], usize, Option<usize>, usize), headers: I, cfg: &SecureConfig, (is_req, version, may_have_us): (bool, u8, bool), out: &mut dyn ByteSink, finish: F,
) -> Result<usize, Http1EncodeError> {
    ensure!(base <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
    let start = out.len();
    if let Some(total) = known_total
        && let Some(dst) = out.try_claim_slice(total)
    {
        let (mut p, mut fr, mut host_val) = (0usize, if is_req { FramingState::new(cfg) } else { FramingState::new_response(cfg) }, None);
        for s in start_line {
            codec::copy_short_inline(&mut dst[p..p + s.len()], s);
            p += s.len();
        }
        for (n, v) in headers {
            if let Err(e) = validate_one_header::<PREVALIDATED>(n, v, &mut fr, cfg, (is_req, version, may_have_us), &mut host_val) {
                out.truncate(start);
                return Err(e.into());
            }
            write_hdr_to(dst, &mut p, n, v);
        }
        (dst[p], dst[p + 1]) = (b'\r', b'\n');
        if let Err(e) = finish(&fr, host_val) {
            out.truncate(start);
            return Err(e);
        }
        return Ok(total);
    }
    encode_http1_stream_slow::<PREVALIDATED, _, _>((start_line, base, known_total, hdr_count), headers, cfg, (is_req, version, may_have_us), out, finish)
}
#[cfg(feature = "alloc")]
type MapSecFast<'a> = (Option<u64>, bool, Option<&'a [u8]>);
#[cfg(feature = "alloc")]
#[inline]
fn validate_map_sec_fast<'a>(headers: &'a crate::HeaderMap, cfg: &SecureConfig, is_req: bool, version: u8, status: Option<u16>) -> Option<MapSecFast<'a>> {
    crate::ret_if!(headers.may_have_underscore() || headers.max_name_len() > cfg.max_name || headers.max_val_len() > cfg.max_value, None);
    let sm = headers.sec_mask();
    crate::ret_if!(is_req && version == 1 && (sm & 1) == 0, None);
    let (mut fr, mut host_val) = (if is_req { FramingState::new(cfg) } else { FramingState::new_response(cfg) }, None);
    if is_req
        && (sm & 1) != 0
        && !headers.for_each_known_entry(crate::KnownHeader::Host, |_, v| {
            let vb = trim_slice(v, 0).0;
            crate::ret_if!(host_val.is_some() || !host_valid(vb), false);
            (fr.flags, host_val) = (fr.flags | FS_HOST, Some(vb));
            true
        })
    {
        return None;
    }
    macro_rules! check_sec {
        ($bit:literal, $kh:ident, $nk:ident) => {
            if (sm & (1 << $bit)) != 0
                && !headers.for_each_known_entry(crate::KnownHeader::$kh, |n, v| {
                    let vb = trim_slice(v, 0).0;
                    fr.try_fast_slice(Span::default(), vb, version, NameKind::$nk) || fr.apply_cold(n, vb, Span::default(), version, (false, NameKind::$nk)).is_ok()
                })
            {
                return None;
            }
        };
    }
    if (sm & !1) != 0 {
        check_sec!(1, Connection, Connection);
        check_sec!(2, ContentLength, ContentLength);
        check_sec!(3, TransferEncoding, TransferEncoding);
        check_sec!(4, Upgrade, Upgrade);
        if is_req {
            check_sec!(5, Expect, Expect);
        }
        if (sm & (1 << 6)) != 0 {
            fr.try_fast_slice(Span::default(), b"", version, NameKind::Http2Settings);
        }
    }
    let (cl, te) = fr.finish_framing(version, status).ok()?;
    Some((cl, te, host_val))
}
#[cfg(feature = "alloc")]
#[inline]
fn write_head_map_into(start_line: &[&[u8]], headers: &crate::HeaderMap, dst: &mut [u8]) {
    let mut p = 0usize;
    for s in start_line {
        codec::copy_short_inline(&mut dst[p..p + s.len()], s);
        p += s.len();
    }
    headers.write_all_headers(dst, &mut p);
    (dst[p], dst[p + 1]) = (b'\r', b'\n');
}
#[cfg(feature = "alloc")]
#[inline(never)]
fn write_http1_head_map(start_line: &[&[u8]], total: usize, headers: &crate::HeaderMap, out: &mut dyn ByteSink) -> Result<(), SinkOverflow> {
    if let Some(dst) = out.try_claim_slice(total) {
        write_head_map_into(start_line, headers, dst);
        return Ok(());
    }
    out.reserve(total);
    write_atomic(out, |o| {
        for s in start_line {
            o.try_extend_from_slice(s)?;
        }
        for (n, v) in headers.iter() {
            write_hdr_direct(o, n, v)?;
        }
        o.try_extend_from_slice(b"\r\n")
    })?;
    Ok(())
}
#[inline]
fn prepare_req_head(method: &[u8], target: &[u8], version: u8, hdr_count: usize, cfg: &SecureConfig) -> Result<(&'static [u8], usize), Http1EncodeError> {
    let vb = http1_req_version_bytes(version)?;
    validate_method_slice(method, cfg)?;
    ensure!(hdr_count <= cfg.max_headers, Http1EncodeError::Security(SecureError::TooLarge));
    let base = method.len().checked_add(1).and_then(|n| n.checked_add(target.len())).and_then(|n| n.checked_add(13)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
    Ok((vb, base))
}
#[inline]
fn prepare_resp_head(version: u8, status: u16, hdr_count: usize, cfg: &SecureConfig) -> Result<([u8; 13], &'static [u8], usize), Http1EncodeError> {
    ensure!(version <= 1 && (100..=599).contains(&status), Http1EncodeError::Security(SecureError::Parse(ParseError::Invalid)));
    ensure!(hdr_count <= cfg.max_headers, Http1EncodeError::Security(SecureError::TooLarge));
    let (reason, prefix) = (canonical_reason(status).as_bytes(), http1_status_prefix_version(version, status));
    let base = prefix.len().checked_add(reason.len()).and_then(|n| n.checked_add(4)).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
    Ok((prefix, reason, base))
}
crate::pub_getters! {
    "Validates and encodes an outbound HTTP/1.1 request head into `out` in a single pass with atomic rollback on error, returning bytes written." =>
        fn encode_http1_request_head[S: ByteSink + ?Sized](method: &[u8], target: &[u8], headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError>
        = encode_http1_request_head_version(method, target, 1, headers, cfg, out);
    "Validates and encodes an outbound HTTP/1.1 response head (with canonical RFC 9110 reason phrase) into `out` in a single pass with atomic rollback on error, returning bytes written." =>
        fn encode_http1_response_head[S: ByteSink + ?Sized](status: u16, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError>
        = encode_http1_response_head_version(1, status, headers, cfg, out);
    #[cfg(feature = "alloc")] "Validates and encodes an outbound HTTP/1.1 request head directly from a [`crate::HeaderMap`] into `out`, returning bytes written." =>
        fn encode_http1_request_head_map[S: ByteSink + ?Sized](method: &[u8], target: &[u8], headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError>
        = encode_http1_request_head_map_version(method, target, 1, headers, cfg, out);
    #[cfg(feature = "alloc")] "Validates and encodes an outbound HTTP/1.1 response head directly from a [`crate::HeaderMap`] into `out`, returning bytes written." =>
        fn encode_http1_response_head_map[S: ByteSink + ?Sized](status: u16, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError>
        = encode_http1_response_head_map_version(1, status, headers, cfg, out);
}
#[inline(never)]
fn encode_http1_request_head_dyn(
    method: &[u8], target: &[u8], version: u8, prep: (&'static [u8], usize, usize), headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut dyn ByteSink,
) -> Result<usize, Http1EncodeError> {
    let (vb, base, total) = prep;
    encode_http1_stream::<false, _, _>((&[method, b" ", target, vb], base, Some(total), headers.len()), headers.iter().copied(), cfg, (true, version, true), out, |fr, hv| {
        let (cl, te) = fr.finish_framing(version, None)?;
        finish_req_checks(method, target, hv, version, cl, te, cfg)
    })
}
#[inline(never)]
fn encode_http1_response_head_dyn(version: u8, status: u16, prep: ([u8; 13], &'static [u8], usize, usize), headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut dyn ByteSink) -> Result<usize, Http1EncodeError> {
    let (prefix, reason, base, total) = prep;
    encode_http1_stream::<false, _, _>((&[prefix.as_slice(), reason, b"\r\n"], base, Some(total), headers.len()), headers.iter().copied(), cfg, (false, version, true), out, |fr, _| {
        fr.finish_framing(version, Some(status))?;
        Ok(())
    })
}
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head into `out` in a single pass with atomic rollback on error."]
#[inline]
pub fn encode_http1_request_head_version<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], version: u8, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    let (vb, base) = prepare_req_head(method, target, version, headers.len(), cfg)?;
    let total = sum_headers_wire_len(base, headers, cfg.max_head)?;
    encode_http1_request_head_dyn(method, target, version, (vb, base, total), headers, cfg, &mut crate::sink::DynSinkRef(out))
}
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head into `out` in a single pass with atomic rollback on error."]
#[inline]
pub fn encode_http1_response_head_version<S: ByteSink + ?Sized>(version: u8, status: u16, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    let (prefix, reason, base) = prepare_resp_head(version, status, headers.len(), cfg)?;
    let total = sum_headers_wire_len(base, headers, cfg.max_head)?;
    encode_http1_response_head_dyn(version, status, (prefix, reason, base, total), headers, cfg, &mut crate::sink::DynSinkRef(out))
}
#[cfg(feature = "alloc")]
fn encode_http1_request_head_map_dyn(method: &[u8], target: &[u8], version: u8, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut dyn ByteSink) -> Result<usize, Http1EncodeError> {
    let (vb, base) = prepare_req_head(method, target, version, headers.len(), cfg)?;
    let total = base.checked_add(headers.wire_bytes()).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
    ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
    let sl = [method, b" ", target, vb];
    if let Some((cl, te, hv)) = validate_map_sec_fast(headers, cfg, true, version, None) {
        finish_req_checks(method, target, hv, version, cl, te, cfg)?;
        write_http1_head_map(&sl, total, headers, out)?;
        return Ok(total);
    }
    encode_http1_stream::<true, _, _>((&sl, base, Some(total), headers.len()), headers.iter(), cfg, (true, version, headers.may_have_underscore()), out, |fr, hv| {
        let (cl, te) = fr.finish_framing(version, None)?;
        finish_req_checks(method, target, hv, version, cl, te, cfg)
    })
}
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head directly from a [`crate::HeaderMap`] into `out`."]
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_http1_request_head_map_version<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], version: u8, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    encode_http1_request_head_map_dyn(method, target, version, headers, cfg, &mut crate::sink::DynSinkRef(out))
}
#[cfg(feature = "alloc")]
fn encode_http1_response_head_map_dyn(version: u8, status: u16, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut dyn ByteSink) -> Result<usize, Http1EncodeError> {
    let (prefix, reason, base) = prepare_resp_head(version, status, headers.len(), cfg)?;
    let total = base.checked_add(headers.wire_bytes()).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
    ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
    let sl = [prefix.as_slice(), reason, b"\r\n"];
    if validate_map_sec_fast(headers, cfg, false, version, Some(status)).is_some() {
        write_http1_head_map(&sl, total, headers, out)?;
        return Ok(total);
    }
    encode_http1_stream::<true, _, _>((&sl, base, Some(total), headers.len()), headers.iter(), cfg, (false, version, headers.may_have_underscore()), out, |fr, _| {
        fr.finish_framing(version, Some(status))?;
        Ok(())
    })
}
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head directly from a [`crate::HeaderMap`] into `out`."]
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_http1_response_head_map_version<S: ByteSink + ?Sized>(version: u8, status: u16, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    encode_http1_response_head_map_dyn(version, status, headers, cfg, &mut crate::sink::DynSinkRef(out))
}
#[cfg(feature = "std")]
mod vectored {
    use super::{
        encode_http1_request_head_dyn, encode_http1_request_head_map_version, encode_http1_response_head_dyn, encode_http1_response_head_map_version, prepare_req_head, prepare_resp_head, sum_headers_wire_len,
        Http1EncodeError,
    };
    use crate::{ByteSink, HeaderMap, SecureConfig, SecureError};
    use std::io::{ErrorKind, IoSlice, Write};
    crate::doc_enum! {
        /// Error returned by vectored HTTP/1.1 head+body write helpers.
        #[non_exhaustive]
        #[derive(Debug)]
        pub enum Http1WriteError {
            Encode(Http1EncodeError) => "Outbound head validation or encoding failed before any bytes were written to the I/O sink.";
            Io(std::io::Error) => "Underlying [`std::io::Write::write_vectored`] call returned an I/O error.";
        }
    }
    impl core::fmt::Display for Http1WriteError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Encode(e) => core::fmt::Display::fmt(e, f),
                Self::Io(e) => core::fmt::Display::fmt(e, f),
            }
        }
    }
    impl core::error::Error for Http1WriteError {
        fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
            match self {
                Self::Encode(e) => Some(e),
                Self::Io(e) => Some(e),
            }
        }
    }
    crate::impl_from!(Http1EncodeError => Http1WriteError: |e| Self::Encode(e));
    crate::impl_from!(SecureError => Http1WriteError: |e| Self::Encode(Http1EncodeError::Security(e)));
    crate::impl_from!(std::io::Error => Http1WriteError: |e| Self::Io(e));
    const STACK_HEAD_CAP: usize = 1024;
    const STACK_IOVECS: usize = 64;
    #[inline]
    fn advance_vectored(head: &[u8], body: &[IoSlice<'_>], head_off: &mut usize, body_idx: &mut usize, body_off: &mut usize, mut rem: usize) {
        if *head_off < head.len() {
            let avail = head.len() - *head_off;
            let take = rem.min(avail);
            *head_off += take;
            rem -= take;
        }
        while rem > 0 && *body_idx < body.len() {
            let avail = body[*body_idx].len().saturating_sub(*body_off);
            if rem < avail {
                *body_off += rem;
                rem = 0;
            } else {
                rem -= avail;
                *body_idx += 1;
                *body_off = 0;
            }
        }
        while *body_idx < body.len() && body[*body_idx].is_empty() {
            *body_idx += 1;
        }
    }
    #[inline(never)]
    fn write_vectored_buf<const N: usize, W: Write + ?Sized>(writer: &mut W, head: &[u8], body: &[IoSlice<'_>], mut head_off: usize, mut body_idx: usize) -> std::io::Result<usize> {
        let (mut body_off, mut total_written) = (0usize, 0usize);
        let mut iovs: [IoSlice<'_>; N] = [IoSlice::new(&[]); N];
        loop {
            let (mut count, mut offered) = (0usize, 0usize);
            if head_off < head.len() {
                let rem_head = &head[head_off..];
                iovs[count] = IoSlice::new(rem_head);
                count += 1;
                offered = offered.saturating_add(rem_head.len());
            }
            let (mut bi, mut bo) = (body_idx, body_off);
            while bi < body.len() && count < N {
                let sl = &body[bi][bo..];
                if !sl.is_empty() {
                    iovs[count] = IoSlice::new(sl);
                    count += 1;
                    offered = offered.saturating_add(sl.len());
                }
                bi += 1;
                bo = 0;
            }
            crate::ret_if!(count == 0, Ok(total_written));
            match writer.write_vectored(&iovs[..count]) {
                Ok(0) => return Err(std::io::Error::new(ErrorKind::WriteZero, "failed to write whole vectored HTTP/1.1 frame")),
                Ok(n) => {
                    let step = n.min(offered);
                    total_written = total_written.saturating_add(step);
                    advance_vectored(head, body, &mut head_off, &mut body_idx, &mut body_off, step);
                    crate::ret_if!(head_off >= head.len() && body_idx >= body.len(), Ok(total_written));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    /// Writes a pre-serialized HTTP/1.1 `head` paired with zero-copy `body` [`IoSlice`]s to `writer` using [`Write::write_vectored`], avoiding body copies and heap allocations.
    #[inline]
    pub fn write_vectored_head_and_body<W: Write + ?Sized>(writer: &mut W, head: &[u8], body: &[IoSlice<'_>]) -> std::io::Result<usize> {
        let mut body_idx = 0usize;
        while body_idx < body.len() && body[body_idx].is_empty() {
            body_idx += 1;
        }
        crate::ret_if!(head.is_empty() && body_idx >= body.len(), Ok(0));
        let max_slices = usize::from(!head.is_empty()) + (body.len() - body_idx);
        if max_slices <= 2 {
            let (iovs, count, offered) = if head.is_empty() {
                ([body[body_idx], IoSlice::new(&[])], 1usize, body[body_idx].len())
            } else if body_idx >= body.len() {
                ([IoSlice::new(head), IoSlice::new(&[])], 1usize, head.len())
            } else {
                ([IoSlice::new(head), body[body_idx]], 2usize, head.len().saturating_add(body[body_idx].len()))
            };
            match writer.write_vectored(&iovs[..count]) {
                Ok(n) if n >= offered => return Ok(offered),
                Ok(0) => return Err(std::io::Error::new(ErrorKind::WriteZero, "failed to write whole vectored HTTP/1.1 frame")),
                Ok(n) => {
                    let (mut head_off, mut bi, mut body_off) = (0usize, body_idx, 0usize);
                    advance_vectored(head, body, &mut head_off, &mut bi, &mut body_off, n);
                    let rem = if body_off == 0 {
                        write_vectored_buf::<2, W>(writer, &head[head_off..], body, 0, bi)?
                    } else {
                        let tail_slice = [IoSlice::new(&body[bi][body_off..])];
                        write_vectored_buf::<2, W>(writer, &[], &tail_slice, 0, 0)?
                    };
                    return Ok(n.saturating_add(rem));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => return write_vectored_buf::<2, W>(writer, head, body, 0, body_idx),
                Err(e) => return Err(e),
            }
        }
        match max_slices {
            3..=8 => write_vectored_buf::<8, W>(writer, head, body, 0, body_idx),
            9..=16 => write_vectored_buf::<16, W>(writer, head, body, 0, body_idx),
            _ => write_vectored_buf::<STACK_IOVECS, W>(writer, head, body, 0, body_idx),
        }
    }
    #[inline]
    fn write_encoded_head_and_body<W: Write + ?Sized>(
        writer: &mut W, body: &[IoSlice<'_>], max_head: usize, reserve_hint: usize, encode: impl FnOnce(&mut dyn ByteSink) -> Result<usize, Http1EncodeError>,
    ) -> Result<usize, Http1WriteError> {
        let mut spill_buf = crate::sink::StackSpillBuf::<STACK_HEAD_CAP>::new();
        if reserve_hint > STACK_HEAD_CAP {
            spill_buf.reserve(reserve_hint.min(max_head));
        }
        let n = encode(&mut crate::sink::DynSinkRef(&mut spill_buf))?;
        Ok(write_vectored_head_and_body(writer, &spill_buf.as_slice()[..n], body)?)
    }
    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head and writes it with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    pub fn write_http1_request_vectored_version<W: Write + ?Sized>(
        writer: &mut W, method: &[u8], target: &[u8], version: u8, headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig,
    ) -> Result<usize, Http1WriteError> {
        let (vb, base) = prepare_req_head(method, target, version, headers.len(), cfg)?;
        let total = sum_headers_wire_len(base, headers, cfg.max_head)?;
        write_encoded_head_and_body(writer, body, cfg.max_head, total, |s| encode_http1_request_head_dyn(method, target, version, (vb, base, total), headers, cfg, s))
    }
    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head and writes it with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    pub fn write_http1_response_vectored_version<W: Write + ?Sized>(writer: &mut W, version: u8, status: u16, headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        let (prefix, reason, base) = prepare_resp_head(version, status, headers.len(), cfg)?;
        let total = sum_headers_wire_len(base, headers, cfg.max_head)?;
        write_encoded_head_and_body(writer, body, cfg.max_head, total, |s| encode_http1_response_head_dyn(version, status, (prefix, reason, base, total), headers, cfg, s))
    }
    crate::pub_getters! {
        "Validates and encodes an outbound HTTP/1.1 request head and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`], returning total bytes written." =>
            fn write_http1_request_vectored[W: Write + ?Sized](
                writer: &mut W, method: &[u8], target: &[u8], headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig
            ) -> Result<usize, Http1WriteError> = write_http1_request_vectored_version(writer, method, target, 1, headers, body, cfg);
        "Validates and encodes an outbound HTTP/1.1 response head and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`], returning total bytes written." =>
            fn write_http1_response_vectored[W: Write + ?Sized](
                writer: &mut W, status: u16, headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig
            ) -> Result<usize, Http1WriteError> = write_http1_response_vectored_version(writer, 1, status, headers, body, cfg);
        "Validates and encodes an outbound HTTP/1.1 request head from a [`HeaderMap`] and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`]." =>
            fn write_http1_request_map_vectored[W: Write + ?Sized](
                writer: &mut W, method: &[u8], target: &[u8], headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig
            ) -> Result<usize, Http1WriteError> = write_http1_request_map_vectored_version(writer, method, target, 1, headers, body, cfg);
        "Validates and encodes an outbound HTTP/1.1 response head from a [`HeaderMap`] and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`]." =>
            fn write_http1_response_map_vectored[W: Write + ?Sized](
                writer: &mut W, status: u16, headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig
            ) -> Result<usize, Http1WriteError> = write_http1_response_map_vectored_version(writer, 1, status, headers, body, cfg);
    }
    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head
    pub fn write_http1_request_map_vectored_version<W: Write + ?Sized>(
        writer: &mut W, method: &[u8], target: &[u8], version: u8, headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig,
    ) -> Result<usize, Http1WriteError> {
        let known_len = method.len().saturating_add(target.len()).saturating_add(14).saturating_add(headers.wire_bytes());
        write_encoded_head_and_body(writer, body, cfg.max_head, known_len, |s| encode_http1_request_head_map_version(method, target, version, headers, cfg, s))
    }
    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head
    pub fn write_http1_response_map_vectored_version<W: Write + ?Sized>(writer: &mut W, version: u8, status: u16, headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        let known_len = 17usize.saturating_add(super::canonical_reason(status).len()).saturating_add(headers.wire_bytes());
        write_encoded_head_and_body(writer, body, cfg.max_head, known_len, |s| encode_http1_response_head_map_version(version, status, headers, cfg, s))
    }
}
#[cfg(feature = "std")]
pub use vectored::{
    write_http1_request_map_vectored, write_http1_request_map_vectored_version, write_http1_request_vectored, write_http1_request_vectored_version, write_http1_response_map_vectored,
    write_http1_response_map_vectored_version, write_http1_response_vectored, write_http1_response_vectored_version, write_vectored_head_and_body, Http1WriteError,
};
