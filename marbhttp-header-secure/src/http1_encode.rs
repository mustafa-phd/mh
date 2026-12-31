//! Outbound HTTP/1.1 request and response head validation and encoding.
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{encode_http1_request_head, SecureConfig, SliceSink};
//! let mut buf = [0u8; 128];
//! let mut sink = SliceSink::new(&mut buf);
//! let n = encode_http1_request_head(b"GET", b"/", &[(b"host", b"example.com")], &SecureConfig::new(), &mut sink).unwrap();
//! assert_eq!(&sink.as_slice()[..n], b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n");
//! ```

use crate::{
    classify_name_kind, codec, doc_enum, ensure, host_valid,
    sink::write_atomic,
    tchar_name_valid_no_us, trim_slice, uri,
    validate::{validate_method_slice, FramingState, NameKind, FS_HOST},
    value_control_free, ByteSink, ParseError, SecureConfig, SecureError, SinkOverflow, Span,
};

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
impl From<SecureError> for Http1EncodeError {
    #[inline(always)]
    fn from(e: SecureError) -> Self {
        Self::Security(e)
    }
}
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
#[inline]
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
fn write_hdr_direct<S: ByteSink + ?Sized>(out: &mut S, n: &[u8], v: &[u8]) -> Result<(), SinkOverflow> {
    out.try_extend_from_slice(n)?;
    out.try_extend_from_slice(b": ")?;
    out.try_extend_from_slice(v)?;
    out.try_extend_from_slice(b"\r\n")
}
#[inline(always)]
pub(crate) const fn hdr_wire_step(name_len: usize, val_len: usize) -> Option<usize> {
    match name_len.checked_add(val_len) {
        Some(n) => n.checked_add(4),
        None => None,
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
const H1_STAGE_CAP: usize = 512;
pub(crate) struct H1Stage<'a, S: ByteSink + ?Sized> {
    buf: [u8; H1_STAGE_CAP],
    pos: usize,
    pub(crate) out: &'a mut S,
}
impl<'a, S: ByteSink + ?Sized> H1Stage<'a, S> {
    #[inline(always)]
    pub(crate) fn new(out: &'a mut S) -> Self {
        Self { buf: [0u8; H1_STAGE_CAP], pos: 0, out }
    }
    #[inline(always)]
    pub(crate) fn flush(&mut self) -> Result<(), SinkOverflow> {
        if self.pos > 0 {
            self.out.try_extend_from_slice(&self.buf[..self.pos])?;
            self.pos = 0;
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn push_slow(&mut self, sl: &[u8]) -> Result<(), SinkOverflow> {
        self.flush()?;
        if sl.len() <= H1_STAGE_CAP {
            codec::copy_short_inline(&mut self.buf[..sl.len()], sl);
            self.pos = sl.len();
            Ok(())
        } else {
            self.out.try_extend_from_slice(sl)
        }
    }
    #[inline(always)]
    pub(crate) fn push(&mut self, sl: &[u8]) -> Result<(), SinkOverflow> {
        if self.pos + sl.len() <= H1_STAGE_CAP {
            codec::copy_short_inline(&mut self.buf[self.pos..self.pos + sl.len()], sl);
            self.pos += sl.len();
            return Ok(());
        }
        self.push_slow(sl)
    }
    #[inline(always)]
    pub(crate) fn push_prefixed(&mut self, prefix: &[u8], val: &[u8]) -> Result<(), SinkOverflow> {
        let step = prefix.len().saturating_add(val.len());
        if self.pos + step <= H1_STAGE_CAP {
            codec::copy_short_inline(&mut self.buf[self.pos..self.pos + prefix.len()], prefix);
            self.pos += prefix.len();
            codec::copy_short_inline(&mut self.buf[self.pos..self.pos + val.len()], val);
            self.pos += val.len();
            return Ok(());
        }
        self.push_slow(prefix)?;
        self.push(val)
    }
    #[cold]
    #[inline(never)]
    fn push_hdr_slow(&mut self, n: &[u8], v: &[u8], step: usize) -> Result<(), SinkOverflow> {
        self.flush()?;
        if step <= H1_STAGE_CAP {
            write_hdr_to(&mut self.buf, &mut self.pos, n, v);
            return Ok(());
        }
        if n.len() + 2 <= H1_STAGE_CAP {
            codec::copy_short_inline(&mut self.buf[..n.len()], n);
            (self.buf[n.len()], self.buf[n.len() + 1]) = (b':', b' ');
            self.out.try_extend_from_slice(&self.buf[..n.len() + 2])?;
        } else {
            self.out.try_extend_from_slice(n)?;
            self.out.try_extend_from_slice(b": ")?;
        }
        self.out.try_extend_from_slice(v)?;
        (self.buf[0], self.buf[1], self.pos) = (b'\r', b'\n', 2);
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn push_slices_known(&mut self, slices: &[&[u8]], total_len: usize) -> Result<(), SinkOverflow> {
        if self.pos + total_len <= H1_STAGE_CAP {
            for s in slices {
                codec::copy_short_inline(&mut self.buf[self.pos..self.pos + s.len()], s);
                self.pos += s.len();
            }
            return Ok(());
        }
        for s in slices {
            self.push(s)?;
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn finish(&mut self, tail: &[u8]) -> Result<(), SinkOverflow> {
        if self.pos + tail.len() <= H1_STAGE_CAP {
            codec::copy_short_inline(&mut self.buf[self.pos..self.pos + tail.len()], tail);
            self.pos += tail.len();
            return self.flush();
        }
        self.push_slow(tail)?;
        self.flush()
    }
    #[inline(always)]
    pub(crate) fn push_hdr(&mut self, n: &[u8], v: &[u8], step: usize) -> Result<(), SinkOverflow> {
        if self.pos + step <= H1_STAGE_CAP {
            write_hdr_to(&mut self.buf, &mut self.pos, n, v);
            return Ok(());
        }
        self.push_hdr_slow(n, v, step)
    }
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
type H1FinishFn<'a, 'b> = dyn FnMut(&FramingState, Option<&'a [u8]>) -> Result<(), Http1EncodeError> + 'b;
#[inline(never)]
fn encode_http1_stream<'a, const PREVALIDATED: bool, I: IntoIterator<Item = (&'a [u8], &'a [u8])>>(
    (start_line, base, known_total, hdr_count): (&[&[u8]], usize, Option<usize>, usize), headers: I, cfg: &SecureConfig, (is_req, version, may_have_us): (bool, u8, bool), out: &mut dyn ByteSink,
    finish: &mut H1FinishFn<'a, '_>,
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
#[cfg(feature = "alloc")]
type MapSecFast<'a> = (Option<u64>, bool, Option<&'a [u8]>);
#[cfg(feature = "alloc")]
#[inline]
fn validate_map_sec_fast<'a>(headers: &'a crate::HeaderMap, cfg: &SecureConfig, is_req: bool, version: u8, status: Option<u16>) -> Option<MapSecFast<'a>> {
    if headers.may_have_underscore() || headers.max_name_len() > cfg.max_name || headers.max_val_len() > cfg.max_value {
        return None;
    }
    let sm = headers.sec_mask();
    if is_req && version == 1 && (sm & 1) == 0 {
        return None;
    }
    let (mut fr, mut host_val) = (if is_req { FramingState::new(cfg) } else { FramingState::new_response(cfg) }, None);
    if is_req
        && (sm & 1) != 0
        && !headers.for_each_known_entry(crate::KnownHeader::Host, |_, v| {
            let vb = trim_slice(v, 0).0;
            if host_val.is_some() || !host_valid(vb) {
                return false;
            }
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
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head into `out` in a single pass with atomic rollback on error."]
#[inline]
pub fn encode_http1_request_head_version<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], version: u8, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    let (vb, base) = prepare_req_head(method, target, version, headers.len(), cfg)?;
    encode_http1_stream::<false, _>((&[method, b" ", target, vb], base, None, headers.len()), headers.iter().copied(), cfg, (true, version, true), &mut crate::sink::DynSinkRef(out), &mut |fr, hv| {
        let (cl, te) = fr.finish_framing(version, None)?;
        finish_req_checks(method, target, hv, version, cl, te, cfg)
    })
}
#[doc = "Validates and encodes an outbound HTTP/1.1 request head into `out` in a single pass with atomic rollback on error, returning bytes written."]
#[inline]
pub fn encode_http1_request_head<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    encode_http1_request_head_version(method, target, 1, headers, cfg, out)
}
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head into `out` in a single pass with atomic rollback on error."]
#[inline]
pub fn encode_http1_response_head_version<S: ByteSink + ?Sized>(version: u8, status: u16, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    let (prefix, reason, base) = prepare_resp_head(version, status, headers.len(), cfg)?;
    encode_http1_stream::<false, _>((&[prefix.as_slice(), reason, b"\r\n"], base, None, headers.len()), headers.iter().copied(), cfg, (false, version, true), &mut crate::sink::DynSinkRef(out), &mut |fr, _| {
        fr.finish_framing(version, Some(status))?;
        Ok(())
    })
}
#[doc = "Validates and encodes an outbound HTTP/1.1 response head (with canonical RFC 9110 reason phrase) into `out` in a single pass with atomic rollback on error, returning bytes written."]
#[inline]
pub fn encode_http1_response_head<S: ByteSink + ?Sized>(status: u16, headers: &[(&[u8], &[u8])], cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    encode_http1_response_head_version(1, status, headers, cfg, out)
}
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head directly from a [`crate::HeaderMap`] into `out`."]
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_http1_request_head_map_version<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], version: u8, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    let (vb, base) = prepare_req_head(method, target, version, headers.len(), cfg)?;
    let total = base.checked_add(headers.wire_bytes()).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
    ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
    let sl = [method, b" ", target, vb];
    let mut dyn_out = crate::sink::DynSinkRef(out);
    if let Some((cl, te, hv)) = validate_map_sec_fast(headers, cfg, true, version, None) {
        finish_req_checks(method, target, hv, version, cl, te, cfg)?;
        write_http1_head_map(&sl, total, headers, &mut dyn_out)?;
        return Ok(total);
    }
    encode_http1_stream::<true, _>((&sl, base, Some(total), headers.len()), headers.iter(), cfg, (true, version, headers.may_have_underscore()), &mut dyn_out, &mut |fr, hv| {
        let (cl, te) = fr.finish_framing(version, None)?;
        finish_req_checks(method, target, hv, version, cl, te, cfg)
    })
}
#[doc = "Validates and encodes an outbound HTTP/1.1 request head directly from a [`crate::HeaderMap`] into `out`, returning bytes written."]
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_http1_request_head_map<S: ByteSink + ?Sized>(method: &[u8], target: &[u8], headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    encode_http1_request_head_map_version(method, target, 1, headers, cfg, out)
}
#[doc = "Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head directly from a [`crate::HeaderMap`] into `out`."]
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_http1_response_head_map_version<S: ByteSink + ?Sized>(version: u8, status: u16, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    let (prefix, reason, base) = prepare_resp_head(version, status, headers.len(), cfg)?;
    let total = base.checked_add(headers.wire_bytes()).ok_or(Http1EncodeError::Security(SecureError::TooLarge))?;
    ensure!(total <= cfg.max_head, Http1EncodeError::Security(SecureError::TooLarge));
    let sl = [prefix.as_slice(), reason, b"\r\n"];
    let mut dyn_out = crate::sink::DynSinkRef(out);
    if validate_map_sec_fast(headers, cfg, false, version, Some(status)).is_some() {
        write_http1_head_map(&sl, total, headers, &mut dyn_out)?;
        return Ok(total);
    }
    encode_http1_stream::<true, _>((&sl, base, Some(total), headers.len()), headers.iter(), cfg, (false, version, headers.may_have_underscore()), &mut dyn_out, &mut |fr, _| {
        fr.finish_framing(version, Some(status))?;
        Ok(())
    })
}
#[doc = "Validates and encodes an outbound HTTP/1.1 response head directly from a [`crate::HeaderMap`] into `out`, returning bytes written."]
#[cfg(feature = "alloc")]
#[inline]
pub fn encode_http1_response_head_map<S: ByteSink + ?Sized>(status: u16, headers: &crate::HeaderMap, cfg: &SecureConfig, out: &mut S) -> Result<usize, Http1EncodeError> {
    encode_http1_response_head_map_version(1, status, headers, cfg, out)
}

#[cfg(feature = "std")]
mod vectored {
    use super::{encode_http1_request_head_map_version, encode_http1_request_head_version, encode_http1_response_head_map_version, encode_http1_response_head_version, Http1EncodeError};
    use crate::{BoundedVecSink, HeaderMap, SecureConfig, SecureError, SliceSink};
    use std::io::{ErrorKind, IoSlice, Write};

    /// Error returned by vectored HTTP/1.1 head+body write helpers.
    #[non_exhaustive]
    #[derive(Debug)]
    pub enum Http1WriteError {
        /// Outbound head validation or encoding failed before any bytes were written to the I/O sink.
        Encode(Http1EncodeError),
        /// Underlying [`std::io::Write::write_vectored`] call returned an I/O error.
        Io(std::io::Error),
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

    impl From<Http1EncodeError> for Http1WriteError {
        #[inline]
        fn from(e: Http1EncodeError) -> Self {
            Self::Encode(e)
        }
    }

    impl From<SecureError> for Http1WriteError {
        #[inline]
        fn from(e: SecureError) -> Self {
            Self::Encode(Http1EncodeError::Security(e))
        }
    }

    impl From<std::io::Error> for Http1WriteError {
        #[inline]
        fn from(e: std::io::Error) -> Self {
            Self::Io(e)
        }
    }

    const STACK_HEAD_CAP: usize = 1024;
    const STACK_IOVECS: usize = 64;

    /// Writes a pre-serialized HTTP/1.1 `head` paired with zero-copy `body` [`IoSlice`]s to `writer`
    /// using [`Write::write_vectored`], avoiding body copies and heap allocations.
    ///
    /// Automatically skips empty slices, retries on [`ErrorKind::Interrupted`], handles arbitrary
    /// partial writes across head and body boundaries, and returns [`ErrorKind::WriteZero`] if
    /// `writer.write_vectored` returns `Ok(0)` before all bytes are written.
    pub fn write_vectored_head_and_body<W: Write + ?Sized>(writer: &mut W, head: &[u8], body: &[IoSlice<'_>]) -> std::io::Result<usize> {
        let mut head_off = 0usize;
        let mut body_idx = 0usize;
        let mut body_off = 0usize;
        let mut total_written = 0usize;

        while body_idx < body.len() && body[body_idx].is_empty() {
            body_idx += 1;
        }
        if head_off >= head.len() && body_idx >= body.len() {
            return Ok(0);
        }

        let mut iovs: [IoSlice<'_>; STACK_IOVECS] = [IoSlice::new(&[]); STACK_IOVECS];

        loop {
            let mut count = 0usize;
            let mut offered = 0usize;
            if head_off < head.len() {
                let rem_head = &head[head_off..];
                iovs[count] = IoSlice::new(rem_head);
                count += 1;
                offered = offered.saturating_add(rem_head.len());
            }
            let mut bi = body_idx;
            let mut bo = body_off;
            while bi < body.len() && count < STACK_IOVECS {
                let sl = &body[bi][bo..];
                if !sl.is_empty() {
                    iovs[count] = IoSlice::new(sl);
                    count += 1;
                    offered = offered.saturating_add(sl.len());
                }
                bi += 1;
                bo = 0;
            }
            if count == 0 {
                return Ok(total_written);
            }

            match writer.write_vectored(&iovs[..count]) {
                Ok(0) => {
                    return Err(std::io::Error::new(ErrorKind::WriteZero, "failed to write whole vectored HTTP/1.1 frame"));
                }
                Ok(n) => {
                    let step = n.min(offered);
                    total_written = total_written.saturating_add(step);
                    let mut rem = step;
                    if head_off < head.len() {
                        let avail = head.len() - head_off;
                        let take = rem.min(avail);
                        head_off += take;
                        rem -= take;
                    }
                    while rem > 0 && body_idx < body.len() {
                        let avail = body[body_idx].len().saturating_sub(body_off);
                        if rem < avail {
                            body_off += rem;
                            rem = 0;
                        } else {
                            rem -= avail;
                            body_idx += 1;
                            body_off = 0;
                        }
                    }
                    while body_idx < body.len() && body[body_idx].is_empty() {
                        body_idx += 1;
                    }
                    if head_off >= head.len() && body_idx >= body.len() {
                        return Ok(total_written);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    #[inline]
    fn write_encoded_head_and_body<W: Write + ?Sized>(
        writer: &mut W, body: &[IoSlice<'_>], max_head: usize, mut encode_stack: impl FnMut(&mut SliceSink<'_>) -> Result<usize, Http1EncodeError>,
        mut encode_vec: impl FnMut(&mut BoundedVecSink) -> Result<usize, Http1EncodeError>,
    ) -> Result<usize, Http1WriteError> {
        let mut stack_buf = [0u8; STACK_HEAD_CAP];
        let mut slice_sink = SliceSink::new(&mut stack_buf);
        match encode_stack(&mut slice_sink) {
            Ok(n) => Ok(write_vectored_head_and_body(writer, &slice_sink.as_slice()[..n], body)?),
            Err(Http1EncodeError::BufferTooSmall) => {
                let mut vec_buf = alloc::vec::Vec::new();
                let mut vec_sink = BoundedVecSink::new(&mut vec_buf, max_head);
                let n = encode_vec(&mut vec_sink)?;
                Ok(write_vectored_head_and_body(writer, &vec_buf[..n], body)?)
            }
            Err(e) => Err(Http1WriteError::Encode(e)),
        }
    }

    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head
    /// and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    ///
    /// Returns total bytes written (head + body). Performs zero heap allocations when the encoded head
    /// fits within 1024 bytes.
    pub fn write_http1_request_vectored_version<W: Write + ?Sized>(
        writer: &mut W, method: &[u8], target: &[u8], version: u8, headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig,
    ) -> Result<usize, Http1WriteError> {
        write_encoded_head_and_body(
            writer,
            body,
            cfg.max_head,
            |s| encode_http1_request_head_version(method, target, version, headers, cfg, s),
            |s| encode_http1_request_head_version(method, target, version, headers, cfg, s),
        )
    }

    /// Validates and encodes an outbound HTTP/1.1 request head and writes it together with zero-copy
    /// `body` [`IoSlice`]s using [`Write::write_vectored`], returning total bytes written.
    #[inline]
    pub fn write_http1_request_vectored<W: Write + ?Sized>(writer: &mut W, method: &[u8], target: &[u8], headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        write_http1_request_vectored_version(writer, method, target, 1, headers, body, cfg)
    }

    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head
    /// and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    pub fn write_http1_response_vectored_version<W: Write + ?Sized>(writer: &mut W, version: u8, status: u16, headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        write_encoded_head_and_body(writer, body, cfg.max_head, |s| encode_http1_response_head_version(version, status, headers, cfg, s), |s| encode_http1_response_head_version(version, status, headers, cfg, s))
    }

    /// Validates and encodes an outbound HTTP/1.1 response head and writes it together with zero-copy
    /// `body` [`IoSlice`]s using [`Write::write_vectored`], returning total bytes written.
    #[inline]
    pub fn write_http1_response_vectored<W: Write + ?Sized>(writer: &mut W, status: u16, headers: &[(&[u8], &[u8])], body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        write_http1_response_vectored_version(writer, 1, status, headers, body, cfg)
    }

    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) request head
    /// from a [`HeaderMap`] and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    pub fn write_http1_request_map_vectored_version<W: Write + ?Sized>(
        writer: &mut W, method: &[u8], target: &[u8], version: u8, headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig,
    ) -> Result<usize, Http1WriteError> {
        write_encoded_head_and_body(
            writer,
            body,
            cfg.max_head,
            |s| encode_http1_request_head_map_version(method, target, version, headers, cfg, s),
            |s| encode_http1_request_head_map_version(method, target, version, headers, cfg, s),
        )
    }

    /// Validates and encodes an outbound HTTP/1.1 request head from a [`HeaderMap`] and writes it
    /// together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    #[inline]
    pub fn write_http1_request_map_vectored<W: Write + ?Sized>(writer: &mut W, method: &[u8], target: &[u8], headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        write_http1_request_map_vectored_version(writer, method, target, 1, headers, body, cfg)
    }

    /// Validates and encodes an outbound HTTP/1.0 (`version = 0`) or HTTP/1.1 (`version = 1`) response head
    /// from a [`HeaderMap`] and writes it together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    pub fn write_http1_response_map_vectored_version<W: Write + ?Sized>(writer: &mut W, version: u8, status: u16, headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        write_encoded_head_and_body(writer, body, cfg.max_head, |s| encode_http1_response_head_map_version(version, status, headers, cfg, s), |s| encode_http1_response_head_map_version(version, status, headers, cfg, s))
    }

    /// Validates and encodes an outbound HTTP/1.1 response head from a [`HeaderMap`] and writes it
    /// together with zero-copy `body` [`IoSlice`]s using [`Write::write_vectored`].
    #[inline]
    pub fn write_http1_response_map_vectored<W: Write + ?Sized>(writer: &mut W, status: u16, headers: &HeaderMap, body: &[IoSlice<'_>], cfg: &SecureConfig) -> Result<usize, Http1WriteError> {
        write_http1_response_map_vectored_version(writer, 1, status, headers, body, cfg)
    }
}

#[cfg(feature = "std")]
pub use vectored::{
    write_http1_request_map_vectored, write_http1_request_map_vectored_version, write_http1_request_vectored, write_http1_request_vectored_version, write_http1_response_map_vectored,
    write_http1_response_map_vectored_version, write_http1_response_vectored, write_http1_response_vectored_version, write_vectored_head_and_body, Http1WriteError,
};
