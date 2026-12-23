//! RFC 9114 §4.2/§4.3 HTTP/3 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.

use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, SecureStatus};
use marbhttp_header_secure::{host_valid, parse_content_length, validate_method, value_control_free, Header as SpanHeader, SecureConfig, SecureError, SecureOutcome, Span, TE_TOKEN_CHARS};

use crate::error::H3Error;
use crate::qpack::QpackScratch;

doc_enum! {
    /// HTTP request method category relevant to RFC 9110 §6.4.1 / RFC 9114 response body rules.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RequestMethod { "Any method other than `HEAD` or `CONNECT`." => Other; "`HEAD` (responses never carry a message body)." => Head; "`CONNECT` (2xx responses establish a tunnel with no HTTP body)." => Connect; }
}

impl RequestMethod {
    /// Categorizes an HTTP method byte slice.
    #[inline(always)]
    pub const fn from_bytes(m: &[u8]) -> Self {
        match m {
            b"HEAD" => Self::Head,
            b"CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }
}

doc_enum! {
    /// HTTP/3 body framing derived from a validated message head.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Framing {
        "Message carries no body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT`)." => NoBody;
        "Message body has an exact `content-length` in bytes." => ContentLength(u64);
        "Message body is delimited by QUIC stream `FIN` (no `content-length` header)." => StreamDelimited;
    }
}

doc_struct! {
    /// Validated HTTP/3 request head with spans indexing into the associated [`QpackScratch`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H3RequestHead {
        "Span of the `:method` pseudo-header value." => pub method: Span, "Span of `:scheme` (`None` for `CONNECT`)." => pub scheme: Option<Span>,
        "Span of `:authority`, if present." => pub authority: Option<Span>, "Span of `:path` (`None` for `CONNECT`)." => pub path: Option<Span>,
        "Span of `host` regular header, if present." => pub host: Option<Span>, "Parsed `content-length`, if present." => pub content_length: Option<u64>,
        "Start index of regular headers in [`QpackScratch::headers`]." => pub regular_start: usize, "Total number of headers." => pub header_count: usize,
    }
}

#[inline(always)]
fn write_http1_headers(headers: &[SpanHeader], buf: &[u8], out: &mut Vec<u8>) {
    for h in headers {
        out.extend_from_slice(h.name.as_slice(buf));
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value.as_slice(buf));
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

macro_rules! scratch_getters {
    ($($doc:literal => pub fn $name:ident<'a>(&$this:ident, $s:ident: &'a QpackScratch) -> $ret:ty { $body:expr };)*) => {
        $(#[doc = $doc] #[inline] pub fn $name<'a>(&$this, $s: &'a QpackScratch) -> $ret { $body })*
    };
}

impl H3RequestHead {
    scratch_getters! {
        "Returns the `:method` slice from `scratch`." => pub fn method<'a>(&self, s: &'a QpackScratch) -> &'a [u8] { self.method.as_slice(s.buffer()) };
        "Returns the `:scheme` slice from `scratch`, if present." => pub fn scheme<'a>(&self, s: &'a QpackScratch) -> Option<&'a [u8]> { self.scheme.map(|v| v.as_slice(s.buffer())) };
        "Returns the `:authority` slice from `scratch`, if present." => pub fn authority<'a>(&self, s: &'a QpackScratch) -> Option<&'a [u8]> { self.authority.map(|v| v.as_slice(s.buffer())) };
        "Returns the `:path` slice from `scratch`, if present." => pub fn path<'a>(&self, s: &'a QpackScratch) -> Option<&'a [u8]> { self.path.map(|v| v.as_slice(s.buffer())) };
        "Returns the effective host (`:authority` preferred, falling back to `host` header)." => pub fn effective_host<'a>(&self, s: &'a QpackScratch) -> Option<&'a [u8]> { self.authority.or(self.host).map(|v| v.as_slice(s.buffer())) };
        "Returns the slice of regular (non-pseudo) header spans from `scratch`." => pub fn regular_headers<'a>(&self, s: &'a QpackScratch) -> &'a [SpanHeader] { &s.headers()[self.regular_start..self.header_count] };
    }
    pub_getters! {
        "Returns the [`RequestMethod`] category for response-framing rules." => pub fn request_method(&self, scratch: &QpackScratch) -> RequestMethod { RequestMethod::from_bytes(self.method(scratch)) };
    }
    pub_getters! {
        "Returns the HTTP/3 body [`Framing`] corresponding to this validated request." => pub const fn framing(&self) -> Framing { match self.content_length { Some(cl) => Framing::ContentLength(cl), None => Framing::StreamDelimited } };
    }

    /// Serializes this validated HTTP/3 request head into an HTTP/1.1 request wire block.
    pub fn write_http1(&self, scratch: &QpackScratch, out: &mut Vec<u8>) -> Result<(), H3Error> {
        let (buf, method) = (scratch.buffer(), self.method.as_slice(scratch.buffer()));
        let target = if method == b"CONNECT" { self.authority } else { self.path }.ok_or(H3Error::InvalidPseudoHeader)?.as_slice(buf);
        for part in [method, b" ", target, b" HTTP/1.1\r\n"] {
            out.extend_from_slice(part);
        }
        if let (None, Some(auth)) = (self.host, self.authority) {
            for part in [b"host: ", auth.as_slice(buf), b"\r\n"] {
                out.extend_from_slice(part);
            }
        }
        write_http1_headers(self.regular_headers(scratch), buf, out);
        Ok(())
    }

    /// Translates this validated HTTP/3 request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header`.
    pub fn to_verified_http1(&self, scratch: &QpackScratch, cfg: &SecureConfig, out: &mut Vec<u8>) -> Result<SecureOutcome, H3Error> {
        let start = out.len();
        self.write_http1(scratch, out)?;
        match parse_request_secure(&out[start..], &mut Http1Request::default(), cfg)? {
            SecureStatus::Complete(outcome) => Ok(outcome),
            SecureStatus::Partial => Err(H3Error::Incomplete),
        }
    }
}

doc_struct! {
    /// Validated HTTP/3 response head with spans indexing into the associated [`QpackScratch`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H3ResponseHead {
        "Parsed 3-digit HTTP status code (`100..=599`)." => pub status: u16, "Parsed `content-length`, if present." => pub content_length: Option<u64>,
        "Start index of regular headers in [`QpackScratch::headers`]." => pub regular_start: usize, "Total number of headers." => pub header_count: usize,
    }
}

impl H3ResponseHead {
    scratch_getters! {
        "Returns the slice of regular (non-pseudo) header spans from `scratch`." => pub fn regular_headers<'a>(&self, s: &'a QpackScratch) -> &'a [SpanHeader] { &s.headers()[self.regular_start..self.header_count] };
    }
    pub_getters! {
        "Returns the HTTP/3 body [`Framing`] for this response given the originating [`RequestMethod`]." => pub const fn framing(&self, method: RequestMethod) -> Framing {
            if matches!(method, RequestMethod::Head) || (matches!(method, RequestMethod::Connect) && self.status >= 200 && self.status < 300) || self.status < 200 || self.status == 204 || self.status == 304 {
                Framing::NoBody
            } else if let Some(cl) = self.content_length { Framing::ContentLength(cl) } else { Framing::StreamDelimited }
        };
    }

    /// Serializes this validated HTTP/3 response head into an HTTP/1.1 response wire block.
    pub fn write_http1(&self, scratch: &QpackScratch, out: &mut Vec<u8>) -> Result<(), H3Error> {
        let s = self.status;
        out.extend_from_slice(&[b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'0' + (s / 100) as u8, b'0' + ((s / 10) % 10) as u8, b'0' + (s % 10) as u8, b' ', b'\r', b'\n']);
        write_http1_headers(self.regular_headers(scratch), scratch.buffer(), out);
        Ok(())
    }
}

const H3_NAME_LUT: [u8; 256] = {
    let (mut t, mut i) = ([2u8; 256], 0);
    while i < 256 {
        if TE_TOKEN_CHARS[i] && !(i >= b'A' as usize && i <= b'Z' as usize) {
            t[i] = if i == b'_' as usize { 1 } else { 0 };
        }
        i += 1;
    }
    t
};

const HOST_FAST_LUT: [u8; 256] = {
    let (mut t, mut i) = ([2u8; 256], 0);
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' {
            t[i] = 0;
        } else if b == b'.' {
            t[i] = 1;
        }
        i += 1;
    }
    t
};

#[inline(always)]
const fn swar_bad_ascii_range(w: u64, lo_splat: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    const ONE: u64 = 0x0101_0101_0101_0101;
    (w & HI) | (w.wrapping_sub(lo_splat) & HI) | (w.wrapping_add(ONE) & HI)
}

#[inline(always)]
const fn swar_name_word_ok(w: u64) -> bool {
    if (w & 0x8080_8080_8080_8080) != 0 {
        return false;
    }
    let is_lower = w.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !w.wrapping_add(0x0505_0505_0505_0505);
    let is_dash = !(w ^ 0x2d2d_2d2d_2d2d_2d2d).wrapping_add(0x7f7f_7f7f_7f7f_7f7f);
    ((is_lower | is_dash) & 0x8080_8080_8080_8080) == 0x8080_8080_8080_8080
}

#[inline(always)]
fn validate_h3_name_bytes(bytes: &[u8], strict_no_underscores: bool) -> Result<(), H3Error> {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= H3_NAME_LUT[b as usize];
    }
    if acc == 0 {
        return Ok(());
    }
    bail_if!((acc & 2) != 0, H3Error::InvalidHeaderName);
    if strict_no_underscores {
        Err(H3Error::HeaderSecurity(SecureError::UnderscoreInHeaderName))
    } else {
        Ok(())
    }
}

#[inline(always)]
fn validate_h3_name(name: &[u8], cfg: &SecureConfig) -> Result<(), H3Error> {
    bail_if!(name.is_empty(), H3Error::InvalidHeaderName);
    bail_if!(name.len() > cfg.max_name, H3Error::HeaderSecurity(SecureError::TooLarge));
    if let Some(&tail) = name.last_chunk::<8>() {
        let (chunks, _) = name.as_chunks::<8>();
        if swar_name_word_ok(u64::from_ne_bytes(tail)) && chunks.iter().all(|&c| swar_name_word_ok(u64::from_ne_bytes(c))) {
            return Ok(());
        }
    }
    validate_h3_name_bytes(name, cfg.strict_no_underscores)
}

#[inline(always)]
fn validate_h3_value(value: &[u8], cfg: &SecureConfig) -> Result<(), H3Error> {
    bail_if!(value.len() > cfg.max_value, H3Error::HeaderSecurity(SecureError::TooLarge));
    if let (Some(&first), Some(&last)) = (value.first(), value.last()) {
        bail_if!(matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'), H3Error::InvalidHeaderValue);
    }
    if let Some(&tail) = value.last_chunk::<8>() {
        let (chunks, _) = value.as_chunks::<8>();
        let mut bad = swar_bad_ascii_range(u64::from_ne_bytes(tail), 0x2020_2020_2020_2020);
        for &c in chunks {
            bad |= swar_bad_ascii_range(u64::from_ne_bytes(c), 0x2020_2020_2020_2020);
        }
        if bad == 0 {
            return Ok(());
        }
    } else if value.iter().all(|&b| b.wrapping_sub(0x20) < 0x5f) {
        return Ok(());
    }
    if value_control_free(value) {
        Ok(())
    } else {
        Err(H3Error::InvalidHeaderValue)
    }
}

#[inline(always)]
fn check_forbidden_h3_header(name: &[u8], value: &[u8]) -> Result<(), H3Error> {
    let forbidden = match (name.len(), name[0]) {
        (2, b't') => name == b"te" && value != b"trailers",
        (7, b'u') => name == b"upgrade",
        (10, b'c') => name == b"connection",
        (10, b'k') => name == b"keep-alive",
        (16, b'p') => name == b"proxy-connection",
        (17, b't') => name == b"transfer-encoding",
        _ => false,
    };
    if forbidden {
        Err(H3Error::ForbiddenHeader)
    } else {
        Ok(())
    }
}

#[inline(always)]
fn scheme_valid(s: &[u8]) -> bool {
    s == b"https" || s == b"http" || s.first().is_some_and(u8::is_ascii_alphabetic) && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[inline(always)]
fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), H3Error> {
    bail_if!(path.is_empty(), H3Error::InvalidPseudoHeader);
    bail_if!(path.len() > cfg.max_target, H3Error::HeaderSecurity(SecureError::TargetTooLarge));
    if path[0] != b'/' {
        return if path == b"*" && method == b"OPTIONS" { Ok(()) } else { Err(H3Error::HeaderSecurity(SecureError::MalformedRequestTarget)) };
    }
    bail_if!(path.len() > 1 && path[1] == b'/', H3Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    if let Some(&tail) = path.last_chunk::<8>() {
        let (chunks, _) = path.as_chunks::<8>();
        let mut bad = swar_bad_ascii_range(u64::from_ne_bytes(tail), 0x2121_2121_2121_2121);
        for &c in chunks {
            bad |= swar_bad_ascii_range(u64::from_ne_bytes(c), 0x2121_2121_2121_2121);
        }
        bail_if!(bad != 0, H3Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    } else {
        bail_if!(!path.iter().all(|&b| b.wrapping_sub(0x21) < 0x5e), H3Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    Ok(())
}

#[inline(always)]
fn validate_regular_header(name: &[u8], value: &[u8], static_name: bool, static_val: bool, cfg: &SecureConfig) -> Result<(), H3Error> {
    if static_name {
        bail_if!(name.len() > cfg.max_name, H3Error::HeaderSecurity(SecureError::TooLarge));
    } else {
        validate_h3_name(name, cfg)?;
        check_forbidden_h3_header(name, value)?;
    }
    if static_val {
        bail_if!(value.len() > cfg.max_value, H3Error::HeaderSecurity(SecureError::TooLarge));
        Ok(())
    } else {
        validate_h3_value(value, cfg)
    }
}

#[inline(always)]
fn fast_host_valid(value: &[u8]) -> bool {
    let n = value.len();
    if n == 0 || HOST_FAST_LUT[value[0] as usize] != 0 || value[0] == b'-' || HOST_FAST_LUT[value[n - 1] as usize] != 0 || value[n - 1] == b'-' {
        return host_valid(value);
    }
    let mut prev_dot = 0u8;
    for &b in value {
        let k = HOST_FAST_LUT[b as usize];
        if k == 0 {
            prev_dot = 0;
        } else if k == 1 && prev_dot == 0 {
            prev_dot = 1;
        } else {
            return host_valid(value);
        }
    }
    true
}

#[inline(always)]
fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), H3Error> {
    bail_if!(current.is_some(), H3Error::HeaderSecurity(SecureError::DuplicateContentLength));
    let cl = if !value.is_empty() && value.len() <= 18 && value.iter().all(u8::is_ascii_digit) {
        value.iter().fold(0u64, |acc, &b| acc * 10 + (b - b'0') as u64)
    } else {
        parse_content_length(value).ok_or(H3Error::HeaderSecurity(SecureError::MalformedContentLength))?
    };
    bail_if!(cl > cfg.max_content_length, H3Error::HeaderSecurity(SecureError::ContentLengthTooLarge));
    *current = Some(cl);
    Ok(())
}

/// Validates a QPACK-decoded HTTP/3 request field section against RFC 9114 §4.2/§4.3.1 and `marbhttp-header-secure`.
#[inline]
pub fn validate_h3_request(scratch: &QpackScratch, cfg: &SecureConfig) -> Result<H3RequestHead, H3Error> {
    let (headers, buf, (s_name, s_val)) = (scratch.headers(), scratch.buffer(), scratch.static_masks());
    bail_if!(headers.len() > cfg.max_headers, H3Error::HeaderSecurity(SecureError::TooLarge));
    let (mut method, mut scheme, mut authority, mut path, mut host, mut content_length) = (None, None, None, None, None, None);
    let mut idx = 0usize;
    while idx < headers.len() {
        let h = headers[idx];
        let name = h.name.as_slice(buf);
        if name.first() != Some(&b':') {
            break;
        }
        let value = h.value.as_slice(buf);
        match (name.len(), name.get(1).copied().unwrap_or(0)) {
            (7, b'm') if name == b":method" && method.is_none() => {
                if !matches!(value, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") || value.len() > cfg.max_value {
                    validate_h3_value(value, cfg)?;
                    validate_method(buf, h.value, cfg)?;
                }
                method = Some(h.value);
            }
            (7, b's') if name == b":scheme" && scheme.is_none() => {
                if (value != b"https" && value != b"http") || value.len() > cfg.max_value {
                    validate_h3_value(value, cfg)?;
                    bail_if!(!scheme_valid(value), H3Error::InvalidPseudoHeader);
                }
                scheme = Some(h.value);
            }
            (10, b'a') if name == b":authority" && authority.is_none() => {
                bail_if!(value.len() > cfg.max_value, H3Error::HeaderSecurity(SecureError::TooLarge));
                if !fast_host_valid(value) {
                    validate_h3_value(value, cfg)?;
                    return Err(H3Error::HeaderSecurity(SecureError::MalformedHost));
                }
                authority = Some(h.value);
            }
            (5, b'p') if name == b":path" && path.is_none() => {
                bail_if!(value.len() > cfg.max_value, H3Error::HeaderSecurity(SecureError::TooLarge));
                path = Some(h.value);
            }
            _ => return Err(H3Error::InvalidPseudoHeader),
        }
        idx += 1;
    }
    let regular_start = idx;
    while idx < headers.len() {
        let h = headers[idx];
        let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
        let bit = if idx < 64 { 1u64 << idx } else { 0 };
        let is_sn = (s_name & bit) != 0;
        if !is_sn {
            bail_if!(name.first() == Some(&b':'), H3Error::InvalidPseudoHeader);
        }
        validate_regular_header(name, value, is_sn, (s_val & bit) != 0, cfg)?;
        match (name.len(), name[0]) {
            (4, b'h') if name == b"host" => {
                bail_if!(host.is_some(), H3Error::HeaderSecurity(SecureError::DuplicateHost));
                bail_if!(!fast_host_valid(value), H3Error::HeaderSecurity(SecureError::MalformedHost));
                host = Some(h.value);
            }
            (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut content_length, cfg)?,
            _ => {}
        }
        idx += 1;
    }
    let method_span = method.ok_or(H3Error::InvalidPseudoHeader)?;
    let method_bytes = method_span.as_slice(buf);
    if method_bytes == b"CONNECT" {
        bail_if!(authority.is_none() || scheme.is_some() || path.is_some(), H3Error::InvalidPseudoHeader);
        bail_if!(content_length.is_some(), H3Error::HeaderSecurity(SecureError::UnexpectedBody));
    } else {
        bail_if!(scheme.is_none(), H3Error::InvalidPseudoHeader);
        path_valid(path.ok_or(H3Error::InvalidPseudoHeader)?.as_slice(buf), method_bytes, cfg)?;
    }
    if let (Some(a), Some(h)) = (authority, host) {
        bail_if!(!a.as_slice(buf).eq_ignore_ascii_case(h.as_slice(buf)), H3Error::HeaderSecurity(SecureError::HostAuthorityMismatch));
    }
    Ok(H3RequestHead { method: method_span, scheme, authority, path, host, content_length, regular_start, header_count: headers.len() })
}

#[inline]
fn parse_status(v: &[u8]) -> Option<u16> {
    let &[a, b, c] = v else { return None };
    let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
    (d0 != 0 && d0 <= 5 && d1 <= 9 && d2 <= 9).then_some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
}

/// Validates a QPACK-decoded HTTP/3 response field section against RFC 9114 §4.2/§4.3.2 and `marbhttp-header-secure`.
#[inline]
pub fn validate_h3_response(scratch: &QpackScratch, cfg: &SecureConfig) -> Result<H3ResponseHead, H3Error> {
    let (headers, buf, (s_name, s_val)) = (scratch.headers(), scratch.buffer(), scratch.static_masks());
    bail_if!(headers.len() > cfg.max_headers, H3Error::HeaderSecurity(SecureError::TooLarge));
    let (mut status, mut content_length, mut in_pseudo, mut regular_start) = (None, None, true, headers.len());
    for (idx, h) in headers.iter().enumerate() {
        let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
        if name.first() == Some(&b':') {
            bail_if!(!in_pseudo || name != b":status" || status.is_some(), H3Error::InvalidPseudoHeader);
            validate_h3_value(value, cfg)?;
            status = Some(parse_status(value).ok_or(H3Error::InvalidPseudoHeader)?);
            continue;
        }
        if in_pseudo {
            (in_pseudo, regular_start) = (false, idx);
        }
        let bit = if idx < 64 { 1u64 << idx } else { 0 };
        validate_regular_header(name, value, (s_name & bit) != 0, (s_val & bit) != 0, cfg)?;
        if name == b"content-length" {
            parse_cl_checked(value, &mut content_length, cfg)?;
        }
    }
    let code = status.ok_or(H3Error::InvalidPseudoHeader)?;
    bail_if!((code < 200 || code == 204) && content_length.is_some(), H3Error::HeaderSecurity(SecureError::UnexpectedBody));
    Ok(H3ResponseHead { status: code, content_length, regular_start, header_count: headers.len() })
}

/// Validates a QPACK-decoded HTTP/3 trailing header block (RFC 9114 §4.1).
#[inline]
pub fn validate_h3_trailers(scratch: &QpackScratch, cfg: &SecureConfig) -> Result<(), H3Error> {
    let (headers, buf, (s_name, s_val)) = (scratch.headers(), scratch.buffer(), scratch.static_masks());
    bail_if!(headers.len() > cfg.max_headers, H3Error::HeaderSecurity(SecureError::TooLarge));
    for (idx, h) in headers.iter().enumerate() {
        let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
        bail_if!(name.first() == Some(&b':'), H3Error::InvalidPseudoHeader);
        let bit = if idx < 64 { 1u64 << idx } else { 0 };
        validate_regular_header(name, value, (s_name & bit) != 0, (s_val & bit) != 0, cfg)?;
        bail_if!(matches!(name, b"host" | b"content-length"), H3Error::ForbiddenHeader);
    }
    Ok(())
}
