//! RFC 9114 §4.2/§4.3 HTTP/3 header validation integrated with `marbhttp-header-secure`
//! and `marbhttp-header`.

use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, SecureStatus};
use marbhttp_header_secure::{host_valid, parse_content_length, validate_method, value_control_free, Header as SpanHeader, SecureConfig, SecureError, SecureOutcome, Span, TE_TOKEN_CHARS};

use crate::error::H3Error;
use crate::qpack::QpackScratch;

/// HTTP request method category relevant to RFC 9110 §6.4.1 / RFC 9114 response body rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestMethod {
    /// Any method other than `HEAD` or `CONNECT`.
    Other,
    /// `HEAD` (responses never carry a message body).
    Head,
    /// `CONNECT` (2xx responses establish a tunnel with no HTTP body).
    Connect,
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

/// HTTP/3 body framing derived from a validated message head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// Message carries no body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT`).
    NoBody,
    /// Message body has an exact `content-length` in bytes.
    ContentLength(u64),
    /// Message body is delimited by QUIC stream `FIN` (no `content-length` header).
    StreamDelimited,
}

/// Validated HTTP/3 request head with spans indexing into the associated [`QpackScratch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H3RequestHead {
    /// Span of the `:method` pseudo-header value.
    pub method: Span,
    /// Span of the `:scheme` pseudo-header value (`None` for `CONNECT`).
    pub scheme: Option<Span>,
    /// Span of the `:authority` pseudo-header value, if present.
    pub authority: Option<Span>,
    /// Span of the `:path` pseudo-header value (`None` for `CONNECT`).
    pub path: Option<Span>,
    /// Span of the `host` regular header value, if present.
    pub host: Option<Span>,
    /// Parsed `content-length` value, if present.
    pub content_length: Option<u64>,
    /// Start index of regular (non-pseudo) headers in [`QpackScratch::headers`].
    pub regular_start: usize,
    /// Total number of headers (pseudo + regular) in the field section.
    pub header_count: usize,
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

impl H3RequestHead {
    /// Returns the `:method` slice from `scratch`.
    #[inline]
    pub fn method<'a>(&self, scratch: &'a QpackScratch) -> &'a [u8] {
        self.method.as_slice(scratch.buffer())
    }

    /// Returns the `:scheme` slice from `scratch`, if present.
    #[inline]
    pub fn scheme<'a>(&self, scratch: &'a QpackScratch) -> Option<&'a [u8]> {
        self.scheme.map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the `:authority` slice from `scratch`, if present.
    #[inline]
    pub fn authority<'a>(&self, scratch: &'a QpackScratch) -> Option<&'a [u8]> {
        self.authority.map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the `:path` slice from `scratch`, if present.
    #[inline]
    pub fn path<'a>(&self, scratch: &'a QpackScratch) -> Option<&'a [u8]> {
        self.path.map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the effective host (`:authority` preferred, falling back to `host` header).
    #[inline]
    pub fn effective_host<'a>(&self, scratch: &'a QpackScratch) -> Option<&'a [u8]> {
        self.authority.or(self.host).map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the slice of regular (non-pseudo) header spans from `scratch`.
    #[inline]
    pub fn regular_headers<'a>(&self, scratch: &'a QpackScratch) -> &'a [SpanHeader] {
        &scratch.headers()[self.regular_start..self.header_count]
    }

    /// Returns the [`RequestMethod`] category for response-framing rules.
    #[inline]
    pub fn request_method(&self, scratch: &QpackScratch) -> RequestMethod {
        RequestMethod::from_bytes(self.method(scratch))
    }

    /// Returns the HTTP/3 body [`Framing`] corresponding to this validated request.
    #[inline]
    pub const fn framing(&self) -> Framing {
        match self.content_length {
            Some(cl) => Framing::ContentLength(cl),
            None => Framing::StreamDelimited,
        }
    }

    /// Serializes this validated HTTP/3 request head into an HTTP/1.1 request wire block.
    pub fn write_http1(&self, scratch: &QpackScratch, out: &mut Vec<u8>) -> Result<(), H3Error> {
        let buf = scratch.buffer();
        let method = self.method.as_slice(buf);
        let target = if method == b"CONNECT" { self.authority } else { self.path }.ok_or(H3Error::InvalidPseudoHeader)?.as_slice(buf);
        out.extend_from_slice(method);
        out.push(b' ');
        out.extend_from_slice(target);
        out.extend_from_slice(b" HTTP/1.1\r\n");
        if self.host.is_none() {
            if let Some(auth) = self.authority {
                out.extend_from_slice(b"host: ");
                out.extend_from_slice(auth.as_slice(buf));
                out.extend_from_slice(b"\r\n");
            }
        }
        write_http1_headers(self.regular_headers(scratch), buf, out);
        Ok(())
    }

    /// Translates this validated HTTP/3 request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header`.
    pub fn to_verified_http1(&self, scratch: &QpackScratch, cfg: &SecureConfig, out: &mut Vec<u8>) -> Result<SecureOutcome, H3Error> {
        let start = out.len();
        self.write_http1(scratch, out)?;
        let mut req = Http1Request::default();
        match parse_request_secure(&out[start..], &mut req, cfg)? {
            SecureStatus::Complete(outcome) => Ok(outcome),
            SecureStatus::Partial => Err(H3Error::Incomplete),
        }
    }
}

/// Validated HTTP/3 response head with spans indexing into the associated [`QpackScratch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H3ResponseHead {
    /// Parsed 3-digit HTTP status code (`100..=599`).
    pub status: u16,
    /// Parsed `content-length` value, if present.
    pub content_length: Option<u64>,
    /// Start index of regular (non-pseudo) headers in [`QpackScratch::headers`].
    pub regular_start: usize,
    /// Total number of headers (pseudo + regular) in the field section.
    pub header_count: usize,
}

impl H3ResponseHead {
    /// Returns the slice of regular (non-pseudo) header spans from `scratch`.
    #[inline]
    pub fn regular_headers<'a>(&self, scratch: &'a QpackScratch) -> &'a [SpanHeader] {
        &scratch.headers()[self.regular_start..self.header_count]
    }

    /// Returns the HTTP/3 body [`Framing`] for this response given the originating [`RequestMethod`].
    #[inline]
    pub const fn framing(&self, method: RequestMethod) -> Framing {
        if matches!(method, RequestMethod::Head) || (matches!(method, RequestMethod::Connect) && self.status >= 200 && self.status < 300) || self.status < 200 || self.status == 204 || self.status == 304 {
            return Framing::NoBody;
        }
        match self.content_length {
            Some(cl) => Framing::ContentLength(cl),
            None => Framing::StreamDelimited,
        }
    }

    /// Serializes this validated HTTP/3 response head into an HTTP/1.1 response wire block.
    pub fn write_http1(&self, scratch: &QpackScratch, out: &mut Vec<u8>) -> Result<(), H3Error> {
        let s = self.status;
        out.extend_from_slice(&[b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'0' + (s / 100) as u8, b'0' + ((s / 10) % 10) as u8, b'0' + (s % 10) as u8, b' ', b'\r', b'\n']);
        write_http1_headers(self.regular_headers(scratch), scratch.buffer(), out);
        Ok(())
    }
}

/// Bitmask LUT for lowercase RFC 9110 tchar validation: `0` = valid lowercase tchar (non-`_`),
/// `1` = `_`, `2` = invalid/uppercase.
const H3_NAME_LUT: [u8; 256] = {
    let mut t = [2u8; 256];
    let mut i = 0;
    while i < 256 {
        if TE_TOKEN_CHARS[i] && !(i >= b'A' as usize && i <= b'Z' as usize) {
            t[i] = if i == b'_' as usize { 1 } else { 0 };
        }
        i += 1;
    }
    t
};

/// SWAR check: returns `true` if all bytes in `w` are in `lo..=0x7E` (printable ASCII range).
#[inline(always)]
const fn swar_in_ascii_range(w: u64, lo_splat: u64) -> bool {
    const HI: u64 = 0x8080_8080_8080_8080;
    const ONE: u64 = 0x0101_0101_0101_0101;
    ((w & HI) | (w.wrapping_sub(lo_splat) & HI) | (w.wrapping_add(ONE) & HI)) == 0
}

/// Validates a regular HTTP/3 header name (RFC 9114 §4.2 + `marbhttp-header-secure`).
#[inline(always)]
fn validate_h3_name(name: &[u8], cfg: &SecureConfig) -> Result<(), H3Error> {
    if name.is_empty() {
        return Err(H3Error::InvalidHeaderName);
    }
    if name.len() > cfg.max_name {
        return Err(H3Error::HeaderSecurity(SecureError::TooLarge));
    }
    let mut acc = 0u8;
    let (chunks, rem) = name.as_chunks::<4>();
    for c in chunks {
        acc |= H3_NAME_LUT[c[0] as usize] | H3_NAME_LUT[c[1] as usize] | H3_NAME_LUT[c[2] as usize] | H3_NAME_LUT[c[3] as usize];
    }
    for &b in rem {
        acc |= H3_NAME_LUT[b as usize];
    }
    if acc == 0 {
        return Ok(());
    }
    if (acc & 2) != 0 {
        return Err(H3Error::InvalidHeaderName);
    }
    if cfg.strict_no_underscores {
        return Err(H3Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
    }
    Ok(())
}

/// Validates an HTTP/3 header value (RFC 9114 §4.2 + `marbhttp-header-secure::value_control_free`).
#[inline(always)]
fn validate_h3_value(value: &[u8], cfg: &SecureConfig) -> Result<(), H3Error> {
    if value.len() > cfg.max_value {
        return Err(H3Error::HeaderSecurity(SecureError::TooLarge));
    }
    if let (Some(&first), Some(&last)) = (value.first(), value.last()) {
        if matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t') {
            return Err(H3Error::InvalidHeaderValue);
        }
    }
    let (chunks, rem) = value.as_chunks::<8>();
    if chunks.iter().all(|&c| swar_in_ascii_range(u64::from_ne_bytes(c), 0x2020_2020_2020_2020)) && rem.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e)) == 0 {
        return Ok(());
    }
    if !value_control_free(value) {
        return Err(H3Error::InvalidHeaderValue);
    }
    Ok(())
}

/// Rejects RFC 9114 §4.2 forbidden HTTP/1.1 connection-specific headers and non-`"trailers"` `te`.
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

/// Validates an HTTP/3 `:scheme` pseudo-header value (RFC 3986 §3.1).
#[inline(always)]
fn scheme_valid(s: &[u8]) -> bool {
    if s == b"https" || s == b"http" {
        return true;
    }
    let Some(&first) = s.first() else {
        return false;
    };
    first.is_ascii_alphabetic() && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Validates an HTTP/3 `:path` pseudo-header value (RFC 9114 §4.3.1).
#[inline(always)]
fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), H3Error> {
    if path.is_empty() {
        return Err(H3Error::InvalidPseudoHeader);
    }
    if path.len() > cfg.max_target {
        return Err(H3Error::HeaderSecurity(SecureError::TargetTooLarge));
    }
    if path[0] != b'/' {
        if path == b"*" && method == b"OPTIONS" {
            return Ok(());
        }
        return Err(H3Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    if path.len() > 1 && path[1] == b'/' {
        return Err(H3Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    let (chunks, rem) = path.as_chunks::<8>();
    if !chunks.iter().all(|&c| swar_in_ascii_range(u64::from_ne_bytes(c), 0x2121_2121_2121_2121)) || rem.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x21).saturating_sub(0x5d)) != 0 {
        return Err(H3Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    Ok(())
}

#[inline(always)]
fn validate_regular_header(name: &[u8], value: &[u8], cfg: &SecureConfig) -> Result<(), H3Error> {
    validate_h3_name(name, cfg)?;
    validate_h3_value(value, cfg)?;
    check_forbidden_h3_header(name, value)
}

#[inline(always)]
fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), H3Error> {
    if current.is_some() {
        return Err(H3Error::HeaderSecurity(SecureError::DuplicateContentLength));
    }
    let cl = parse_content_length(value).ok_or(H3Error::HeaderSecurity(SecureError::MalformedContentLength))?;
    if cl > cfg.max_content_length {
        return Err(H3Error::HeaderSecurity(SecureError::ContentLengthTooLarge));
    }
    *current = Some(cl);
    Ok(())
}

/// Validates a QPACK-decoded HTTP/3 request field section against RFC 9114 §4.2/§4.3.1
/// and `marbhttp-header-secure` security policies (CWE-444 / CWE-113 smuggling protection).
#[inline]
pub fn validate_h3_request(scratch: &QpackScratch, cfg: &SecureConfig) -> Result<H3RequestHead, H3Error> {
    let headers = scratch.headers();
    let buf = scratch.buffer();
    if headers.len() > cfg.max_headers {
        return Err(H3Error::HeaderSecurity(SecureError::TooLarge));
    }
    let (mut method, mut scheme, mut authority, mut path, mut host) = (None, None, None, None, None);
    let mut content_length: Option<u64> = None;
    let mut in_pseudo = true;
    let mut regular_start = headers.len();

    for (idx, h) in headers.iter().enumerate() {
        let name = h.name.as_slice(buf);
        let value = h.value.as_slice(buf);

        if name.first() == Some(&b':') {
            if !in_pseudo {
                return Err(H3Error::InvalidPseudoHeader);
            }
            match name {
                b":method" => {
                    if method.is_some() {
                        return Err(H3Error::InvalidPseudoHeader);
                    }
                    let common = matches!(value, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT");
                    if !common || value.len() > cfg.max_value {
                        validate_h3_value(value, cfg)?;
                        validate_method(buf, h.value, cfg)?;
                    }
                    method = Some(h.value);
                }
                b":scheme" => {
                    if scheme.is_some() {
                        return Err(H3Error::InvalidPseudoHeader);
                    }
                    if (value != b"https" && value != b"http") || value.len() > cfg.max_value {
                        validate_h3_value(value, cfg)?;
                        if !scheme_valid(value) {
                            return Err(H3Error::InvalidPseudoHeader);
                        }
                    }
                    scheme = Some(h.value);
                }
                b":authority" => {
                    if authority.is_some() {
                        return Err(H3Error::InvalidPseudoHeader);
                    }
                    if value.len() > cfg.max_value {
                        return Err(H3Error::HeaderSecurity(SecureError::TooLarge));
                    }
                    if !host_valid(value) {
                        validate_h3_value(value, cfg)?;
                        return Err(H3Error::HeaderSecurity(SecureError::MalformedHost));
                    }
                    authority = Some(h.value);
                }
                b":path" => {
                    if path.is_some() {
                        return Err(H3Error::InvalidPseudoHeader);
                    }
                    if value.len() > cfg.max_value {
                        return Err(H3Error::HeaderSecurity(SecureError::TooLarge));
                    }
                    path = Some(h.value);
                }
                _ => return Err(H3Error::InvalidPseudoHeader),
            }
            continue;
        }

        if in_pseudo {
            in_pseudo = false;
            regular_start = idx;
        }
        validate_regular_header(name, value, cfg)?;
        match (name.len(), name[0]) {
            (4, b'h') if name == b"host" => {
                if host.is_some() {
                    return Err(H3Error::HeaderSecurity(SecureError::DuplicateHost));
                }
                if !host_valid(value) {
                    return Err(H3Error::HeaderSecurity(SecureError::MalformedHost));
                }
                host = Some(h.value);
            }
            (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut content_length, cfg)?,
            _ => {}
        }
    }

    let method_span = method.ok_or(H3Error::InvalidPseudoHeader)?;
    let method_bytes = method_span.as_slice(buf);
    if method_bytes == b"CONNECT" {
        if authority.is_none() || scheme.is_some() || path.is_some() {
            return Err(H3Error::InvalidPseudoHeader);
        }
        if content_length.is_some() {
            return Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody));
        }
    } else {
        if scheme.is_none() {
            return Err(H3Error::InvalidPseudoHeader);
        }
        path_valid(path.ok_or(H3Error::InvalidPseudoHeader)?.as_slice(buf), method_bytes, cfg)?;
    }

    if let (Some(auth_span), Some(host_span)) = (authority, host) {
        if !auth_span.as_slice(buf).eq_ignore_ascii_case(host_span.as_slice(buf)) {
            return Err(H3Error::HeaderSecurity(SecureError::HostAuthorityMismatch));
        }
    }
    Ok(H3RequestHead { method: method_span, scheme, authority, path, host, content_length, regular_start, header_count: headers.len() })
}

/// Parses a 3-digit HTTP/3 `:status` pseudo-header (`100..=599`).
#[inline]
fn parse_status(v: &[u8]) -> Option<u16> {
    if v.len() != 3 {
        return None;
    }
    let (d0, d1, d2) = (v[0].wrapping_sub(b'0'), v[1].wrapping_sub(b'0'), v[2].wrapping_sub(b'0'));
    if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 {
        return None;
    }
    Some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
}

/// Validates a QPACK-decoded HTTP/3 response field section against RFC 9114 §4.2/§4.3.2
/// and `marbhttp-header-secure` security policies.
#[inline]
pub fn validate_h3_response(scratch: &QpackScratch, cfg: &SecureConfig) -> Result<H3ResponseHead, H3Error> {
    let headers = scratch.headers();
    let buf = scratch.buffer();
    if headers.len() > cfg.max_headers {
        return Err(H3Error::HeaderSecurity(SecureError::TooLarge));
    }
    let mut status: Option<u16> = None;
    let mut content_length: Option<u64> = None;
    let mut in_pseudo = true;
    let mut regular_start = headers.len();

    for (idx, h) in headers.iter().enumerate() {
        let name = h.name.as_slice(buf);
        let value = h.value.as_slice(buf);
        if name.first() == Some(&b':') {
            if !in_pseudo || name != b":status" || status.is_some() {
                return Err(H3Error::InvalidPseudoHeader);
            }
            validate_h3_value(value, cfg)?;
            status = Some(parse_status(value).ok_or(H3Error::InvalidPseudoHeader)?);
            continue;
        }
        if in_pseudo {
            in_pseudo = false;
            regular_start = idx;
        }
        validate_regular_header(name, value, cfg)?;
        if name == b"content-length" {
            parse_cl_checked(value, &mut content_length, cfg)?;
        }
    }

    let code = status.ok_or(H3Error::InvalidPseudoHeader)?;
    if (code < 200 || code == 204) && content_length.is_some() {
        return Err(H3Error::HeaderSecurity(SecureError::UnexpectedBody));
    }
    Ok(H3ResponseHead { status: code, content_length, regular_start, header_count: headers.len() })
}

/// Validates a QPACK-decoded HTTP/3 trailing header block (RFC 9114 §4.1).
#[inline]
pub fn validate_h3_trailers(scratch: &QpackScratch, cfg: &SecureConfig) -> Result<(), H3Error> {
    let headers = scratch.headers();
    let buf = scratch.buffer();
    if headers.len() > cfg.max_headers {
        return Err(H3Error::HeaderSecurity(SecureError::TooLarge));
    }
    for h in headers {
        let name = h.name.as_slice(buf);
        let value = h.value.as_slice(buf);
        if name.first() == Some(&b':') {
            return Err(H3Error::InvalidPseudoHeader);
        }
        validate_regular_header(name, value, cfg)?;
        if matches!(name, b"host" | b"content-length") {
            return Err(H3Error::ForbiddenHeader);
        }
    }
    Ok(())
}
