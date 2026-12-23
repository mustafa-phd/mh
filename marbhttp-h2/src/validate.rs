//! RFC 9113 §8.2/§8.3 HTTP/2 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.

use alloc::vec::Vec;
use core::fmt::Write as _;
use marbhttp_body::{Framing, RequestMethod};
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, SecureStatus};
use marbhttp_header_secure::{host_valid, parse_content_length, validate_method, value_control_free, Header as SpanHeader, SecureConfig, SecureError, SecureOutcome, Span, TE_TOKEN_CHARS};

use crate::error::H2Error;
use crate::hpack::HeaderBlockScratch;

/// Validated HTTP/2 request head with spans indexing into the associated [`HeaderBlockScratch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H2RequestHead {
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
    /// Start index of regular (non-pseudo) headers in [`HeaderBlockScratch::headers`].
    pub regular_start: usize,
    /// Total number of headers (pseudo + regular) in the block.
    pub header_count: usize,
}

impl H2RequestHead {
    /// Returns the `:method` slice from `scratch`.
    #[inline]
    pub fn method<'a>(&self, scratch: &'a HeaderBlockScratch) -> &'a [u8] {
        self.method.as_slice(scratch.buffer())
    }

    /// Returns the `:scheme` slice from `scratch`, if present.
    #[inline]
    pub fn scheme<'a>(&self, scratch: &'a HeaderBlockScratch) -> Option<&'a [u8]> {
        self.scheme.map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the `:authority` slice from `scratch`, if present.
    #[inline]
    pub fn authority<'a>(&self, scratch: &'a HeaderBlockScratch) -> Option<&'a [u8]> {
        self.authority.map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the `:path` slice from `scratch`, if present.
    #[inline]
    pub fn path<'a>(&self, scratch: &'a HeaderBlockScratch) -> Option<&'a [u8]> {
        self.path.map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the effective host (`:authority` preferred, falling back to `host` header).
    #[inline]
    pub fn effective_host<'a>(&self, scratch: &'a HeaderBlockScratch) -> Option<&'a [u8]> {
        self.authority.or(self.host).map(|s| s.as_slice(scratch.buffer()))
    }

    /// Returns the slice of regular (non-pseudo) header spans from `scratch`.
    #[inline]
    pub fn regular_headers<'a>(&self, scratch: &'a HeaderBlockScratch) -> &'a [SpanHeader] {
        &scratch.headers()[self.regular_start..self.header_count]
    }

    /// Returns the [`RequestMethod`] category for `marbhttp-body` framing interoperability.
    #[inline]
    pub fn request_method(&self, scratch: &HeaderBlockScratch) -> RequestMethod {
        RequestMethod::from_bytes(self.method(scratch))
    }

    /// Returns the HTTP body [`Framing`] corresponding to this validated HTTP/2 request.
    #[inline]
    pub const fn framing(&self) -> Framing {
        match self.content_length {
            Some(cl) => Framing::ContentLength(cl),
            None => Framing::CloseDelimited,
        }
    }

    /// Serializes this validated HTTP/2 request head into an HTTP/1.1 request wire block.
    ///
    /// Maps `:method` + `:path` (or `:authority` for `CONNECT`) to the HTTP/1.1 request line,
    /// synthesizes a `host` header from `:authority` when absent, and emits all regular headers.
    pub fn write_http1(&self, scratch: &HeaderBlockScratch, out: &mut Vec<u8>) -> Result<(), H2Error> {
        let buf = scratch.buffer();
        let method = self.method.as_slice(buf);
        let target = if method == b"CONNECT" { self.authority.ok_or(H2Error::InvalidPseudoHeader)?.as_slice(buf) } else { self.path.ok_or(H2Error::InvalidPseudoHeader)?.as_slice(buf) };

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

        for h in self.regular_headers(scratch) {
            out.extend_from_slice(h.name.as_slice(buf));
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.as_slice(buf));
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// Translates this validated HTTP/2 request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header`.
    pub fn to_verified_http1(&self, scratch: &HeaderBlockScratch, cfg: &SecureConfig, out: &mut Vec<u8>) -> Result<SecureOutcome, H2Error> {
        let start = out.len();
        self.write_http1(scratch, out)?;
        let mut req = Http1Request::default();
        match parse_request_secure(&out[start..], &mut req, cfg)? {
            SecureStatus::Complete(outcome) => Ok(outcome),
            SecureStatus::Partial => Err(H2Error::Incomplete),
        }
    }
}

/// Validated HTTP/2 response head with spans indexing into the associated [`HeaderBlockScratch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H2ResponseHead {
    /// Parsed 3-digit HTTP status code (`100..=599`).
    pub status: u16,
    /// Parsed `content-length` value, if present.
    pub content_length: Option<u64>,
    /// Start index of regular (non-pseudo) headers in [`HeaderBlockScratch::headers`].
    pub regular_start: usize,
    /// Total number of headers (pseudo + regular) in the block.
    pub header_count: usize,
}

impl H2ResponseHead {
    /// Returns the slice of regular (non-pseudo) header spans from `scratch`.
    #[inline]
    pub fn regular_headers<'a>(&self, scratch: &'a HeaderBlockScratch) -> &'a [SpanHeader] {
        &scratch.headers()[self.regular_start..self.header_count]
    }

    /// Serializes this validated HTTP/2 response head into an HTTP/1.1 response wire block.
    pub fn write_http1(&self, scratch: &HeaderBlockScratch, out: &mut Vec<u8>) -> Result<(), H2Error> {
        let buf = scratch.buffer();
        let mut line = alloc::string::String::with_capacity(20);
        let _ = write!(line, "HTTP/1.1 {} \r\n", self.status);
        out.extend_from_slice(line.as_bytes());
        for h in self.regular_headers(scratch) {
            out.extend_from_slice(h.name.as_slice(buf));
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.as_slice(buf));
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    }
}

/// Validates a regular HTTP/2 header name (RFC 9113 §8.2.1 + `marbhttp-header-secure`).
#[inline]
fn validate_h2_name(name: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
    if name.is_empty() {
        return Err(H2Error::InvalidHeaderName);
    }
    if name.len() > cfg.max_name {
        return Err(H2Error::HeaderSecurity(SecureError::TooLarge));
    }
    for &b in name {
        if b.is_ascii_uppercase() || !TE_TOKEN_CHARS[b as usize] {
            return Err(H2Error::InvalidHeaderName);
        }
        if b == b'_' && cfg.strict_no_underscores {
            return Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        }
    }
    Ok(())
}

/// Validates an HTTP/2 header value (RFC 9113 §8.2.1 + `marbhttp-header-secure::value_control_free`).
#[inline]
fn validate_h2_value(value: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
    if value.len() > cfg.max_value {
        return Err(H2Error::HeaderSecurity(SecureError::TooLarge));
    }
    if !value_control_free(value) {
        return Err(H2Error::InvalidHeaderValue);
    }
    if let (Some(&first), Some(&last)) = (value.first(), value.last()) {
        if matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t') {
            return Err(H2Error::InvalidHeaderValue);
        }
    }
    Ok(())
}

/// Rejects RFC 9113 §8.2.2 forbidden connection-specific headers and non-`"trailers"` `te`.
#[inline]
fn check_forbidden_h2_header(name: &[u8], value: &[u8]) -> Result<(), H2Error> {
    match name {
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => Err(H2Error::ForbiddenHeader),
        b"te" if value != b"trailers" => Err(H2Error::ForbiddenHeader),
        _ => Ok(()),
    }
}

/// Validates an HTTP/2 `:scheme` pseudo-header value (RFC 3986 §3.1).
#[inline]
fn scheme_valid(s: &[u8]) -> bool {
    let Some(&first) = s.first() else {
        return false;
    };
    first.is_ascii_alphabetic() && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Validates an HTTP/2 `:path` pseudo-header value (RFC 9113 §8.3.1).
#[inline]
fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
    if path.is_empty() {
        return Err(H2Error::InvalidPseudoHeader);
    }
    if path.len() > cfg.max_target {
        return Err(H2Error::HeaderSecurity(SecureError::TargetTooLarge));
    }
    if path == b"*" {
        if method == b"OPTIONS" {
            return Ok(());
        }
        return Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    if path[0] != b'/' || (path.len() > 1 && path[1] == b'/') {
        return Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    if !path.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    }
    Ok(())
}

/// Validates an HPACK-decoded HTTP/2 request header block against RFC 9113 §8.2/§8.3.1
/// and `marbhttp-header-secure` security policies.
pub fn validate_h2_request(scratch: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<H2RequestHead, H2Error> {
    let headers = scratch.headers();
    let buf = scratch.buffer();

    if headers.len() > cfg.max_headers {
        return Err(H2Error::HeaderSecurity(SecureError::TooLarge));
    }

    let mut method: Option<Span> = None;
    let mut scheme: Option<Span> = None;
    let mut authority: Option<Span> = None;
    let mut path: Option<Span> = None;
    let mut host: Option<Span> = None;
    let mut content_length: Option<u64> = None;
    let mut in_pseudo = true;
    let mut regular_start = headers.len();

    for (idx, h) in headers.iter().enumerate() {
        let name = h.name.as_slice(buf);
        let value = h.value.as_slice(buf);

        if name.first() == Some(&b':') {
            if !in_pseudo {
                return Err(H2Error::InvalidPseudoHeader);
            }
            validate_h2_value(value, cfg)?;
            match name {
                b":method" => {
                    if method.is_some() {
                        return Err(H2Error::InvalidPseudoHeader);
                    }
                    validate_method(buf, h.value, cfg)?;
                    method = Some(h.value);
                }
                b":scheme" => {
                    if scheme.is_some() || !scheme_valid(value) {
                        return Err(H2Error::InvalidPseudoHeader);
                    }
                    scheme = Some(h.value);
                }
                b":authority" => {
                    if authority.is_some() {
                        return Err(H2Error::InvalidPseudoHeader);
                    }
                    if !host_valid(value) {
                        return Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
                    }
                    authority = Some(h.value);
                }
                b":path" => {
                    if path.is_some() {
                        return Err(H2Error::InvalidPseudoHeader);
                    }
                    path = Some(h.value);
                }
                _ => return Err(H2Error::InvalidPseudoHeader),
            }
            continue;
        }

        if in_pseudo {
            in_pseudo = false;
            regular_start = idx;
        }

        validate_h2_name(name, cfg)?;
        validate_h2_value(value, cfg)?;
        check_forbidden_h2_header(name, value)?;

        match name {
            b"host" => {
                if host.is_some() {
                    return Err(H2Error::HeaderSecurity(SecureError::DuplicateHost));
                }
                if !host_valid(value) {
                    return Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
                }
                host = Some(h.value);
            }
            b"content-length" => {
                if content_length.is_some() {
                    return Err(H2Error::HeaderSecurity(SecureError::DuplicateContentLength));
                }
                let cl = parse_content_length(value).ok_or(H2Error::HeaderSecurity(SecureError::MalformedContentLength))?;
                if cl > cfg.max_content_length {
                    return Err(H2Error::HeaderSecurity(SecureError::ContentLengthTooLarge));
                }
                content_length = Some(cl);
            }
            _ => {}
        }
    }

    let method_span = method.ok_or(H2Error::InvalidPseudoHeader)?;
    let method_bytes = method_span.as_slice(buf);

    if method_bytes == b"CONNECT" {
        if authority.is_none() || scheme.is_some() || path.is_some() {
            return Err(H2Error::InvalidPseudoHeader);
        }
        if content_length.is_some() {
            return Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
        }
    } else {
        if scheme.is_none() {
            return Err(H2Error::InvalidPseudoHeader);
        }
        let path_span = path.ok_or(H2Error::InvalidPseudoHeader)?;
        path_valid(path_span.as_slice(buf), method_bytes, cfg)?;
    }

    if let (Some(auth_span), Some(host_span)) = (authority, host) {
        if !auth_span.as_slice(buf).eq_ignore_ascii_case(host_span.as_slice(buf)) {
            return Err(H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch));
        }
    }

    Ok(H2RequestHead { method: method_span, scheme, authority, path, host, content_length, regular_start, header_count: headers.len() })
}

/// Parses a 3-digit HTTP/2 `:status` pseudo-header (`100..=599`).
#[inline]
fn parse_status(v: &[u8]) -> Option<u16> {
    if v.len() != 3 {
        return None;
    }
    let d0 = v[0].wrapping_sub(b'0');
    let d1 = v[1].wrapping_sub(b'0');
    let d2 = v[2].wrapping_sub(b'0');
    if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 {
        return None;
    }
    Some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
}

/// Validates an HPACK-decoded HTTP/2 response header block against RFC 9113 §8.2/§8.3.2
/// and `marbhttp-header-secure` security policies.
pub fn validate_h2_response(scratch: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<H2ResponseHead, H2Error> {
    let headers = scratch.headers();
    let buf = scratch.buffer();

    if headers.len() > cfg.max_headers {
        return Err(H2Error::HeaderSecurity(SecureError::TooLarge));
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
                return Err(H2Error::InvalidPseudoHeader);
            }
            validate_h2_value(value, cfg)?;
            status = Some(parse_status(value).ok_or(H2Error::InvalidPseudoHeader)?);
            continue;
        }

        if in_pseudo {
            in_pseudo = false;
            regular_start = idx;
        }

        validate_h2_name(name, cfg)?;
        validate_h2_value(value, cfg)?;
        check_forbidden_h2_header(name, value)?;

        if name == b"content-length" {
            if content_length.is_some() {
                return Err(H2Error::HeaderSecurity(SecureError::DuplicateContentLength));
            }
            let cl = parse_content_length(value).ok_or(H2Error::HeaderSecurity(SecureError::MalformedContentLength))?;
            if cl > cfg.max_content_length {
                return Err(H2Error::HeaderSecurity(SecureError::ContentLengthTooLarge));
            }
            content_length = Some(cl);
        }
    }

    let code = status.ok_or(H2Error::InvalidPseudoHeader)?;
    if (code < 200 || code == 204) && content_length.is_some() {
        return Err(H2Error::HeaderSecurity(SecureError::UnexpectedBody));
    }

    Ok(H2ResponseHead { status: code, content_length, regular_start, header_count: headers.len() })
}

/// Validates an HPACK-decoded HTTP/2 trailing header block (RFC 9113 §8.1).
pub fn validate_h2_trailers(scratch: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<(), H2Error> {
    let headers = scratch.headers();
    let buf = scratch.buffer();

    if headers.len() > cfg.max_headers {
        return Err(H2Error::HeaderSecurity(SecureError::TooLarge));
    }

    for h in headers {
        let name = h.name.as_slice(buf);
        let value = h.value.as_slice(buf);
        if name.first() == Some(&b':') {
            return Err(H2Error::InvalidPseudoHeader);
        }
        validate_h2_name(name, cfg)?;
        validate_h2_value(value, cfg)?;
        check_forbidden_h2_header(name, value)?;
        if matches!(name, b"host" | b"content-length") {
            return Err(H2Error::ForbiddenHeader);
        }
    }

    Ok(())
}
