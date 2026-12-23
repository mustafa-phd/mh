//! RFC 9113 §8.2/§8.3 HTTP/2 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.

use alloc::vec::Vec;
use marbhttp_header::span::{parse_request_secure, Request as Http1Request, SecureStatus};
use marbhttp_header_secure::{
    host_valid, normalized_eq_security, parse_content_length, stripped_eq_security, validate_method, value_control_free, Header as SpanHeader, SecureConfig, SecureError, SecureOutcome, Span, TE_TOKEN_CHARS,
};

use crate::error::H2Error;
use crate::hpack::HeaderBlockScratch;

doc_enum! {
    /// HTTP request method category relevant to RFC 9110 §6.4.1 / RFC 9113 response body rules.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RequestMethod {
        Other => "Any method other than `HEAD` or `CONNECT`.";
        Head => "`HEAD` (responses never carry a message body).";
        Connect => "`CONNECT` (2xx responses establish a tunnel with no HTTP body).";
    }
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
    /// HTTP/2 body framing derived from a validated message head.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Framing {
        NoBody => "Message carries no body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT`).";
        ContentLength(u64) => "Message body has an exact `content-length` in bytes.";
        StreamDelimited => "Message body is delimited by stream `END_STREAM` (no `content-length` header).";
    }
}

const PATH_CHAR: [u8; 256] = {
    let (mut t, mut b) = ([0u8; 256], 0usize);
    while b < 256 {
        t[b] = match b as u8 {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' => 1,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']' => 2,
            b'%' => 3,
            _ => 0,
        };
        b += 1;
    }
    t
};

const OBSCURED_SEC_NAMES: [&[u8]; 9] = [b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade", b"keep-alive", b"proxy-connection", b"te"];

const H2_NAME_CHAR: [u8; 256] = {
    let (mut t, mut b) = ([0u8; 256], 0usize);
    while b < 256 {
        if TE_TOKEN_CHARS[b] && !(b >= b'A' as usize && b <= b'Z' as usize) {
            t[b] = if b == b'_' as usize { 2 } else { 1 };
        }
        b += 1;
    }
    t
};

doc_struct! {
    /// Validated HTTP/2 request head with spans indexing into the associated [`HeaderBlockScratch`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H2RequestHead {
        method: Span => "Span of the `:method` pseudo-header value.";
        scheme: Option<Span> => "Span of the `:scheme` pseudo-header value (`None` for `CONNECT`).";
        authority: Option<Span> => "Span of the `:authority` pseudo-header value, if present.";
        path: Option<Span> => "Span of the `:path` pseudo-header value (`None` for `CONNECT`).";
        host: Option<Span> => "Span of the `host` regular header value, if present.";
        content_length: Option<u64> => "Parsed `content-length` value, if present.";
        regular_start: usize => "Start index of regular (non-pseudo) headers in [`HeaderBlockScratch::headers`].";
        header_count: usize => "Total number of headers (pseudo + regular) in the block.";
    }
}

impl H2RequestHead {
    pub_getters! {
        #[inline] method<'a>(&self, sc: &'a HeaderBlockScratch) -> &'a [u8] => self.method.as_slice(sc.buffer()), "Returns the `:method` slice from `scratch`.";
        #[inline] scheme<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.scheme.map(|s| s.as_slice(sc.buffer())), "Returns the `:scheme` slice from `scratch`, if present.";
        #[inline] authority<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.authority.map(|s| s.as_slice(sc.buffer())), "Returns the `:authority` slice from `scratch`, if present.";
        #[inline] path<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.path.map(|s| s.as_slice(sc.buffer())), "Returns the `:path` slice from `scratch`, if present.";
        #[inline] effective_host<'a>(&self, sc: &'a HeaderBlockScratch) -> Option<&'a [u8]> => self.authority.or(self.host).map(|s| s.as_slice(sc.buffer())), "Returns the effective host (`:authority` preferred, falling back to `host` header).";
        #[inline] regular_headers<'a>(&self, sc: &'a HeaderBlockScratch) -> &'a [SpanHeader] => &sc.headers()[self.regular_start..self.header_count], "Returns the slice of regular (non-pseudo) header spans from `scratch`.";
        #[inline] request_method(&self, sc: &HeaderBlockScratch) -> RequestMethod => RequestMethod::from_bytes(self.method(sc)), "Returns the [`RequestMethod`] category for response-framing rules.";
        #[inline] const framing(&self) -> Framing => match self.content_length { Some(cl) => Framing::ContentLength(cl), None => Framing::StreamDelimited }, "Returns the HTTP/2 body [`Framing`] corresponding to this validated request.";
    }

    /// Serializes this validated HTTP/2 request head into an HTTP/1.1 request wire block.
    pub fn write_http1(&self, scratch: &HeaderBlockScratch, out: &mut Vec<u8>) -> Result<(), H2Error> {
        let (buf, method) = (scratch.buffer(), self.method.as_slice(scratch.buffer()));
        let target = if method == b"CONNECT" { self.authority } else { self.path }.ok_or(H2Error::InvalidPseudoHeader)?.as_slice(buf);
        for s in [method, b" ", target, b" HTTP/1.1\r\n"] {
            out.extend_from_slice(s);
        }
        if self.host.is_none() {
            if let Some(auth) = self.authority {
                for s in [b"host: ".as_slice(), auth.as_slice(buf), b"\r\n"] {
                    out.extend_from_slice(s);
                }
            }
        }
        write_regular_http1(self.regular_headers(scratch), buf, out);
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

doc_struct! {
    /// Validated HTTP/2 response head with spans indexing into the associated [`HeaderBlockScratch`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H2ResponseHead {
        status: u16 => "Parsed 3-digit HTTP status code (`100..=599`).";
        content_length: Option<u64> => "Parsed `content-length` value, if present.";
        regular_start: usize => "Start index of regular (non-pseudo) headers in [`HeaderBlockScratch::headers`].";
        header_count: usize => "Total number of headers (pseudo + regular) in the block.";
    }
}

impl H2ResponseHead {
    pub_getters! {
        #[inline] regular_headers<'a>(&self, sc: &'a HeaderBlockScratch) -> &'a [SpanHeader] => &sc.headers()[self.regular_start..self.header_count], "Returns the slice of regular (non-pseudo) header spans from `scratch`.";
        #[inline] const framing(&self, method: RequestMethod) -> Framing => if matches!(method, RequestMethod::Head) || (matches!(method, RequestMethod::Connect) && self.status >= 200 && self.status < 300) || self.status < 200 || self.status == 204 || self.status == 304 { Framing::NoBody } else if let Some(cl) = self.content_length { Framing::ContentLength(cl) } else { Framing::StreamDelimited }, "Returns the HTTP/2 body [`Framing`] for this response given the originating [`RequestMethod`].";
    }

    /// Serializes this validated HTTP/2 response head into an HTTP/1.1 response wire block.
    pub fn write_http1(&self, scratch: &HeaderBlockScratch, out: &mut Vec<u8>) -> Result<(), H2Error> {
        let s = self.status;
        out.extend_from_slice(&[b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'0' + (s / 100) as u8, b'0' + ((s / 10) % 10) as u8, b'0' + (s % 10) as u8, b' ', b'\r', b'\n']);
        write_regular_http1(self.regular_headers(scratch), scratch.buffer(), out);
        Ok(())
    }
}

#[inline]
fn write_regular_http1(headers: &[SpanHeader], buf: &[u8], out: &mut Vec<u8>) {
    let mut cookies = 0usize;
    for h in headers {
        if h.name.as_slice(buf) == b"cookie" {
            cookies += 1;
        }
    }
    for h in headers {
        let name = h.name.as_slice(buf);
        if cookies > 1 && name == b"cookie" {
            continue;
        }
        for s in [name, b": ", h.value.as_slice(buf), b"\r\n"] {
            out.extend_from_slice(s);
        }
    }
    if cookies > 1 {
        out.extend_from_slice(b"cookie: ");
        let mut first = true;
        for h in headers {
            if h.name.as_slice(buf) == b"cookie" {
                if !first {
                    out.extend_from_slice(b"; ");
                }
                out.extend_from_slice(h.value.as_slice(buf));
                first = false;
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

#[cold]
#[inline(never)]
fn check_obscured_security_name(name: &[u8]) -> Result<(), H2Error> {
    if OBSCURED_SEC_NAMES.iter().any(|&t| normalized_eq_security(name, t) || stripped_eq_security(name, t)) {
        return Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName));
    }
    Ok(())
}

#[inline]
fn validate_h2_name_bytes(bytes: &[u8], full_name: &[u8], strict_no_underscores: bool) -> Result<(), H2Error> {
    let mut has_us = false;
    for &b in bytes {
        match H2_NAME_CHAR[b as usize] {
            1 => {}
            2 if !strict_no_underscores => has_us = true,
            2 => return Err(H2Error::HeaderSecurity(SecureError::UnderscoreInHeaderName)),
            _ => return Err(H2Error::InvalidHeaderName),
        }
    }
    if has_us {
        check_obscured_security_name(full_name)?;
    }
    Ok(())
}

/// Validates a regular HTTP/2 header name using a 64-bit SWAR fast path for `[a-z-]` words.
#[inline]
fn validate_h2_name(name: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
    ensure!(!name.is_empty(), H2Error::InvalidHeaderName);
    ensure!(name.len() <= cfg.max_name, H2Error::HeaderSecurity(SecureError::TooLarge));
    let (chunks, rem) = name.as_chunks::<8>();
    for &chunk in chunks {
        let w = u64::from_ne_bytes(chunk);
        if (w & 0x8080_8080_8080_8080) == 0 {
            let is_lower = w.wrapping_add(0x1F1F_1F1F_1F1F_1F1F) & !w.wrapping_add(0x0505_0505_0505_0505);
            let is_dash = !(w ^ 0x2D2D_2D2D_2D2D_2D2D).wrapping_add(0x7F7F_7F7F_7F7F_7F7F);
            if ((is_lower | is_dash) & 0x8080_8080_8080_8080) == 0x8080_8080_8080_8080 {
                continue;
            }
        }
        validate_h2_name_bytes(&chunk, name, cfg.strict_no_underscores)?;
    }
    validate_h2_name_bytes(rem, name, cfg.strict_no_underscores)
}

#[inline]
fn validate_h2_value(value: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
    ensure!(value.len() <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
    ensure!(value_control_free(value), H2Error::InvalidHeaderValue);
    if let (Some(&first), Some(&last)) = (value.first(), value.last()) {
        ensure!(!matches!(first, b' ' | b'\t') && !matches!(last, b' ' | b'\t'), H2Error::InvalidHeaderValue);
    }
    Ok(())
}

#[inline]
fn check_forbidden_h2_header(name: &[u8], value: &[u8]) -> Result<(), H2Error> {
    match name.len() {
        2 if name == b"te" && value != b"trailers" => Err(H2Error::ForbiddenHeader),
        7 if name == b"upgrade" => Err(H2Error::ForbiddenHeader),
        10 if name == b"connection" || name == b"keep-alive" => Err(H2Error::ForbiddenHeader),
        16 if name == b"proxy-connection" => Err(H2Error::ForbiddenHeader),
        17 if name == b"transfer-encoding" => Err(H2Error::ForbiddenHeader),
        _ => Ok(()),
    }
}

#[inline]
fn parse_checked_cl(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), H2Error> {
    ensure!(current.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateContentLength));
    let cl = parse_content_length(value).ok_or(H2Error::HeaderSecurity(SecureError::MalformedContentLength))?;
    ensure!(cl <= cfg.max_content_length, H2Error::HeaderSecurity(SecureError::ContentLengthTooLarge));
    *current = Some(cl);
    Ok(())
}

#[inline]
fn scheme_valid(s: &[u8]) -> bool {
    s == b"https" || s == b"http" || s.first().is_some_and(u8::is_ascii_alphabetic) && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[inline(always)]
fn bad_pchar16(c: &[u8; 16]) -> bool {
    let mut acc = 0u8;
    for &b in c {
        let a = (b | 0x20).wrapping_sub(b'a').saturating_sub(25);
        let d = b.wrapping_sub(0x26).saturating_sub(25) | u8::from((b | 2) == b'>');
        acc |= a.min(d).min(b ^ b'_');
    }
    acc != 0
}

#[cold]
#[inline(never)]
fn path_valid_slow(path: &[u8], allow_browser: bool) -> Result<(), H2Error> {
    let mut i = 1usize;
    while i < path.len() {
        match PATH_CHAR[path[i] as usize] {
            1 => i += 1,
            2 if allow_browser => i += 1,
            3 if path.get(i + 1..i + 3).is_some_and(|h| h[0].is_ascii_hexdigit() && h[1].is_ascii_hexdigit()) => i += 3,
            _ => return Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)),
        }
    }
    Ok(())
}

/// Validates an HTTP/2 `:path` pseudo-header value against RFC 3986 pchar rules aligned with `marbhttp-header-secure`.
#[inline]
pub(crate) fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), H2Error> {
    ensure!(!path.is_empty(), H2Error::InvalidPseudoHeader);
    ensure!(path.len() <= cfg.max_target, H2Error::HeaderSecurity(SecureError::TargetTooLarge));
    if path == b"*" {
        return if method == b"OPTIONS" { Ok(()) } else { Err(H2Error::HeaderSecurity(SecureError::MalformedRequestTarget)) };
    }
    ensure!(path[0] == b'/' && !(path.len() > 1 && path[1] == b'/'), H2Error::HeaderSecurity(SecureError::MalformedRequestTarget));
    if path.len() >= 16 {
        let (chunks, _) = path.as_chunks::<16>();
        let mut fast_ok = true;
        for c in chunks {
            if bad_pchar16(c) {
                fast_ok = false;
                break;
            }
        }
        if fast_ok {
            let tail: &[u8; 16] = path[path.len() - 16..].try_into().unwrap();
            if !bad_pchar16(tail) {
                return Ok(());
            }
        }
    } else if path[1..].iter().all(|&b| PATH_CHAR[b as usize] == 1) {
        return Ok(());
    }
    path_valid_slow(path, cfg.allow_browser_target)
}

#[inline]
fn has_non_empty_port(auth: &[u8]) -> bool {
    let ci = if auth.first() == Some(&b'[') { auth.iter().position(|&b| b == b']').map(|c| c + 1) } else { auth.iter().position(|&b| b == b':') };
    ci.is_some_and(|c| auth.get(c) == Some(&b':') && c + 1 < auth.len())
}

/// Validates an HPACK-decoded HTTP/2 request header block against RFC 9113 §8.2/§8.3.1
/// and `marbhttp-header-secure` security policies.
pub fn validate_h2_request(scratch: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<H2RequestHead, H2Error> {
    let (headers, buf) = (scratch.headers(), scratch.buffer());
    ensure!(headers.len() <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
    let (mut method, mut scheme, mut authority, mut path, mut host, mut content_length) = (None, None, None, None, None, None);
    let (mut in_pseudo, mut regular_start) = (true, headers.len());

    for (idx, h) in headers.iter().enumerate() {
        let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
        if name.first() == Some(&b':') {
            ensure!(in_pseudo, H2Error::InvalidPseudoHeader);
            ensure!(value.len() <= cfg.max_value, H2Error::HeaderSecurity(SecureError::TooLarge));
            match name {
                b":method" => {
                    ensure!(method.is_none(), H2Error::InvalidPseudoHeader);
                    if let Err(e) = validate_method(buf, h.value, cfg) {
                        validate_h2_value(value, cfg)?;
                        return Err(e.into());
                    }
                    method = Some(h.value);
                }
                b":scheme" => {
                    ensure!(scheme.is_none(), H2Error::InvalidPseudoHeader);
                    if !scheme_valid(value) {
                        validate_h2_value(value, cfg)?;
                        return Err(H2Error::InvalidPseudoHeader);
                    }
                    scheme = Some(h.value);
                }
                b":authority" => {
                    ensure!(authority.is_none(), H2Error::InvalidPseudoHeader);
                    if !host_valid(value) {
                        validate_h2_value(value, cfg)?;
                        return Err(H2Error::HeaderSecurity(SecureError::MalformedHost));
                    }
                    authority = Some(h.value);
                }
                b":path" => {
                    ensure!(path.is_none(), H2Error::InvalidPseudoHeader);
                    path = Some(h.value);
                }
                _ => return Err(H2Error::InvalidPseudoHeader),
            }
            continue;
        }
        if in_pseudo {
            (in_pseudo, regular_start) = (false, idx);
        }
        validate_h2_name(name, cfg)?;
        validate_h2_value(value, cfg)?;
        match name.len() {
            4 if name == b"host" => {
                ensure!(host.is_none(), H2Error::HeaderSecurity(SecureError::DuplicateHost));
                ensure!(host_valid(value), H2Error::HeaderSecurity(SecureError::MalformedHost));
                host = Some(h.value);
            }
            14 if name == b"content-length" => parse_checked_cl(value, &mut content_length, cfg)?,
            _ => check_forbidden_h2_header(name, value)?,
        }
    }

    let method_span = method.ok_or(H2Error::InvalidPseudoHeader)?;
    let method_bytes = method_span.as_slice(buf);
    if method_bytes == b"CONNECT" {
        let auth_span = authority.ok_or(H2Error::InvalidPseudoHeader)?;
        ensure!(scheme.is_none() && path.is_none(), H2Error::InvalidPseudoHeader);
        ensure!(has_non_empty_port(auth_span.as_slice(buf)), H2Error::HeaderSecurity(SecureError::MalformedHost));
        ensure!(content_length.is_none(), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
    } else {
        ensure!(scheme.is_some(), H2Error::InvalidPseudoHeader);
        let path_bytes = path.ok_or(H2Error::InvalidPseudoHeader)?.as_slice(buf);
        if let Err(e) = path_valid(path_bytes, method_bytes, cfg) {
            validate_h2_value(path_bytes, cfg)?;
            return Err(e);
        }
    }
    if let (Some(a), Some(h)) = (authority, host) {
        ensure!(a.as_slice(buf).eq_ignore_ascii_case(h.as_slice(buf)), H2Error::HeaderSecurity(SecureError::HostAuthorityMismatch));
    }
    Ok(H2RequestHead { method: method_span, scheme, authority, path, host, content_length, regular_start, header_count: headers.len() })
}

#[inline]
fn parse_status(v: &[u8]) -> Option<u16> {
    let &[b0, b1, b2] = v else { return None };
    let (d0, d1, d2) = (b0.wrapping_sub(b'0'), b1.wrapping_sub(b'0'), b2.wrapping_sub(b'0'));
    (d0 != 0 && d0 <= 5 && d1 <= 9 && d2 <= 9).then_some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
}

/// Validates an HPACK-decoded HTTP/2 response header block against RFC 9113 §8.2/§8.3.2
/// and `marbhttp-header-secure` security policies.
pub fn validate_h2_response(scratch: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<H2ResponseHead, H2Error> {
    let (headers, buf) = (scratch.headers(), scratch.buffer());
    ensure!(headers.len() <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
    let (mut status, mut content_length, mut in_pseudo, mut regular_start) = (None, None, true, headers.len());
    for (idx, h) in headers.iter().enumerate() {
        let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
        if name.first() == Some(&b':') {
            ensure!(in_pseudo && name == b":status" && status.is_none(), H2Error::InvalidPseudoHeader);
            validate_h2_value(value, cfg)?;
            status = Some(parse_status(value).ok_or(H2Error::InvalidPseudoHeader)?);
            continue;
        }
        if in_pseudo {
            (in_pseudo, regular_start) = (false, idx);
        }
        validate_h2_name(name, cfg)?;
        validate_h2_value(value, cfg)?;
        check_forbidden_h2_header(name, value)?;
        if name == b"content-length" {
            parse_checked_cl(value, &mut content_length, cfg)?;
        }
    }
    let code = status.ok_or(H2Error::InvalidPseudoHeader)?;
    ensure!(!(code < 200 || code == 204) || content_length.is_none(), H2Error::HeaderSecurity(SecureError::UnexpectedBody));
    Ok(H2ResponseHead { status: code, content_length, regular_start, header_count: headers.len() })
}

/// Validates an HPACK-decoded HTTP/2 trailing header block (RFC 9113 §8.1).
pub fn validate_h2_trailers(scratch: &HeaderBlockScratch, cfg: &SecureConfig) -> Result<(), H2Error> {
    let (headers, buf) = (scratch.headers(), scratch.buffer());
    ensure!(headers.len() <= cfg.max_headers, H2Error::HeaderSecurity(SecureError::TooLarge));
    for h in headers {
        let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
        ensure!(name.first() != Some(&b':'), H2Error::InvalidPseudoHeader);
        validate_h2_name(name, cfg)?;
        validate_h2_value(value, cfg)?;
        check_forbidden_h2_header(name, value)?;
        ensure!(!matches!(name, b"host" | b"content-length"), H2Error::ForbiddenHeader);
    }
    Ok(())
}
