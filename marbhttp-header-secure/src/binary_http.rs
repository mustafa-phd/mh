//! Shared binary HTTP (HTTP/2 & HTTP/3) header validation, framing, body tracking, and HTTP/1.1 translation.

use alloc::vec::Vec;

use crate::{host_valid, normalized_eq_security, parse_content_length, stripped_eq_security, validate_method, value_control_free, Header, SecureConfig, SecureError, Span, TE_TOKEN_CHARS};

macro_rules! bh_items { ($($i:item)*) => { $($i)* }; }
macro_rules! bail {
    ($c:expr, $e:expr) => {
        if $c {
            return Err($e);
        }
    };
}

bh_items! {
    /// Defines protocol-specific `RequestHead`, `ResponseHead`, error mapping, and `validate_*` wrappers.
    #[doc(hidden)] #[macro_export] macro_rules! define_binary_http_validate {
        ($proto:literal, $req_head:ident, $resp_head:ident, $scratch:ty, $err:ty, $static_masks:expr, $check_path:expr, $req_fn:ident, $resp_fn:ident, $tr_fn:ident, $masks_expr:expr) => {
            #[inline(always)] pub(crate) fn map_err(e: $crate::binary_http::BinaryHttpError) -> $err {
                match e { $crate::binary_http::BinaryHttpError::InvalidPseudoHeader => <$err>::InvalidPseudoHeader, $crate::binary_http::BinaryHttpError::ForbiddenHeader => <$err>::ForbiddenHeader, $crate::binary_http::BinaryHttpError::InvalidHeaderName => <$err>::InvalidHeaderName, $crate::binary_http::BinaryHttpError::InvalidHeaderValue => <$err>::InvalidHeaderValue, $crate::binary_http::BinaryHttpError::HeaderSecurity(se) => <$err>::HeaderSecurity(se) }
            }
            impl From<$crate::binary_http::BodyTrackerError> for $err {
                #[inline(always)] fn from(e: $crate::binary_http::BodyTrackerError) -> Self { match e { $crate::binary_http::BodyTrackerError::BodyTooLarge => Self::BodyTooLarge, $crate::binary_http::BodyTrackerError::ContentLengthMismatch => Self::ContentLengthMismatch } }
            }
            #[doc = concat!("Validated ", $proto, " request head with spans indexing into the associated scratch buffer.")]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $req_head {
                #[doc = "Span of the `:method` pseudo-header value."] pub method: $crate::Span,
                #[doc = "Span of the `:scheme` pseudo-header value (`None` for `CONNECT`)."] pub scheme: Option<$crate::Span>,
                #[doc = "Span of the `:authority` pseudo-header value, if present."] pub authority: Option<$crate::Span>,
                #[doc = "Span of the `:path` pseudo-header value (`None` for `CONNECT`)."] pub path: Option<$crate::Span>,
                #[doc = "Span of the `host` regular header value, if present."] pub host: Option<$crate::Span>,
                #[doc = "Parsed `content-length` value, if present."] pub content_length: Option<u64>,
                #[doc = "Start index of regular (non-pseudo) headers in the scratch header list."] pub regular_start: usize,
                #[doc = "Total number of headers (pseudo + regular) in the block."] pub header_count: usize,
            }
            impl From<$crate::binary_http::BinaryRequestHead> for $req_head {
                #[inline(always)] fn from(h: $crate::binary_http::BinaryRequestHead) -> Self { Self { method: h.method, scheme: h.scheme, authority: h.authority, path: h.path, host: h.host, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count } }
            }
            impl $req_head {
                #[doc = "Returns the `:method` slice from `scratch`."] #[inline] pub fn method<'a>(&self, sc: &'a $scratch) -> &'a [u8] { self.method.as_slice(sc.buffer()) }
                #[doc = "Returns the `:scheme` slice from `scratch`, if present."] #[inline] pub fn scheme<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.scheme.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:authority` slice from `scratch`, if present."] #[inline] pub fn authority<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.authority.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:path` slice from `scratch`, if present."] #[inline] pub fn path<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.path.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the effective host (`:authority` preferred, falling back to `host` header)."] #[inline] pub fn effective_host<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.authority.or(self.host).map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the slice of regular (non-pseudo) header spans from `scratch`."] #[inline] pub fn regular_headers<'a>(&self, sc: &'a $scratch) -> &'a [$crate::Header] { &sc.headers()[self.regular_start..self.header_count] }
                #[doc = "Returns the [`RequestMethod`] category for response-framing rules."] #[inline] pub fn request_method(&self, sc: &$scratch) -> $crate::binary_http::RequestMethod { $crate::binary_http::RequestMethod::from_bytes(self.method(sc)) }
                #[doc = "Returns the binary HTTP body [`Framing`] corresponding to this validated request."] #[inline] pub const fn framing(&self) -> $crate::binary_http::Framing { match self.content_length { Some(cl) => $crate::binary_http::Framing::ContentLength(cl), None => $crate::binary_http::Framing::StreamDelimited } }
                #[doc = "Serializes this validated request head into an HTTP/1.1 request wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut alloc::vec::Vec<u8>) -> Result<(), $err> { $crate::binary_http::write_http1_request(self.method, self.authority, self.path, self.host, self.regular_headers(sc), sc.buffer(), out).map_err(map_err) }
                #[doc = "Translates this validated request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header`."] pub fn to_verified_http1(&self, sc: &$scratch, cfg: &$crate::SecureConfig, out: &mut alloc::vec::Vec<u8>) -> Result<$crate::SecureOutcome, $err> {
                    let start = out.len();
                    self.write_http1(sc, out)?;
                    match marbhttp_header::span::parse_request_secure(&out[start..], &mut marbhttp_header::span::Request::default(), cfg)? { marbhttp_header::span::SecureStatus::Complete(o) => Ok(o), marbhttp_header::span::SecureStatus::Partial => Err(<$err>::Incomplete) }
                }
            }
            #[doc = concat!("Validated ", $proto, " response head with spans indexing into the associated scratch buffer.")]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $resp_head {
                #[doc = "Parsed 3-digit HTTP status code (`100..=599`)."] pub status: u16,
                #[doc = "Parsed `content-length` value, if present."] pub content_length: Option<u64>,
                #[doc = "Start index of regular (non-pseudo) headers in the scratch header list."] pub regular_start: usize,
                #[doc = "Total number of headers (pseudo + regular) in the block."] pub header_count: usize,
            }
            impl From<$crate::binary_http::BinaryResponseHead> for $resp_head {
                #[inline(always)] fn from(h: $crate::binary_http::BinaryResponseHead) -> Self { Self { status: h.status, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count } }
            }
            impl $resp_head {
                #[doc = "Returns the slice of regular (non-pseudo) header spans from `scratch`."] #[inline] pub fn regular_headers<'a>(&self, sc: &'a $scratch) -> &'a [$crate::Header] { &sc.headers()[self.regular_start..self.header_count] }
                #[doc = "Returns the binary HTTP body [`Framing`] for this response given the originating [`RequestMethod`]."] #[inline] pub const fn framing(&self, method: $crate::binary_http::RequestMethod) -> $crate::binary_http::Framing { $crate::binary_http::response_framing(self.status, self.content_length, method) }
                #[doc = "Serializes this validated response head into an HTTP/1.1 response wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut alloc::vec::Vec<u8>) -> Result<(), $err> { $crate::binary_http::write_http1_response(self.status, self.regular_headers(sc), sc.buffer(), out); Ok(()) }
            }
            #[doc = concat!("Validates a decoded ", $proto, " request header block against RFC and `marbhttp-header-secure` security policies.")]
            #[inline] pub fn $req_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<$req_head, $err> { $crate::binary_http::validate_request::<$static_masks, $check_path>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map($req_head::from).map_err(map_err) }
            #[doc = concat!("Validates a decoded ", $proto, " response header block against RFC and `marbhttp-header-secure` security policies.")]
            #[inline] pub fn $resp_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<$resp_head, $err> { $crate::binary_http::validate_response::<$static_masks>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map($resp_head::from).map_err(map_err) }
            #[doc = concat!("Validates a decoded ", $proto, " trailing header block.")]
            #[inline] pub fn $tr_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<(), $err> { $crate::binary_http::validate_trailers::<$static_masks>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map_err(map_err) }
        };
    }

    /// HTTP request method category relevant to RFC 9110 §6.4.1 / RFC 9113 / RFC 9114 response body rules.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum RequestMethod { #[doc = "Any method other than `HEAD` or `CONNECT`."] Other, #[doc = "`HEAD` (responses never carry a message body)."] Head, #[doc = "`CONNECT` (2xx responses establish a tunnel with no HTTP body)."] Connect }
    impl RequestMethod { #[doc = "Categorizes an HTTP method byte slice."] #[inline(always)] pub const fn from_bytes(m: &[u8]) -> Self { match m { b"HEAD" => Self::Head, b"CONNECT" => Self::Connect, _ => Self::Other } } }
    /// Binary HTTP (HTTP/2 & HTTP/3) body framing derived from a validated message head.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Framing { #[doc = "Message carries no body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT`)."] NoBody, #[doc = "Message body has an exact `content-length` in bytes."] ContentLength(u64), #[doc = "Message body is delimited by stream end (`END_STREAM` / QUIC `FIN`, no `content-length`)."] StreamDelimited }
    /// Computes binary HTTP response [`Framing`] from status code, optional `content-length`, and originating [`RequestMethod`].
    #[inline(always)] pub const fn response_framing(status: u16, content_length: Option<u64>, method: RequestMethod) -> Framing {
        if matches!(method, RequestMethod::Head) || (matches!(method, RequestMethod::Connect) && status >= 200 && status < 300) || status < 200 || status == 204 || status == 304 { Framing::NoBody }
        else if let Some(cl) = content_length { Framing::ContentLength(cl) } else { Framing::StreamDelimited }
    }
    /// Validation failure returned by shared binary HTTP header validators.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum BinaryHttpError { InvalidPseudoHeader, ForbiddenHeader, InvalidHeaderName, InvalidHeaderValue, HeaderSecurity(SecureError) }
    impl From<SecureError> for BinaryHttpError { #[inline(always)] fn from(err: SecureError) -> Self { Self::HeaderSecurity(err) } }
    /// Error returned by [`BodyTracker`] when received `DATA` violates `content-length` or `max_body`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum BodyTrackerError { BodyTooLarge, ContentLengthMismatch }
    /// Per-stream `content-length` and `max_body` framing tracker shared by HTTP/2 and HTTP/3 connections.
    #[derive(Clone, Copy, Debug)] pub struct BodyTracker { expected: Option<u64>, received: u64, max_body: u64 }
    impl BodyTracker {
        #[inline(always)] pub const fn new(expected: Option<u64>, max_body: u64) -> Result<Self, BodyTrackerError> {
            match expected { Some(cl) if cl > max_body => Err(BodyTrackerError::BodyTooLarge), _ => Ok(Self { expected, received: 0, max_body }) }
        }
        #[inline(always)] pub fn push(&mut self, len: usize) -> Result<(), BodyTrackerError> {
            let n = len as u64;
            match self.expected { Some(cl) => bail!(n > cl - self.received, BodyTrackerError::ContentLengthMismatch), None => bail!(n > self.max_body - self.received, BodyTrackerError::BodyTooLarge) }
            self.received += n;
            Ok(())
        }
        #[inline(always)] pub const fn finish(&self) -> Result<(), BodyTrackerError> {
            match self.expected { Some(cl) if self.received != cl => Err(BodyTrackerError::ContentLengthMismatch), _ => Ok(()) }
        }
    }
    /// Validated binary HTTP request head spans.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BinaryRequestHead { pub method: Span, pub scheme: Option<Span>, pub authority: Option<Span>, pub path: Option<Span>, pub protocol: Option<Span>, pub host: Option<Span>, pub content_length: Option<u64>, pub regular_start: usize, pub header_count: usize }
    /// Validated binary HTTP response head spans.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BinaryResponseHead { pub status: u16, pub content_length: Option<u64>, pub regular_start: usize, pub header_count: usize }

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
    const LOWER_NAME_LUT: [u8; 256] = {
        let (mut t, mut i) = ([2u8; 256], 0);
        while i < 256 { if TE_TOKEN_CHARS[i] && !(i >= b'A' as usize && i <= b'Z' as usize) { t[i] = if i == b'_' as usize { 1 } else { 0 }; } i += 1; }
        t
    };
    #[inline(always)] const fn swar_in_ascii_range(w: u64, lo_splat: u64) -> bool { ((w & 0x8080_8080_8080_8080) | (w.wrapping_sub(lo_splat) & 0x8080_8080_8080_8080) | (w.wrapping_add(0x0101_0101_0101_0101) & 0x8080_8080_8080_8080)) == 0 }
    #[cold] #[inline(never)] fn check_obscured_security_name(name: &[u8]) -> Result<(), BinaryHttpError> {
        bail!(OBSCURED_SEC_NAMES.iter().any(|&t| normalized_eq_security(name, t) || stripped_eq_security(name, t)), BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        Ok(())
    }
    #[inline(always)] fn validate_name_bytes(bytes: &[u8], full_name: &[u8], strict_no_underscores: bool) -> Result<(), BinaryHttpError> {
        let acc = bytes.iter().fold(0u8, |a, &b| a | LOWER_NAME_LUT[b as usize]);
        if acc == 0 { return Ok(()); }
        bail!((acc & 2) != 0, BinaryHttpError::InvalidHeaderName);
        if strict_no_underscores { Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)) } else { check_obscured_security_name(full_name) }
    }
    #[inline(always)] fn validate_name(name: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
        bail!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (chunks, rem) = name.as_chunks::<8>();
        for &chunk in chunks {
            let w = u64::from_ne_bytes(chunk);
            if (w & 0x8080_8080_8080_8080) == 0 && (((w.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !w.wrapping_add(0x0505_0505_0505_0505)) | !(w ^ 0x2d2d_2d2d_2d2d_2d2d).wrapping_add(0x7f7f_7f7f_7f7f_7f7f)) & 0x8080_8080_8080_8080) == 0x8080_8080_8080_8080 { continue; }
            validate_name_bytes(&chunk, name, cfg.strict_no_underscores)?;
        }
        validate_name_bytes(rem, name, cfg.strict_no_underscores)
    }
    #[inline(always)] fn validate_value(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if let (Some(&f), Some(&l)) = (value.first(), value.last()) { bail!(matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t'), BinaryHttpError::InvalidHeaderValue); }
        let (chunks, rem) = value.as_chunks::<8>();
        if chunks.iter().all(|&c| swar_in_ascii_range(u64::from_ne_bytes(c), 0x2020_2020_2020_2020)) && rem.iter().all(|&b| b.wrapping_sub(0x20) < 0x5f) { return Ok(()); }
        bail!(!value_control_free(value), BinaryHttpError::InvalidHeaderValue);
        Ok(())
    }
    #[inline(always)] fn validate_regular_header(name: &[u8], value: &[u8], static_name: bool, static_val: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if static_name { bail!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); } else {
            validate_name(name, cfg)?;
            let bad = match (name.len(), name[0]) { (2, b't') => name == b"te" && value != b"trailers", (7, b'u') => name == b"upgrade", (10, b'c') => name == b"connection", (10, b'k') => name == b"keep-alive", (16, b'p') => name == b"proxy-connection", (17, b't') => name == b"transfer-encoding", _ => false };
            bail!(bad, BinaryHttpError::ForbiddenHeader);
        }
        if static_val { bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); Ok(()) } else { validate_value(value, cfg) }
    }
    #[inline(always)] fn fast_host_valid(value: &[u8]) -> bool {
        let n = value.len();
        if n == 0 || !matches!(value[0], b'a'..=b'z' | b'0'..=b'9') || !matches!(value[n - 1], b'a'..=b'z' | b'0'..=b'9') { return host_valid(value); }
        let mut prev_dot = false;
        for &b in value { if matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-') { prev_dot = false; } else if b == b'.' && !prev_dot { prev_dot = true; } else { return host_valid(value); } }
        true
    }
    #[inline(always)] fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
        let cl = if !value.is_empty() && value.len() <= 18 && value.iter().all(u8::is_ascii_digit) { value.iter().fold(0u64, |acc, &b| acc * 10 + (b - b'0') as u64) } else { parse_content_length(value).ok_or(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength))? };
        bail!(cl > cfg.max_content_length, BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge));
        *current = Some(cl);
        Ok(())
    }
    #[inline(always)] fn scheme_valid(s: &[u8]) -> bool { s == b"https" || s == b"http" || s.first().is_some_and(u8::is_ascii_alphabetic) && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) }
    #[inline(always)] fn bad_pchar16(c: &[u8; 16]) -> bool { c.iter().fold(0u8, |acc, &b| acc | ((b | 0x20).wrapping_sub(b'a').saturating_sub(25)).min(b.wrapping_sub(0x26).saturating_sub(25) | u8::from((b | 2) == b'>')).min(b ^ b'_')) != 0 }
    #[cold] #[inline(never)] fn path_valid_slow(path: &[u8], allow_browser: bool) -> Result<(), BinaryHttpError> {
        let mut i = 1usize;
        while i < path.len() {
            match PATH_CHAR[path[i] as usize] {
                1 => i += 1,
                2 if allow_browser => i += 1,
                3 if path.get(i + 1..i + 3).is_some_and(|h| h[0].is_ascii_hexdigit() && h[1].is_ascii_hexdigit()) => i += 3,
                _ => return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)),
            }
        }
        Ok(())
    }
    /// Validates a binary HTTP `:path` pseudo-header value against RFC 3986 pchar rules.
    #[inline] pub fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(path.is_empty(), BinaryHttpError::InvalidPseudoHeader);
        bail!(path.len() > cfg.max_target, BinaryHttpError::HeaderSecurity(SecureError::TargetTooLarge));
        if path[0] != b'/' { return if path == b"*" && method == b"OPTIONS" { Ok(()) } else { Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)) }; }
        bail!(path.len() > 1 && path[1] == b'/', BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
        if path.len() >= 16 {
            let (chunks, _) = path.as_chunks::<16>();
            if chunks.iter().all(|c| !bad_pchar16(c)) && !bad_pchar16(path[path.len() - 16..].try_into().unwrap()) { return Ok(()); }
        } else if path[1..].iter().all(|&b| PATH_CHAR[b as usize] == 1) { return Ok(()); }
        path_valid_slow(path, cfg.allow_browser_target)
    }
    #[inline] fn has_non_empty_port(auth: &[u8]) -> bool {
        let ci = if auth.first() == Some(&b'[') { auth.iter().position(|&b| b == b']').map(|c| c + 1) } else { auth.iter().position(|&b| b == b':') };
        ci.is_some_and(|c| auth.get(c) == Some(&b':') && c + 1 < auth.len())
    }
    #[inline] fn parse_status(v: &[u8]) -> Option<u16> {
        let &[a, b, c] = v else { return None };
        let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
        (d0 != 0 && d0 <= 5 && d1 <= 9 && d2 <= 9).then_some((d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16))
    }
    #[inline(always)] const fn static_flags<const STATIC_MASKS: bool>(idx: usize, masks: (u64, u64)) -> (bool, bool) {
        if STATIC_MASKS && idx < 64 { let bit = 1u64 << idx; ((masks.0 & bit) != 0, (masks.1 & bit) != 0) } else { (false, false) }
    }
    /// Validates a decoded HTTP/2 or HTTP/3 request header block.
    #[inline] pub fn validate_request<const STATIC_MASKS: bool, const CHECK_PATH_VALUE: bool>(headers: &[Header], buf: &[u8], static_masks: (u64, u64), cfg: &SecureConfig) -> Result<BinaryRequestHead, BinaryHttpError> {
        bail!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut method, mut scheme, mut authority, mut path, mut protocol, mut host, mut content_length, mut idx) = (None, None, None, None, None, None, None, 0usize);
        while idx < headers.len() {
            let h = headers[idx];
            let name = h.name.as_slice(buf);
            if name.first() != Some(&b':') { break; }
            let value = h.value.as_slice(buf);
            match name {
                b":method" if method.is_none() => {
                    if !matches!(value, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") || value.len() > cfg.max_value { validate_value(value, cfg)?; validate_method(buf, h.value, cfg)?; }
                    method = Some(h.value);
                }
                b":scheme" if scheme.is_none() => {
                    if (value != b"https" && value != b"http") || value.len() > cfg.max_value { validate_value(value, cfg)?; bail!(!scheme_valid(value), BinaryHttpError::InvalidPseudoHeader); }
                    scheme = Some(h.value);
                }
                b":authority" if authority.is_none() => {
                    bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if !fast_host_valid(value) { validate_value(value, cfg)?; return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
                    authority = Some(h.value);
                }
                b":path" if path.is_none() => { bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); path = Some(h.value); }
                b":protocol" if cfg.allow_extended_connect && protocol.is_none() => {
                    bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    bail!(value.is_empty() || !value.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), BinaryHttpError::InvalidPseudoHeader);
                    protocol = Some(h.value);
                }
                _ => return Err(BinaryHttpError::InvalidPseudoHeader),
            }
            idx += 1;
        }
        let regular_start = idx;
        while idx < headers.len() {
            let h = headers[idx];
            let ((name, value), (is_sn, is_sv)) = ((h.name.as_slice(buf), h.value.as_slice(buf)), static_flags::<STATIC_MASKS>(idx, static_masks));
            bail!(!is_sn && name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            validate_regular_header(name, value, is_sn, is_sv, cfg)?;
            match (name.len(), name[0]) {
                (4, b'h') if name == b"host" => { bail!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost)); bail!(!fast_host_valid(value), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); host = Some(h.value); }
                (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut content_length, cfg)?,
                _ => {}
            }
            idx += 1;
        }
        let method_span = method.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
        let method_bytes = method_span.as_slice(buf);
        if method_bytes == b"CONNECT" {
            let auth_span = authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
            bail!(content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
            if protocol.is_some() {
                bail!(scheme.is_none(), BinaryHttpError::InvalidPseudoHeader);
                let p = path.ok_or(BinaryHttpError::InvalidPseudoHeader)?.as_slice(buf);
                if let Err(e) = path_valid(p, method_bytes, cfg) { if CHECK_PATH_VALUE { validate_value(p, cfg)?; } return Err(e); }
            } else {
                bail!(scheme.is_some() || path.is_some(), BinaryHttpError::InvalidPseudoHeader);
                bail!(!has_non_empty_port(auth_span.as_slice(buf)), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            }
        } else {
            bail!(protocol.is_some() || scheme.is_none(), BinaryHttpError::InvalidPseudoHeader);
            let p = path.ok_or(BinaryHttpError::InvalidPseudoHeader)?.as_slice(buf);
            if let Err(e) = path_valid(p, method_bytes, cfg) { if CHECK_PATH_VALUE { validate_value(p, cfg)?; } return Err(e); }
        }
        if let (Some(a), Some(h)) = (authority, host) { bail!(!a.as_slice(buf).eq_ignore_ascii_case(h.as_slice(buf)), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
        Ok(BinaryRequestHead { method: method_span, scheme, authority, path, protocol, host, content_length, regular_start, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 response header block.
    #[inline] pub fn validate_response<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], static_masks: (u64, u64), cfg: &SecureConfig) -> Result<BinaryResponseHead, BinaryHttpError> {
        bail!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut status, mut content_length, mut in_pseudo, mut regular_start) = (None, None, true, headers.len());
        for (idx, h) in headers.iter().enumerate() {
            let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
            if name.first() == Some(&b':') {
                bail!(!in_pseudo || name != b":status" || status.is_some(), BinaryHttpError::InvalidPseudoHeader);
                validate_value(value, cfg)?;
                status = Some(parse_status(value).ok_or(BinaryHttpError::InvalidPseudoHeader)?);
                continue;
            }
            if in_pseudo { (in_pseudo, regular_start) = (false, idx); }
            let (is_sn, is_sv) = static_flags::<STATIC_MASKS>(idx, static_masks);
            validate_regular_header(name, value, is_sn, is_sv, cfg)?;
            if name == b"content-length" { parse_cl_checked(value, &mut content_length, cfg)?; }
        }
        let code = status.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
        bail!((code < 200 || code == 204) && content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(BinaryResponseHead { status: code, content_length, regular_start, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 trailing header block.
    #[inline] pub fn validate_trailers<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], static_masks: (u64, u64), cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        for (idx, h) in headers.iter().enumerate() {
            let (name, value) = (h.name.as_slice(buf), h.value.as_slice(buf));
            bail!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv) = static_flags::<STATIC_MASKS>(idx, static_masks);
            validate_regular_header(name, value, is_sn, is_sv, cfg)?;
            bail!(matches!(name, b"host" | b"content-length"), BinaryHttpError::ForbiddenHeader);
        }
        Ok(())
    }
    /// Converts an HTTP/1.1 request-target (origin-form, absolute-form, or `*`) to `(prefix, tail)` for `:path`.
    #[inline] pub fn http1_target_to_path(target: &[u8]) -> (&[u8], &[u8]) {
        if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") {
            let rest = &target[7..];
            match rest.iter().position(|&b| b == b'/' || b == b'?') { Some(p) if rest[p] == b'/' => (b"", &rest[p..]), Some(q) => (b"/", &rest[q..]), None => (b"/", b"") }
        } else { (b"", target) }
    }
    #[inline] fn write_regular_http1(headers: &[Header], buf: &[u8], out: &mut Vec<u8>) {
        let cookies = headers.iter().filter(|h| h.name.as_slice(buf) == b"cookie").count();
        for h in headers {
            let name = h.name.as_slice(buf);
            if cookies > 1 && name == b"cookie" { continue; }
            for s in [name, b": ", h.value.as_slice(buf), b"\r\n"] { out.extend_from_slice(s); }
        }
        if cookies > 1 {
            out.extend_from_slice(b"cookie: ");
            let mut first = true;
            for h in headers {
                if h.name.as_slice(buf) == b"cookie" { if !first { out.extend_from_slice(b"; "); } out.extend_from_slice(h.value.as_slice(buf)); first = false; }
            }
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
    }
    /// Serializes a validated binary HTTP request head into an HTTP/1.1 request wire block.
    #[inline] pub fn write_http1_request(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut Vec<u8>) -> Result<(), BinaryHttpError> {
        let m = method.as_slice(buf);
        let target = if m == b"CONNECT" { authority } else { path }.ok_or(BinaryHttpError::InvalidPseudoHeader)?.as_slice(buf);
        for s in [m, b" ", target, b" HTTP/1.1\r\n"] { out.extend_from_slice(s); }
        if let (None, Some(auth)) = (host, authority) { for s in [b"host: ".as_slice(), auth.as_slice(buf), b"\r\n"] { out.extend_from_slice(s); } }
        write_regular_http1(regular, buf, out);
        Ok(())
    }
    /// Serializes a validated binary HTTP response head into an HTTP/1.1 response wire block.
    #[inline] pub fn write_http1_response(status: u16, regular: &[Header], buf: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(&[b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'0' + (status / 100) as u8, b'0' + ((status / 10) % 10) as u8, b'0' + (status % 10) as u8, b' ', b'\r', b'\n']);
        write_regular_http1(regular, buf, out);
    }
}
