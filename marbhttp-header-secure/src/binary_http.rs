//! Shared binary HTTP (HTTP/2 & HTTP/3) header validation, framing, body tracking, Huffman/string codecs,
//! HTTP/1.1 translation, and HPACK/QPACK arena/scratch primitives.
//!
//! ```
//! use marbhttp_header_secure::binary_http::{BodyTracker, RequestMethod};
//! let mut tracker = BodyTracker::new(Some(5), 1024).unwrap();
//! tracker.push(5).unwrap();
//! tracker.finish().unwrap();
//! assert!(matches!(RequestMethod::from_bytes(b"HEAD"), RequestMethod::Head));
//! ```

#[doc(hidden)]
pub use crate::_swar::{copy_lower_ascii_swar, has_ascii_upper};
pub use crate::codec::*;
pub use crate::huffman;
pub use crate::priority::ExtensiblePriority;
pub use crate::sink::{as_dyn_sink, write_atomic, DynSinkRef};
#[doc(hidden)]
pub use crate::{unescape_quoted_to_sink, walk_quoted_chunks};
pub use crate::{TrailerAllowlist, TrailerAllowlistError, MAX_CUSTOM_ALLOWLIST};

use crate::{
    _swar, bad_val_fast, bail_if, chunk16, doc_enum, doc_struct, eq_ascii_ci_fast, eq_ascii_lower_const, host_valid, http1_status_prefix, impl_error_display, is_all_vchar_sp, is_connect_2xx, is_ctl_byte,
    is_no_body_response, is_nonzero16, is_standard_method, is_tchar_byte, parse_content_length, read_le_u64, reject_if_forbidden_underscore, scan_all_16, span_bytes, swar_bad_alnum8,
    uri::{bad_pchar, pchar_valid, swar_bad_path_fast4, swar_bad_path_fast8},
    validate_method, ByteSink, FramingState, Header, ParseError, SecureConfig, SecureError, SecureOutcome, Span, CF_CC_NOT_LOWER_TCHAR, CF_CC_UNDERSCORE, CF_PCHAR_MASK, CHAR_FLAGS,
};

/// Defines protocol-specific `RequestHead`, `ResponseHead`, error mapping, and `validate_*` wrappers.
#[doc(hidden)]
#[macro_export]
macro_rules! define_binary_http_validate { (@core $proto:literal, $req_head:ident, $resp_head:ident, $scratch:ty, $err:ty, $static_masks:expr, $resp_fn:ident, $tr_fn:ident, $masks_expr:expr) => {
            #[inline(always)] pub(crate) fn map_err(e: $crate::binary_http::BinaryHttpError) -> $err { use $crate::binary_http::BinaryHttpError as E; match e { E::InvalidPseudoHeader => <$err>::InvalidPseudoHeader, E::ForbiddenHeader => <$err>::ForbiddenHeader, E::InvalidHeaderName => <$err>::InvalidHeaderName, E::InvalidHeaderValue => <$err>::InvalidHeaderValue, E::BufferTooSmall => <$err>::BufferTooSmall, E::HeaderSecurity(se) => <$err>::HeaderSecurity(se), _ => <$err>::InvalidPseudoHeader } }
            impl From<$crate::binary_http::BodyTrackerError> for $err { #[inline(always)] fn from(e: $crate::binary_http::BodyTrackerError) -> Self { match e { $crate::binary_http::BodyTrackerError::BodyTooLarge => Self::BodyTooLarge, _ => Self::ContentLengthMismatch } } }
            #[doc = concat!("Validated ", $proto, " request head with spans indexing into the associated scratch buffer.")] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $req_head {
                #[doc = "Span of the `:method` pseudo-header value."] pub method: $crate::Span, #[doc = "Span of the `:scheme` pseudo-header value (`None` for `CONNECT`)."] pub scheme: Option<$crate::Span>,
                #[doc = "Span of the `:authority` pseudo-header value, if present."] pub authority: Option<$crate::Span>, #[doc = "Span of the `:path` pseudo-header value (`None` for plain `CONNECT`)."] pub path: Option<$crate::Span>,
                #[doc = "Span of the `:protocol` pseudo-header value (RFC 8441 / RFC 9220 Extended `CONNECT`), if present."] pub protocol: Option<$crate::Span>, #[doc = "Span of the `host` regular header value, if present."] pub host: Option<$crate::Span>,
                #[doc = "Parsed `content-length` value, if present."] pub content_length: Option<u64>, #[doc = "Start index of regular (non-pseudo) headers in the scratch header list."] pub regular_start: usize, #[doc = "Total number of headers (pseudo + regular) in the block."] pub header_count: usize, }
            impl From<$crate::binary_http::BinaryRequestHead> for $req_head { #[inline(always)] fn from(h: $crate::binary_http::BinaryRequestHead) -> Self { Self { method: h.method, scheme: h.scheme, authority: h.authority, path: h.path, protocol: h.protocol, host: h.host, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count } } }
            impl $req_head { #[doc = "Returns the `:method` slice from `scratch`."] #[inline] pub fn method<'a>(&self, sc: &'a $scratch) -> &'a [u8] { self.method.as_slice(sc.buffer()) }
                #[doc = "Returns the `:scheme` slice from `scratch`, if present."] #[inline] pub fn scheme<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.scheme.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:authority` slice from `scratch`, if present."] #[inline] pub fn authority<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.authority.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:path` slice from `scratch`, if present."] #[inline] pub fn path<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.path.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:protocol` slice from `scratch`, if present."] #[inline] pub fn protocol<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.protocol.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the effective host (`:authority` preferred, falling back to `host` header)."] #[inline] pub fn effective_host<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.authority.or(self.host).map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the slice of regular (non-pseudo) header spans from `scratch`."] #[inline] pub fn regular_headers<'a>(&self, sc: &'a $scratch) -> &'a [$crate::Header] { &sc.headers()[self.regular_start..self.header_count] }
                #[doc = "Returns the [`RequestMethod`] category for response-framing rules."] #[inline] pub fn request_method(&self, sc: &$scratch) -> $crate::binary_http::RequestMethod { $crate::binary_http::RequestMethod::from_bytes(self.method(sc)) }
                #[doc = "Returns the binary HTTP body [`Framing`] corresponding to this validated request."] #[inline] pub const fn framing(&self) -> $crate::binary_http::Framing { match self.content_length { Some(cl) => $crate::binary_http::Framing::ContentLength(cl), None => $crate::binary_http::Framing::StreamDelimited } }
                #[doc = "Serializes this validated request head into an HTTP/1.1 request wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut (impl $crate::ByteSink + ?Sized)) -> Result<(), $err> { if self.protocol.is_some() { return Err(<$err>::InvalidPseudoHeader); } $crate::binary_http::_write_http1_request_trusted(self.method, self.authority, self.path, self.host, self.regular_headers(sc), sc.buffer(), out).map_err(map_err) }
                #[doc = "Translates this validated request to HTTP/1.1 wire bytes in any [`ByteSink`] and verifies it with `marbhttp-header-secure`."] pub fn to_verified_http1_into(&self, sc: &$scratch, cfg: &$crate::SecureConfig, out: &mut (impl $crate::ByteSink + ?Sized)) -> Result<$crate::SecureOutcome, $err> { if self.protocol.is_some() { return Err(<$err>::InvalidPseudoHeader); } $crate::binary_http::write_verified_http1_request((self.method, self.authority, self.path, self.host), self.regular_headers(sc), sc.buffer(), cfg, out).map_err(map_err) }
                #[doc = "Translates this validated request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header-secure`."] pub fn to_verified_http1(&self, sc: &$scratch, cfg: &$crate::SecureConfig, out: &mut alloc::vec::Vec<u8>) -> Result<$crate::SecureOutcome, $err> { self.to_verified_http1_into(sc, cfg, out) } }
            #[doc = concat!("Validated ", $proto, " response head with spans indexing into the associated scratch buffer.")] #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct $resp_head { #[doc = "Parsed 3-digit HTTP status code (`100..=599`)."] pub status: u16, #[doc = "Parsed `content-length` value, if present."] pub content_length: Option<u64>, #[doc = "Start index of regular (non-pseudo) headers in the scratch header list."] pub regular_start: usize, #[doc = "Total number of headers (pseudo + regular) in the block."] pub header_count: usize }
            impl From<$crate::binary_http::BinaryResponseHead> for $resp_head { #[inline(always)] fn from(h: $crate::binary_http::BinaryResponseHead) -> Self { Self { status: h.status, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count } } }
            impl $resp_head { #[doc = "Returns the slice of regular (non-pseudo) header spans from `scratch`."] #[inline] pub fn regular_headers<'a>(&self, sc: &'a $scratch) -> &'a [$crate::Header] { &sc.headers()[self.regular_start..self.header_count] }
                #[doc = "Returns the binary HTTP body [`Framing`] for this response given the originating [`RequestMethod`]."] #[inline] pub const fn framing(&self, method: $crate::binary_http::RequestMethod) -> $crate::binary_http::Framing { $crate::binary_http::response_framing(self.status, self.content_length, method) }
                #[doc = "Serializes this validated response head into an HTTP/1.1 response wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut (impl $crate::ByteSink + ?Sized)) -> Result<(), $err> { $crate::binary_http::_write_http1_response_trusted(self.status, self.regular_headers(sc), sc.buffer(), out).map_err(map_err) } }
            #[doc = concat!("Validates a decoded ", $proto, " response header block against RFC and `marbhttp-header-secure` security policies.")] #[inline] pub fn $resp_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<$resp_head, $err> { $crate::binary_http::validate_response::<$static_masks>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map($resp_head::from).map_err(map_err) }
            #[doc = concat!("Validates a decoded ", $proto, " trailing header block.")] #[inline] pub fn $tr_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<(), $err> { $crate::binary_http::validate_trailers::<$static_masks>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map_err(map_err) }
        }; ($proto:literal, $req_head:ident, $resp_head:ident, $scratch:ty, $err:ty, $static_masks:expr, $check_path:expr, _, $resp_fn:ident, $tr_fn:ident, $masks_expr:expr) => {
            $crate::define_binary_http_validate!(@core $proto, $req_head, $resp_head, $scratch, $err, $static_masks, $resp_fn, $tr_fn, $masks_expr); };
        ($proto:literal, $req_head:ident, $resp_head:ident, $scratch:ty, $err:ty, $static_masks:expr, $check_path:expr, $req_fn:ident, $resp_fn:ident, $tr_fn:ident, $masks_expr:expr) => {
            $crate::define_binary_http_validate!(@core $proto, $req_head, $resp_head, $scratch, $err, $static_masks, $resp_fn, $tr_fn, $masks_expr);
            #[doc = concat!("Validates a decoded ", $proto, " request header block against RFC and `marbhttp-header-secure` security policies.")] #[inline] pub fn $req_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<$req_head, $err> { $crate::binary_http::validate_request::<$static_masks, $check_path>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map($req_head::from).map_err(map_err) }
        }; }
doc_enum! { /// HTTP request method category relevant to RFC 9110 §6.4.1 / RFC 9113 / RFC 9114 response body rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum RequestMethod { Other => "Any method other than `HEAD` or `CONNECT`."; Head => "`HEAD` (responses never carry a message body)."; Connect => "`CONNECT` (2xx responses establish a tunnel with no HTTP body)."; } }
doc_enum! { /// Binary HTTP (HTTP/2 & HTTP/3) body framing derived from a validated message head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Framing { NoBody => "Message carries no body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT`)."; ContentLength(u64) => "Message body has an exact `content-length` in bytes."; StreamDelimited => "Message body is delimited by stream end (`END_STREAM` / QUIC `FIN`, no `content-length`)."; } }
doc_enum! { /// Validation or serialization failure returned by shared binary HTTP helpers.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum BinaryHttpError { InvalidPseudoHeader => "Missing, duplicate, unknown, out-of-order, or syntactically invalid pseudo-header."; ForbiddenHeader => "Connection-specific or disallowed header in HTTP/2 or HTTP/3."; InvalidHeaderName => "Header name violates RFC 9113/9114 lowercase tchar rules."; InvalidHeaderValue => "Header value contains forbidden control characters or leading/trailing OWS."; BufferTooSmall => "Output [`ByteSink`] did not have enough space for HTTP/1.1 translation."; HeaderSecurity(SecureError) => "Underlying [`SecureError`] from `marbhttp-header-secure`."; } }
doc_enum! { /// Error returned by [`BodyTracker`] when received `DATA` violates `content-length` or `max_body`.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum BodyTrackerError { BodyTooLarge => "Body exceeded the configured `max_body` limit."; ContentLengthMismatch => "Received body length did not match the declared `content-length`."; } }
doc_struct! { /// Validated binary HTTP request head spans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BinaryRequestHead { method: Span => "Span of the `:method` pseudo-header value."; scheme: Option<Span> => "Span of the `:scheme` pseudo-header value (`None` for plain `CONNECT`)."; authority: Option<Span> => "Span of the `:authority` pseudo-header value, if present."; path: Option<Span> => "Span of the `:path` pseudo-header value (`None` for plain `CONNECT`)."; protocol: Option<Span> => "Span of the `:protocol` pseudo-header value (RFC 8441 / RFC 9220 Extended `CONNECT`), if present."; host: Option<Span> => "Span of the `host` regular header value, if present."; priority: Option<Span> => "Span of the first `priority` regular header value (RFC 9218), if present."; content_length: Option<u64> => "Parsed `content-length` value, if present."; regular_start: usize => "Start index of regular (non-pseudo) headers in the header slice."; header_count: usize => "Total number of headers (pseudo + regular) in the block."; } }
doc_struct! { /// Per-header validation provenance bitmasks (headers `0..64`) accumulated during HPACK/QPACK decoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ValidationProvenance { valid_name: u64 => "Bit `i` is set when header `i`'s name is guaranteed non-empty lowercase non-underscore `tchar`."; valid_value: u64 => "Bit `i` is set when header `i`'s value is guaranteed control-free with no leading/trailing OWS."; non_forbidden: u64 => "Bit `i` is set when header `i`'s name is guaranteed not to be an HTTP/2 or HTTP/3 forbidden header."; valid_pchar: u64 => "Bit `i` is set when header `i`'s value consists exclusively of strict RFC 3986 `pchar` bytes."; } }
doc_struct! { /// Validated binary HTTP response head spans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BinaryResponseHead { status: u16 => "Parsed 3-digit HTTP status code (`100..=599`)."; content_length: Option<u64> => "Parsed `content-length` value, if present."; regular_start: usize => "Start index of regular (non-pseudo) headers in the header slice."; header_count: usize => "Total number of headers (pseudo + regular) in the block."; } }
impl RequestMethod {
    #[doc = "Categorizes an HTTP method byte slice."]
    #[inline(always)]
    pub const fn from_bytes(m: &[u8]) -> Self {
        match m {
            b"HEAD" => Self::Head,
            b"CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }
}
#[doc = "Computes binary HTTP response [`Framing`] from status code, optional `content-length`, and originating [`RequestMethod`]."]
#[inline(always)]
pub const fn response_framing(status: u16, content_length: Option<u64>, method: RequestMethod) -> Framing {
    if is_no_body_response(Some(status), method) {
        Framing::NoBody
    } else if let Some(cl) = content_length {
        Framing::ContentLength(cl)
    } else {
        Framing::StreamDelimited
    }
}
#[doc = "Computes the expected `DATA` body length for a final (`>= 200`) HTTP/2 or HTTP/3 response stream."]
#[inline(always)]
pub const fn expected_response_body_len(status: u16, content_length: Option<u64>, method: RequestMethod) -> Option<u64> {
    if is_connect_2xx(Some(status), method) {
        None
    } else {
        match response_framing(status, content_length, method) {
            Framing::NoBody => Some(0),
            Framing::ContentLength(cl) => Some(cl),
            Framing::StreamDelimited => None,
        }
    }
}
impl core::fmt::Display for BinaryHttpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HeaderSecurity(e) => core::fmt::Display::fmt(e, f),
            _ => f.write_str(match self {
                Self::InvalidPseudoHeader => "invalid binary HTTP pseudo-header",
                Self::ForbiddenHeader => "forbidden binary HTTP header",
                Self::InvalidHeaderName => "invalid binary HTTP header name",
                Self::InvalidHeaderValue => "invalid binary HTTP header value",
                _ => "destination byte sink overflow",
            }),
        }
    }
}
impl core::error::Error for BinaryHttpError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        if let Self::HeaderSecurity(e) = self {
            Some(e)
        } else {
            None
        }
    }
}
impl_error_display!(BodyTrackerError { BodyTooLarge => "body exceeded maximum allowed length", ContentLengthMismatch => "body length did not match content-length" });
impl From<SecureError> for BinaryHttpError {
    #[inline(always)]
    fn from(err: SecureError) -> Self {
        Self::HeaderSecurity(err)
    }
}
crate::impl_from_sink_overflow!(BinaryHttpError => BufferTooSmall);
impl From<(u64, u64)> for ValidationProvenance {
    #[inline(always)]
    fn from((valid_name, valid_value): (u64, u64)) -> Self {
        Self { valid_name, valid_value, non_forbidden: 0, valid_pchar: 0 }
    }
}
/// Per-stream `content-length` and `max_body` framing tracker shared by HTTP/2 and HTTP/3 connections.
#[derive(Clone, Copy, Debug)]
pub struct BodyTracker {
    remaining: u64,
    has_expected: bool,
}
const _: () = assert!(core::mem::size_of::<BodyTracker>() == 16);
impl BodyTracker {
    #[doc = "Unbounded stream-delimited tracker (`expected: None`, `max_body: u64::MAX`)."]
    pub const UNBOUNDED: Self = Self { remaining: u64::MAX, has_expected: false };
    #[doc = "Creates a new tracker for an optional `expected` `content-length` and `max_body` cap."]
    #[inline(always)]
    pub const fn new(expected: Option<u64>, max_body: u64) -> Result<Self, BodyTrackerError> {
        match expected {
            Some(cl) if cl > max_body => Err(BodyTrackerError::BodyTooLarge),
            Some(cl) => Ok(Self { remaining: cl, has_expected: true }),
            None => Ok(Self { remaining: max_body, has_expected: false }),
        }
    }
    #[doc = "Records `len` received body bytes, enforcing `content-length` and `max_body`."]
    #[inline(always)]
    pub fn push(&mut self, len: usize) -> Result<(), BodyTrackerError> {
        let n = len as u64;
        bail_if!(n > self.remaining, if self.has_expected { BodyTrackerError::ContentLengthMismatch } else { BodyTrackerError::BodyTooLarge });
        self.remaining -= n;
        Ok(())
    }
    #[doc = "Finalizes the stream, verifying exact `content-length` match when declared."]
    #[inline(always)]
    pub const fn finish(&self) -> Result<(), BodyTrackerError> {
        if self.has_expected && self.remaining != 0 {
            Err(BodyTrackerError::ContentLengthMismatch)
        } else {
            Ok(())
        }
    }
}
#[inline(always)]
fn check_eol_at(s: &[u8], i: usize, strict_crlf: bool) -> Result<(usize, usize, bool), SecureError> {
    if s[i] == b'\r' {
        if s.get(i + 1) == Some(&b'\n') {
            Ok((i, i + 2, true))
        } else {
            Err(if strict_crlf { SecureError::BareLineEnding } else { SecureError::Parse(ParseError::Invalid) })
        }
    } else if strict_crlf {
        Err(SecureError::BareLineEnding)
    } else {
        Ok((i, i + 1, false))
    }
}
#[inline(always)]
fn find_eol_swar(s: &[u8], i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, usize, bool), SecureError> {
    match _swar::find_eol_swar(s, i) {
        Some(pos) => check_eol_at(s, pos, strict_crlf),
        None => Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) }),
    }
}
#[cold]
#[inline(never)]
fn scan_name_colon_tail(s: &[u8], pos: usize, mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, bool), SecureError> {
    let (mut has_us, mut name_bad) = (false, false);
    while i < s.len() {
        let b = s[i];
        if b == b':' {
            bail_if!(name_bad || i == pos, SecureError::MalformedHeaderName);
            return Ok((i, has_us));
        }
        if matches!(b, b'\r' | b'\n') {
            return Err(if check_eol_at(s, i, strict_crlf).is_ok() { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding });
        }
        if b == b'_' {
            has_us = true;
        } else if !is_tchar_byte(b) {
            name_bad = true;
        }
        i += 1;
    }
    Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) })
}
#[inline(always)]
fn scan_name_colon_simd(s: &[u8], pos: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, bool), SecureError> {
    let mut i = pos;
    while i + 8 <= s.len() {
        let m = swar_bad_alnum8(read_le_u64(s, i));
        if m == 0 {
            i += 8;
            continue;
        }
        let idx = i + ((m.trailing_zeros() >> 3) as usize);
        if s[idx] == b':' {
            bail_if!(idx == pos, SecureError::MalformedHeaderName);
            return Ok((idx, false));
        }
        return scan_name_colon_tail(s, pos, idx, strict_crlf, truncated_large);
    }
    scan_name_colon_tail(s, pos, i, strict_crlf, truncated_large)
}
#[inline]
fn scan_val_eol_simd(s: &[u8], mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, usize, bool, bool), SecureError> {
    let mut val_bad = false;
    loop {
        while i + 16 <= s.len() {
            if !is_nonzero16(bad_val_fast(chunk16(s, i))) {
                i += 16;
                continue;
            }
            break;
        }
        while i + 8 <= s.len() {
            let m = crate::swar_bad_vchar8(read_le_u64(s, i));
            if m == 0 {
                i += 8;
                continue;
            }
            i += (m.trailing_zeros() >> 3) as usize;
            break;
        }
        if i >= s.len() {
            return Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) });
        }
        let b = s[i];
        if (0x20..=0x7e).contains(&b) {
            i += 1;
            continue;
        }
        if matches!(b, b'\r' | b'\n') {
            return check_eol_at(s, i, strict_crlf).map(|(e, n, cr)| (e, n, cr, val_bad));
        }
        if b != b'\t' && b < 0x80 {
            val_bad = true;
        }
        i += 1;
    }
}
/// Parses and validates a serialized HTTP/1.1 request head in pure safe `#![forbid(unsafe_code)]` Rust.
pub fn verify_http1_request_head(raw: &[u8], cfg: &SecureConfig) -> Result<SecureOutcome, SecureError> {
    let truncated_large = raw.len() > cfg.max_head;
    let head = &raw[..raw.len().min(cfg.max_head)];
    let mut start = 0usize;
    let mut leading = 0usize;
    let mut leading_all_crlf = true;
    while start < head.len() {
        if head[start] == b'\r' {
            if head.get(start + 1) == Some(&b'\n') {
                leading += 1;
                bail_if!(leading > cfg.max_leading_empty_lines, SecureError::TooManyLeadingEmptyLines);
                start += 2;
                continue;
            }
            bail_if!(start + 1 == head.len() && truncated_large && raw.get(start + 1) == Some(&b'\n'), SecureError::TooLarge);
            return Err(if cfg.strict_crlf { SecureError::BareLineEnding } else { SecureError::Parse(ParseError::Invalid) });
        } else if head[start] == b'\n' {
            bail_if!(cfg.strict_crlf, SecureError::BareLineEnding);
            leading += 1;
            bail_if!(leading > cfg.max_leading_empty_lines, SecureError::TooManyLeadingEmptyLines);
            leading_all_crlf = false;
            start += 1;
            continue;
        }
        break;
    }
    let (line_end, mut pos, line_crlf) = find_eol_swar(head, start, cfg.strict_crlf, truncated_large)?;
    let line = &head[start..line_end];
    let sp1 = if line.len() >= 4 && line[0] != b' ' && line[1] != b' ' && line[2] != b' ' {
        if line[3] == b' ' {
            3
        } else if line.get(4) == Some(&b' ') {
            4
        } else {
            line[4..].iter().position(|&b| b == b' ').map(|p| 4 + p).ok_or(SecureError::Parse(ParseError::Invalid))?
        }
    } else {
        line.iter().position(|&b| b == b' ').ok_or(SecureError::Parse(ParseError::Invalid))?
    };
    let line_len = line.len();
    let sp2 = if line_len >= sp1 + 10 && line[line_len - 9] == b' ' { line_len - 9 } else { line[sp1 + 1..].iter().position(|&b| b == b' ').map(|p| sp1 + 1 + p).ok_or(SecureError::Parse(ParseError::Invalid))? };
    let ver = match &line[sp2 + 1..] {
        b"HTTP/1.0" => 0u8,
        b"HTTP/1.1" => 1u8,
        _ => return Err(SecureError::Parse(ParseError::Invalid)),
    };
    let method = Span { off: start as u32, len: sp1 as u32 };
    let path = Span { off: (start + sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 };
    validate_method(head, method, cfg)?;
    let mut framing = FramingState::new(cfg);
    let mut count = 0usize;
    framing.record_crlf(leading_all_crlf && line_crlf);
    loop {
        if pos >= head.len() {
            return Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) });
        }
        if head[pos] == b'\r' {
            if head.get(pos + 1) == Some(&b'\n') {
                pos += 2;
                break;
            }
            bail_if!(pos + 1 == head.len() && truncated_large && raw.get(pos + 1) == Some(&b'\n'), SecureError::TooLarge);
            return Err(if cfg.strict_crlf { SecureError::BareLineEnding } else { SecureError::Parse(ParseError::Invalid) });
        }
        if head[pos] == b'\n' {
            bail_if!(cfg.strict_crlf, SecureError::BareLineEnding);
            framing.record_crlf(false);
            pos += 1;
            break;
        }
        count += 1;
        bail_if!(count > cfg.max_headers, SecureError::TooLarge);
        let (colon, has_us) = scan_name_colon_simd(head, pos, cfg.strict_crlf, truncated_large)?;
        let mut vs = colon + 1;
        if head.get(vs) == Some(&b' ') {
            vs += 1;
        }
        while vs < head.len() && matches!(head[vs], b' ' | b'\t') {
            vs += 1;
        }
        let (eol, next_pos, crlf, val_bad) = scan_val_eol_simd(head, vs, cfg.strict_crlf, truncated_large)?;
        bail_if!(val_bad, SecureError::Parse(ParseError::Invalid));
        let mut ve = eol;
        while ve > vs && matches!(head[ve - 1], b' ' | b'\t') {
            ve -= 1;
        }
        let (ns, vs_span) = (Span { off: pos as u32, len: (colon - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
        if !has_us {
            framing.record_crlf(crlf);
            framing.header_no_us(head, ns, vs_span, ver);
        } else {
            framing.header(head, ns, vs_span, ver, crlf);
        }
        pos = next_pos;
    }
    Ok(SecureOutcome::_from_meta(pos, method, path, ver, count, framing.finish(head, Some(method), Some(path), ver, None)?))
}
#[inline(always)]
const fn swar_lower_name8(w: u64) -> bool {
    (w & 0x8080_8080_8080_8080) == 0
        && (((w.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !w.wrapping_add(0x0505_0505_0505_0505))
            | (w.wrapping_add(0x5050_5050_5050_5050) & !w.wrapping_add(0x4646_4646_4646_4646))
            | !(w ^ 0x2d2d_2d2d_2d2d_2d2d).wrapping_add(0x7f7f_7f7f_7f7f_7f7f))
            & 0x8080_8080_8080_8080)
            == 0x8080_8080_8080_8080
}
#[inline(always)]
const fn swar_lower_name4(w: u32) -> bool {
    (w & 0x8080_8080) == 0
        && (((w.wrapping_add(0x1f1f_1f1f) & !w.wrapping_add(0x0505_0505)) | (w.wrapping_add(0x5050_5050) & !w.wrapping_add(0x4646_4646)) | !(w ^ 0x2d2d_2d2d).wrapping_add(0x7f7f_7f7f)) & 0x8080_8080) == 0x8080_8080
}
#[inline(always)]
fn bad_lower_name16(c: &[u8; 16]) -> bool {
    let mut acc = 0u8;
    for &b in c {
        acc |= b.wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'-');
    }
    acc != 0
}
#[inline(always)]
const fn is_lower_alpha_dash(b: u8) -> bool {
    b.wrapping_sub(b'a') <= 25 || b.wrapping_sub(b'0') <= 9 || b == b'-'
}
#[inline(always)]
fn lower_name_fast_ok(name: &[u8]) -> bool {
    let len = name.len();
    if len >= 16 {
        let (chunks, rem) = name.as_chunks::<16>();
        chunks.iter().all(|c| !bad_lower_name16(c)) && (rem.is_empty() || name.last_chunk::<16>().is_some_and(|c| !bad_lower_name16(c)))
    } else if len >= 8 {
        name.first_chunk::<8>().zip(name.last_chunk::<8>()).is_some_and(|(&a, &b)| swar_lower_name8(u64::from_ne_bytes(a)) && swar_lower_name8(u64::from_ne_bytes(b)))
    } else if len >= 4 {
        name.first_chunk::<4>().zip(name.last_chunk::<4>()).is_some_and(|(&a, &b)| swar_lower_name4(u32::from_ne_bytes(a)) && swar_lower_name4(u32::from_ne_bytes(b)))
    } else if len > 0 {
        is_lower_alpha_dash(name[0]) && is_lower_alpha_dash(name[len >> 1]) && is_lower_alpha_dash(name[len - 1])
    } else {
        false
    }
}
#[doc = "Returns `true` when `name` is a non-empty lowercase RFC 9110 `tchar` header name without `'_'`."]
#[inline]
pub fn is_valid_strict_header_name(name: &[u8]) -> bool {
    !name.is_empty() && (lower_name_fast_ok(name) || name.iter().fold(0u16, |a, &b| a | (CHAR_FLAGS[b as usize] & (CF_CC_NOT_LOWER_TCHAR | CF_CC_UNDERSCORE))) == 0)
}
#[doc = "Returns `true` when `value` is empty, or has no leading/trailing OWS and contains only printable ASCII (`0x20..=0x7E`)."]
#[inline]
pub fn is_valid_strict_header_value(value: &[u8]) -> bool {
    value.is_empty() || (!matches!(value[0], b' ' | b'\t') && !matches!(value[value.len() - 1], b' ' | b'\t') && is_all_vchar_sp(value))
}
#[doc = "Returns `true` when every byte in `value` is a strict RFC 3986 `pchar` (excluding `%`-escapes and browser-only chars)."]
#[inline]
pub fn is_valid_strict_pchar(value: &[u8]) -> bool {
    let len = value.len();
    if len >= 16 {
        if scan_all_16(value, bad_pchar) {
            return true;
        }
    } else if len >= 8 {
        if value.first_chunk::<8>().zip(value.last_chunk::<8>()).is_some_and(|(&a, &b)| (swar_bad_path_fast8(u64::from_ne_bytes(a)) | swar_bad_path_fast8(u64::from_ne_bytes(b))) == 0) {
            return true;
        }
    } else if len >= 4 && value.first_chunk::<4>().zip(value.last_chunk::<4>()).is_some_and(|(&a, &b)| (swar_bad_path_fast4(u32::from_ne_bytes(a)) | swar_bad_path_fast4(u32::from_ne_bytes(b))) == 0) {
        return true;
    }
    value.iter().all(|&b| (CHAR_FLAGS[b as usize] & CF_PCHAR_MASK) == 1)
}
#[cold]
#[inline(never)]
fn validate_name_slow(name: &[u8], strict_no_underscores: Option<bool>) -> Result<(), BinaryHttpError> {
    let mut has_us = false;
    for &b in name {
        let f = CHAR_FLAGS[b as usize];
        bail_if!((f & CF_CC_NOT_LOWER_TCHAR) != 0, BinaryHttpError::InvalidHeaderName);
        has_us |= (f & CF_CC_UNDERSCORE) != 0;
    }
    if has_us && let Some(strict) = strict_no_underscores {
        reject_if_forbidden_underscore(name, strict).map_err(BinaryHttpError::HeaderSecurity)?;
    }
    Ok(())
}
#[inline(always)]
fn validate_name_inline(name: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
    bail_if!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    if lower_name_fast_ok(name) {
        Ok(())
    } else {
        validate_name_slow(name, Some(cfg.strict_no_underscores))
    }
}
#[doc = "Validates a binary HTTP header name against RFC 9113/9114 lowercase `tchar` and underscore policies."]
#[doc(hidden)]
#[inline(never)]
pub fn validate_name(name: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    validate_name_inline(name, cfg)
}
#[cold]
#[inline(never)]
fn validate_value_ctl_slow(value: &[u8]) -> Result<(), BinaryHttpError> {
    bail_if!(value.iter().any(|&b| is_ctl_byte(b)), BinaryHttpError::InvalidHeaderValue);
    Ok(())
}
#[inline(always)]
fn validate_value_syntax(value: &[u8]) -> Result<(), BinaryHttpError> {
    if let (Some(&f), Some(&l)) = (value.first(), value.last()) {
        bail_if!(matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t'), BinaryHttpError::InvalidHeaderValue);
        if !is_all_vchar_sp(value) {
            return validate_value_ctl_slow(value);
        }
    }
    Ok(())
}
#[inline(always)]
fn validate_value_inline(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    validate_value_syntax(value)
}
#[inline(never)]
fn validate_value(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    validate_value_inline(value, cfg)
}
#[doc = "Returns `true` when `name` is a sensitive HTTP header (`cookie`, `x-api-key`, `set-cookie`, `authorization`, or `proxy-authorization`) that must use `NeverIndexed`."]
#[inline(always)]
pub const fn is_sensitive_header(name: &[u8]) -> bool {
    match name.len() {
        6 => eq_ascii_lower_const(name, b"cookie"),
        9 => eq_ascii_lower_const(name, b"x-api-key"),
        10 => eq_ascii_lower_const(name, b"set-cookie"),
        13 => eq_ascii_lower_const(name, b"authorization"),
        19 => eq_ascii_lower_const(name, b"proxy-authorization"),
        _ => false,
    }
}
#[doc = "Returns `true` when `name` is an HTTP/2 / HTTP/3 forbidden connection-specific header name."]
#[inline(always)]
pub fn is_forbidden_header_name(name: &[u8]) -> bool {
    !name.is_empty()
        && match (name.len(), name[0]) {
            (7, b'u') => name == b"upgrade",
            (10, b'c') => name == b"connection",
            (10, b'k') => name == b"keep-alive",
            (16, b'p') => name == b"proxy-connection",
            (17, b't') => name == b"transfer-encoding",
            _ => false,
        }
}
#[inline(always)]
fn is_forbidden_regular(name: &[u8], value: &[u8]) -> bool {
    (name == b"te" && value != b"trailers") || is_forbidden_header_name(name)
}
#[inline(always)]
fn scheme_valid(s: &[u8]) -> bool {
    crate::uri::scheme_valid(s)
}
#[inline]
fn has_non_empty_port(auth: &[u8]) -> bool {
    crate::uri::has_non_empty_port(auth)
}
#[inline(always)]
fn validate_regular_val(name: &[u8], value: &[u8], static_val: bool, non_forbidden: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    if !non_forbidden {
        bail_if!(is_forbidden_regular(name, value), BinaryHttpError::ForbiddenHeader);
    }
    if static_val {
        bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        Ok(())
    } else {
        validate_value_inline(value, cfg)
    }
}
#[inline(never)]
fn host_valid_outlined(value: &[u8]) -> bool {
    host_valid(value)
}
#[inline(never)]
fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    let Some(cl) = parse_content_length(value) else {
        validate_value(value, cfg)?;
        bail_if!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
        return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength));
    };
    bail_if!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
    bail_if!(cl > cfg.max_content_length, BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge));
    *current = Some(cl);
    Ok(())
}
#[inline(never)]
fn path_valid_provenance(path: &[u8], method: &[u8], pchar_clean: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(path.is_empty(), BinaryHttpError::InvalidPseudoHeader);
    bail_if!(path.len() > cfg.max_target, BinaryHttpError::HeaderSecurity(SecureError::TargetTooLarge));
    if path[0] != b'/' {
        return if path == b"*" && method == b"OPTIONS" { Ok(()) } else { Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)) };
    }
    bail_if!(path.len() > 1 && path[1] == b'/', BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
    if path.len() == 1 || pchar_clean || pchar_valid(&path[1..], cfg.allow_browser_target) {
        return Ok(());
    }
    Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget))
}
/// Validates a binary HTTP `:path` pseudo-header value against RFC 3986 pchar rules.
#[inline]
pub fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    path_valid_provenance(path, method, false, cfg)
}
#[inline]
fn parse_status(v: &[u8]) -> Option<u16> {
    let &[a, b, c] = v else { return None };
    let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
    if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 {
        return None;
    }
    let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
    (code != 101).then_some(code)
}
#[inline(always)]
fn pop_prov(static_masks: bool, vn: &mut u64, vv: &mut u64, nf: &mut u64) -> (bool, bool, bool) {
    if !static_masks {
        return (false, false, false);
    }
    let res = ((*vn & 1) != 0, (*vv & 1) != 0, (*nf & 1) != 0);
    (*vn, *vv, *nf) = (*vn >> 1, *vv >> 1, *nf >> 1);
    res
}
#[inline(always)]
const fn span_hdr_bad(h: Header, blen: u64, mn: u64, mv: u64) -> bool {
    let (no, nl, vo, vl) = (h.name.off as u64, h.name.len as u64, h.value.off as u64, h.value.len as u64);
    (no + nl > blen) | (vo + vl > blen) | (nl.wrapping_sub(1) >= mn) | (vl > mv)
}
type PseudoParts<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, Option<&'a [u8]>, Option<&'a [u8]>);
#[cold]
#[inline(never)]
fn validate_connect_request((scheme, authority, path, protocol): PseudoParts<'_>, content_length: Option<u64>, path_pchar_clean: bool, check_path_value: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    let auth = authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
    bail_if!(content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
    if protocol.is_some() {
        let (Some(_), Some(path_sl)) = (scheme, path) else {
            return Err(BinaryHttpError::InvalidPseudoHeader);
        };
        if let Err(e) = path_valid_provenance(path_sl, b"CONNECT", path_pchar_clean, cfg) {
            if check_path_value {
                validate_value(path_sl, cfg)?;
            }
            return Err(e);
        }
    } else {
        bail_if!(scheme.is_some() || path.is_some(), BinaryHttpError::InvalidPseudoHeader);
        bail_if!(!has_non_empty_port(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
    }
    Ok(())
}
#[inline(always)]
fn validate_request_pseudos_final(
    method_sl: &[u8], pseudos: PseudoParts<'_>, has_host: bool, content_length: Option<u64>, (path_pchar_clean, check_path_value, allow_options_star_no_host): (bool, bool, bool), cfg: &SecureConfig,
) -> Result<(), BinaryHttpError> {
    if method_sl == b"CONNECT" {
        return validate_connect_request(pseudos, content_length, path_pchar_clean, check_path_value, cfg);
    }
    let (scheme, authority, path, protocol) = pseudos;
    bail_if!(protocol.is_some(), BinaryHttpError::InvalidPseudoHeader);
    let (scheme_sl, path_sl) = (scheme.ok_or(BinaryHttpError::InvalidPseudoHeader)?, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?);
    if let Err(e) = path_valid_provenance(path_sl, method_sl, path_pchar_clean, cfg) {
        if check_path_value {
            validate_value(path_sl, cfg)?;
        }
        return Err(e);
    }
    if cfg.require_authority_or_host && authority.is_none() && !has_host && !(allow_options_star_no_host && method_sl == b"OPTIONS" && path_sl == b"*") {
        bail_if!(scheme_sl.eq_ignore_ascii_case(b"http") || scheme_sl.eq_ignore_ascii_case(b"https"), BinaryHttpError::HeaderSecurity(SecureError::MissingHost));
    }
    Ok(())
}
#[inline(always)]
fn all_prov_clean(prov: ValidationProvenance, start: usize, count: usize) -> bool {
    if count == 0 {
        return true;
    }
    if start + count > 64 {
        return false;
    }
    let mask = if count == 64 { u64::MAX } else { (1u64 << count) - 1 };
    (((prov.valid_name & prov.valid_value & prov.non_forbidden) >> start) & mask) == mask
}
#[derive(Default)]
struct RegReqState {
    host: Option<Span>,
    priority: Option<Span>,
    content_length: Option<u64>,
    host_eq_auth: bool,
}
#[cold]
#[inline(never)]
fn validate_host_header(buf: &[u8], value: &[u8], h_val: Span, is_sv: bool, authority: Option<Span>, st: &mut RegReqState, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    if authority.is_some_and(|a| value == a.as_slice(buf)) {
        st.host_eq_auth = true;
    } else if !host_valid_outlined(value) {
        if !is_sv {
            validate_value(value, cfg)?;
        }
        bail_if!(st.host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
        return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
    }
    bail_if!(st.host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
    st.host = Some(h_val);
    Ok(())
}
#[inline(always)]
fn walk_reg_slow(
    headers: &[Header], buf: &[u8], prov: ValidationProvenance, static_masks: bool, shift: usize, cfg: &SecureConfig, mut on_hdr: impl FnMut(&[u8], &[u8], Span, bool, bool) -> Result<(), BinaryHttpError>,
) -> Result<(), BinaryHttpError> {
    let (mut vn, mut vv, mut nf) = if static_masks && shift < 64 { (prov.valid_name >> shift, prov.valid_value >> shift, prov.non_forbidden >> shift) } else { (0, 0, 0) };
    for &h in headers {
        let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
        let Some(&b0) = name.first() else { return Err(BinaryHttpError::InvalidHeaderName) };
        bail_if!(b0 == b':', BinaryHttpError::InvalidPseudoHeader);
        let (is_sn, is_sv, is_nf) = pop_prov(static_masks, &mut vn, &mut vv, &mut nf);
        bail_if!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if !is_sn {
            if !lower_name_fast_ok(name) {
                validate_name_slow(name, Some(cfg.strict_no_underscores))?;
            }
        } else if _swar::find_byte_swar(name, b'_').is_some() {
            reject_if_forbidden_underscore(name, cfg.strict_no_underscores).map_err(BinaryHttpError::HeaderSecurity)?;
        }
        on_hdr(name, value, h.value, is_sv, is_nf)?;
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn validate_request_reg_slow(headers: &[Header], buf: &[u8], prov: ValidationProvenance, static_masks: bool, regular_start: usize, authority: Option<Span>, cfg: &SecureConfig) -> Result<RegReqState, BinaryHttpError> {
    let mut st = RegReqState::default();
    walk_reg_slow(&headers[regular_start..], buf, prov, static_masks, regular_start, cfg, |name, value, hval, is_sv, is_nf| match (name.len(), name[0]) {
        (4, b'h') if name == b"host" => validate_host_header(buf, value, hval, is_sv, authority, &mut st, cfg),
        (8, b'p') if name == b"priority" => {
            validate_regular_val(name, value, is_sv, is_nf, cfg)?;
            if st.priority.is_none() {
                st.priority = Some(hval);
            }
            Ok(())
        }
        (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut st.content_length, cfg),
        _ => validate_regular_val(name, value, is_sv, is_nf, cfg),
    })?;
    Ok(st)
}
#[inline]
fn merge_response_priority(prio: &mut Option<crate::ExtensiblePriority>, v: &[u8]) {
    if let Some(cur) = prio.as_mut() {
        let _ = cur.merge(v);
    } else if let Some(p) = crate::ExtensiblePriority::parse(v) {
        *prio = Some(p);
    }
}
#[cold]
#[inline(never)]
fn validate_response_reg_slow(
    rest: &[Header], buf: &[u8], prov: ValidationProvenance, static_masks: bool, extract_priority: bool, cfg: &SecureConfig,
) -> Result<(Option<u64>, Option<crate::ExtensiblePriority>), BinaryHttpError> {
    let (mut content_length, mut priority) = (None, None);
    walk_reg_slow(rest, buf, prov, static_masks, 1, cfg, |name, value, _, is_sv, is_nf| {
        if name.len() == 14 && name == b"content-length" {
            parse_cl_checked(value, &mut content_length, cfg)
        } else {
            validate_regular_val(name, value, is_sv, is_nf, cfg)?;
            if extract_priority && name.len() == 8 && name == b"priority" {
                merge_response_priority(&mut priority, value);
            }
            Ok(())
        }
    })?;
    Ok((content_length, priority))
}
#[cold]
#[inline(never)]
fn validate_trailers_slow(headers: &[Header], buf: &[u8], prov: ValidationProvenance, static_masks: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    walk_reg_slow(headers, buf, prov, static_masks, 0, cfg, |name, value, _, is_sv, _| {
        bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        bail_if!(crate::is_forbidden_trailer_name(name), BinaryHttpError::ForbiddenHeader);
        if is_sv {
            Ok(())
        } else {
            validate_value_syntax(value)
        }
    })
}
#[cold]
#[inline(never)]
fn check_host_auth_mismatch(a: &[u8], h: &[u8]) -> Result<(), BinaryHttpError> {
    bail_if!(!eq_ascii_ci_fast(a, h), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch));
    Ok(())
}
#[inline(always)]
fn walk_clean_fast(headers: &[Header], buf: &[u8], cfg: &SecureConfig, len_mask: u32, mut on_match: impl FnMut(&[u8], &[u8], Span) -> Result<(), BinaryHttpError>) -> Result<bool, BinaryHttpError> {
    let (blen, mn, mv, mut bad) = (buf.len() as u64, cfg.max_name as u64, cfg.max_value as u64, false);
    for &h in headers {
        bad |= span_hdr_bad(h, blen, mn, mv);
        if bad {
            return Ok(false);
        }
        let (no, nl) = (h.name.off as usize, h.name.len as usize);
        let name = &buf[no..no + nl];
        if _swar::find_byte_swar(name, b'_').is_some() {
            return Ok(false);
        }
        if nl <= 14 && ((len_mask >> nl) & 1) != 0 {
            let (vo, vl) = (h.value.off as usize, h.value.len as usize);
            on_match(name, &buf[vo..vo + vl], h.value)?;
        }
    }
    Ok(true)
}
#[inline]
fn validate_pseudo_method(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    if !is_standard_method(value) || value.len() > cfg.max_value {
        validate_value(value, cfg)?;
        crate::validate::validate_method_slice(value, cfg)?;
    }
    Ok(())
}
#[inline]
fn validate_pseudo_scheme(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    if (value != b"https" && value != b"http") || value.len() > cfg.max_value {
        validate_value(value, cfg)?;
        bail_if!(!scheme_valid(value), BinaryHttpError::InvalidPseudoHeader);
    }
    Ok(())
}
#[inline]
fn validate_pseudo_authority(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    if !host_valid_outlined(value) {
        validate_value(value, cfg)?;
        return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn validate_pseudo_protocol(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    bail_if!(value.is_empty() || !value.iter().all(|&b| is_tchar_byte(b)), BinaryHttpError::InvalidPseudoHeader);
    Ok(())
}
const REQ_FLAG_STATIC_MASKS: u8 = 1 << 0;
const REQ_FLAG_CHECK_PATH_VALUE: u8 = 1 << 1;
const REQ_FLAG_ALLOW_OPTIONS_STAR_NO_HOST: u8 = 1 << 2;
#[inline(never)]
fn validate_request_core(headers: &[Header], buf: &[u8], prov: ValidationProvenance, flags: u8, cfg: &SecureConfig) -> Result<BinaryRequestHead, BinaryHttpError> {
    let (static_masks, check_path_value, allow_options_star_no_host) = ((flags & REQ_FLAG_STATIC_MASKS) != 0, (flags & REQ_FLAG_CHECK_PATH_VALUE) != 0, (flags & REQ_FLAG_ALLOW_OPTIONS_STAR_NO_HOST) != 0);
    bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    let (mut method, mut scheme, mut authority, mut path, mut protocol, mut idx, mut path_pchar_clean) = (None, None, None, None, None, 0usize, false);
    while idx < headers.len() {
        let h = headers[idx];
        let name = span_bytes(buf, h.name)?;
        if name.first() != Some(&b':') {
            break;
        }
        let value = span_bytes(buf, h.value)?;
        match name {
            b":method" if method.is_none() => {
                validate_pseudo_method(value, cfg)?;
                method = Some(h.value);
            }
            b":scheme" if scheme.is_none() => {
                validate_pseudo_scheme(value, cfg)?;
                scheme = Some(h.value);
            }
            b":authority" if authority.is_none() => {
                validate_pseudo_authority(value, cfg)?;
                authority = Some(h.value);
            }
            b":path" if path.is_none() => {
                bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                if static_masks && idx < 64 {
                    path_pchar_clean = (prov.valid_pchar & (1u64 << idx)) != 0;
                }
                path = Some(h.value);
            }
            b":protocol" if cfg.allow_extended_connect && protocol.is_none() => {
                validate_pseudo_protocol(value, cfg)?;
                protocol = Some(h.value);
            }
            _ => return Err(BinaryHttpError::InvalidPseudoHeader),
        }
        idx += 1;
    }
    let regular_start = idx;
    let mut st = RegReqState::default();
    let fast_ok = static_masks
        && all_prov_clean(prov, regular_start, headers.len() - regular_start)
        && walk_clean_fast(&headers[regular_start..], buf, cfg, 0x4110, |n, v, hv| {
            if n == b"host" {
                validate_host_header(buf, v, hv, true, authority, &mut st, cfg)
            } else if n == b"priority" {
                if st.priority.is_none() {
                    st.priority = Some(hv);
                }
                Ok(())
            } else if n == b"content-length" {
                parse_cl_checked(v, &mut st.content_length, cfg)
            } else {
                Ok(())
            }
        })?;
    let RegReqState { host, priority, content_length, host_eq_auth } = if fast_ok { st } else { validate_request_reg_slow(headers, buf, prov, static_masks, regular_start, authority, cfg)? };
    let method_span = method.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
    validate_request_pseudos_final(
        method_span.as_slice(buf),
        (scheme.map(|s| s.as_slice(buf)), authority.map(|s| s.as_slice(buf)), path.map(|s| s.as_slice(buf)), protocol.map(|s| s.as_slice(buf))),
        host.is_some(),
        content_length,
        (path_pchar_clean, check_path_value, allow_options_star_no_host),
        cfg,
    )?;
    if let (Some(a), Some(h)) = (authority, host)
        && !host_eq_auth
    {
        check_host_auth_mismatch(a.as_slice(buf), h.as_slice(buf))?;
    }
    Ok(BinaryRequestHead { method: method_span, scheme, authority, path, protocol, host, priority, content_length, regular_start, header_count: headers.len() })
}
/// Validates a decoded HTTP/2 or HTTP/3 request header block, optionally exempting `OPTIONS *` from missing-host rejection.
#[inline(always)]
pub fn validate_request_ex<const STATIC_MASKS: bool, const CHECK_PATH_VALUE: bool, const ALLOW_OPTIONS_STAR_NO_HOST: bool>(
    headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig,
) -> Result<BinaryRequestHead, BinaryHttpError> {
    let flags = (u8::from(STATIC_MASKS) * REQ_FLAG_STATIC_MASKS) | (u8::from(CHECK_PATH_VALUE) * REQ_FLAG_CHECK_PATH_VALUE) | (u8::from(ALLOW_OPTIONS_STAR_NO_HOST) * REQ_FLAG_ALLOW_OPTIONS_STAR_NO_HOST);
    validate_request_core(headers, buf, provenance.into(), flags, cfg)
}
/// Validates a decoded HTTP/2 or HTTP/3 request header block.
#[inline(always)]
pub fn validate_request<const STATIC_MASKS: bool, const CHECK_PATH_VALUE: bool>(
    headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig,
) -> Result<BinaryRequestHead, BinaryHttpError> {
    validate_request_ex::<STATIC_MASKS, CHECK_PATH_VALUE, false>(headers, buf, provenance, cfg)
}
#[cold]
#[inline(never)]
fn validate_response_status_slow(h0: Header, buf: &[u8], cfg: &SecureConfig) -> Result<u16, BinaryHttpError> {
    let (name, value) = (span_bytes(buf, h0.name)?, span_bytes(buf, h0.value)?);
    bail_if!(name != b":status", BinaryHttpError::InvalidPseudoHeader);
    if let Some(c) = parse_status(value)
        && 3 <= cfg.max_value
    {
        return Ok(c);
    }
    validate_value(value, cfg)?;
    Err(BinaryHttpError::InvalidPseudoHeader)
}
#[inline(never)]
fn validate_response_core(
    headers: &[Header], buf: &[u8], prov: ValidationProvenance, static_masks: bool, extract_priority: bool, cfg: &SecureConfig,
) -> Result<(BinaryResponseHead, Option<crate::ExtensiblePriority>), BinaryHttpError> {
    bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    let Some((&h0, rest)) = headers.split_first() else { return Err(BinaryHttpError::InvalidPseudoHeader) };
    let (n0, v0) = (span_bytes(buf, h0.name)?, span_bytes(buf, h0.value)?);
    let code = if n0 == b":status" {
        match parse_status(v0) {
            Some(c) if 3 <= cfg.max_value => c,
            _ => validate_response_status_slow(h0, buf, cfg)?,
        }
    } else {
        validate_response_status_slow(h0, buf, cfg)?;
        return Err(BinaryHttpError::InvalidPseudoHeader);
    };
    let (mut cl, mut prio) = (None, None);
    let len_mask = if extract_priority { (1 << 14) | (1 << 8) } else { 1 << 14 };
    let fast_ok = static_masks
        && all_prov_clean(prov, 1, rest.len())
        && walk_clean_fast(rest, buf, cfg, len_mask, |n, v, _| {
            if n == b"content-length" {
                parse_cl_checked(v, &mut cl, cfg)
            } else if extract_priority && n == b"priority" {
                merge_response_priority(&mut prio, v);
                Ok(())
            } else {
                Ok(())
            }
        })?;
    let (content_length, priority) = if fast_ok { (cl, prio) } else { validate_response_reg_slow(rest, buf, prov, static_masks, extract_priority, cfg)? };
    bail_if!((code < 200 || code == 204) && content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
    Ok((BinaryResponseHead { status: code, content_length, regular_start: 1, header_count: headers.len() }, priority))
}
/// Validates a decoded HTTP/2 or HTTP/3 response header block and extracts an optional RFC 9218 [`ExtensiblePriority`](crate::ExtensiblePriority) in one pass.
#[doc(hidden)]
#[inline(always)]
pub fn validate_response_ex<const STATIC_MASKS: bool, const EXTRACT_PRIORITY: bool>(
    headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig,
) -> Result<(BinaryResponseHead, Option<crate::ExtensiblePriority>), BinaryHttpError> {
    validate_response_core(headers, buf, provenance.into(), STATIC_MASKS, EXTRACT_PRIORITY, cfg)
}
/// Validates a decoded HTTP/2 or HTTP/3 response header block.
#[inline(always)]
pub fn validate_response<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryResponseHead, BinaryHttpError> {
    validate_response_ex::<STATIC_MASKS, false>(headers, buf, provenance, cfg).map(|(head, _)| head)
}
#[inline(never)]
fn validate_trailers_core(headers: &[Header], buf: &[u8], prov: ValidationProvenance, static_masks: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    if static_masks && all_prov_clean(prov, 0, headers.len()) {
        let (blen, mn, mv, mut bad) = (buf.len() as u64, cfg.max_name as u64, cfg.max_value as u64, false);
        for &h in headers {
            if span_hdr_bad(h, blen, mn, mv) {
                bad = true;
                break;
            }
            let name = &buf[h.name.off as usize..h.name.off as usize + h.name.len as usize];
            if _swar::find_byte_swar(name, b'_').is_some() {
                bad = true;
                break;
            }
            bail_if!(crate::is_forbidden_trailer_name(name), BinaryHttpError::ForbiddenHeader);
        }
        if !bad {
            return Ok(());
        }
    }
    validate_trailers_slow(headers, buf, prov, static_masks, cfg)
}
/// Validates a decoded HTTP/2 or HTTP/3 trailing header block.
#[inline(always)]
pub fn validate_trailers<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    validate_trailers_core(headers, buf, provenance.into(), STATIC_MASKS, cfg)
}
const TRAILER_ALLOW_STACK_CAP: usize = 32;
trait TrailerTabIdx: Copy {
    fn to_usize(self) -> usize;
    fn from_usize(v: usize) -> Self;
}
impl TrailerTabIdx for u16 {
    #[inline(always)]
    fn to_usize(self) -> usize {
        self as usize
    }
    #[inline(always)]
    fn from_usize(v: usize) -> Self {
        v as u16
    }
}
#[cfg(feature = "alloc")]
impl TrailerTabIdx for usize {
    #[inline(always)]
    fn to_usize(self) -> usize {
        self
    }
    #[inline(always)]
    fn from_usize(v: usize) -> Self {
        v
    }
}
#[inline]
fn build_trailer_allow_table<I: TrailerTabIdx>(allowed: &[&[u8]], seed: u64, tab: &mut [I]) {
    let mask = tab.len() - 1;
    for (i, &name) in allowed.iter().enumerate() {
        let mut slot = (_swar::hash_bytes_wy::<true>(name, seed) as usize) & mask;
        while tab[slot].to_usize() != 0 {
            if eq_ascii_ci_fast(allowed[tab[slot].to_usize() - 1], name) {
                break;
            }
            slot = (slot + 1) & mask;
        }
        if tab[slot].to_usize() == 0 {
            tab[slot] = I::from_usize(i + 1);
        }
    }
}
#[inline]
fn trailer_allow_table_contains<I: TrailerTabIdx>(allowed: &[&[u8]], seed: u64, tab: &[I], name: &[u8]) -> bool {
    let mask = tab.len() - 1;
    let mut slot = (_swar::hash_bytes_wy::<true>(name, seed) as usize) & mask;
    loop {
        let entry = tab[slot].to_usize();
        if entry == 0 {
            return false;
        }
        if eq_ascii_ci_fast(allowed[entry - 1], name) {
            return true;
        }
        slot = (slot + 1) & mask;
    }
}
#[inline]
fn check_trailer_allow_table<'a, I: TrailerTabIdx>(
    first: &'a [u8], allowed: &[&[u8]], seed: u64, tab: &[I], tail: &[&[u8]], next_name: &mut dyn FnMut() -> Result<Option<&'a [u8]>, BinaryHttpError>,
) -> Result<(), BinaryHttpError> {
    let mut cur = first;
    loop {
        let hit = trailer_allow_table_contains(allowed, seed, tab, cur) || (!tail.is_empty() && tail.iter().any(|&a| eq_ascii_ci_fast(cur, a)));
        bail_if!(!hit, BinaryHttpError::ForbiddenHeader);
        let Some(next) = next_name()? else {
            return Ok(());
        };
        cur = next;
    }
}
#[cold]
#[inline(never)]
fn validate_trailer_allowlist_large<'a>(first: &'a [u8], allowed: &[&[u8]], next_name: &mut dyn FnMut() -> Result<Option<&'a [u8]>, BinaryHttpError>) -> Result<(), BinaryHttpError> {
    let seed = _swar::next_intmap_seed();
    #[cfg(feature = "alloc")]
    {
        let cap = allowed.len().saturating_mul(2).next_power_of_two().max(TRAILER_ALLOW_STACK_CAP);
        let mut tab = crate::arena::IndexTable::with_capacity(cap, seed);
        for (i, &name) in allowed.iter().enumerate() {
            let h = _swar::hash_bytes_wy::<true>(name, seed);
            let _ = tab.insert(h, i, |idx| eq_ascii_ci_fast(allowed[idx], name));
        }
        let mut cur = first;
        loop {
            let h = _swar::hash_bytes_wy::<true>(cur, seed);
            bail_if!(tab.find(h, |idx| eq_ascii_ci_fast(allowed[idx], cur)).is_none(), BinaryHttpError::ForbiddenHeader);
            let Some(next) = next_name()? else {
                return Ok(());
            };
            cur = next;
        }
    }
    #[cfg(not(feature = "alloc"))]
    {
        if allowed.len() <= 128 {
            let mut tab = [0u16; 256];
            build_trailer_allow_table(allowed, seed, &mut tab);
            check_trailer_allow_table(first, allowed, seed, &tab, &[], next_name)
        } else {
            let (head, tail) = allowed.split_at(256.min(allowed.len()));
            let mut tab = [0u16; 512];
            build_trailer_allow_table(head, seed, &mut tab);
            check_trailer_allow_table(first, head, seed, &tab, tail, next_name)
        }
    }
}
fn validate_trailer_allowlist_core<'a>(allowed: &[&[u8]], next_name: &mut dyn FnMut() -> Result<Option<&'a [u8]>, BinaryHttpError>) -> Result<(), BinaryHttpError> {
    let Some(first) = next_name()? else {
        return Ok(());
    };
    if allowed.is_empty() {
        return Err(BinaryHttpError::ForbiddenHeader);
    }
    if allowed.len() <= 8 {
        let mut cur = first;
        loop {
            bail_if!(!allowed.iter().any(|&a| eq_ascii_ci_fast(cur, a)), BinaryHttpError::ForbiddenHeader);
            let Some(next) = next_name()? else {
                return Ok(());
            };
            cur = next;
        }
    }
    if allowed.len() <= 16 {
        let seed = _swar::next_intmap_seed();
        let mut tab = [0u16; TRAILER_ALLOW_STACK_CAP];
        build_trailer_allow_table(allowed, seed, &mut tab);
        return check_trailer_allow_table(first, allowed, seed, &tab, &[], next_name);
    }
    validate_trailer_allowlist_large(first, allowed, next_name)
}
/// Validates that every trailer name in `trailers` appears in `allowed` (ASCII case-insensitively), using a zero-allocation stack table for up to 16 allowed names and a seeded heap fallback above 16 under `alloc`.
#[inline]
pub fn validate_trailer_allowlist<'a>(trailers: impl IntoIterator<Item = &'a [u8]>, allowed: &[&[u8]]) -> Result<(), BinaryHttpError> {
    let mut iter = trailers.into_iter();
    validate_trailer_allowlist_core(allowed, &mut || Ok(iter.next()))
}
/// Validates that every decoded trailer [`Header`] name in `headers` (backed by `buf`) appears in `allowed` (ASCII case-insensitively).
#[inline]
pub fn validate_trailers_allowlist(headers: &[Header], buf: &[u8], allowed: &[&[u8]]) -> Result<(), BinaryHttpError> {
    let mut iter = headers.iter();
    validate_trailer_allowlist_core(allowed, &mut || match iter.next() {
        Some(h) => Ok(Some(span_bytes(buf, h.name)?)),
        None => Ok(None),
    })
}
/// Validates that every trailer name in `trailers` is permitted by a precompiled O(1) [`TrailerAllowlist`] without rebuilding hash tables or allocating.
#[inline]
pub fn validate_trailer_allowlist_compiled<'a>(trailers: impl IntoIterator<Item = &'a [u8]>, allowlist: &TrailerAllowlist<'_>) -> Result<(), BinaryHttpError> {
    for name in trailers {
        bail_if!(!allowlist.contains(name), BinaryHttpError::ForbiddenHeader);
    }
    Ok(())
}
/// Validates that every decoded trailer [`Header`] name in `headers` (backed by `buf`) is permitted by a precompiled O(1) [`TrailerAllowlist`] without rebuilding hash tables or allocating.
#[inline]
pub fn validate_trailers_allowlist_compiled(headers: &[Header], buf: &[u8], allowlist: &TrailerAllowlist<'_>) -> Result<(), BinaryHttpError> {
    for &h in headers {
        let name = span_bytes(buf, h.name)?;
        bail_if!(!allowlist.contains(name), BinaryHttpError::ForbiddenHeader);
    }
    Ok(())
}
doc_enum! { /// Header block kind validated by [`OutboundHeaderValidator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum OutboundMode { Request => "HTTP/2 or HTTP/3 request header block (`:method`, `:scheme`, `:authority`, `:path`, optional `:protocol`, plus regular headers)."; Response => "HTTP/2 or HTTP/3 response header block (`:status` plus regular headers)."; Trailers => "HTTP/2 or HTTP/3 trailing header block (regular non-forbidden trailer headers only)."; } }
doc_struct! { /// Summary produced by [`OutboundHeaderValidator::finish`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct OutboundSummary { method: Option<RequestMethod> => "Categorized `:method` for request blocks (`None` for responses and trailers)."; status: Option<u16> => "Parsed `:status` code (`100..=599`, excluding `101`) for response blocks (`None` for requests and trailers)."; content_length: Option<u64> => "Parsed `content-length` value, if present."; header_count: usize => "Total number of headers (pseudo + regular) validated."; total_list_size: usize => "RFC 9113/9114 header list size sum (`sum(name.len() + value.len() + 32)`)."; is_extended_connect: bool => "Whether the request is an RFC 8441 / RFC 9220 Extended `CONNECT` (`:protocol` present)."; has_priority: bool => "Whether a `priority` header (RFC 9218) was observed."; has_capsule_protocol: bool => "Whether a `capsule-protocol` header (RFC 9297) was observed."; } }
/// Per-header classification returned by [`OutboundHeaderValidator::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundStepInfo {
    /// Whether the header was a pseudo-header (name starting with `':'`).
    pub is_pseudo: bool,
    /// Whether the header was `priority` (RFC 9218).
    pub is_priority: bool,
    /// Whether the header was `capsule-protocol` (RFC 9297).
    pub is_capsule_protocol: bool,
}
/// Cached outbound validation metadata compatible with H2/H3 section caches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundCacheMeta {
    /// Total number of headers validated.
    pub header_count: usize,
    /// Accumulated RFC 9113/9114 header list size (`sum(name.len() + value.len() + 32)`).
    pub total_list_size: usize,
    /// Maximum header name length observed.
    pub max_name_len: usize,
    /// Maximum header value length observed.
    pub max_val_len: usize,
    /// Length of `:path` (`0` when absent).
    pub path_len: usize,
    /// Whether `:authority` or `host` was present.
    pub has_auth_or_host: bool,
    /// Whether the request `:method` is `GET` or `HEAD`.
    pub is_get_or_head: bool,
    /// Whether a `priority` header (RFC 9218) was observed.
    pub has_priority: bool,
    /// Whether a `capsule-protocol` header (RFC 9297) was observed.
    pub has_capsule_protocol: bool,
}
/// Zero-allocation streaming outbound HTTP/2 and HTTP/3 header validator shared by request, response, and trailer encoders.
#[derive(Clone, Copy, Debug)]
pub struct OutboundHeaderValidator<'a> {
    mode: OutboundMode,
    method: Option<&'a [u8]>,
    scheme: Option<&'a [u8]>,
    authority: Option<&'a [u8]>,
    path: Option<&'a [u8]>,
    protocol: Option<&'a [u8]>,
    status: Option<u16>,
    content_length: Option<u64>,
    header_count: usize,
    total_list_size: usize,
    max_name_len: usize,
    max_val_len: usize,
    path_len: usize,
    seen_regular: bool,
    has_host: bool,
    has_priority: bool,
    has_capsule_protocol: bool,
    allow_ext_connect_override: Option<bool>,
}
impl<'a> OutboundHeaderValidator<'a> {
    #[doc = "Creates a new streaming outbound validator for `mode`."]
    #[inline]
    pub const fn new(mode: OutboundMode) -> Self {
        Self {
            mode,
            method: None,
            scheme: None,
            authority: None,
            path: None,
            protocol: None,
            status: None,
            content_length: None,
            header_count: 0,
            total_list_size: 0,
            max_name_len: 0,
            max_val_len: 0,
            path_len: 0,
            seen_regular: false,
            has_host: false,
            has_priority: false,
            has_capsule_protocol: false,
            allow_ext_connect_override: None,
        }
    }
    #[doc = "Overrides `cfg.allow_extended_connect` for this validator without copying [`SecureConfig`]."]
    #[inline(always)]
    pub const fn with_allow_extended_connect(mut self, allow: bool) -> Self {
        self.allow_ext_connect_override = Some(allow);
        self
    }
    crate::pub_getters! {
        #[inline(always)] const header_count(&self) -> usize => self.header_count, "Returns the number of headers validated so far.";
        #[inline(always)] const total_list_size(&self) -> usize => self.total_list_size, "Returns the accumulated RFC 9113/9114 header list size (`sum(name.len() + value.len() + 32)`).";
        #[inline(always)] const max_name_len(&self) -> usize => self.max_name_len, "Returns the maximum header name length observed so far.";
        #[inline(always)] const max_val_len(&self) -> usize => self.max_val_len, "Returns the maximum header value length observed so far.";
        #[inline(always)] const path_len(&self) -> usize => self.path_len, "Returns the `:path` length observed so far (`0` when absent).";
        #[inline(always)] const has_auth_or_host(&self) -> bool => self.authority.is_some() || self.has_host, "Returns `true` if either `:authority` or `host` has been observed.";
        #[inline(always)] const is_get_or_head(&self) -> bool => matches!(self.method, Some(b"GET" | b"HEAD")), "Returns `true` if `:method` is `GET` or `HEAD`.";
        #[inline(always)] const has_priority(&self) -> bool => self.has_priority, "Returns `true` if a `priority` header (RFC 9218) has been observed.";
        #[inline(always)] const has_capsule_protocol(&self) -> bool => self.has_capsule_protocol, "Returns `true` if a `capsule-protocol` header (RFC 9297) has been observed.";
    }
    #[doc = "Returns cached outbound validation metadata for H2/H3 section caches."]
    #[inline(always)]
    pub const fn cache_meta(&self) -> OutboundCacheMeta {
        let is_trl = matches!(self.mode, OutboundMode::Trailers);
        OutboundCacheMeta {
            header_count: self.header_count,
            total_list_size: self.total_list_size,
            max_name_len: self.max_name_len,
            max_val_len: self.max_val_len,
            path_len: self.path_len,
            has_auth_or_host: self.has_auth_or_host(),
            is_get_or_head: self.is_get_or_head(),
            has_priority: !is_trl && self.has_priority,
            has_capsule_protocol: !is_trl && self.has_capsule_protocol,
        }
    }
    #[doc = "Feeds one `(name, value)` header (pseudo or regular) without provenance shortcuts."]
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &'a [u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        self.push_with_provenance(name, value, false, false, cfg)
    }
    #[doc = "Feeds one `(name, value)` header (pseudo or regular) with optional `safe_reg` / `safe_trl` provenance flags."]
    #[inline]
    pub fn push_with_provenance(&mut self, name: &[u8], value: &'a [u8], safe_reg: bool, safe_trl: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        self.step(name, value, safe_reg, safe_trl, cfg).map(|_| ())
    }
    #[doc = "Feeds one `(name, value)` header (pseudo or regular) with optional `safe_reg` / `safe_trl` provenance flags, returning per-header [`OutboundStepInfo`] signals."]
    #[inline]
    pub fn step(&mut self, name: &[u8], value: &'a [u8], safe_reg: bool, safe_trl: bool, cfg: &SecureConfig) -> Result<OutboundStepInfo, BinaryHttpError> {
        if name.first() == Some(&b':') {
            self.push_pseudo(name, value, cfg)?;
            Ok(OutboundStepInfo { is_pseudo: true, is_priority: false, is_capsule_protocol: false })
        } else {
            self.push_regular_step(name, value, safe_reg, safe_trl, cfg)
        }
    }
    #[inline(always)]
    fn account(&mut self, nlen: usize, vlen: usize, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        self.header_count += 1;
        bail_if!(self.header_count > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if nlen > self.max_name_len {
            self.max_name_len = nlen;
        }
        if vlen > self.max_val_len {
            self.max_val_len = vlen;
        }
        self.total_list_size = self.total_list_size.saturating_add(nlen).saturating_add(vlen).saturating_add(32);
        Ok(())
    }
    #[inline]
    fn push_pseudo(&mut self, name: &[u8], value: &'a [u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        self.account(name.len(), value.len(), cfg)?;
        bail_if!(self.seen_regular, BinaryHttpError::InvalidPseudoHeader);
        match self.mode {
            OutboundMode::Request => {
                match name {
                    b":method" if self.method.is_none() => {
                        validate_pseudo_method(value, cfg)?;
                        self.method = Some(value);
                    }
                    b":scheme" if self.scheme.is_none() => {
                        validate_pseudo_scheme(value, cfg)?;
                        self.scheme = Some(value);
                    }
                    b":authority" if self.authority.is_none() => {
                        validate_pseudo_authority(value, cfg)?;
                        self.authority = Some(value);
                    }
                    b":path" if self.path.is_none() => {
                        bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                        (self.path, self.path_len) = (Some(value), value.len());
                    }
                    b":protocol" if self.allow_ext_connect_override.unwrap_or(cfg.allow_extended_connect) && self.protocol.is_none() => {
                        validate_pseudo_protocol(value, cfg)?;
                        self.protocol = Some(value);
                    }
                    _ => return Err(BinaryHttpError::InvalidPseudoHeader),
                }
                Ok(())
            }
            OutboundMode::Response => {
                bail_if!(name != b":status" || self.status.is_some(), BinaryHttpError::InvalidPseudoHeader);
                if let Some(c) = parse_status(value)
                    && 3 <= cfg.max_value
                {
                    self.status = Some(c);
                    Ok(())
                } else {
                    validate_value(value, cfg)?;
                    Err(BinaryHttpError::InvalidPseudoHeader)
                }
            }
            OutboundMode::Trailers => Err(BinaryHttpError::InvalidPseudoHeader),
        }
    }
    #[doc = "Feeds one regular or trailer `(name, value)` header without requiring `value` to borrow for `'a`."]
    #[inline]
    pub fn push_regular(&mut self, name: &[u8], value: &[u8], safe_reg: bool, safe_trl: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        self.push_regular_step(name, value, safe_reg, safe_trl, cfg).map(|_| ())
    }
    #[inline]
    fn push_regular_step(&mut self, name: &[u8], value: &[u8], safe_reg: bool, safe_trl: bool, cfg: &SecureConfig) -> Result<OutboundStepInfo, BinaryHttpError> {
        self.account(name.len(), value.len(), cfg)?;
        bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
        self.seen_regular = true;
        if matches!(self.mode, OutboundMode::Trailers) {
            if safe_trl {
                bail_if!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
                bail_if!(name.len() > cfg.max_name || value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
            } else {
                validate_name_inline(name, cfg)?;
                bail_if!(crate::is_forbidden_trailer_name(name), BinaryHttpError::ForbiddenHeader);
                validate_value_inline(value, cfg)?;
            }
            return Ok(OutboundStepInfo { is_pseudo: false, is_priority: false, is_capsule_protocol: false });
        }
        if safe_reg {
            bail_if!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
            bail_if!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        } else {
            validate_name_inline(name, cfg)?;
        }
        bail_if!(!safe_reg && is_forbidden_regular(name, value), BinaryHttpError::ForbiddenHeader);
        let (mut is_priority, mut is_capsule_protocol) = (false, false);
        let check_val = match (name.len(), name[0]) {
            (4, b'h') if name == b"host" && matches!(self.mode, OutboundMode::Request) => {
                bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                if self.authority != Some(value) {
                    if !host_valid_outlined(value) {
                        if !safe_reg {
                            validate_value_syntax(value)?;
                        }
                        bail_if!(self.has_host, BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                        return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                    }
                    bail_if!(self.has_host, BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                    if let Some(a) = self.authority {
                        check_host_auth_mismatch(a, value)?;
                    }
                } else {
                    bail_if!(self.has_host, BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                }
                self.has_host = true;
                false
            }
            (8, b'p') if name == b"priority" => {
                self.has_priority = true;
                is_priority = true;
                true
            }
            (14, b'c') if name == b"content-length" => {
                parse_cl_checked(value, &mut self.content_length, cfg)?;
                bail_if!(
                    match self.mode {
                        OutboundMode::Request => self.method == Some(b"CONNECT"),
                        OutboundMode::Response => self.status.is_some_and(|s| s < 200 || s == 204),
                        OutboundMode::Trailers => false,
                    },
                    BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody)
                );
                false
            }
            (16, b'c') if name == b"capsule-protocol" => {
                self.has_capsule_protocol = true;
                is_capsule_protocol = true;
                true
            }
            _ => true,
        };
        if check_val {
            if safe_reg {
                bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
            } else {
                validate_value_inline(value, cfg)?;
            }
        }
        Ok(OutboundStepInfo { is_pseudo: false, is_priority, is_capsule_protocol })
    }
    #[doc = "Finalizes validation of the streamed header block and returns its [`OutboundSummary`]."]
    #[inline]
    pub fn finish(&self, cfg: &SecureConfig) -> Result<OutboundSummary, BinaryHttpError> {
        let (mut method, mut status) = (None, None);
        match self.mode {
            OutboundMode::Request => {
                let m = self.method.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
                validate_request_pseudos_final(m, (self.scheme, self.authority, self.path, self.protocol), self.has_host, self.content_length, (false, false, true), cfg)?;
                method = Some(RequestMethod::from_bytes(m));
            }
            OutboundMode::Response => {
                let code = self.status.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
                bail_if!((code < 200 || code == 204) && self.content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
                status = Some(code);
            }
            OutboundMode::Trailers => {}
        }
        let is_trl = matches!(self.mode, OutboundMode::Trailers);
        Ok(OutboundSummary {
            method,
            status,
            content_length: (!is_trl).then_some(self.content_length).flatten(),
            header_count: self.header_count,
            total_list_size: self.total_list_size,
            is_extended_connect: method.is_some() && self.protocol.is_some(),
            has_priority: !is_trl && self.has_priority,
            has_capsule_protocol: !is_trl && self.has_capsule_protocol,
        })
    }
}
#[doc = "Validates an outbound HTTP/2 or HTTP/3 request header block in a single pass."]
pub fn validate_outbound_request<'a>(
    method: &[u8], scheme: Option<&[u8]>, authority: Option<&[u8]>, path: Option<&[u8]>, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SecureConfig,
) -> Result<Option<u64>, BinaryHttpError> {
    let mut v = OutboundHeaderValidator::new(OutboundMode::Request);
    v.push_pseudo(b":method", method, cfg)?;
    if let Some(s) = scheme {
        v.push_pseudo(b":scheme", s, cfg)?;
    }
    if let Some(a) = authority {
        v.push_pseudo(b":authority", a, cfg)?;
    }
    if let Some(p) = path {
        v.push_pseudo(b":path", p, cfg)?;
    }
    for (n, val) in headers {
        v.push_regular(n, val, false, false, cfg)?;
    }
    Ok(v.finish(cfg)?.content_length)
}
#[doc = "Validates an outbound HTTP/2 or HTTP/3 response header block in a single pass."]
pub fn validate_outbound_response<'a>(status: u16, headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SecureConfig) -> Result<Option<u64>, BinaryHttpError> {
    bail_if!(!(100..=599).contains(&status) || status == 101, BinaryHttpError::InvalidPseudoHeader);
    let mut v = OutboundHeaderValidator::new(OutboundMode::Response);
    v.account(7, 3, cfg)?;
    bail_if!(3 > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
    v.status = Some(status);
    for (n, val) in headers {
        v.push_regular(n, val, false, false, cfg)?;
    }
    Ok(v.finish(cfg)?.content_length)
}
#[doc = "Validates an outbound HTTP/2 or HTTP/3 trailing header block in a single pass."]
pub fn validate_outbound_trailers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
    let mut v = OutboundHeaderValidator::new(OutboundMode::Trailers);
    for (n, val) in headers {
        v.push_regular(n, val, false, false, cfg)?;
    }
    v.finish(cfg)?;
    Ok(())
}
#[doc = "Converts an HTTP/1.1 request-target (origin-form, absolute-form, or `*`) to `(prefix, tail)` for `:path`."]
#[inline]
pub fn http1_target_to_path(target: &[u8]) -> (&[u8], &[u8]) {
    let Some(sl) = crate::uri::fast_http_scheme_len(target) else {
        return (b"", target);
    };
    let rest = &target[sl + 3..];
    match rest.iter().position(|&b| b == b'/' || b == b'?') {
        Some(p) if rest[p] == b'/' => (b"", &rest[p..]),
        Some(q) => (b"/", &rest[q..]),
        None => (b"/", b""),
    }
}
#[cold]
#[inline(never)]
fn write_cookie_overflow(headers: &[Header], buf: &[u8], start_idx: usize, out: &mut dyn ByteSink) -> Result<(), BinaryHttpError> {
    for h in &headers[start_idx..] {
        if h.name.as_slice(buf) == b"cookie" {
            out.try_extend_from_slice(b"; ")?;
            out.try_extend_from_slice(h.value.as_slice(buf))?;
        }
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn validate_h1_name_slow(name: &[u8], strict_no_us: Option<bool>) -> Result<(), BinaryHttpError> {
    bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
    bail_if!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
    validate_name_slow(name, strict_no_us)
}
struct H1BlockMeta {
    exact_total: usize,
    emitted_count: usize,
    content_length: Option<u64>,
    host_span: Option<Span>,
    expect_100: bool,
}
#[inline(never)]
fn write_http1_block<const TRUSTED: bool>(
    (prefix, prefix_len): (&[&[u8]], usize), headers: &[Header], buf: &[u8], (forbid_cl, synth_host): (bool, Option<Span>), (max_hosts, expect_host): (usize, Option<&[u8]>), cfg: Option<&SecureConfig>,
    out: &mut dyn ByteSink,
) -> Result<H1BlockMeta, BinaryHttpError> {
    if out.is_unbounded() {
        let mut est = prefix_len.saturating_add(2).saturating_add(headers.len().saturating_mul(40));
        if let Some(c) = cfg {
            est = est.min(c.max_head);
        }
        out.reserve(est);
    }
    let mut meta = H1BlockMeta { exact_total: 0, emitted_count: 0, content_length: None, host_span: None, expect_100: false };
    write_atomic(out, |o| {
        let mut st = crate::http1_encode::H1Stage::new(o);
        st.push_slices(prefix)?;
        let (mut nc_total, mut cookies, mut cookie_vlen, mut first_cookie, mut second_cookie_idx, mut hosts, mut cl_val, mut host_pos, mut expect_100) =
            (prefix_len, 0usize, 0usize, Span::default(), usize::MAX, 0usize, None::<u64>, None::<(usize, usize)>, false);
        for (idx, h) in headers.iter().enumerate() {
            let (name, val) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            if !TRUSTED {
                if let Some(c) = cfg {
                    bail_if!(name.len() > c.max_name || val.len() > c.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                }
                if !lower_name_fast_ok(name) {
                    validate_h1_name_slow(name, cfg.map(|c| c.strict_no_underscores))?;
                }
                bail_if!(is_forbidden_regular(name, val), BinaryHttpError::ForbiddenHeader);
                validate_value_syntax(val)?;
            }
            let mut is_cookie = false;
            if TRUSTED {
                if name.len() == 6 && name == b"cookie" {
                    is_cookie = true;
                    if cookies == 0 {
                        first_cookie = h.value;
                    } else if second_cookie_idx == usize::MAX {
                        second_cookie_idx = idx;
                    }
                    cookies += 1;
                    cookie_vlen = cookie_vlen.checked_add(val.len()).ok_or(BinaryHttpError::BufferTooSmall)?;
                }
            } else {
                match (name.len(), name[0]) {
                    (4, b'h') if name == b"host" => {
                        hosts += 1;
                        bail_if!(hosts > max_hosts, BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                        if expect_host != Some(val) {
                            bail_if!(!host_valid_outlined(val), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                            if let Some(exp) = expect_host {
                                bail_if!(!eq_ascii_ci_fast(val, exp), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch));
                            }
                        }
                        host_pos = Some((nc_total + 6, val.len()));
                    }
                    (6, b'c') if name == b"cookie" => {
                        is_cookie = true;
                        if cookies == 0 {
                            first_cookie = h.value;
                        } else if second_cookie_idx == usize::MAX {
                            second_cookie_idx = idx;
                        }
                        cookies += 1;
                        cookie_vlen = cookie_vlen.checked_add(val.len()).ok_or(BinaryHttpError::BufferTooSmall)?;
                    }
                    (6, b'e') if name == b"expect" => {
                        if eq_ascii_ci_fast(val, b"100-continue") {
                            expect_100 = true;
                        }
                    }
                    (14, b'c') if name == b"content-length" => {
                        bail_if!(forbid_cl, BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
                        bail_if!(cl_val.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
                        let cl = parse_content_length(val).ok_or(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength))?;
                        if let Some(c) = cfg {
                            bail_if!(cl > c.max_content_length, BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge));
                        }
                        cl_val = Some(cl);
                    }
                    _ => {}
                }
            }
            if !is_cookie {
                let step = crate::http1_encode::hdr_wire_step(name.len(), val.len()).ok_or(BinaryHttpError::BufferTooSmall)?;
                nc_total = nc_total.checked_add(step).ok_or(BinaryHttpError::BufferTooSmall)?;
                if !TRUSTED && let Some(c) = cfg {
                    bail_if!(nc_total.saturating_add(2) > c.max_head, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                }
                st.push_hdr(name, val, step)?;
            }
        }
        if !TRUSTED {
            bail_if!(expect_host.is_some() && hosts == 0, BinaryHttpError::HeaderSecurity(SecureError::MissingHost));
        }
        let joined_cookie_val = if cookies > 0 { cookie_vlen.checked_add(2 * (cookies - 1)).ok_or(BinaryHttpError::BufferTooSmall)? } else { 0 };
        let cookie_line_len = if cookies > 0 { joined_cookie_val.checked_add(10).ok_or(BinaryHttpError::BufferTooSmall)? } else { 0 };
        let exact_total = nc_total.checked_add(cookie_line_len).and_then(|n| n.checked_add(2)).ok_or(BinaryHttpError::BufferTooSmall)?;
        let emitted_count = headers.len() + usize::from(synth_host.is_some()) - cookies.saturating_sub(1);
        if !TRUSTED && let Some(c) = cfg {
            bail_if!(emitted_count > c.max_headers || exact_total > c.max_head || (cookies > 1 && joined_cookie_val > c.max_value), BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        }
        if cookies > 0 {
            st.push(b"cookie: ")?;
            st.push(first_cookie.as_slice(buf))?;
            if second_cookie_idx != usize::MAX {
                st.flush()?;
                write_cookie_overflow(headers, buf, second_cookie_idx, st.out)?;
            }
            st.finish(b"\r\n\r\n")?;
        } else {
            st.finish(b"\r\n")?;
        }
        meta = H1BlockMeta { exact_total, emitted_count, content_length: cl_val, host_span: synth_host.or_else(|| host_pos.map(|(off, len)| Span { off: off as u32, len: len as u32 })), expect_100 };
        Ok(())
    })?;
    Ok(meta)
}
#[inline(never)]
fn write_http1_request_inner<const TRUSTED: bool>(
    (method, authority, path, host): (Span, Option<Span>, Option<Span>, Option<Span>), regular: &[Header], buf: &[u8], cfg: Option<&SecureConfig>, out: &mut dyn ByteSink,
) -> Result<SecureOutcome, BinaryHttpError> {
    let m = span_bytes(buf, method)?;
    if !TRUSTED {
        if let Some(c) = cfg {
            crate::validate::validate_method_slice(m, c)?;
        } else if !is_standard_method(m) {
            bail_if!(m.is_empty() || !crate::tchar_name_valid(m), BinaryHttpError::HeaderSecurity(SecureError::MalformedMethod));
        }
    }
    let is_connect = m == b"CONNECT";
    let target = if is_connect {
        bail_if!(path.is_some(), BinaryHttpError::InvalidPseudoHeader);
        let auth = span_bytes(buf, authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
        if !TRUSTED {
            bail_if!(!host_valid_outlined(auth) || !has_non_empty_port(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
        }
        auth
    } else {
        let t = span_bytes(buf, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
        if !TRUSTED {
            bail_if!(t.is_empty(), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
            let tmp_cfg;
            let pcfg = match cfg {
                Some(c) => c,
                None => {
                    tmp_cfg = SecureConfig { max_target: usize::MAX, allow_browser_target: false, ..SecureConfig::default() };
                    &tmp_cfg
                }
            };
            path_valid_provenance(t, m, false, pcfg)?;
        }
        t
    };
    if !TRUSTED
        && let Some(c) = cfg
        && is_connect
    {
        bail_if!(target.len() > c.max_target, BinaryHttpError::HeaderSecurity(SecureError::TargetTooLarge));
    }
    let (base_len, auth_val) = (
        m.len() + 1 + target.len() + 11,
        match authority {
            Some(_) if is_connect => Some(target),
            Some(a) => {
                let ab = span_bytes(buf, a)?;
                if !TRUSTED {
                    bail_if!(!host_valid_outlined(ab), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                }
                Some(ab)
            }
            None => None,
        },
    );
    let (prefix_arr, prefix_cnt, prefix_len, synth_host, host_rule) = match (host, auth_val) {
        (None, Some(auth)) => {
            if !TRUSTED && let Some(c) = cfg {
                bail_if!(4 > c.max_name || auth.len() > c.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
            }
            ([m, b" ", target, b" HTTP/1.1\r\nhost: ", auth, b"\r\n"], 6usize, base_len + 8 + auth.len(), Some(Span { off: (base_len + 6) as u32, len: auth.len() as u32 }), (0usize, None))
        }
        (Some(h), auth_opt) => {
            let hb = span_bytes(buf, h)?;
            if !TRUSTED && auth_opt != Some(hb) {
                bail_if!(!host_valid_outlined(hb), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                if let Some(ab) = auth_opt {
                    bail_if!(!eq_ascii_ci_fast(ab, hb), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch));
                }
            }
            ([m, b" ", target, b" HTTP/1.1\r\n", b"", b""], 4usize, base_len, None, (1usize, Some(hb)))
        }
        (None, None) => return Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)),
    };
    let meta = write_http1_block::<TRUSTED>((&prefix_arr[..prefix_cnt], prefix_len), regular, buf, (is_connect, synth_host), host_rule, cfg, out)?;
    Ok(SecureOutcome::_from_meta(
        meta.exact_total,
        Span { off: 0, len: m.len() as u32 },
        Span { off: (m.len() + 1) as u32, len: target.len() as u32 },
        1,
        meta.emitted_count,
        crate::SecureMetadata {
            content_length: meta.content_length,
            is_chunked: false,
            host: meta.host_span,
            upgrade: None,
            h2c_upgrade: false,
            connection: crate::ConnectionSignals(0),
            expect_100_continue: meta.expect_100,
        },
    ))
}
#[doc = "Serializes a validated binary HTTP request head into an HTTP/1.1 request wire block."]
#[inline(always)]
pub fn write_http1_request<S: ByteSink + ?Sized>(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
    write_http1_request_inner::<false>((method, authority, path, host), regular, buf, None, &mut crate::sink::DynSinkRef(out)).map(|_| ())
}
#[doc(hidden)]
#[inline(always)]
pub fn _write_http1_request_trusted<S: ByteSink + ?Sized>(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
    write_http1_request_inner::<true>((method, authority, path, host), regular, buf, None, &mut crate::sink::DynSinkRef(out)).map(|_| ())
}
#[doc = "Serializes a validated binary HTTP request head into an HTTP/1.1 wire block and validates it against `cfg` in a single pass without wire re-parsing."]
#[inline(always)]
pub fn write_verified_http1_request<S: ByteSink + ?Sized>(
    spans: (Span, Option<Span>, Option<Span>, Option<Span>), regular: &[Header], buf: &[u8], cfg: &SecureConfig, out: &mut S,
) -> Result<SecureOutcome, BinaryHttpError> {
    write_http1_request_inner::<false>(spans, regular, buf, Some(cfg), &mut crate::sink::DynSinkRef(out))
}
#[doc = "Serializes a [`BinaryRequestHead`] into an HTTP/1.1 request wire block, explicitly rejecting Extended `CONNECT`."]
#[inline(always)]
pub fn write_http1_request_head<S: ByteSink + ?Sized>(head: &BinaryRequestHead, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
    bail_if!(head.protocol.is_some(), BinaryHttpError::InvalidPseudoHeader);
    write_http1_request(head.method, head.authority, head.path, head.host, regular, buf, out)
}
#[doc = "Serializes a validated binary HTTP response head into an HTTP/1.1 response wire block."]
#[inline(always)]
pub fn write_http1_response<S: ByteSink + ?Sized>(status: u16, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
    bail_if!(!(100..=599).contains(&status) || status == 101, BinaryHttpError::InvalidPseudoHeader);
    let head = http1_status_prefix(status);
    write_http1_block::<false>((&[head.as_slice(), b"\r\n"], head.len() + 2), regular, buf, (status < 200 || status == 204, None), (usize::MAX, None), None, &mut crate::sink::DynSinkRef(out)).map(|_| ())
}
#[doc(hidden)]
#[inline(always)]
pub fn _write_http1_response_trusted<S: ByteSink + ?Sized>(status: u16, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
    bail_if!(!(100..=599).contains(&status) || status == 101, BinaryHttpError::InvalidPseudoHeader);
    let head = http1_status_prefix(status);
    write_http1_block::<true>((&[head.as_slice(), b"\r\n"], head.len() + 2), regular, buf, (status < 200 || status == 204, None), (usize::MAX, None), None, &mut crate::sink::DynSinkRef(out)).map(|_| ())
}

/// Regular-header flag bit in static table metadata.
#[doc(hidden)]
pub const SM_REG: u8 = 1 << 7;
/// Strict `pchar` value flag bit in static table metadata.
#[doc(hidden)]
pub const SM_PCHAR: u8 = 1 << 6;
/// Header kind mask in static table metadata.
#[doc(hidden)]
pub const SM_KIND_MASK: u8 = 0x07;
/// Regular header kind.
#[doc(hidden)]
pub const SM_KIND_REG: u8 = 0;
/// `:method` pseudo-header kind.
#[doc(hidden)]
pub const SM_KIND_METHOD: u8 = 1;
/// `:scheme` pseudo-header kind.
#[doc(hidden)]
pub const SM_KIND_SCHEME: u8 = 2;
/// `:authority` pseudo-header kind.
#[doc(hidden)]
pub const SM_KIND_AUTHORITY: u8 = 3;
/// `:path` pseudo-header kind.
#[doc(hidden)]
pub const SM_KIND_PATH: u8 = 4;
/// `content-length` regular header kind.
#[doc(hidden)]
pub const SM_KIND_CL: u8 = 5;
/// Other pseudo-header or ineligible regular header kind.
#[doc(hidden)]
pub const SM_KIND_OTHER_PSEUDO: u8 = 6;

/// Validation provenance sink for static-table header pushes.
#[doc(hidden)]
pub trait StaticProv {
    /// Marks header `hdr_i` as a valid non-forbidden regular header with valid value.
    fn set_reg(&mut self, hdr_i: usize);
    /// Marks header `hdr_i` as having a valid value.
    fn set_val(&mut self, hdr_i: usize);
    /// Marks header `hdr_i` as having a strict `pchar` value.
    fn set_pchar(&mut self, hdr_i: usize);
}
impl StaticProv for u64 {
    #[inline(always)]
    fn set_reg(&mut self, i: usize) {
        if i < 16 {
            *self |= 0x0000_0001_0001_0001u64 << i;
        }
    }
    #[inline(always)]
    fn set_val(&mut self, i: usize) {
        if i < 16 {
            *self |= 1u64 << (16 + i);
        }
    }
    #[inline(always)]
    fn set_pchar(&mut self, i: usize) {
        if i < 16 {
            *self |= 1u64 << (48 + i);
        }
    }
}

/// Pre-validated binary HTTP request-head cache for fused HPACK/QPACK decoding.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct FastReqCache {
    /// `:method` value span.
    pub method: Span,
    /// `:scheme` value span.
    pub scheme: Span,
    /// `:authority` value span.
    pub authority: Span,
    /// `:path` value span.
    pub path: Span,
    /// Parsed `content-length` value.
    pub cl_val: u64,
    /// Maximum header name length.
    pub max_name_len: u16,
    /// Maximum header value length upper bound.
    pub max_val_bound: u16,
    /// Index of first regular header.
    pub regular_start: u8,
    /// Whether `content-length` is present.
    pub has_cl: bool,
    /// Whether `:method` is `HEAD`.
    pub is_head: bool,
}
impl FastReqCache {
    /// Returns an empty [`FastReqCache`] with the given initial `max_val_bound`.
    #[inline(always)]
    pub const fn empty_with_val_bound(max_val_bound: u16) -> Self {
        let z = Span { off: 0, len: 0 };
        Self { method: z, scheme: z, authority: z, path: z, cl_val: 0, max_name_len: 0, max_val_bound, regular_start: 0, has_cl: false, is_head: false }
    }
    /// Converts this cached request into a [`BinaryRequestHead`] if within `cfg` limits.
    #[inline(always)]
    pub fn to_head(self, hdr_len: usize, cfg: &SecureConfig) -> Option<BinaryRequestHead> {
        if (hdr_len > cfg.max_headers)
            | ((self.max_name_len as usize) > cfg.max_name)
            | ((self.max_val_bound as usize) > cfg.max_value)
            | ((self.path.len as usize) > cfg.max_target)
            | (self.cl_val > cfg.max_content_length)
        {
            return None;
        }
        Some(BinaryRequestHead {
            method: self.method,
            scheme: Some(self.scheme),
            authority: Some(self.authority),
            path: Some(self.path),
            protocol: None,
            host: None,
            priority: None,
            content_length: self.has_cl.then_some(self.cl_val),
            regular_start: self.regular_start as usize,
            header_count: hdr_len,
        })
    }
}

/// Incremental request-head validator state accumulated during fused HPACK/QPACK decoding.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct FastReqAcc {
    /// Packed state bitmask (`bits 0..4`: seen pseudos, `bit 4`: has CL, `bit 5`: CL parsed, `bit 6`: still valid, `bits 8..16`: regular_start).
    pub state: u32,
    /// Running maximum header name length.
    pub max_nl: u32,
    /// Running maximum header value length.
    pub max_vl: u32,
    /// Whether `:method` is `HEAD`.
    pub is_head: bool,
    /// Span of the `content-length` header value.
    pub cl_span: Span,
}
impl FastReqAcc {
    /// Creates a fresh [`FastReqAcc`] ready to accumulate request headers.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { state: 0xff40, max_nl: 0, max_vl: 0, is_head: false, cl_span: Span { off: 0, len: 0 } }
    }
    /// Fast-path initializer when the first two headers are static `:method` and `:scheme`.
    #[inline(always)]
    pub fn init_method_scheme(&mut self, req: &mut FastReqCache, s0: Header, s1: Header, is_head: bool) {
        (req.method, req.scheme, self.state, self.max_nl, self.max_vl, self.is_head) = (s0.value, s1.value, 0xff43, 7, s0.value.len.max(s1.value.len), is_head);
    }
    #[inline(always)]
    fn mark_regular_start(&mut self, hdr_i: usize) {
        if (self.state & 0xff00) == 0xff00 {
            self.state = (self.state & !0xff00) | (((hdr_i.min(254)) as u32) << 8);
        }
    }
    #[inline(always)]
    fn record_cl(&mut self, vspan: Span) {
        if (self.state & (1 << 4)) != 0 {
            self.state &= !(1 << 6);
        } else {
            (self.state, self.cl_span) = (self.state | (1 << 4), vspan);
        }
    }
    /// Records a static-table entry at `hdr_i`, updating `req` and `prov`.
    #[inline]
    pub fn push_static<P: StaticProv>(&mut self, req: &mut FastReqCache, hdr_i: usize, is_head_idx: bool, sp: Header, sf: u8, prov: &mut P) {
        (self.max_nl, self.max_vl) = (self.max_nl.max(sp.name.len), self.max_vl.max(sp.value.len));
        if (sf & SM_REG) != 0 {
            prov.set_reg(hdr_i);
            self.mark_regular_start(hdr_i);
            if (sf & SM_KIND_MASK) == SM_KIND_CL {
                self.record_cl(sp.value);
            }
            return;
        }
        prov.set_val(hdr_i);
        match (self.state & 0xff00 == 0xff00, sf & SM_KIND_MASK) {
            (true, SM_KIND_METHOD) if (self.state & 1) == 0 => (self.state, req.method, self.is_head) = (self.state | 1, sp.value, is_head_idx),
            (true, SM_KIND_SCHEME) if (self.state & 2) == 0 => (self.state, req.scheme) = (self.state | 2, sp.value),
            (true, SM_KIND_PATH) if (self.state & 8) == 0 => {
                (self.state, req.path) = (self.state | 8, sp.value);
                prov.set_pchar(hdr_i);
            }
            _ => {
                self.state &= !(1 << 6);
                if (sf & SM_PCHAR) != 0 {
                    prov.set_pchar(hdr_i);
                }
            }
        }
    }
    /// Records a literal or dynamic field at `hdr_i`.
    #[inline]
    pub fn push_field<const ALLOW_DYN_PSEUDO: bool>(&mut self, req: &mut FastReqCache, hdr_i: usize, kind: u8, nlen: u32, vspan: Span, (val_ok, host_ok, path_ok, is_head): (bool, bool, bool, bool)) {
        (self.max_nl, self.max_vl) = (self.max_nl.max(nlen), self.max_vl.max(vspan.len));
        match kind {
            SM_KIND_REG => {
                self.mark_regular_start(hdr_i);
                if !val_ok {
                    self.state &= !(1 << 6);
                }
            }
            SM_KIND_AUTHORITY if (self.state & 0xff04) == 0xff00 && host_ok => (self.state, req.authority) = (self.state | 4, vspan),
            SM_KIND_PATH if (self.state & 0xff08) == 0xff00 && path_ok => (self.state, req.path) = (self.state | 8, vspan),
            SM_KIND_METHOD if ALLOW_DYN_PSEUDO && (self.state & 0xff01) == 0xff00 => (self.state, req.method, self.is_head) = (self.state | 1, vspan, is_head),
            SM_KIND_SCHEME if ALLOW_DYN_PSEUDO && (self.state & 0xff02) == 0xff00 => (self.state, req.scheme) = (self.state | 2, vspan),
            SM_KIND_CL => {
                self.mark_regular_start(hdr_i);
                self.record_cl(vspan);
            }
            _ => self.state &= !(1 << 6),
        }
    }
    /// Finalizes `req` after all `hdr_len` headers have been pushed, returning `true` if fast-request valid.
    #[inline]
    pub fn finish(self, req: &mut FastReqCache, buf: &[u8], hdr_len: usize) -> bool {
        let mut valid = (self.state & 0x4f) == 0x4f && hdr_len <= 254;
        if valid {
            let has_cl = (self.state & (1 << 4)) != 0;
            let cl_val = if has_cl {
                if (self.state & (1 << 5)) != 0 {
                    req.cl_val
                } else if let Some(v) = parse_content_length(self.cl_span.as_slice(buf)) {
                    v
                } else {
                    valid = false;
                    0
                }
            } else {
                0
            };
            let rs = (self.state >> 8) as u8;
            (req.cl_val, req.max_name_len, req.max_val_bound, req.regular_start, req.has_cl, req.is_head) =
                (cl_val, self.max_nl.min(u16::MAX as u32) as u16, self.max_vl.min(u16::MAX as u32) as u16, if rs == 0xff { hdr_len as u8 } else { rs }, has_cl, self.is_head);
        }
        valid
    }
}
impl Default for FastReqAcc {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if a `HeaderMap` entry should be skipped when encoding outbound H2/H3 headers
/// because `:authority` (replacing `Host`) or `:protocol` was already emitted in the pseudo-header prefix.
#[doc(hidden)]
#[inline(always)]
pub fn should_skip_head_entry(skip_host: bool, skip_protocol: bool, name: &[u8], known: Option<crate::KnownHeader>) -> bool {
    (skip_host && known == Some(crate::KnownHeader::Host)) || (skip_protocol && known.is_none() && name.eq_ignore_ascii_case(b":protocol"))
}

/// Formats a 3-digit HTTP status code into a stack-allocated ASCII byte array for `:status` pseudo-headers.
#[doc(hidden)]
#[inline(always)]
pub const fn format_status_bytes(status: u16) -> [u8; 3] {
    [b'0' + ((status / 100) as u8), b'0' + (((status / 10) % 10) as u8), b'0' + ((status % 10) as u8)]
}

/// Builds the 1-entry `:status` pseudo-header prefix slice from pre-formatted `status_bytes`.
#[doc(hidden)]
#[inline(always)]
pub const fn response_head_prefix(status_bytes: &[u8; 3]) -> [(&'static [u8], &[u8]); 1] {
    [(b":status".as_slice(), status_bytes.as_slice())]
}

/// Stack-allocated zero-copy pseudo-header prefix built from a [`crate::RequestHead`] for HTTP/2 or HTTP/3 encoding.
#[cfg(feature = "alloc")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestHeadPrefix<'a> {
    /// Fixed-capacity array of `(name, value)` pseudo-header pairs.
    pub prefix: [(&'a [u8], &'a [u8]); 5],
    /// Number of populated entries in `prefix`.
    pub len: usize,
    /// Whether `Host` entries in the `HeaderMap` should be skipped because an explicit authority was supplied.
    pub skip_host: bool,
    /// Whether `:protocol` entries in the `HeaderMap` should be skipped because `:protocol` was promoted to the prefix.
    pub skip_protocol: bool,
}
#[cfg(feature = "alloc")]
impl<'a> RequestHeadPrefix<'a> {
    /// Returns the populated pseudo-header slice `&self.prefix[..self.len]`.
    #[inline(always)]
    pub fn as_slice(&self) -> &[(&'a [u8], &'a [u8])] {
        &self.prefix[..self.len]
    }
}

/// Builds a zero-copy stack-allocated pseudo-header prefix for a [`crate::RequestHead`] for HTTP/2 or HTTP/3 encoding.
#[cfg(feature = "alloc")]
#[doc(hidden)]
#[inline]
pub fn build_request_head_prefix<'a>(head: &'a crate::RequestHead, scheme: &'a [u8], authority: Option<&'a [u8]>, allow_protocol: bool) -> RequestHeadPrefix<'a> {
    let method = head.method();
    let is_connect = method == b"CONNECT";
    let protocol = if allow_protocol && is_connect { head.headers().get(b":protocol") } else { None };
    let mut prefix = [(&[][..], &[][..]); 5];
    let mut plen = 1usize;
    prefix[0] = (b":method", method);
    if is_connect && protocol.is_none() {
        if let Some(a) = authority.or_else(|| head.headers().get(crate::KnownHeader::Host)).or_else(|| (!head.target().is_empty()).then_some(head.target())) {
            prefix[plen] = (b":authority", a);
            plen += 1;
        }
    } else {
        prefix[plen] = (b":scheme", scheme);
        plen += 1;
        if let Some(a) = authority.or_else(|| head.headers().get(crate::KnownHeader::Host)) {
            prefix[plen] = (b":authority", a);
            plen += 1;
        }
        prefix[plen] = (b":path", head.target());
        plen += 1;
        if let Some(proto) = protocol {
            prefix[plen] = (b":protocol", proto);
            plen += 1;
        }
    }
    RequestHeadPrefix { prefix, len: plen, skip_host: authority.is_some(), skip_protocol: protocol.is_some() }
}

/// Finds the first strict `\r\n` line ending in `buf` using SWAR scanning, rejecting bare `\r` or `\n`.
///
/// Returns `Ok(Some(eol))` when `\r\n` is found, `Ok(None)` when more bytes are needed, or `Err(SecureError::BareLineEnding)` on bare `\r`/`\n`.
#[doc(hidden)]
#[inline]
pub fn find_h1_line_crlf(buf: &[u8]) -> Result<Option<usize>, SecureError> {
    let Some(i) = _swar::find_eol_swar(buf, 0) else {
        return Ok(None);
    };
    match buf.get(i..) {
        Some([b'\r', b'\n', ..]) => Ok(Some(i)),
        Some([b'\r']) => Ok(None),
        _ => Err(SecureError::BareLineEnding),
    }
}

#[cold]
#[inline(never)]
fn find_h1_line_crlf_cold(buf: &[u8]) -> Result<Option<usize>, SecureError> {
    find_h1_line_crlf(buf)
}

/// Scans an HTTP/1.1 header value starting after `colon` to the next strict `\r\n` using safe 8-byte SWAR.
///
/// Returns `Ok(Some((val_start, val_end, eol, ctrl_free)))` where `buf[val_start..val_end]` is the OWS-trimmed value,
/// `eol` is the offset of `\r`, and `ctrl_free` indicates no disallowed control bytes were encountered;
/// returns `Ok(None)` on EOF or `Err(SecureError::BareLineEnding)` on bare `\r`/`\n`.
#[doc(hidden)]
#[inline]
pub fn scan_h1_header_value_swar(buf: &[u8], colon: usize) -> Result<Option<(usize, usize, usize, bool)>, SecureError> {
    let mut vs = colon + 1;
    if vs < buf.len() && buf[vs] == b' ' {
        vs += 1;
        if vs < buf.len() && matches!(buf[vs], b' ' | b'\t') {
            vs = _swar::skip_ows(buf, vs + 1);
        }
    } else if vs < buf.len() && buf[vs] == b'\t' {
        vs = _swar::skip_ows(buf, vs + 1);
    }
    let slice = &buf[vs..];
    let mut rem = slice;
    let mut ctrl_free = true;
    let eol_rel = loop {
        let mut found_bad = false;
        while let Some((chunk, rest)) = rem.split_first_chunk::<16>() {
            let bad = crate::bad_val_fast(chunk);
            if crate::is_nonzero16(bad) {
                let mut m = 0u16;
                for (i, &b) in bad.iter().enumerate() {
                    m |= u16::from(b != 0) << i;
                }
                rem = &rem[m.trailing_zeros() as usize..];
                found_bad = true;
                break;
            }
            rem = rest;
        }
        if !found_bad && let Some((&chunk, rest)) = rem.split_first_chunk::<8>() {
            let m = crate::swar_bad_vchar8(u64::from_le_bytes(chunk));
            if m != 0 {
                rem = &rem[(m.trailing_zeros() as usize) >> 3..];
            } else {
                rem = rest;
            }
        }
        let Some((&b, after)) = rem.split_first() else {
            return Ok(None);
        };
        if b == b'\r' {
            match after.first() {
                Some(&b'\n') => break slice.len() - rem.len(),
                Some(_) => return Err(SecureError::BareLineEnding),
                None => return Ok(None),
            }
        } else if b == b'\n' {
            return Err(SecureError::BareLineEnding);
        } else if b == b'\t' || (b >= 0x20 && b != 0x7F) {
            rem = after;
        } else {
            ctrl_free = false;
            let Some(rest_eol) = find_h1_line_crlf_cold(after)? else {
                return Ok(None);
            };
            break (slice.len() - after.len()) + rest_eol;
        }
    };
    let eol = vs + eol_rel;
    let mut val = &slice[..eol_rel];
    while let Some((&b, init)) = val.split_last() {
        if matches!(b, b' ' | b'\t') {
            val = init;
        } else {
            break;
        }
    }
    Ok(Some((vs, vs + val.len(), eol, ctrl_free)))
}
