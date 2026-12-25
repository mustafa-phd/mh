//! Shared binary HTTP (HTTP/2 & HTTP/3) header validation, framing, body tracking, Huffman/string codecs,
//! HTTP/1.1 translation, and HPACK/QPACK arena/scratch primitives.

pub use crate::codec::*;
pub use crate::huffman;
pub use crate::priority::ExtensiblePriority;
pub use crate::sink::write_atomic;

use crate::{
    _swar, bail_if, compact_items, doc_enum, doc_struct, host_valid, http1_status_prefix, impl_error_display, is_all_vchar_sp, is_connect_2xx, is_ctl_byte, is_no_body_response, parse_content_length, read_le_u64,
    reject_if_forbidden_underscore, span_bytes,
    uri::{bad_pchar, has_non_empty_port, pchar_valid, scheme_valid, swar_bad_path_fast4, swar_bad_path_fast8},
    validate_method, value_control_free, write_http1_head, ByteSink, FramingState, Header, ParseError, SecureConfig, SecureError, SecureOutcome, SinkOverflow, Span, PCHAR_LUT, TE_TOKEN_CHARS,
};

compact_items! {
    /// Defines protocol-specific `RequestHead`, `ResponseHead`, error mapping, and `validate_*` wrappers.
    #[doc(hidden)]
    #[macro_export]
    macro_rules! define_binary_http_validate {
        ($proto:literal, $req_head:ident, $resp_head:ident, $scratch:ty, $err:ty, $static_masks:expr, $check_path:expr, $req_fn:ident, $resp_fn:ident, $tr_fn:ident, $masks_expr:expr) => {
            #[inline(always)] pub(crate) fn map_err(e: $crate::binary_http::BinaryHttpError) -> $err {
                use $crate::binary_http::BinaryHttpError as E;
                match e {
                    E::InvalidPseudoHeader => <$err>::InvalidPseudoHeader, E::ForbiddenHeader => <$err>::ForbiddenHeader,
                    E::InvalidHeaderName => <$err>::InvalidHeaderName, E::InvalidHeaderValue => <$err>::InvalidHeaderValue,
                    E::BufferTooSmall => <$err>::BufferTooSmall, E::HeaderSecurity(se) => <$err>::HeaderSecurity(se), _ => <$err>::InvalidPseudoHeader,
                }
            }
            impl From<$crate::binary_http::BodyTrackerError> for $err {
                #[inline(always)] fn from(e: $crate::binary_http::BodyTrackerError) -> Self {
                    match e { $crate::binary_http::BodyTrackerError::BodyTooLarge => Self::BodyTooLarge, _ => Self::ContentLengthMismatch }
                }
            }
            #[doc = concat!("Validated ", $proto, " request head with spans indexing into the associated scratch buffer.")]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct $req_head {
                #[doc = "Span of the `:method` pseudo-header value."] pub method: $crate::Span,
                #[doc = "Span of the `:scheme` pseudo-header value (`None` for `CONNECT`)."] pub scheme: Option<$crate::Span>,
                #[doc = "Span of the `:authority` pseudo-header value, if present."] pub authority: Option<$crate::Span>,
                #[doc = "Span of the `:path` pseudo-header value (`None` for plain `CONNECT`)."] pub path: Option<$crate::Span>,
                #[doc = "Span of the `:protocol` pseudo-header value (RFC 8441 / RFC 9220 Extended `CONNECT`), if present."] pub protocol: Option<$crate::Span>,
                #[doc = "Span of the `host` regular header value, if present."] pub host: Option<$crate::Span>,
                #[doc = "Parsed `content-length` value, if present."] pub content_length: Option<u64>,
                #[doc = "Start index of regular (non-pseudo) headers in the scratch header list."] pub regular_start: usize,
                #[doc = "Total number of headers (pseudo + regular) in the block."] pub header_count: usize,
            }
            impl From<$crate::binary_http::BinaryRequestHead> for $req_head {
                #[inline(always)] fn from(h: $crate::binary_http::BinaryRequestHead) -> Self {
                    Self { method: h.method, scheme: h.scheme, authority: h.authority, path: h.path, protocol: h.protocol, host: h.host, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count }
                }
            }
            impl $req_head {
                #[doc = "Returns the `:method` slice from `scratch`."] #[inline] pub fn method<'a>(&self, sc: &'a $scratch) -> &'a [u8] { self.method.as_slice(sc.buffer()) }
                #[doc = "Returns the `:scheme` slice from `scratch`, if present."] #[inline] pub fn scheme<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.scheme.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:authority` slice from `scratch`, if present."] #[inline] pub fn authority<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.authority.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:path` slice from `scratch`, if present."] #[inline] pub fn path<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.path.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the `:protocol` slice from `scratch`, if present."] #[inline] pub fn protocol<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.protocol.map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the effective host (`:authority` preferred, falling back to `host` header)."] #[inline] pub fn effective_host<'a>(&self, sc: &'a $scratch) -> Option<&'a [u8]> { self.authority.or(self.host).map(|s| s.as_slice(sc.buffer())) }
                #[doc = "Returns the slice of regular (non-pseudo) header spans from `scratch`."] #[inline] pub fn regular_headers<'a>(&self, sc: &'a $scratch) -> &'a [$crate::Header] { &sc.headers()[self.regular_start..self.header_count] }
                #[doc = "Returns the [`RequestMethod`] category for response-framing rules."] #[inline] pub fn request_method(&self, sc: &$scratch) -> $crate::binary_http::RequestMethod { $crate::binary_http::RequestMethod::from_bytes(self.method(sc)) }
                #[doc = "Returns the binary HTTP body [`Framing`] corresponding to this validated request."] #[inline] pub const fn framing(&self) -> $crate::binary_http::Framing {
                    match self.content_length { Some(cl) => $crate::binary_http::Framing::ContentLength(cl), None => $crate::binary_http::Framing::StreamDelimited }
                }
                #[doc = "Serializes this validated request head into an HTTP/1.1 request wire block."]
                pub fn write_http1(&self, sc: &$scratch, out: &mut (impl $crate::ByteSink + ?Sized)) -> Result<(), $err> {
                    if self.protocol.is_some() { return Err(<$err>::InvalidPseudoHeader); }
                    $crate::binary_http::write_http1_request(self.method, self.authority, self.path, self.host, self.regular_headers(sc), sc.buffer(), out).map_err(map_err)
                }
                #[doc = "Translates this validated request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header-secure`."]
                pub fn to_verified_http1(&self, sc: &$scratch, cfg: &$crate::SecureConfig, out: &mut alloc::vec::Vec<u8>) -> Result<$crate::SecureOutcome, $err> {
                    let start = out.len();
                    self.write_http1(sc, out)?;
                    $crate::binary_http::verify_http1_request_head(&out[start..], cfg).map_err(<$err>::from)
                }
            }
            #[doc = concat!("Validated ", $proto, " response head with spans indexing into the associated scratch buffer.")]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct $resp_head {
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
                #[doc = "Serializes this validated response head into an HTTP/1.1 response wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut (impl $crate::ByteSink + ?Sized)) -> Result<(), $err> { $crate::binary_http::write_http1_response(self.status, self.regular_headers(sc), sc.buffer(), out).map_err(map_err) }
            }
            #[doc = concat!("Validates a decoded ", $proto, " request header block against RFC and `marbhttp-header-secure` security policies.")]
            #[inline] pub fn $req_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<$req_head, $err> { $crate::binary_http::validate_request::<$static_masks, $check_path>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map($req_head::from).map_err(map_err) }
            #[doc = concat!("Validates a decoded ", $proto, " response header block against RFC and `marbhttp-header-secure` security policies.")]
            #[inline] pub fn $resp_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<$resp_head, $err> { $crate::binary_http::validate_response::<$static_masks>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map($resp_head::from).map_err(map_err) }
            #[doc = concat!("Validates a decoded ", $proto, " trailing header block.")]
            #[inline] pub fn $tr_fn(sc: &$scratch, cfg: &$crate::SecureConfig) -> Result<(), $err> { $crate::binary_http::validate_trailers::<$static_masks>(sc.headers(), sc.buffer(), $masks_expr(sc), cfg).map_err(map_err) }
        };
    }
    doc_enum! { /// HTTP request method category relevant to RFC 9110 §6.4.1 / RFC 9113 / RFC 9114 response body rules.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum RequestMethod { Other => "Any method other than `HEAD` or `CONNECT`."; Head => "`HEAD` (responses never carry a message body)."; Connect => "`CONNECT` (2xx responses establish a tunnel with no HTTP body)."; } }
    doc_enum! { /// Binary HTTP (HTTP/2 & HTTP/3) body framing derived from a validated message head.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Framing { NoBody => "Message carries no body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT`)."; ContentLength(u64) => "Message body has an exact `content-length` in bytes."; StreamDelimited => "Message body is delimited by stream end (`END_STREAM` / QUIC `FIN`, no `content-length`)."; } }
    doc_enum! { /// Validation or serialization failure returned by shared binary HTTP helpers.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum BinaryHttpError {
            InvalidPseudoHeader => "Missing, duplicate, unknown, out-of-order, or syntactically invalid pseudo-header."; ForbiddenHeader => "Connection-specific or disallowed header in HTTP/2 or HTTP/3.";
            InvalidHeaderName => "Header name violates RFC 9113/9114 lowercase tchar rules."; InvalidHeaderValue => "Header value contains forbidden control characters or leading/trailing OWS.";
            BufferTooSmall => "Output [`ByteSink`] did not have enough space for HTTP/1.1 translation."; HeaderSecurity(SecureError) => "Underlying [`SecureError`] from `marbhttp-header-secure`.";
        } }
    doc_enum! { /// Error returned by [`BodyTracker`] when received `DATA` violates `content-length` or `max_body`.
        #[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum BodyTrackerError { BodyTooLarge => "Body exceeded the configured `max_body` limit."; ContentLengthMismatch => "Received body length did not match the declared `content-length`."; } }
    doc_struct! { /// Validated binary HTTP request head spans.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BinaryRequestHead {
            method: Span => "Span of the `:method` pseudo-header value."; scheme: Option<Span> => "Span of the `:scheme` pseudo-header value (`None` for plain `CONNECT`).";
            authority: Option<Span> => "Span of the `:authority` pseudo-header value, if present."; path: Option<Span> => "Span of the `:path` pseudo-header value (`None` for plain `CONNECT`).";
            protocol: Option<Span> => "Span of the `:protocol` pseudo-header value (RFC 8441 / RFC 9220 Extended `CONNECT`), if present."; host: Option<Span> => "Span of the `host` regular header value, if present.";
            priority: Option<Span> => "Span of the first `priority` regular header value (RFC 9218), if present."; content_length: Option<u64> => "Parsed `content-length` value, if present.";
            regular_start: usize => "Start index of regular (non-pseudo) headers in the header slice."; header_count: usize => "Total number of headers (pseudo + regular) in the block.";
        } }
    doc_struct! { /// Per-header validation provenance bitmasks (headers `0..64`) accumulated during HPACK/QPACK decoding.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ValidationProvenance {
            valid_name: u64 => "Bit `i` is set when header `i`'s name is guaranteed non-empty lowercase non-underscore `tchar`."; valid_value: u64 => "Bit `i` is set when header `i`'s value is guaranteed control-free with no leading/trailing OWS.";
            non_forbidden: u64 => "Bit `i` is set when header `i`'s name is guaranteed not to be an HTTP/2 or HTTP/3 forbidden header."; valid_pchar: u64 => "Bit `i` is set when header `i`'s value consists exclusively of strict RFC 3986 `pchar` bytes.";
        } }
    doc_struct! { /// Validated binary HTTP response head spans.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct BinaryResponseHead {
            status: u16 => "Parsed 3-digit HTTP status code (`100..=599`)."; content_length: Option<u64> => "Parsed `content-length` value, if present.";
            regular_start: usize => "Start index of regular (non-pseudo) headers in the header slice."; header_count: usize => "Total number of headers (pseudo + regular) in the block.";
        } }
    const LOWER_NAME_LUT: [u8; 256] = {
        let (mut t, mut i) = ([2u8; 256], 0);
        while i < 256 { if TE_TOKEN_CHARS[i] && !(i >= b'A' as usize && i <= b'Z' as usize) { t[i] = if i == b'_' as usize { 1 } else { 0 }; } i += 1; }
        t
    };
    impl RequestMethod {
        /// Categorizes an HTTP method byte slice.
        #[inline(always)] pub const fn from_bytes(m: &[u8]) -> Self { match m { b"HEAD" => Self::Head, b"CONNECT" => Self::Connect, _ => Self::Other } }
    }
    /// Computes binary HTTP response [`Framing`] from status code, optional `content-length`, and originating [`RequestMethod`].
    #[inline(always)] pub const fn response_framing(status: u16, content_length: Option<u64>, method: RequestMethod) -> Framing {
        if is_no_body_response(Some(status), method) { Framing::NoBody } else if let Some(cl) = content_length { Framing::ContentLength(cl) } else { Framing::StreamDelimited }
    }
    /// Computes the expected `DATA` body length for a final (`>= 200`) HTTP/2 or HTTP/3 response stream.
    #[inline(always)] pub const fn expected_response_body_len(status: u16, content_length: Option<u64>, method: RequestMethod) -> Option<u64> {
        if is_connect_2xx(Some(status), method) { return None; }
        match response_framing(status, content_length, method) { Framing::NoBody => Some(0), Framing::ContentLength(cl) => Some(cl), Framing::StreamDelimited => None }
    }
    impl core::fmt::Display for BinaryHttpError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::InvalidPseudoHeader => f.write_str("invalid binary HTTP pseudo-header"),
                Self::ForbiddenHeader => f.write_str("forbidden binary HTTP header"),
                Self::InvalidHeaderName => f.write_str("invalid binary HTTP header name"),
                Self::InvalidHeaderValue => f.write_str("invalid binary HTTP header value"),
                Self::BufferTooSmall => f.write_str("destination byte sink overflow"),
                Self::HeaderSecurity(e) => core::fmt::Display::fmt(e, f),
            }
        }
    }
    impl core::error::Error for BinaryHttpError {
        fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { if let Self::HeaderSecurity(e) = self { Some(e) } else { None } }
    }
    impl_error_display!(BodyTrackerError { BodyTooLarge => "body exceeded maximum allowed length", ContentLengthMismatch => "body length did not match content-length" });
    impl From<SecureError> for BinaryHttpError { #[inline(always)] fn from(err: SecureError) -> Self { Self::HeaderSecurity(err) } }
    impl From<SinkOverflow> for BinaryHttpError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
    impl From<(u64, u64)> for ValidationProvenance { #[inline(always)] fn from((valid_name, valid_value): (u64, u64)) -> Self { Self { valid_name, valid_value, non_forbidden: 0, valid_pchar: 0 } } }
    /// Per-stream `content-length` and `max_body` framing tracker shared by HTTP/2 and HTTP/3 connections.
    #[derive(Clone, Copy, Debug)]
    pub struct BodyTracker { expected: Option<u64>, received: u64, max_body: u64 }
    impl BodyTracker {
        /// Creates a new tracker for an optional `expected` `content-length` and `max_body` cap.
        #[inline(always)] pub const fn new(expected: Option<u64>, max_body: u64) -> Result<Self, BodyTrackerError> {
            match expected { Some(cl) if cl > max_body => Err(BodyTrackerError::BodyTooLarge), _ => Ok(Self { expected, received: 0, max_body }) }
        }
        /// Records `len` received body bytes, enforcing `content-length` and `max_body`.
        #[inline(always)] pub fn push(&mut self, len: usize) -> Result<(), BodyTrackerError> {
            let n = len as u64;
            match self.expected { Some(cl) => bail_if!(n > cl - self.received, BodyTrackerError::ContentLengthMismatch), None => bail_if!(n > self.max_body - self.received, BodyTrackerError::BodyTooLarge) }
            self.received += n; Ok(())
        }
        /// Finalizes the stream, verifying exact `content-length` match when declared.
        #[inline(always)] pub const fn finish(&self) -> Result<(), BodyTrackerError> {
            match self.expected { Some(cl) if self.received != cl => Err(BodyTrackerError::ContentLengthMismatch), _ => Ok(()) }
        }
    }
    #[inline(always)] fn check_eol_at(s: &[u8], i: usize, strict_crlf: bool) -> Result<(usize, usize, bool), SecureError> {
        if s[i] == b'\r' { if s.get(i + 1) == Some(&b'\n') { Ok((i, i + 2, true)) } else { Err(if strict_crlf { SecureError::BareLineEnding } else { SecureError::Parse(ParseError::Invalid) }) } }
        else if strict_crlf { Err(SecureError::BareLineEnding) } else { Ok((i, i + 1, false)) }
    }
    #[inline(always)] fn find_eol_swar(s: &[u8], mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, usize, bool), SecureError> {
        while i + 8 <= s.len() {
            let w = read_le_u64(s, i);
            let m = _swar::word_has_mask(w, b'\r') | _swar::word_has_mask(w, b'\n');
            if m != 0 { return check_eol_at(s, i + (m.trailing_zeros() >> 3) as usize, strict_crlf); }
            i += 8;
        }
        while i < s.len() { if matches!(s[i], b'\r' | b'\n') { return check_eol_at(s, i, strict_crlf); } i += 1; }
        Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) })
    }
    #[inline(always)] fn scan_name_colon_tail(s: &[u8], pos: usize, mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, bool), SecureError> {
        let (mut has_us, mut name_bad) = (false, false);
        while i < s.len() {
            let b = s[i];
            if b == b':' { bail_if!(name_bad || i == pos, SecureError::MalformedHeaderName); return Ok((i, has_us)); }
            if matches!(b, b'\r' | b'\n') { return Err(if check_eol_at(s, i, strict_crlf).is_ok() { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding }); }
            if b == b'_' { has_us = true; } else if !TE_TOKEN_CHARS[b as usize] { name_bad = true; }
            i += 1;
        }
        Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) })
    }
    #[inline(always)] fn scan_name_colon_simd(s: &[u8], pos: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, bool), SecureError> {
        let mut i = pos;
        while i + 16 <= s.len() {
            let c: &[u8; 16] = s[i..i + 16].try_into().unwrap();
            let mut bad = [0u8; 16];
            for k in 0..16 { let b = c[k]; bad[k] = (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'0').saturating_sub(9)).min(b ^ b'-'); }
            let bits = u128::from_le_bytes(bad);
            if bits == 0 { i += 16; continue; }
            let idx = i + ((bits.trailing_zeros() >> 3) as usize);
            if s[idx] == b':' { bail_if!(idx == pos, SecureError::MalformedHeaderName); return Ok((idx, false)); }
            return scan_name_colon_tail(s, pos, idx, strict_crlf, truncated_large);
        }
        scan_name_colon_tail(s, pos, i, strict_crlf, truncated_large)
    }
    #[inline(always)] fn scan_val_eol_simd(s: &[u8], mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, usize, bool, bool), SecureError> {
        let mut val_bad = false;
        while i + 16 <= s.len() {
            let c: &[u8; 16] = s[i..i + 16].try_into().unwrap();
            let mut bad = [0u8; 16];
            for k in 0..16 { bad[k] = c[k].wrapping_sub(0x20).saturating_sub(0x5E); }
            let bits = u128::from_le_bytes(bad);
            if bits == 0 { i += 16; continue; }
            let idx = i + ((bits.trailing_zeros() >> 3) as usize);
            let b = s[idx];
            if matches!(b, b'\r' | b'\n') { return check_eol_at(s, idx, strict_crlf).map(|(e, n, cr)| (e, n, cr, val_bad)); }
            if b != b'\t' && b < 0x80 { val_bad = true; }
            i = idx + 1;
        }
        while i < s.len() {
            let b = s[i];
            if matches!(b, b'\r' | b'\n') { return check_eol_at(s, i, strict_crlf).map(|(e, n, cr)| (e, n, cr, val_bad)); }
            if is_ctl_byte(b) { val_bad = true; }
            i += 1;
        }
        Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) })
    }
    /// Parses and validates a serialized HTTP/1.1 request head in pure safe `#![forbid(unsafe_code)]` Rust.
    pub fn verify_http1_request_head(raw: &[u8], cfg: &SecureConfig) -> Result<SecureOutcome, SecureError> {
        let (truncated_large, head) = (raw.len() > cfg.max_head, &raw[..raw.len().min(cfg.max_head)]);
        let (line_end, mut pos, line_crlf) = find_eol_swar(head, 0, cfg.strict_crlf, truncated_large)?;
        let line = &head[..line_end];
        let sp1 = line.iter().position(|&b| b == b' ').ok_or(SecureError::Parse(ParseError::Invalid))?;
        let sp2 = line[sp1 + 1..].iter().position(|&b| b == b' ').map(|p| sp1 + 1 + p).ok_or(SecureError::Parse(ParseError::Invalid))?;
        let ver = match &line[sp2 + 1..] { b"HTTP/1.0" => 0u8, b"HTTP/1.1" => 1u8, _ => return Err(SecureError::Parse(ParseError::Invalid)) };
        let (method, path) = (Span { off: 0, len: sp1 as u32 }, Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 });
        validate_method(head, method, cfg)?;
        let (mut framing, mut count) = (FramingState::new(cfg), 0usize);
        framing.record_crlf(line_crlf);
        loop {
            if pos >= head.len() { return Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) }); }
            if head[pos] == b'\r' {
                if head.get(pos + 1) == Some(&b'\n') { pos += 2; break; }
                bail_if!(pos + 1 == head.len() && truncated_large && raw.get(pos + 1) == Some(&b'\n'), SecureError::TooLarge);
                return Err(if cfg.strict_crlf { SecureError::BareLineEnding } else { SecureError::Parse(ParseError::Invalid) });
            }
            if head[pos] == b'\n' { bail_if!(cfg.strict_crlf, SecureError::BareLineEnding); framing.record_crlf(false); pos += 1; break; }
            count += 1;
            bail_if!(count > cfg.max_headers, SecureError::TooLarge);
            let (colon, has_us) = scan_name_colon_simd(head, pos, cfg.strict_crlf, truncated_large)?;
            let mut vs = colon + 1;
            while vs < head.len() && matches!(head[vs], b' ' | b'\t') { vs += 1; }
            let (eol, next_pos, crlf, val_bad) = scan_val_eol_simd(head, vs, cfg.strict_crlf, truncated_large)?;
            bail_if!(val_bad, SecureError::Parse(ParseError::Invalid));
            let mut ve = eol;
            while ve > vs && matches!(head[ve - 1], b' ' | b'\t') { ve -= 1; }
            let (ns, vs_span) = (Span { off: pos as u32, len: (colon - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
            if !has_us { framing.record_crlf(crlf); framing.header_no_us(head, ns, vs_span, ver); } else { framing.header(head, ns, vs_span, ver, crlf); }
            pos = next_pos;
        }
        Ok(SecureOutcome::_from_meta(pos, method, path, ver, count, framing.finish(head, Some(method), Some(path), ver, None)?))
    }
    #[inline(always)] const fn swar_lower_name8(w: u64) -> bool {
        (w & 0x8080_8080_8080_8080) == 0 && (((w.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !w.wrapping_add(0x0505_0505_0505_0505)) | !(w ^ 0x2d2d_2d2d_2d2d_2d2d).wrapping_add(0x7f7f_7f7f_7f7f_7f7f)) & 0x8080_8080_8080_8080) == 0x8080_8080_8080_8080
    }
    #[inline(always)] const fn swar_lower_name4(w: u32) -> bool {
        (w & 0x8080_8080) == 0 && (((w.wrapping_add(0x1f1f_1f1f) & !w.wrapping_add(0x0505_0505)) | !(w ^ 0x2d2d_2d2d).wrapping_add(0x7f7f_7f7f)) & 0x8080_8080) == 0x8080_8080
    }
    #[inline(always)] fn bad_lower_name16(c: &[u8; 16]) -> bool {
        let mut acc = 0u8;
        for &b in c { acc |= b.wrapping_sub(b'a').saturating_sub(25).min(b ^ b'-'); }
        acc != 0
    }
    /// Returns `true` when `name` is a non-empty lowercase RFC 9110 `tchar` header name without `'_'`.
    #[inline] pub fn is_valid_strict_header_name(name: &[u8]) -> bool {
        let len = name.len();
        if len == 0 { return false; }
        if len >= 16 {
            let (chunks, rem) = name.as_chunks::<16>();
            if chunks.iter().all(|c| !bad_lower_name16(c)) && (rem.is_empty() || !bad_lower_name16(name[len - 16..].try_into().unwrap())) { return true; }
        } else if len >= 8 {
            if swar_lower_name8(u64::from_ne_bytes(name[..8].try_into().unwrap())) && swar_lower_name8(u64::from_ne_bytes(name[len - 8..].try_into().unwrap())) { return true; }
        } else if len >= 4 && swar_lower_name4(u32::from_ne_bytes(name[..4].try_into().unwrap())) && swar_lower_name4(u32::from_ne_bytes(name[len - 4..].try_into().unwrap())) {
            return true;
        }
        name.iter().fold(0u8, |a, &b| a | LOWER_NAME_LUT[b as usize]) == 0
    }
    /// Returns `true` when `value` is empty, or has no leading/trailing OWS and contains only printable ASCII (`0x20..=0x7E`).
    #[inline] pub fn is_valid_strict_header_value(value: &[u8]) -> bool {
        value.is_empty() || (!matches!(value[0], b' ' | b'\t') && !matches!(value[value.len() - 1], b' ' | b'\t') && is_all_vchar_sp(value))
    }
    /// Returns `true` when every byte in `value` is a strict RFC 3986 `pchar` (excluding `%`-escapes and browser-only chars).
    #[inline] pub fn is_valid_strict_pchar(value: &[u8]) -> bool {
        let len = value.len();
        if len >= 16 {
            let (chunks, rem) = value.as_chunks::<16>();
            if chunks.iter().all(|c| u128::from_ne_bytes(bad_pchar(c)) == 0) && (rem.is_empty() || u128::from_ne_bytes(bad_pchar(value[len - 16..].try_into().unwrap())) == 0) { return true; }
        } else if len >= 8 {
            if (swar_bad_path_fast8(u64::from_ne_bytes(value[..8].try_into().unwrap())) | swar_bad_path_fast8(u64::from_ne_bytes(value[len - 8..].try_into().unwrap()))) == 0 { return true; }
        } else if len >= 4 && (swar_bad_path_fast4(u32::from_ne_bytes(value[..4].try_into().unwrap())) | swar_bad_path_fast4(u32::from_ne_bytes(value[len - 4..].try_into().unwrap()))) == 0 {
            return true;
        }
        value.iter().all(|&b| PCHAR_LUT[b as usize] == 1)
    }
    #[cold] #[inline(never)] fn validate_name_slow(name: &[u8], strict_no_underscores: bool) -> Result<(), BinaryHttpError> {
        let acc = name.iter().fold(0u8, |a, &b| a | LOWER_NAME_LUT[b as usize]);
        if acc == 0 { return Ok(()); }
        bail_if!((acc & 2) != 0, BinaryHttpError::InvalidHeaderName);
        reject_if_forbidden_underscore(name, strict_no_underscores).map_err(BinaryHttpError::HeaderSecurity)
    }
    #[inline(never)] fn validate_name(name: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail_if!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
        bail_if!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if is_valid_strict_header_name(name) { Ok(()) } else { validate_name_slow(name, cfg.strict_no_underscores) }
    }
    #[cold] #[inline(never)] fn validate_value_slow(value: &[u8]) -> Result<(), BinaryHttpError> {
        if let (Some(&f), Some(&l)) = (value.first(), value.last()) { bail_if!(matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t'), BinaryHttpError::InvalidHeaderValue); }
        bail_if!(!value_control_free(value), BinaryHttpError::InvalidHeaderValue);
        Ok(())
    }
    #[inline(never)] fn validate_value(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if is_valid_strict_header_value(value) { Ok(()) } else { validate_value_slow(value) }
    }
    #[cold] #[inline(never)] fn validate_value_cold(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> { validate_value(value, cfg) }
    /// Returns `true` when `name` is an HTTP/2 / HTTP/3 forbidden connection-specific header name.
    #[inline(always)] pub fn is_forbidden_header_name(name: &[u8]) -> bool {
        !name.is_empty() && match (name.len(), name[0]) {
            (7, b'u') => name == b"upgrade", (10, b'c') => name == b"connection", (10, b'k') => name == b"keep-alive",
            (16, b'p') => name == b"proxy-connection", (17, b't') => name == b"transfer-encoding", _ => false,
        }
    }
    #[inline(always)] fn is_forbidden_regular(name: &[u8], value: &[u8]) -> bool { (name == b"te" && value != b"trailers") || is_forbidden_header_name(name) }
    #[inline(always)] fn validate_name_checked(name: &[u8], static_name: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if static_name {
            bail_if!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
            bail_if!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
            Ok(())
        } else { validate_name(name, cfg) }
    }
    #[inline(always)] fn validate_regular_val(name: &[u8], value: &[u8], static_val: bool, non_forbidden: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if !non_forbidden { bail_if!(is_forbidden_regular(name, value), BinaryHttpError::ForbiddenHeader); }
        if static_val { bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); Ok(()) } else { validate_value(value, cfg) }
    }
    #[inline(never)] fn host_valid_outlined(value: &[u8]) -> bool { host_valid(value) }
    #[inline(never)] fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let Some(cl) = parse_content_length(value) else {
            validate_value_cold(value, cfg)?;
            bail_if!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
            return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength));
        };
        bail_if!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
        bail_if!(cl > cfg.max_content_length, BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge));
        *current = Some(cl); Ok(())
    }
    #[inline(always)] fn path_valid_provenance(path: &[u8], method: &[u8], pchar_clean: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail_if!(path.is_empty(), BinaryHttpError::InvalidPseudoHeader);
        bail_if!(path.len() > cfg.max_target, BinaryHttpError::HeaderSecurity(SecureError::TargetTooLarge));
        if path[0] != b'/' { return if path == b"*" && method == b"OPTIONS" { Ok(()) } else { Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)) }; }
        bail_if!(path.len() > 1 && path[1] == b'/', BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
        if path.len() == 1 || pchar_clean || pchar_valid(&path[1..], cfg.allow_browser_target) { return Ok(()); }
        Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget))
    }
    /// Validates a binary HTTP `:path` pseudo-header value against RFC 3986 pchar rules.
    #[inline] pub fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> { path_valid_provenance(path, method, false, cfg) }
    #[inline] fn parse_status(v: &[u8]) -> Option<u16> {
        let &[a, b, c] = v else { return None };
        let (d0, d1, d2) = (a.wrapping_sub(b'0'), b.wrapping_sub(b'0'), c.wrapping_sub(b'0'));
        if d0 == 0 || d0 > 5 || d1 > 9 || d2 > 9 { return None; }
        let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
        (code != 101).then_some(code)
    }
    #[inline(always)] fn eq_ascii_ci_fast(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; }
        let len = a.len();
        if len >= 8 {
            let mut i = 0usize;
            while i + 8 <= len {
                let diff = u64::from_ne_bytes(a[i..i + 8].try_into().unwrap()) ^ u64::from_ne_bytes(b[i..i + 8].try_into().unwrap());
                if diff != 0 && ((diff & !0x2020_2020_2020_2020) != 0 || !a[i..i + 8].eq_ignore_ascii_case(&b[i..i + 8])) { return false; }
                i += 8;
            }
            return i == len || a[len - 8..].eq_ignore_ascii_case(&b[len - 8..]);
        }
        a.eq_ignore_ascii_case(b)
    }
    #[inline(always)] fn pop_prov<const STATIC_MASKS: bool>(vn: &mut u64, vv: &mut u64, nf: &mut u64) -> (bool, bool, bool) {
        if !STATIC_MASKS { return (false, false, false); }
        let res = ((*vn & 1) != 0, (*vv & 1) != 0, (*nf & 1) != 0);
        (*vn, *vv, *nf) = (*vn >> 1, *vv >> 1, *nf >> 1);
        res
    }
    #[inline(always)] const fn span_hdr_bad(h: Header, blen: u64, mn: u64, mv: u64) -> bool {
        let (no, nl, vo, vl) = (h.name.off as u64, h.name.len as u64, h.value.off as u64, h.value.len as u64);
        (no + nl > blen) | (vo + vl > blen) | (nl.wrapping_sub(1) >= mn) | (vl > mv)
    }
    #[cold] #[inline(never)] fn validate_connect_request<const CHECK_PATH_VALUE: bool>(
        buf: &[u8], (scheme, authority, path, protocol): (Option<Span>, Option<Span>, Option<Span>, Option<Span>), content_length: Option<u64>, path_pchar_clean: bool, cfg: &SecureConfig,
    ) -> Result<(), BinaryHttpError> {
        let auth_span = authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
        bail_if!(content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
        if protocol.is_some() {
            bail_if!(scheme.is_none() || path.is_none(), BinaryHttpError::InvalidPseudoHeader);
            let path_sl = path.unwrap().as_slice(buf);
            if let Err(e) = path_valid_provenance(path_sl, b"CONNECT", path_pchar_clean, cfg) {
                if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; }
                return Err(e);
            }
        } else {
            bail_if!(scheme.is_some() || path.is_some(), BinaryHttpError::InvalidPseudoHeader);
            bail_if!(!has_non_empty_port(auth_span.as_slice(buf)), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
        }
        Ok(())
    }
    #[inline(always)] fn all_prov_clean(prov: ValidationProvenance, start: usize, count: usize) -> bool {
        if start + count > 64 { return false; }
        let mask = if count == 64 { u64::MAX } else { (1u64 << count) - 1 };
        (((prov.valid_name & prov.valid_value & prov.non_forbidden) >> start) & mask) == mask
    }
    #[derive(Default)] struct RegReqState { host: Option<Span>, priority: Option<Span>, content_length: Option<u64>, host_eq_auth: bool }
    #[cold] #[inline(never)] fn validate_host_header(buf: &[u8], value: &[u8], h_val: Span, is_sv: bool, authority: Option<Span>, st: &mut RegReqState, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if authority.is_some_and(|a| value == a.as_slice(buf)) { st.host_eq_auth = true; }
        else if !host_valid_outlined(value) {
            if !is_sv { validate_value_cold(value, cfg)?; }
            bail_if!(st.host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
            return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
        }
        bail_if!(st.host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
        st.host = Some(h_val); Ok(())
    }
    #[cold] #[inline(never)] fn validate_request_reg_slow<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], prov: ValidationProvenance, regular_start: usize, authority: Option<Span>, cfg: &SecureConfig) -> Result<RegReqState, BinaryHttpError> {
        let mut st = RegReqState::default();
        let (mut vn, mut vv, mut nf) = if STATIC_MASKS && regular_start < 64 { (prov.valid_name >> regular_start, prov.valid_value >> regular_start, prov.non_forbidden >> regular_start) } else { (0, 0, 0) };
        for &h in &headers[regular_start..] {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf) = pop_prov::<STATIC_MASKS>(&mut vn, &mut vv, &mut nf);
            validate_name_checked(name, is_sn, cfg)?;
            match (name.len(), name[0]) {
                (4, b'h') if name == b"host" => validate_host_header(buf, value, h.value, is_sv, authority, &mut st, cfg)?,
                (8, b'p') if name == b"priority" => { validate_regular_val(name, value, is_sv, is_nf, cfg)?; if st.priority.is_none() { st.priority = Some(h.value); } }
                (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut st.content_length, cfg)?,
                _ => validate_regular_val(name, value, is_sv, is_nf, cfg)?,
            }
        }
        Ok(st)
    }
    #[cold] #[inline(never)] fn validate_response_reg_slow<const STATIC_MASKS: bool>(rest: &[Header], buf: &[u8], prov: ValidationProvenance, cfg: &SecureConfig) -> Result<Option<u64>, BinaryHttpError> {
        let (mut vn, mut vv, mut nf) = if STATIC_MASKS { (prov.valid_name >> 1, prov.valid_value >> 1, prov.non_forbidden >> 1) } else { (0, 0, 0) };
        let mut content_length = None;
        for &h in rest {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf) = pop_prov::<STATIC_MASKS>(&mut vn, &mut vv, &mut nf);
            validate_name_checked(name, is_sn, cfg)?;
            if name.len() == 14 && name == b"content-length" { parse_cl_checked(value, &mut content_length, cfg)?; } else { validate_regular_val(name, value, is_sv, is_nf, cfg)?; }
        }
        Ok(content_length)
    }
    #[cold] #[inline(never)] fn validate_trailers_slow<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], prov: ValidationProvenance, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        let (mut vn, mut vv, mut nf) = if STATIC_MASKS { (prov.valid_name, prov.valid_value, prov.non_forbidden) } else { (0, 0, 0) };
        for &h in headers {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf) = pop_prov::<STATIC_MASKS>(&mut vn, &mut vv, &mut nf);
            validate_name_checked(name, is_sn, cfg)?;
            validate_regular_val(name, value, is_sv, is_nf, cfg)?;
            bail_if!(matches!((name.len(), name[0]), (2, b't') if name == b"te") || matches!((name.len(), name[0]), (4, b'h') if name == b"host") || matches!((name.len(), name[0]), (14, b'c') if name == b"content-length"), BinaryHttpError::ForbiddenHeader);
        }
        Ok(())
    }
    #[cold] #[inline(never)] fn check_host_auth_mismatch(a: &[u8], h: &[u8]) -> Result<(), BinaryHttpError> {
        bail_if!(!eq_ascii_ci_fast(a, h), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)); Ok(())
    }
    /// Validates a decoded HTTP/2 or HTTP/3 request header block.
    #[inline(never)] pub fn validate_request<const STATIC_MASKS: bool, const CHECK_PATH_VALUE: bool>(
        headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig,
    ) -> Result<BinaryRequestHead, BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut method, mut scheme, mut authority, mut path, mut protocol, mut idx, mut path_pchar_clean) = (None, None, None, None, None, 0usize, false);
        while idx < headers.len() {
            let h = headers[idx];
            let name = span_bytes(buf, h.name)?;
            if name.first() != Some(&b':') { break; }
            let value = span_bytes(buf, h.value)?;
            match name {
                b":method" if method.is_none() => {
                    if !matches!(value, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") || value.len() > cfg.max_value {
                        validate_value_cold(value, cfg)?; validate_method(buf, h.value, cfg)?;
                    }
                    method = Some(h.value);
                }
                b":scheme" if scheme.is_none() => {
                    if (value != b"https" && value != b"http") || value.len() > cfg.max_value {
                        validate_value_cold(value, cfg)?; bail_if!(!scheme_valid(value), BinaryHttpError::InvalidPseudoHeader);
                    }
                    scheme = Some(h.value);
                }
                b":authority" if authority.is_none() => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if !host_valid_outlined(value) { validate_value_cold(value, cfg)?; return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
                    authority = Some(h.value);
                }
                b":path" if path.is_none() => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if STATIC_MASKS && idx < 64 { path_pchar_clean = (prov.valid_pchar & (1u64 << idx)) != 0; }
                    path = Some(h.value);
                }
                b":protocol" if cfg.allow_extended_connect && protocol.is_none() => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    bail_if!(value.is_empty() || !value.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), BinaryHttpError::InvalidPseudoHeader);
                    protocol = Some(h.value);
                }
                _ => return Err(BinaryHttpError::InvalidPseudoHeader),
            }
            idx += 1;
        }
        let regular_start = idx;
        let RegReqState { host, priority, content_length, host_eq_auth } = if STATIC_MASKS && all_prov_clean(prov, regular_start, headers.len() - regular_start) {
            let (blen, mn, mv, mut st, mut bad) = (buf.len() as u64, cfg.max_name as u64, cfg.max_value as u64, RegReqState::default(), false);
            for &h in &headers[regular_start..] {
                bad |= span_hdr_bad(h, blen, mn, mv);
                let nl = h.name.len as usize;
                if nl <= 14 && ((0x4110u32 >> nl) & 1) != 0 {
                    if bad { break; }
                    let (no_u, vo_u, vl_u) = (h.name.off as usize, h.value.off as usize, h.value.len as usize);
                    if nl == 4 && &buf[no_u..no_u + 4] == b"host" { validate_host_header(buf, &buf[vo_u..vo_u + vl_u], h.value, true, authority, &mut st, cfg)?; }
                    else if nl == 8 && &buf[no_u..no_u + 8] == b"priority" { if st.priority.is_none() { st.priority = Some(h.value); } }
                    else if nl == 14 && &buf[no_u..no_u + 14] == b"content-length" { parse_cl_checked(&buf[vo_u..vo_u + vl_u], &mut st.content_length, cfg)?; }
                }
            }
            if bad { validate_request_reg_slow::<STATIC_MASKS>(headers, buf, prov, regular_start, authority, cfg)? } else { st }
        } else { validate_request_reg_slow::<STATIC_MASKS>(headers, buf, prov, regular_start, authority, cfg)? };
        let method_span = method.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
        let method_sl = method_span.as_slice(buf);
        if method_sl == b"CONNECT" {
            validate_connect_request::<CHECK_PATH_VALUE>(buf, (scheme, authority, path, protocol), content_length, path_pchar_clean, cfg)?;
        } else {
            bail_if!(protocol.is_some(), BinaryHttpError::InvalidPseudoHeader);
            let (scheme_span, path_span) = (scheme.ok_or(BinaryHttpError::InvalidPseudoHeader)?, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?);
            let path_sl = path_span.as_slice(buf);
            if let Err(e) = path_valid_provenance(path_sl, method_sl, path_pchar_clean, cfg) {
                if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; }
                return Err(e);
            }
            if cfg.require_authority_or_host && authority.is_none() && host.is_none() {
                let s = scheme_span.as_slice(buf);
                bail_if!(s.eq_ignore_ascii_case(b"http") || s.eq_ignore_ascii_case(b"https"), BinaryHttpError::HeaderSecurity(SecureError::MissingHost));
            }
        }
        if let (Some(a), Some(h)) = (authority, host) && !host_eq_auth { check_host_auth_mismatch(a.as_slice(buf), h.as_slice(buf))?; }
        Ok(BinaryRequestHead { method: method_span, scheme, authority, path, protocol, host, priority, content_length, regular_start, header_count: headers.len() })
    }
    #[cold] #[inline(never)] fn validate_response_status_slow(h0: Header, buf: &[u8], cfg: &SecureConfig) -> Result<u16, BinaryHttpError> {
        let (name, value) = (span_bytes(buf, h0.name)?, span_bytes(buf, h0.value)?);
        bail_if!(name != b":status", BinaryHttpError::InvalidPseudoHeader);
        if let Some(c) = parse_status(value) && 3 <= cfg.max_value { return Ok(c); }
        validate_value_cold(value, cfg)?;
        Err(BinaryHttpError::InvalidPseudoHeader)
    }
    /// Validates a decoded HTTP/2 or HTTP/3 response header block.
    #[inline(never)] pub fn validate_response<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryResponseHead, BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let Some((&h0, rest)) = headers.split_first() else { return Err(BinaryHttpError::InvalidPseudoHeader) };
        let (n0, v0) = (span_bytes(buf, h0.name)?, span_bytes(buf, h0.value)?);
        let code = if n0 == b":status" {
            match parse_status(v0) { Some(c) if 3 <= cfg.max_value => c, _ => validate_response_status_slow(h0, buf, cfg)? }
        } else { return validate_response_status_slow(h0, buf, cfg).map(|_| unreachable!()); };
        let content_length = if STATIC_MASKS && all_prov_clean(prov, 1, rest.len()) {
            let (blen, mn, mv, mut cl, mut bad) = (buf.len() as u64, cfg.max_name as u64, cfg.max_value as u64, None, false);
            for &h in rest {
                bad |= span_hdr_bad(h, blen, mn, mv);
                if h.name.len == 14 {
                    if bad { break; }
                    let (no_u, vo_u, vl_u) = (h.name.off as usize, h.value.off as usize, h.value.len as usize);
                    if &buf[no_u..no_u + 14] == b"content-length" { parse_cl_checked(&buf[vo_u..vo_u + vl_u], &mut cl, cfg)?; }
                }
            }
            if bad { validate_response_reg_slow::<STATIC_MASKS>(rest, buf, prov, cfg)? } else { cl }
        } else { validate_response_reg_slow::<STATIC_MASKS>(rest, buf, prov, cfg)? };
        bail_if!((code < 200 || code == 204) && content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(BinaryResponseHead { status: code, content_length, regular_start: 1, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 trailing header block.
    #[inline(never)] pub fn validate_trailers<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if STATIC_MASKS && all_prov_clean(prov, 0, headers.len()) {
            let (blen, mn, mv, mut bad) = (buf.len() as u64, cfg.max_name as u64, cfg.max_value as u64, false);
            for &h in headers {
                bad |= span_hdr_bad(h, blen, mn, mv);
                let nl = h.name.len as usize;
                if nl <= 14 && ((0x4014u32 >> nl) & 1) != 0 {
                    if bad { return validate_trailers_slow::<STATIC_MASKS>(headers, buf, prov, cfg); }
                    let no_u = h.name.off as usize;
                    let n = &buf[no_u..no_u + nl];
                    bail_if!(n == b"te" || n == b"host" || n == b"content-length", BinaryHttpError::ForbiddenHeader);
                }
            }
            if !bad { return Ok(()); }
        }
        validate_trailers_slow::<STATIC_MASKS>(headers, buf, prov, cfg)
    }
    /// Converts an HTTP/1.1 request-target (origin-form, absolute-form, or `*`) to `(prefix, tail)` for `:path`.
    #[inline] pub fn http1_target_to_path(target: &[u8]) -> (&[u8], &[u8]) {
        let rest = if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") { &target[7..] }
            else if target.len() >= 8 && target[..8].eq_ignore_ascii_case(b"https://") { &target[8..] }
            else { return (b"", target); };
        match rest.iter().position(|&b| b == b'/' || b == b'?') { Some(p) if rest[p] == b'/' => (b"", &rest[p..]), Some(q) => (b"/", &rest[q..]), None => (b"/", b"") }
    }
    #[inline(always)] fn write_http1_multi_cookie_slice(prefix: &[&[u8]], headers: &[Header], buf: &[u8], dst: &mut [u8]) {
        let mut p = 0usize;
        for s in prefix { crate::codec::copy_short_inline(&mut dst[p..p + s.len()], s); p += s.len(); }
        for h in headers {
            let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf));
            if n != b"cookie" {
                crate::codec::copy_short_inline(&mut dst[p..p + n.len()], n); p += n.len(); (dst[p], dst[p + 1]) = (b':', b' '); p += 2;
                crate::codec::copy_short_inline(&mut dst[p..p + v.len()], v); p += v.len(); (dst[p], dst[p + 1]) = (b'\r', b'\n'); p += 2;
            }
        }
        crate::codec::copy_short_inline(&mut dst[p..p + 8], b"cookie: "); p += 8;
        let mut first = true;
        for h in headers {
            if h.name.as_slice(buf) == b"cookie" {
                if !first { (dst[p], dst[p + 1]) = (b';', b' '); p += 2; }
                let v = h.value.as_slice(buf); crate::codec::copy_short_inline(&mut dst[p..p + v.len()], v); p += v.len(); first = false;
            }
        }
        dst[p..p + 4].copy_from_slice(b"\r\n\r\n");
    }
    #[cold] #[inline(never)] fn write_http1_multi_cookie<S: ByteSink + ?Sized>(prefix: &[&[u8]], exact_total: usize, headers: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        if let Some(dst) = out.try_claim_slice(exact_total) { write_http1_multi_cookie_slice(prefix, headers, buf, dst); return Ok(()); }
        if exact_total <= 512 { let mut tmp = [0u8; 512]; write_http1_multi_cookie_slice(prefix, headers, buf, &mut tmp[..exact_total]); out.try_extend_from_slice(&tmp[..exact_total])?; return Ok(()); }
        out.reserve(exact_total);
        write_atomic(out, |o| {
            for s in prefix { o.try_extend_from_slice(s)?; }
            for h in headers { let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf)); if n != b"cookie" { for s in [n, b": ", v, b"\r\n"] { o.try_extend_from_slice(s)?; } } }
            o.try_extend_from_slice(b"cookie: ")?;
            let mut first = true;
            for h in headers { if h.name.as_slice(buf) == b"cookie" { if !first { o.try_extend_from_slice(b"; ")?; } o.try_extend_from_slice(h.value.as_slice(buf))?; first = false; } }
            o.try_extend_from_slice(b"\r\n\r\n")
        })?;
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_h1_name_slow(name: &[u8]) -> Result<(), BinaryHttpError> {
        bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
        bail_if!(name.is_empty() || name.iter().any(|&b| LOWER_NAME_LUT[b as usize] == 2), BinaryHttpError::InvalidHeaderName); Ok(())
    }
    #[inline(always)] fn write_http1_block<S: ByteSink + ?Sized>(prefix: &[&[u8]], prefix_len: usize, headers: &[Header], buf: &[u8], forbid_cl: bool, (max_hosts, expect_host): (usize, Option<&[u8]>), out: &mut S) -> Result<(), BinaryHttpError> {
        let (mut total, mut cookies, mut hosts, mut cl_seen) = (prefix_len + 2, 0usize, 0usize, false);
        for h in headers {
            let (name, val) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            if !is_valid_strict_header_name(name) { validate_h1_name_slow(name)?; }
            match (name.len(), name[0]) {
                (2, b't') if name == b"te" => { bail_if!(val != b"trailers", BinaryHttpError::ForbiddenHeader); }
                (7, b'u') if name == b"upgrade" => return Err(BinaryHttpError::ForbiddenHeader),
                (10, b'c') if name == b"connection" => return Err(BinaryHttpError::ForbiddenHeader),
                (10, b'k') if name == b"keep-alive" => return Err(BinaryHttpError::ForbiddenHeader),
                (16, b'p') if name == b"proxy-connection" => return Err(BinaryHttpError::ForbiddenHeader),
                (17, b't') if name == b"transfer-encoding" => return Err(BinaryHttpError::ForbiddenHeader),
                (4, b'h') if name == b"host" => {
                    if !is_valid_strict_header_value(val) { validate_value_slow(val)?; }
                    hosts += 1; bail_if!(hosts > max_hosts, BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                    if expect_host != Some(val) {
                        bail_if!(!host_valid(val), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                        if let Some(exp) = expect_host { bail_if!(!eq_ascii_ci_fast(val, exp), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
                    }
                }
                (6, b'c') if name == b"cookie" => { if !is_valid_strict_header_value(val) { validate_value_slow(val)?; } cookies += 1; }
                (14, b'c') if name == b"content-length" => {
                    if !is_valid_strict_header_value(val) { validate_value_slow(val)?; }
                    bail_if!(forbid_cl, BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
                    bail_if!(cl_seen, BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
                    bail_if!(parse_content_length(val).is_none(), BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength));
                    cl_seen = true;
                }
                _ => { if !is_valid_strict_header_value(val) { validate_value_slow(val)?; } }
            }
            total = total.checked_add(name.len() + val.len() + 4).ok_or(BinaryHttpError::BufferTooSmall)?;
        }
        bail_if!(expect_host.is_some() && hosts == 0, BinaryHttpError::HeaderSecurity(SecureError::MissingHost));
        if cookies > 1 { return write_http1_multi_cookie(prefix, total - 8 * (cookies - 1), headers, buf, out); }
        write_http1_head(prefix, total, headers.iter().map(|h| (h.name.as_slice(buf), h.value.as_slice(buf))), out)?; Ok(())
    }
    /// Serializes a validated binary HTTP request head into an HTTP/1.1 request wire block.
    #[inline] pub fn write_http1_request<S: ByteSink + ?Sized>(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        let m = span_bytes(buf, method)?;
        let is_connect = match m { b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" => false, b"CONNECT" => true, _ => { bail_if!(m.is_empty() || !crate::tchar_name_valid(m), BinaryHttpError::HeaderSecurity(SecureError::MalformedMethod)); false } };
        let target = if is_connect {
            bail_if!(path.is_some(), BinaryHttpError::InvalidPseudoHeader);
            let auth = span_bytes(buf, authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail_if!(!host_valid(auth) || !has_non_empty_port(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); auth
        } else {
            let t = span_bytes(buf, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail_if!(t.is_empty(), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
            if t[0] != b'/' { bail_if!(!(t == b"*" && m == b"OPTIONS"), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)); }
            else { bail_if!(t.len() > 1 && (t[1] == b'/' || !pchar_valid(&t[1..], false)), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)); } t
        };
        let base_len = m.len() + 1 + target.len() + 11;
        match (host, authority) {
            (None, Some(a)) => {
                let auth = if is_connect { target } else { let ab = span_bytes(buf, a)?; bail_if!(!host_valid(ab), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); ab };
                write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\nhost: ", auth, b"\r\n"], base_len + 8 + auth.len(), regular, buf, is_connect, (0, None), out)
            }
            (Some(h), auth_opt) => {
                let hb = span_bytes(buf, h)?;
                if let Some(a) = auth_opt {
                    let ab = if is_connect { target } else { let ab = span_bytes(buf, a)?; bail_if!(!host_valid(ab), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); ab };
                    if ab != hb { bail_if!(!host_valid(hb), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); bail_if!(!eq_ascii_ci_fast(ab, hb), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
                } else { bail_if!(!host_valid(hb), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
                write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\n"], base_len, regular, buf, is_connect, (1, Some(hb)), out)
            }
            (None, None) => Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)),
        }
    }
    /// Serializes a [`BinaryRequestHead`] into an HTTP/1.1 request wire block, explicitly rejecting Extended `CONNECT`.
    #[inline] pub fn write_http1_request_head<S: ByteSink + ?Sized>(head: &BinaryRequestHead, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        bail_if!(head.protocol.is_some(), BinaryHttpError::InvalidPseudoHeader);
        write_http1_request(head.method, head.authority, head.path, head.host, regular, buf, out)
    }
    /// Serializes a validated binary HTTP response head into an HTTP/1.1 response wire block.
    #[inline] pub fn write_http1_response<S: ByteSink + ?Sized>(status: u16, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        bail_if!(!(100..=599).contains(&status) || status == 101, BinaryHttpError::InvalidPseudoHeader);
        let head = http1_status_prefix(status);
        write_http1_block(&[head.as_slice(), b"\r\n"], head.len() + 2, regular, buf, status < 200 || status == 204, (usize::MAX, None), out)
    }
}
