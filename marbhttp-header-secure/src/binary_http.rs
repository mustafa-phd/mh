//! Shared binary HTTP (HTTP/2 & HTTP/3) header validation, framing, body tracking, Huffman/string codecs,
//! HTTP/1.1 translation, and HPACK/QPACK arena/scratch primitives.

pub use crate::codec::*;
pub use crate::huffman;

use crate::{
    _swar, bail_if, compact_items, host_valid, http1_status_prefix, is_all_vchar_sp, is_connect_2xx, is_ctl_byte, is_no_body_response, is_obscured_security_name, parse_content_length, span_bytes, swar_bad_vchar8,
    tchar_name_valid_no_us, trim_ows,
    uri::{has_non_empty_port, pchar_valid, scheme_valid},
    validate_method, value_control_free, write_http1_head, ByteSink, FramingState, Header, ParseError, SecureConfig, SecureError, SecureOutcome, SinkOverflow, Span, OBSCURED_SECURITY_HEADERS, PCHAR_LUT, TE_TOKEN_CHARS,
};

compact_items! {
    /// Defines protocol-specific `RequestHead`, `ResponseHead`, error mapping, and `validate_*` wrappers.
    #[doc(hidden)] #[macro_export] macro_rules! define_binary_http_validate {
        ($proto:literal, $req_head:ident, $resp_head:ident, $scratch:ty, $err:ty, $static_masks:expr, $check_path:expr, $req_fn:ident, $resp_fn:ident, $tr_fn:ident, $masks_expr:expr) => {
            #[inline(always)] pub(crate) fn map_err(e: $crate::binary_http::BinaryHttpError) -> $err {
                match e {
                    $crate::binary_http::BinaryHttpError::InvalidPseudoHeader => <$err>::InvalidPseudoHeader,
                    $crate::binary_http::BinaryHttpError::ForbiddenHeader => <$err>::ForbiddenHeader,
                    $crate::binary_http::BinaryHttpError::InvalidHeaderName => <$err>::InvalidHeaderName,
                    $crate::binary_http::BinaryHttpError::InvalidHeaderValue => <$err>::InvalidHeaderValue,
                    $crate::binary_http::BinaryHttpError::BufferTooSmall => <$err>::BufferTooSmall,
                    $crate::binary_http::BinaryHttpError::HeaderSecurity(se) => <$err>::HeaderSecurity(se),
                }
            }
            impl From<$crate::binary_http::BodyTrackerError> for $err {
                #[inline(always)] fn from(e: $crate::binary_http::BodyTrackerError) -> Self { match e { $crate::binary_http::BodyTrackerError::BodyTooLarge => Self::BodyTooLarge, $crate::binary_http::BodyTrackerError::ContentLengthMismatch => Self::ContentLengthMismatch } }
            }
            #[doc = concat!("Validated ", $proto, " request head with spans indexing into the associated scratch buffer.")]
            #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $req_head {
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
                #[inline(always)] fn from(h: $crate::binary_http::BinaryRequestHead) -> Self { Self { method: h.method, scheme: h.scheme, authority: h.authority, path: h.path, protocol: h.protocol, host: h.host, content_length: h.content_length, regular_start: h.regular_start, header_count: h.header_count } }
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
                #[doc = "Returns the binary HTTP body [`Framing`] corresponding to this validated request."] #[inline] pub const fn framing(&self) -> $crate::binary_http::Framing { match self.content_length { Some(cl) => $crate::binary_http::Framing::ContentLength(cl), None => $crate::binary_http::Framing::StreamDelimited } }
                #[doc = "Serializes this validated request head into an HTTP/1.1 request wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut (impl $crate::ByteSink + ?Sized)) -> Result<(), $err> {
                    if self.protocol.is_some() { return Err(<$err>::InvalidPseudoHeader); }
                    $crate::binary_http::write_http1_request(self.method, self.authority, self.path, self.host, self.regular_headers(sc), sc.buffer(), out).map_err(map_err)
                }
                #[doc = "Translates this validated request to HTTP/1.1 wire bytes and verifies it with `marbhttp-header-secure`."] pub fn to_verified_http1(&self, sc: &$scratch, cfg: &$crate::SecureConfig, out: &mut alloc::vec::Vec<u8>) -> Result<$crate::SecureOutcome, $err> {
                    let start = out.len();
                    self.write_http1(sc, out)?;
                    $crate::binary_http::verify_http1_request_head(&out[start..], cfg).map_err(<$err>::from)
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

    /// HTTP request method category relevant to RFC 9110 §6.4.1 / RFC 9113 / RFC 9114 response body rules.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum RequestMethod { #[doc = "Any method other than `HEAD` or `CONNECT`."] Other, #[doc = "`HEAD` (responses never carry a message body)."] Head, #[doc = "`CONNECT` (2xx responses establish a tunnel with no HTTP body)."] Connect }
    impl RequestMethod { #[doc = "Categorizes an HTTP method byte slice."] #[inline(always)] pub const fn from_bytes(m: &[u8]) -> Self { match m { b"HEAD" => Self::Head, b"CONNECT" => Self::Connect, _ => Self::Other } } }
    /// Binary HTTP (HTTP/2 & HTTP/3) body framing derived from a validated message head.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Framing { #[doc = "Message carries no body (`HEAD`, `1xx`, `204`, `304`, or `2xx` `CONNECT`)."] NoBody, #[doc = "Message body has an exact `content-length` in bytes."] ContentLength(u64), #[doc = "Message body is delimited by stream end (`END_STREAM` / QUIC `FIN`, no `content-length`)."] StreamDelimited }
    /// Computes binary HTTP response [`Framing`] from status code, optional `content-length`, and originating [`RequestMethod`].
    #[inline(always)] pub const fn response_framing(status: u16, content_length: Option<u64>, method: RequestMethod) -> Framing {
        if is_no_body_response(Some(status), method) { Framing::NoBody }
        else if let Some(cl) = content_length { Framing::ContentLength(cl) } else { Framing::StreamDelimited }
    }
    /// Computes the expected `DATA` body length for a final (`>= 200`) HTTP/2 or HTTP/3 response stream.
    ///
    /// Returns `None` for 2xx `CONNECT` tunnels (unbounded stream-delimited tunnel bytes) and stream-delimited bodies,
    /// `Some(0)` for bodyless responses (`HEAD`, `204`, `304`), and `Some(cl)` when `content-length` is declared.
    #[inline(always)] pub const fn expected_response_body_len(status: u16, content_length: Option<u64>, method: RequestMethod) -> Option<u64> {
        if is_connect_2xx(Some(status), method) { return None; }
        match response_framing(status, content_length, method) { Framing::NoBody => Some(0), Framing::ContentLength(cl) => Some(cl), Framing::StreamDelimited => None }
    }
    /// Executes `f(out)` transactionally, rolling `out` back to its initial length on error and returning bytes written on success.
    #[inline(always)] pub fn write_atomic<S: ByteSink + ?Sized, E, F: FnOnce(&mut S) -> Result<(), E>>(out: &mut S, f: F) -> Result<usize, E> {
        let start = out.len();
        match f(out) { Ok(()) => Ok(out.len() - start), Err(e) => { out.truncate(start); Err(e) } }
    }
    /// Canonical RFC 9218 §4 HTTP Extensible Priority parameters (`u` urgency `0..=7`, `i` incremental delivery).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ExtensiblePriority {
        /// Urgency level (`0` = highest, `7` = lowest, default `3`).
        pub urgency: u8,
        /// Whether response bytes can be processed incrementally (default `false`).
        pub incremental: bool,
    }
    impl Default for ExtensiblePriority { #[inline] fn default() -> Self { Self::DEFAULT } }
    impl ExtensiblePriority {
        /// Default RFC 9218 priority (`urgency = 3`, `incremental = false`).
        pub const DEFAULT: Self = Self { urgency: 3, incremental: false };
        /// Creates a validated [`ExtensiblePriority`], clamping `urgency` to `0..=7`.
        #[inline(always)] pub const fn new(urgency: u8, incremental: bool) -> Self { Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental } }
        /// Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload) in a single O(n) pass.
        ///
        /// Returns `None` if `input` contains forbidden ASCII control characters (`< 0x20` except `HTAB`, or `0x7f`)
        /// or an unclosed quoted string. Unknown dictionary members, parameters, or out-of-range values are ignored per RFC 9218 §4.
        #[inline] pub fn parse(input: &[u8]) -> Option<Self> {
            let (mut out, mut start, mut i, mut in_quote) = (Self::DEFAULT, 0usize, 0usize, false);
            while i <= input.len() {
                if i < input.len() {
                    let b = input[i];
                    if is_ctl_byte(b) { return None; }
                    if in_quote {
                        if b == b'\\' { if is_ctl_byte(*input.get(i + 1)?) { return None; } i += 2; continue; }
                        if b == b'"' { in_quote = false; }
                        i += 1; continue;
                    }
                    if b == b'"' { in_quote = true; i += 1; continue; }
                    if b != b',' { i += 1; continue; }
                } else if in_quote { return None; }
                let item = trim_ows(&input[start..i]);
                (start, i) = (i + 1, i + 1);
                if item.is_empty() { continue; }
                let bare = trim_ows(item.split(|&b| b == b';').next().unwrap_or(item));
                if let Some(eq) = bare.iter().position(|&b| b == b'=') {
                    match (trim_ows(&bare[..eq]), trim_ows(&bare[eq + 1..])) {
                        (b"u", v) if v.len() == 1 && (b'0'..=b'7').contains(&v[0]) => out.urgency = v[0] - b'0',
                        (b"i", b"?1") => out.incremental = true,
                        (b"i", b"?0") => out.incremental = false,
                        _ => {}
                    }
                } else if bare == b"i" { out.incremental = true; }
            }
            Some(out)
        }
        /// Alias for [`Self::parse`] matching HTTP/2 `StreamPriority::try_parse`.
        #[inline] pub fn try_parse(input: &[u8]) -> Option<Self> { Self::parse(input) }
        /// Parses an RFC 9218 §4 priority value, falling back to [`Self::DEFAULT`] if `input` is malformed.
        #[inline] pub fn parse_or_default(input: &[u8]) -> Self { Self::parse(input).unwrap_or_default() }
        /// Serializes this [`ExtensiblePriority`] into RFC 9218 Structured Fields wire bytes in `out`.
        ///
        /// Omits default fields (`u=3`, `i=?0`) so the default priority encodes as 0 bytes.
        #[inline] pub fn encode<S: ByteSink + ?Sized>(self, out: &mut S) -> Result<usize, SinkOverflow> {
            let (u, mut buf) = (self.urgency.min(7), [0u8; 6]);
            let len = match (u != Self::DEFAULT.urgency, self.incremental) {
                (false, false) => 0,
                (true, false) => { buf[..3].copy_from_slice(&[b'u', b'=', b'0' + u]); 3 }
                (false, true) => { buf[0] = b'i'; 1 }
                (true, true) => { buf[..6].copy_from_slice(&[b'u', b'=', b'0' + u, b',', b' ', b'i']); 6 }
            };
            if len > 0 { out.try_extend_from_slice(&buf[..len])?; }
            Ok(len)
        }
    }
    #[inline(always)] fn check_crlf_at(s: &[u8], i: usize) -> Result<usize, SecureError> {
        if s[i] == b'\r' && s.get(i + 1) == Some(&b'\n') { Ok(i) } else { Err(SecureError::BareLineEnding) }
    }
    #[inline(always)] fn find_crlf_swar(s: &[u8], mut i: usize) -> Result<usize, SecureError> {
        while i + 8 <= s.len() {
            let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
            let m = _swar::word_has_mask(w, b'\r') | _swar::word_has_mask(w, b'\n');
            if m != 0 { return check_crlf_at(s, i + (m.trailing_zeros() >> 3) as usize); }
            i += 8;
        }
        while i < s.len() {
            if matches!(s[i], b'\r' | b'\n') { return check_crlf_at(s, i); }
            i += 1;
        }
        Err(SecureError::Parse(ParseError::Invalid))
    }
    #[inline(always)] fn find_colon_or_eol_swar(s: &[u8], mut i: usize) -> Result<usize, SecureError> {
        while i + 8 <= s.len() {
            let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
            let m = _swar::word_has_mask(w, b':') | _swar::word_has_mask(w, b'\r') | _swar::word_has_mask(w, b'\n');
            if m != 0 {
                let idx = i + (m.trailing_zeros() >> 3) as usize;
                if s[idx] == b':' { return Ok(idx); }
                return Err(if check_crlf_at(s, idx).is_ok() { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding });
            }
            i += 8;
        }
        while i < s.len() {
            if s[i] == b':' { return Ok(i); }
            if matches!(s[i], b'\r' | b'\n') { return Err(if check_crlf_at(s, i).is_ok() { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding }); }
            i += 1;
        }
        Err(SecureError::Parse(ParseError::Invalid))
    }
    #[inline(always)] fn scan_val_crlf_swar(s: &[u8], mut i: usize) -> Result<(usize, bool), SecureError> {
        let mut val_bad = false;
        while i + 8 <= s.len() {
            let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
            let bad = swar_bad_vchar8(w);
            if bad == 0 { i += 8; continue; }
            let idx = i + (bad.trailing_zeros() >> 3) as usize;
            let b = s[idx];
            if matches!(b, b'\r' | b'\n') { return check_crlf_at(s, idx).map(|p| (p, val_bad)); }
            if b != b'\t' && b < 0x80 { val_bad = true; }
            i = idx + 1;
        }
        while i < s.len() {
            let b = s[i];
            if matches!(b, b'\r' | b'\n') { return check_crlf_at(s, i).map(|p| (p, val_bad)); }
            if is_ctl_byte(b) { val_bad = true; }
            i += 1;
        }
        Err(SecureError::Parse(ParseError::Invalid))
    }
    /// Parses and validates a serialized HTTP/1.1 request head in pure safe `#![forbid(unsafe_code)]` Rust.
    pub fn verify_http1_request_head(raw: &[u8], cfg: &SecureConfig) -> Result<SecureOutcome, SecureError> {
        bail_if!(raw.len() > cfg.max_head, SecureError::TooLarge);
        let line_end = find_crlf_swar(raw, 0)?;
        let line = &raw[..line_end];
        let sp1 = line.iter().position(|&b| b == b' ').ok_or(SecureError::Parse(ParseError::Invalid))?;
        let sp2 = line[sp1 + 1..].iter().position(|&b| b == b' ').map(|p| sp1 + 1 + p).ok_or(SecureError::Parse(ParseError::Invalid))?;
        let ver = match &line[sp2 + 1..] { b"HTTP/1.0" => 0u8, b"HTTP/1.1" => 1u8, _ => return Err(SecureError::Parse(ParseError::Invalid)) };
        let (method, path) = (Span { off: 0, len: sp1 as u32 }, Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 });
        validate_method(raw, method, cfg)?;
        let (mut framing, mut pos, mut count) = (FramingState::new(cfg), line_end + 2, 0usize);
        loop {
            bail_if!(pos + 2 > raw.len(), SecureError::Parse(ParseError::Invalid));
            if raw[pos] == b'\r' && raw[pos + 1] == b'\n' { pos += 2; break; }
            count += 1;
            bail_if!(count > cfg.max_headers, SecureError::TooLarge);
            let colon = find_colon_or_eol_swar(raw, pos)?;
            let name_bytes = &raw[pos..colon];
            bail_if!(name_bytes.is_empty(), SecureError::MalformedHeaderName);
            let has_us = tchar_name_valid_no_us(name_bytes)?;
            let mut vs = colon + 1;
            while vs < raw.len() && matches!(raw[vs], b' ' | b'\t') { vs += 1; }
            let (eol, val_bad) = scan_val_crlf_swar(raw, vs)?;
            bail_if!(val_bad, SecureError::Parse(ParseError::Invalid));
            let mut ve = eol;
            while ve > vs && matches!(raw[ve - 1], b' ' | b'\t') { ve -= 1; }
            let (ns, vs_span) = (Span { off: pos as u32, len: (colon - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
            if !has_us { framing.header_no_us(raw, ns, vs_span, ver); } else { framing.header(raw, ns, vs_span, ver, true); }
            pos = eol + 2;
        }
        let meta = framing.finish(raw, Some(method), Some(path), ver, None)?;
        Ok(SecureOutcome::_from_meta(pos, method, path, ver, count, meta))
    }
    /// Validation or serialization failure returned by shared binary HTTP helpers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BinaryHttpError {
        /// Missing, duplicate, unknown, out-of-order, or syntactically invalid pseudo-header.
        InvalidPseudoHeader,
        /// Connection-specific or disallowed header in HTTP/2 or HTTP/3.
        ForbiddenHeader,
        /// Header name violates RFC 9113/9114 lowercase tchar rules.
        InvalidHeaderName,
        /// Header value contains forbidden control characters or leading/trailing OWS.
        InvalidHeaderValue,
        /// Output [`ByteSink`] did not have enough space for HTTP/1.1 translation.
        BufferTooSmall,
        /// Underlying [`SecureError`] from `marbhttp-header-secure`.
        HeaderSecurity(SecureError),
    }
    impl From<SecureError> for BinaryHttpError { #[inline(always)] fn from(err: SecureError) -> Self { Self::HeaderSecurity(err) } }
    impl From<SinkOverflow> for BinaryHttpError { #[inline(always)] fn from(_: SinkOverflow) -> Self { Self::BufferTooSmall } }
    /// Error returned by [`BodyTracker`] when received `DATA` violates `content-length` or `max_body`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BodyTrackerError {
        /// Body exceeded the configured `max_body` limit.
        BodyTooLarge,
        /// Received body length did not match the declared `content-length`.
        ContentLengthMismatch,
    }
    /// Per-stream `content-length` and `max_body` framing tracker shared by HTTP/2 and HTTP/3 connections.
    #[derive(Clone, Copy, Debug)] pub struct BodyTracker { expected: Option<u64>, received: u64, max_body: u64 }
    impl BodyTracker {
        /// Creates a new tracker for an optional `expected` `content-length` and `max_body` cap.
        #[inline(always)] pub const fn new(expected: Option<u64>, max_body: u64) -> Result<Self, BodyTrackerError> {
            match expected { Some(cl) if cl > max_body => Err(BodyTrackerError::BodyTooLarge), _ => Ok(Self { expected, received: 0, max_body }) }
        }
        /// Records `len` received body bytes, enforcing `content-length` and `max_body`.
        #[inline(always)] pub fn push(&mut self, len: usize) -> Result<(), BodyTrackerError> {
            let n = len as u64;
            match self.expected { Some(cl) => bail_if!(n > cl - self.received, BodyTrackerError::ContentLengthMismatch), None => bail_if!(n > self.max_body - self.received, BodyTrackerError::BodyTooLarge) }
            self.received += n;
            Ok(())
        }
        /// Finalizes the stream, verifying exact `content-length` match when declared.
        #[inline(always)] pub const fn finish(&self) -> Result<(), BodyTrackerError> {
            match self.expected { Some(cl) if self.received != cl => Err(BodyTrackerError::ContentLengthMismatch), _ => Ok(()) }
        }
    }
    /// Validated binary HTTP request head spans.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BinaryRequestHead {
        /// Span of the `:method` pseudo-header value.
        pub method: Span,
        /// Span of the `:scheme` pseudo-header value (`None` for plain `CONNECT`).
        pub scheme: Option<Span>,
        /// Span of the `:authority` pseudo-header value, if present.
        pub authority: Option<Span>,
        /// Span of the `:path` pseudo-header value (`None` for plain `CONNECT`).
        pub path: Option<Span>,
        /// Span of the `:protocol` pseudo-header value (RFC 8441 / RFC 9220 Extended `CONNECT`), if present.
        pub protocol: Option<Span>,
        /// Span of the `host` regular header value, if present.
        pub host: Option<Span>,
        /// Span of the first `priority` regular header value (RFC 9218), if present.
        pub priority: Option<Span>,
        /// Parsed `content-length` value, if present.
        pub content_length: Option<u64>,
        /// Start index of regular (non-pseudo) headers in the header slice.
        pub regular_start: usize,
        /// Total number of headers (pseudo + regular) in the block.
        pub header_count: usize,
    }
    /// Per-header validation provenance bitmasks (headers `0..64`) accumulated during HPACK/QPACK decoding.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ValidationProvenance {
        /// Bit `i` is set when header `i`'s name is guaranteed non-empty lowercase non-underscore `tchar`.
        pub valid_name: u64,
        /// Bit `i` is set when header `i`'s value is guaranteed control-free with no leading/trailing OWS.
        pub valid_value: u64,
        /// Bit `i` is set when header `i`'s name is guaranteed not to be an HTTP/2 or HTTP/3 forbidden header.
        pub non_forbidden: u64,
        /// Bit `i` is set when header `i`'s value consists exclusively of strict RFC 3986 `pchar` bytes.
        pub valid_pchar: u64,
    }
    impl From<(u64, u64)> for ValidationProvenance {
        #[inline(always)] fn from((valid_name, valid_value): (u64, u64)) -> Self { Self { valid_name, valid_value, non_forbidden: 0, valid_pchar: 0 } }
    }
    /// Validated binary HTTP response head spans.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct BinaryResponseHead {
        /// Parsed 3-digit HTTP status code (`100..=599`).
        pub status: u16,
        /// Parsed `content-length` value, if present.
        pub content_length: Option<u64>,
        /// Start index of regular (non-pseudo) headers in the header slice.
        pub regular_start: usize,
        /// Total number of headers (pseudo + regular) in the block.
        pub header_count: usize,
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
    const LOWER_NAME_LUT: [u8; 256] = {
        let (mut t, mut i) = ([2u8; 256], 0);
        while i < 256 { if TE_TOKEN_CHARS[i] && !(i >= b'A' as usize && i <= b'Z' as usize) { t[i] = if i == b'_' as usize { 1 } else { 0 }; } i += 1; }
        t
    };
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
    #[inline(always)] pub fn is_valid_strict_pchar(value: &[u8]) -> bool { value.iter().all(|&b| PCHAR_LUT[b as usize] == 1) }
    #[cold] #[inline(never)] fn validate_name_slow(name: &[u8], strict_no_underscores: bool) -> Result<(), BinaryHttpError> {
        let acc = name.iter().fold(0u8, |a, &b| a | LOWER_NAME_LUT[b as usize]);
        if acc == 0 { return Ok(()); }
        bail_if!((acc & 2) != 0, BinaryHttpError::InvalidHeaderName);
        bail_if!(strict_no_underscores || is_obscured_security_name(name, &OBSCURED_SECURITY_HEADERS), BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        Ok(())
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
    ///
    /// Note that `te` is only permitted with value `trailers` and is checked separately.
    #[inline(always)] pub fn is_forbidden_header_name(name: &[u8]) -> bool {
        if name.is_empty() { return false; }
        match (name.len(), name[0]) {
            (7, b'u') => name == b"upgrade",
            (10, b'c') => name == b"connection",
            (10, b'k') => name == b"keep-alive",
            (16, b'p') => name == b"proxy-connection",
            (17, b't') => name == b"transfer-encoding",
            _ => false,
        }
    }
    #[inline(always)] fn is_forbidden_regular(name: &[u8], value: &[u8]) -> bool { (name == b"te" && value != b"trailers") || is_forbidden_header_name(name) }
    #[inline(always)] fn validate_name_checked(name: &[u8], static_name: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if static_name { bail_if!(name.is_empty(), BinaryHttpError::InvalidHeaderName); bail_if!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); Ok(()) }
        else { validate_name(name, cfg) }
    }
    #[inline(always)] fn validate_regular_val(name: &[u8], value: &[u8], static_val: bool, non_forbidden: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if !non_forbidden { bail_if!(is_forbidden_regular(name, value), BinaryHttpError::ForbiddenHeader); }
        if static_val { bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); Ok(()) } else { validate_value(value, cfg) }
    }
    #[inline(always)] fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let Some(cl) = parse_content_length(value) else {
            validate_value_cold(value, cfg)?;
            bail_if!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
            return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength));
        };
        bail_if!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
        bail_if!(cl > cfg.max_content_length, BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge));
        *current = Some(cl);
        Ok(())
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
    #[inline(always)] const fn provenance_flags<const STATIC_MASKS: bool>(idx: usize, prov: ValidationProvenance) -> (bool, bool, bool, bool) {
        if STATIC_MASKS && idx < 64 {
            let bit = 1u64 << idx;
            ((prov.valid_name & bit) != 0, (prov.valid_value & bit) != 0, (prov.non_forbidden & bit) != 0, (prov.valid_pchar & bit) != 0)
        } else { (false, false, false, false) }
    }
    /// Validates a decoded HTTP/2 or HTTP/3 request header block.
    #[inline(never)] pub fn validate_request<const STATIC_MASKS: bool, const CHECK_PATH_VALUE: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryRequestHead, BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut method, mut scheme, mut authority, mut path, mut protocol, mut host, mut priority, mut content_length, mut idx) = (None, None, None, None, None, None, None, None, 0usize);
        let (mut method_sl, mut scheme_sl, mut path_sl, mut auth_sl, mut host_sl, mut host_eq_auth, mut path_pchar_clean) = (b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), false, false);
        while idx < headers.len() {
            let h = headers[idx];
            let name = span_bytes(buf, h.name)?;
            if name.first() != Some(&b':') { break; }
            let value = span_bytes(buf, h.value)?;
            match name {
                b":method" if method.is_none() => {
                    if !matches!(value, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") || value.len() > cfg.max_value { validate_value_cold(value, cfg)?; validate_method(buf, h.value, cfg)?; }
                    (method, method_sl) = (Some(h.value), value);
                }
                b":scheme" if scheme.is_none() => {
                    if (value != b"https" && value != b"http") || value.len() > cfg.max_value { validate_value_cold(value, cfg)?; bail_if!(!scheme_valid(value), BinaryHttpError::InvalidPseudoHeader); }
                    (scheme, scheme_sl) = (Some(h.value), value);
                }
                b":authority" if authority.is_none() => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if !host_valid(value) { validate_value_cold(value, cfg)?; return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
                    (authority, auth_sl) = (Some(h.value), value);
                }
                b":path" if path.is_none() => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    path_pchar_clean = provenance_flags::<STATIC_MASKS>(idx, prov).3;
                    (path, path_sl) = (Some(h.value), value);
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
        while idx < headers.len() {
            let h = headers[idx];
            let ((name, value), (is_sn, is_sv, is_nf, _)) = ((span_bytes(buf, h.name)?, span_bytes(buf, h.value)?), provenance_flags::<STATIC_MASKS>(idx, prov));
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            validate_name_checked(name, is_sn, cfg)?;
            match (name.len(), name[0]) {
                (4, b'h') if name == b"host" => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if authority.is_some() && value == auth_sl {
                        host_eq_auth = true;
                    } else if !host_valid(value) {
                        if !is_sv { validate_value_cold(value, cfg)?; }
                        bail_if!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                        return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                    }
                    bail_if!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                    (host, host_sl) = (Some(h.value), value);
                }
                (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut content_length, cfg)?,
                _ => {
                    validate_regular_val(name, value, is_sv, is_nf, cfg)?;
                    if priority.is_none() && name.len() == 8 && name == b"priority" { priority = Some(h.value); }
                }
            }
            idx += 1;
        }
        let method_span = method.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
        if method_sl == b"CONNECT" {
            bail_if!(authority.is_none(), BinaryHttpError::InvalidPseudoHeader);
            bail_if!(content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
            if protocol.is_some() {
                bail_if!(scheme.is_none() || path.is_none(), BinaryHttpError::InvalidPseudoHeader);
                if let Err(e) = path_valid_provenance(path_sl, method_sl, path_pchar_clean, cfg) { if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; } return Err(e); }
            } else {
                bail_if!(scheme.is_some() || path.is_some(), BinaryHttpError::InvalidPseudoHeader);
                bail_if!(!has_non_empty_port(auth_sl), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            }
        } else {
            bail_if!(protocol.is_some() || scheme.is_none() || path.is_none(), BinaryHttpError::InvalidPseudoHeader);
            if let Err(e) = path_valid_provenance(path_sl, method_sl, path_pchar_clean, cfg) { if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; } return Err(e); }
            if cfg.require_authority_or_host && authority.is_none() && host.is_none() && (scheme_sl.eq_ignore_ascii_case(b"http") || scheme_sl.eq_ignore_ascii_case(b"https")) {
                return Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost));
            }
        }
        if authority.is_some() && host.is_some() && !host_eq_auth { bail_if!(!auth_sl.eq_ignore_ascii_case(host_sl), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
        Ok(BinaryRequestHead { method: method_span, scheme, authority, path, protocol, host, priority, content_length, regular_start, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 response header block.
    #[inline(never)] pub fn validate_response<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryResponseHead, BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut status, mut content_length, mut in_pseudo, mut regular_start) = (None, None, true, headers.len());
        for (idx, h) in headers.iter().enumerate() {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            if name.first() == Some(&b':') {
                bail_if!(!in_pseudo || name != b":status" || status.is_some(), BinaryHttpError::InvalidPseudoHeader);
                let code = match parse_status(value) {
                    Some(c) if 3 <= cfg.max_value => c,
                    _ => { validate_value_cold(value, cfg)?; return Err(BinaryHttpError::InvalidPseudoHeader); }
                };
                status = Some(code);
                continue;
            }
            if in_pseudo { (in_pseudo, regular_start) = (false, idx); }
            let (is_sn, is_sv, is_nf, _) = provenance_flags::<STATIC_MASKS>(idx, prov);
            validate_name_checked(name, is_sn, cfg)?;
            if name.len() == 14 && name == b"content-length" { parse_cl_checked(value, &mut content_length, cfg)?; }
            else { validate_regular_val(name, value, is_sv, is_nf, cfg)?; }
        }
        let code = status.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
        bail_if!((code < 200 || code == 204) && content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(BinaryResponseHead { status: code, content_length, regular_start, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 trailing header block.
    #[inline(never)] pub fn validate_trailers<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        for (idx, h) in headers.iter().enumerate() {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf, _) = provenance_flags::<STATIC_MASKS>(idx, prov);
            validate_name_checked(name, is_sn, cfg)?;
            validate_regular_val(name, value, is_sv, is_nf, cfg)?;
            bail_if!(matches!(name, b"host" | b"content-length" | b"te"), BinaryHttpError::ForbiddenHeader);
        }
        Ok(())
    }
    /// Converts an HTTP/1.1 request-target (origin-form, absolute-form, or `*`) to `(prefix, tail)` for `:path`.
    #[inline] pub fn http1_target_to_path(target: &[u8]) -> (&[u8], &[u8]) {
        let rest = if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") { &target[7..] }
        else if target.len() >= 8 && target[..8].eq_ignore_ascii_case(b"https://") { &target[8..] }
        else { return (b"", target); };
        match rest.iter().position(|&b| b == b'/' || b == b'?') {
            Some(p) if rest[p] == b'/' => (b"", &rest[p..]),
            Some(q) => (b"/", &rest[q..]),
            None => (b"/", b""),
        }
    }
    #[cold] #[inline(never)] fn write_http1_multi_cookie<S: ByteSink + ?Sized>(prefix: &[&[u8]], total: usize, headers: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        out.reserve(total);
        write_atomic(out, |o| {
            for s in prefix { o.try_extend_from_slice(s)?; }
            for h in headers {
                let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf));
                if n != b"cookie" { for s in [n, b": ", v, b"\r\n"] { o.try_extend_from_slice(s)?; } }
            }
            o.try_extend_from_slice(b"cookie: ")?;
            let mut first = true;
            for h in headers {
                if h.name.as_slice(buf) == b"cookie" {
                    if !first { o.try_extend_from_slice(b"; ")?; }
                    o.try_extend_from_slice(h.value.as_slice(buf))?;
                    first = false;
                }
            }
            o.try_extend_from_slice(b"\r\n\r\n")
        })?;
        Ok(())
    }
    #[inline(always)] fn validate_h1_emit_header(name: &[u8], val: &[u8]) -> Result<(), BinaryHttpError> {
        bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
        bail_if!(name.is_empty() || name.iter().any(|&b| LOWER_NAME_LUT[b as usize] == 2), BinaryHttpError::InvalidHeaderName);
        bail_if!(is_forbidden_regular(name, val), BinaryHttpError::ForbiddenHeader);
        if is_valid_strict_header_value(val) { Ok(()) } else { validate_value_slow(val) }
    }
    #[inline(always)] fn write_http1_block<S: ByteSink + ?Sized>(prefix: &[&[u8]], prefix_len: usize, headers: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        let (mut total, mut cookies) = (prefix_len + 2, 0usize);
        for h in headers {
            let (name, val) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            validate_h1_emit_header(name, val)?;
            if name.len() == 6 && name == b"cookie" { cookies += 1; }
            total = total.checked_add(name.len() + val.len() + 4).ok_or(BinaryHttpError::BufferTooSmall)?;
        }
        if cookies > 1 { return write_http1_multi_cookie(prefix, total, headers, buf, out); }
        write_http1_head(prefix, total, headers.iter().map(|h| (h.name.as_slice(buf), h.value.as_slice(buf))), out)?;
        Ok(())
    }
    /// Serializes a validated binary HTTP request head into an HTTP/1.1 request wire block.
    ///
    /// Rejects Extended `CONNECT` (`CONNECT` with `:path`), Host-less requests, invalid headers,
    /// and plain `CONNECT` without a valid `host:port` authority.
    #[inline] pub fn write_http1_request<S: ByteSink + ?Sized>(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        let m = span_bytes(buf, method)?;
        bail_if!(m.is_empty() || !m.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), BinaryHttpError::HeaderSecurity(SecureError::MalformedMethod));
        let target = if m == b"CONNECT" {
            bail_if!(path.is_some(), BinaryHttpError::InvalidPseudoHeader);
            let auth = span_bytes(buf, authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail_if!(!host_valid(auth) || !has_non_empty_port(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            auth
        } else {
            let t = span_bytes(buf, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail_if!(t.is_empty() || !t.iter().all(|&b| b > 0x20 && b < 0x7f), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
            t
        };
        let auth_bytes = match (host, authority) {
            (None, Some(a)) => { let auth = span_bytes(buf, a)?; bail_if!(!host_valid(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); Some(auth) }
            (Some(h), _) => { bail_if!(!host_valid(span_bytes(buf, h)?), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); None }
            (None, None) => return Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)),
        };
        let base_len = m.len() + 1 + target.len() + 11;
        if let Some(auth) = auth_bytes { write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\nhost: ", auth, b"\r\n"], base_len + 8 + auth.len(), regular, buf, out) }
        else { write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\n"], base_len, regular, buf, out) }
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
        write_http1_block(&[head.as_slice(), b"\r\n"], head.len() + 2, regular, buf, out)
    }
}
