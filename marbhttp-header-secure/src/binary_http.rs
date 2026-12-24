//! Shared binary HTTP (HTTP/2 & HTTP/3) header validation, framing, body tracking, Huffman/string codecs,
//! HTTP/1.1 translation, and HPACK/QPACK arena/scratch primitives.

#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec, vec::Vec};

use crate::{
    _swar, bad_vchar16, has_non_empty_port, host_valid, http1_status_prefix, normalized_eq_security, parse_content_length, pchar_valid, scheme_valid, stripped_eq_security, swar_bad_vchar4, swar_bad_vchar8,
    tchar_name_valid_no_us, trim_ows, validate_method, value_control_free, write_http1_head, ByteSink, FramingState, Header, ParseError, SecureConfig, SecureError, SecureOutcome, SinkOverflow, SliceSink, Span,
    PCHAR_LUT, TE_TOKEN_CHARS,
};

macro_rules! bh_items { ($($i:item)*) => { $($i)* }; }

/// Shared RFC 7541 §5.1 / RFC 9204 §4.1.1 variable-length prefixed integer codec.
pub mod prefixed_int {
    use crate::{ByteSink, SinkOverflow};
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;
    bh_items! {
        /// Error returned when decoding a variable-length prefixed integer.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum PrefixedIntError {
            /// Input ended before the integer's terminating byte.
            Incomplete,
            /// Decoded integer exceeded `u64::MAX` or `prefix_bits` was outside `1..=8`.
            Overflow,
        }
        impl core::fmt::Display for PrefixedIntError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { Self::Incomplete => "incomplete prefixed integer", Self::Overflow => "prefixed integer overflow" }) } }
        impl core::error::Error for PrefixedIntError {}
        #[cold] #[inline(never)] fn decode_multi(buf: &[u8], mut val: u64) -> Result<(u64, usize), PrefixedIntError> {
            let (mut shift, mut pos) = (0u32, 1usize);
            loop {
                let &b = buf.get(pos).ok_or(PrefixedIntError::Incomplete)?;
                pos += 1;
                let chunk = (b & 0x7f) as u64;
                if shift >= 64 || (shift >= 57 && (chunk >> (64 - shift)) != 0) { return Err(PrefixedIntError::Overflow); }
                val = val.checked_add(chunk << shift).ok_or(PrefixedIntError::Overflow)?;
                if (b & 0x80) == 0 { return Ok((val, pos)); }
                shift += 7;
            }
        }
        /// Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8`, returning `(value, bytes_consumed)`.
        #[inline(always)] pub fn decode(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), PrefixedIntError> {
            if prefix_bits == 0 || prefix_bits > 8 { return Err(PrefixedIntError::Overflow); }
            let &first = buf.first().ok_or(PrefixedIntError::Incomplete)?;
            let mask = ((1u16 << prefix_bits) - 1) as u8;
            let initial = (first & mask) as u64;
            if initial < mask as u64 { Ok((initial, 1)) } else { decode_multi(buf, initial) }
        }
        #[cold] #[inline(never)] fn encode_multi_into<S: ByteSink + ?Sized>(first: u8, mut rem: u64, out: &mut S) -> Result<(), SinkOverflow> {
            let (mut tmp, mut n) = ([0u8; 11], 1usize);
            tmp[0] = first;
            while rem >= 128 { (tmp[n], rem, n) = (((rem & 0x7f) as u8) | 0x80, rem >> 7, n + 1); }
            tmp[n] = rem as u8;
            out.try_extend_from_slice(&tmp[..n + 1])
        }
        /// Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`.
        #[inline(always)] pub fn encode_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), SinkOverflow> {
            if prefix_bits == 0 || prefix_bits > 8 { return Err(SinkOverflow); }
            let mask = ((1u16 << prefix_bits) - 1) as u64;
            let hi = first_byte_prefix & !(mask as u8);
            if value < mask { return out.try_push(hi | (value as u8)); }
            encode_multi_into(hi | (mask as u8), value - mask, out)
        }
        /// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`.
        #[cfg(feature = "alloc")] #[inline(always)] pub fn encode(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) { let _ = encode_into(value, prefix_bits, first_byte_prefix, out); }
        /// Returns the encoded byte length of `value` for `prefix_bits` in `1..=8`.
        #[inline(always)] pub const fn encoded_len(value: u64, prefix_bits: u8) -> usize {
            if prefix_bits == 0 || prefix_bits > 8 { return 0; }
            let mask = ((1u16 << prefix_bits) - 1) as u64;
            if value < mask { return 1; }
            let (mut rem, mut len) = (value - mask, 2usize);
            while rem >= 128 { (rem, len) = (rem >> 7, len + 1); }
            len
        }
    }
}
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
        if matches!(method, RequestMethod::Head) || (matches!(method, RequestMethod::Connect) && status >= 200 && status < 300) || status < 200 || status == 204 || status == 304 { Framing::NoBody }
        else if let Some(cl) = content_length { Framing::ContentLength(cl) } else { Framing::StreamDelimited }
    }
    /// Computes the expected `DATA` body length for a final (`>= 200`) HTTP/2 or HTTP/3 response stream.
    ///
    /// Returns `None` for 2xx `CONNECT` tunnels (unbounded stream-delimited tunnel bytes) and stream-delimited bodies,
    /// `Some(0)` for bodyless responses (`HEAD`, `204`, `304`), and `Some(cl)` when `content-length` is declared.
    #[inline(always)] pub const fn expected_response_body_len(status: u16, content_length: Option<u64>, method: RequestMethod) -> Option<u64> {
        if matches!(method, RequestMethod::Connect) && status >= 200 && status < 300 { return None; }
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
            let is_ctl = |b: u8| (b < 0x20 && b != b'\t') || b == 0x7f;
            let (mut out, mut start, mut i, mut in_quote) = (Self::DEFAULT, 0usize, 0usize, false);
            while i <= input.len() {
                if i < input.len() {
                    let b = input[i];
                    if is_ctl(b) { return None; }
                    if in_quote {
                        if b == b'\\' { if is_ctl(*input.get(i + 1)?) { return None; } i += 2; continue; }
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
            if (b < 0x20 && b != b'\t') || b == 0x7f { val_bad = true; }
            i += 1;
        }
        Err(SecureError::Parse(ParseError::Invalid))
    }
    /// Parses and validates a serialized HTTP/1.1 request head in pure safe `#![forbid(unsafe_code)]` Rust.
    pub fn verify_http1_request_head(raw: &[u8], cfg: &SecureConfig) -> Result<SecureOutcome, SecureError> {
        bail!(raw.len() > cfg.max_head, SecureError::TooLarge);
        let line_end = find_crlf_swar(raw, 0)?;
        let line = &raw[..line_end];
        let sp1 = line.iter().position(|&b| b == b' ').ok_or(SecureError::Parse(ParseError::Invalid))?;
        let sp2 = line[sp1 + 1..].iter().position(|&b| b == b' ').map(|p| sp1 + 1 + p).ok_or(SecureError::Parse(ParseError::Invalid))?;
        let ver_bytes = &line[sp2 + 1..];
        let ver = match ver_bytes { b"HTTP/1.0" => 0u8, b"HTTP/1.1" => 1u8, _ => return Err(SecureError::Parse(ParseError::Invalid)) };
        let method = Span { off: 0, len: sp1 as u32 };
        let path = Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 };
        validate_method(raw, method, cfg)?;
        let (mut framing, mut pos, mut count) = (FramingState::new(cfg), line_end + 2, 0usize);
        loop {
            bail!(pos + 2 > raw.len(), SecureError::Parse(ParseError::Invalid));
            if raw[pos] == b'\r' && raw[pos + 1] == b'\n' {
                pos += 2;
                break;
            }
            count += 1;
            bail!(count > cfg.max_headers, SecureError::TooLarge);
            let colon = find_colon_or_eol_swar(raw, pos)?;
            let name_bytes = &raw[pos..colon];
            bail!(name_bytes.is_empty(), SecureError::MalformedHeaderName);
            let has_us = tchar_name_valid_no_us(name_bytes)?;
            let mut vs = colon + 1;
            while vs < raw.len() && matches!(raw[vs], b' ' | b'\t') { vs += 1; }
            let (eol, val_bad) = scan_val_crlf_swar(raw, vs)?;
            bail!(val_bad, SecureError::Parse(ParseError::Invalid));
            let mut ve = eol;
            while ve > vs && matches!(raw[ve - 1], b' ' | b'\t') { ve -= 1; }
            let (ns, vs_span) = (Span { off: pos as u32, len: (colon - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
            if !has_us {
                framing.header_no_us(raw, ns, vs_span, ver);
            } else {
                framing.header(raw, ns, vs_span, ver, true);
            }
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
            match self.expected { Some(cl) => bail!(n > cl - self.received, BodyTrackerError::ContentLengthMismatch), None => bail!(n > self.max_body - self.received, BodyTrackerError::BodyTooLarge) }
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

    #[inline(always)] fn span_slice(buf: &[u8], s: Span) -> Result<&[u8], BinaryHttpError> {
        s.get(buf).ok_or(BinaryHttpError::HeaderSecurity(SecureError::Parse(ParseError::Invalid)))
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
        let len = value.len();
        if len == 0 { return true; }
        if matches!(value[0], b' ' | b'\t') || matches!(value[len - 1], b' ' | b'\t') { return false; }
        if len >= 16 {
            let (chunks, rem) = value.as_chunks::<16>();
            chunks.iter().all(|c| !bad_vchar16(c)) && (rem.is_empty() || !bad_vchar16(value[len - 16..].try_into().unwrap()))
        } else if len >= 8 {
            (swar_bad_vchar8(u64::from_ne_bytes(value[..8].try_into().unwrap())) | swar_bad_vchar8(u64::from_ne_bytes(value[len - 8..].try_into().unwrap()))) == 0
        } else if len >= 4 {
            (swar_bad_vchar4(u32::from_ne_bytes(value[..4].try_into().unwrap())) | swar_bad_vchar4(u32::from_ne_bytes(value[len - 4..].try_into().unwrap()))) == 0
        } else {
            value.iter().all(|&b| b.wrapping_sub(0x20) <= 0x5e)
        }
    }
    /// Returns `true` when every byte in `value` is a strict RFC 3986 `pchar` (excluding `%`-escapes and browser-only chars).
    #[inline(always)] pub fn is_valid_strict_pchar(value: &[u8]) -> bool { value.iter().all(|&b| PCHAR_LUT[b as usize] == 1) }
    #[cold] #[inline(never)] fn check_obscured_security_name(name: &[u8]) -> Result<(), BinaryHttpError> {
        bail!(crate::OBSCURED_SECURITY_HEADERS.iter().any(|&t| normalized_eq_security(name, t) || stripped_eq_security(name, t)), BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName));
        Ok(())
    }
    #[cold] #[inline(never)] fn validate_name_slow(name: &[u8], strict_no_underscores: bool) -> Result<(), BinaryHttpError> {
        let acc = name.iter().fold(0u8, |a, &b| a | LOWER_NAME_LUT[b as usize]);
        if acc == 0 { return Ok(()); }
        bail!((acc & 2) != 0, BinaryHttpError::InvalidHeaderName);
        if strict_no_underscores { Err(BinaryHttpError::HeaderSecurity(SecureError::UnderscoreInHeaderName)) } else { check_obscured_security_name(name) }
    }
    #[inline(never)] fn validate_name(name: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
        bail!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        if is_valid_strict_header_name(name) { Ok(()) } else { validate_name_slow(name, cfg.strict_no_underscores) }
    }
    #[cold] #[inline(never)] fn validate_value_slow(value: &[u8]) -> Result<(), BinaryHttpError> {
        if let (Some(&f), Some(&l)) = (value.first(), value.last()) { bail!(matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t'), BinaryHttpError::InvalidHeaderValue); }
        bail!(!value_control_free(value), BinaryHttpError::InvalidHeaderValue);
        Ok(())
    }
    #[inline(never)] fn validate_value(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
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
    #[inline(always)] fn is_forbidden_regular(name: &[u8], value: &[u8]) -> bool {
        (name == b"te" && value != b"trailers") || is_forbidden_header_name(name)
    }
    #[inline(always)] fn validate_name_checked(name: &[u8], static_name: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if static_name { bail!(name.is_empty(), BinaryHttpError::InvalidHeaderName); bail!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); Ok(()) }
        else { validate_name(name, cfg) }
    }
    #[inline(always)] fn validate_regular_val(name: &[u8], value: &[u8], static_val: bool, non_forbidden: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if !non_forbidden { bail!(is_forbidden_regular(name, value), BinaryHttpError::ForbiddenHeader); }
        if static_val { bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); Ok(()) } else { validate_value(value, cfg) }
    }
    #[inline(always)] fn validate_regular_header(name: &[u8], value: &[u8], static_name: bool, static_val: bool, non_forbidden: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        validate_name_checked(name, static_name, cfg)?;
        validate_regular_val(name, value, static_val, non_forbidden, cfg)
    }
    #[inline(always)] fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let Some(cl) = parse_content_length(value) else {
            validate_value_cold(value, cfg)?;
            bail!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
            return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength));
        };
        bail!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
        bail!(cl > cfg.max_content_length, BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge));
        *current = Some(cl);
        Ok(())
    }
    #[inline(always)] fn path_valid_provenance(path: &[u8], method: &[u8], pchar_clean: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(path.is_empty(), BinaryHttpError::InvalidPseudoHeader);
        bail!(path.len() > cfg.max_target, BinaryHttpError::HeaderSecurity(SecureError::TargetTooLarge));
        if path[0] != b'/' { return if path == b"*" && method == b"OPTIONS" { Ok(()) } else { Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)) }; }
        bail!(path.len() > 1 && path[1] == b'/', BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
        if path.len() == 1 || pchar_clean || pchar_valid(&path[1..], cfg.allow_browser_target) { return Ok(()); }
        Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget))
    }
    /// Validates a binary HTTP `:path` pseudo-header value against RFC 3986 pchar rules.
    #[inline] pub fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        path_valid_provenance(path, method, false, cfg)
    }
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
        } else {
            (false, false, false, false)
        }
    }
    /// Validates a decoded HTTP/2 or HTTP/3 request header block.
    #[inline(never)] pub fn validate_request<const STATIC_MASKS: bool, const CHECK_PATH_VALUE: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryRequestHead, BinaryHttpError> {
        let prov = provenance.into();
        bail!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut method, mut scheme, mut authority, mut path, mut protocol, mut host, mut priority, mut content_length, mut idx) = (None, None, None, None, None, None, None, None, 0usize);
        let (mut method_sl, mut scheme_sl, mut path_sl, mut auth_sl, mut host_sl, mut host_eq_auth, mut path_pchar_clean) = (b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), false, false);
        while idx < headers.len() {
            let h = headers[idx];
            let name = span_slice(buf, h.name)?;
            if name.first() != Some(&b':') { break; }
            let value = span_slice(buf, h.value)?;
            match name {
                b":method" if method.is_none() => {
                    if !matches!(value, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") || value.len() > cfg.max_value { validate_value_cold(value, cfg)?; validate_method(buf, h.value, cfg)?; }
                    (method, method_sl) = (Some(h.value), value);
                }
                b":scheme" if scheme.is_none() => {
                    if (value != b"https" && value != b"http") || value.len() > cfg.max_value { validate_value_cold(value, cfg)?; bail!(!scheme_valid(value), BinaryHttpError::InvalidPseudoHeader); }
                    (scheme, scheme_sl) = (Some(h.value), value);
                }
                b":authority" if authority.is_none() => {
                    bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if !host_valid(value) { validate_value_cold(value, cfg)?; return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
                    (authority, auth_sl) = (Some(h.value), value);
                }
                b":path" if path.is_none() => {
                    bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    path_pchar_clean = provenance_flags::<STATIC_MASKS>(idx, prov).3;
                    (path, path_sl) = (Some(h.value), value);
                }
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
            let ((name, value), (is_sn, is_sv, is_nf, _)) = ((span_slice(buf, h.name)?, span_slice(buf, h.value)?), provenance_flags::<STATIC_MASKS>(idx, prov));
            bail!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            validate_name_checked(name, is_sn, cfg)?;
            match (name.len(), name[0]) {
                (4, b'h') if name == b"host" => {
                    bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if authority.is_some() && value == auth_sl {
                        host_eq_auth = true;
                    } else if !host_valid(value) {
                        if !is_sv { validate_value_cold(value, cfg)?; }
                        bail!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                        return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                    }
                    bail!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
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
            bail!(authority.is_none(), BinaryHttpError::InvalidPseudoHeader);
            bail!(content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
            if protocol.is_some() {
                bail!(scheme.is_none() || path.is_none(), BinaryHttpError::InvalidPseudoHeader);
                if let Err(e) = path_valid_provenance(path_sl, method_sl, path_pchar_clean, cfg) { if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; } return Err(e); }
            } else {
                bail!(scheme.is_some() || path.is_some(), BinaryHttpError::InvalidPseudoHeader);
                bail!(!has_non_empty_port(auth_sl), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            }
        } else {
            bail!(protocol.is_some() || scheme.is_none() || path.is_none(), BinaryHttpError::InvalidPseudoHeader);
            if let Err(e) = path_valid_provenance(path_sl, method_sl, path_pchar_clean, cfg) { if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; } return Err(e); }
            if cfg.require_authority_or_host && authority.is_none() && host.is_none() && (scheme_sl.eq_ignore_ascii_case(b"http") || scheme_sl.eq_ignore_ascii_case(b"https")) {
                return Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost));
            }
        }
        if authority.is_some() && host.is_some() && !host_eq_auth { bail!(!auth_sl.eq_ignore_ascii_case(host_sl), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
        Ok(BinaryRequestHead { method: method_span, scheme, authority, path, protocol, host, priority, content_length, regular_start, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 response header block.
    #[inline(never)] pub fn validate_response<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryResponseHead, BinaryHttpError> {
        let prov = provenance.into();
        bail!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut status, mut content_length, mut in_pseudo, mut regular_start) = (None, None, true, headers.len());
        for (idx, h) in headers.iter().enumerate() {
            let (name, value) = (span_slice(buf, h.name)?, span_slice(buf, h.value)?);
            if name.first() == Some(&b':') {
                bail!(!in_pseudo || name != b":status" || status.is_some(), BinaryHttpError::InvalidPseudoHeader);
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
        bail!((code < 200 || code == 204) && content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(BinaryResponseHead { status: code, content_length, regular_start, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 trailing header block.
    #[inline(never)] pub fn validate_trailers<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        let prov = provenance.into();
        bail!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        for (idx, h) in headers.iter().enumerate() {
            let (name, value) = (span_slice(buf, h.name)?, span_slice(buf, h.value)?);
            bail!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf, _) = provenance_flags::<STATIC_MASKS>(idx, prov);
            validate_regular_header(name, value, is_sn, is_sv, is_nf, cfg)?;
            bail!(matches!(name, b"host" | b"content-length" | b"te"), BinaryHttpError::ForbiddenHeader);
        }
        Ok(())
    }
    /// Converts an HTTP/1.1 request-target (origin-form, absolute-form, or `*`) to `(prefix, tail)` for `:path`.
    #[inline] pub fn http1_target_to_path(target: &[u8]) -> (&[u8], &[u8]) {
        let rest = if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") {
            &target[7..]
        } else if target.len() >= 8 && target[..8].eq_ignore_ascii_case(b"https://") {
            &target[8..]
        } else {
            return (b"", target);
        };
        match rest.iter().position(|&b| b == b'/' || b == b'?') {
            Some(p) if rest[p] == b'/' => (b"", &rest[p..]),
            Some(q) => (b"/", &rest[q..]),
            None => (b"/", b""),
        }
    }
    #[cold] #[inline(never)] fn write_http1_multi_cookie<S: ByteSink + ?Sized>(prefix: &[&[u8]], headers: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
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
        bail!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
        bail!(name.is_empty() || name.iter().any(|&b| LOWER_NAME_LUT[b as usize] == 2), BinaryHttpError::InvalidHeaderName);
        bail!(is_forbidden_regular(name, val), BinaryHttpError::ForbiddenHeader);
        if is_valid_strict_header_value(val) { Ok(()) } else { validate_value_slow(val) }
    }
    #[inline(always)] fn write_http1_block<S: ByteSink + ?Sized>(prefix: &[&[u8]], prefix_len: usize, headers: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        let (mut total, mut cookies) = (prefix_len + 2, 0usize);
        for h in headers {
            let (name, val) = (span_slice(buf, h.name)?, span_slice(buf, h.value)?);
            validate_h1_emit_header(name, val)?;
            if name.len() == 6 && name == b"cookie" { cookies += 1; }
            total = total.checked_add(name.len() + val.len() + 4).ok_or(BinaryHttpError::BufferTooSmall)?;
        }
        if cookies > 1 { return write_http1_multi_cookie(prefix, headers, buf, out); }
        write_http1_head(prefix, total, headers.iter().map(|h| (h.name.as_slice(buf), h.value.as_slice(buf))), out)?;
        Ok(())
    }
    /// Serializes a validated binary HTTP request head into an HTTP/1.1 request wire block.
    ///
    /// Rejects Extended `CONNECT` (`CONNECT` with `:path`), Host-less requests, invalid headers,
    /// and plain `CONNECT` without a valid `host:port` authority.
    #[inline] pub fn write_http1_request<S: ByteSink + ?Sized>(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        let m = span_slice(buf, method)?;
        bail!(m.is_empty() || !m.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), BinaryHttpError::HeaderSecurity(SecureError::MalformedMethod));
        let target = if m == b"CONNECT" {
            bail!(path.is_some(), BinaryHttpError::InvalidPseudoHeader);
            let auth = span_slice(buf, authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail!(!host_valid(auth) || !has_non_empty_port(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            auth
        } else {
            let t = span_slice(buf, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail!(t.is_empty() || !t.iter().all(|&b| b > 0x20 && b < 0x7f), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
            t
        };
        let auth_bytes = match (host, authority) {
            (None, Some(a)) => { let auth = span_slice(buf, a)?; bail!(!host_valid(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); Some(auth) }
            (Some(h), _) => { bail!(!host_valid(span_slice(buf, h)?), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); None }
            (None, None) => return Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)),
        };
        let base_len = m.len() + 1 + target.len() + 11;
        if let Some(auth) = auth_bytes { write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\nhost: ", auth, b"\r\n"], base_len + 8 + auth.len(), regular, buf, out) }
        else { write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\n"], base_len, regular, buf, out) }
    }
    /// Serializes a [`BinaryRequestHead`] into an HTTP/1.1 request wire block, explicitly rejecting Extended `CONNECT`.
    #[inline] pub fn write_http1_request_head<S: ByteSink + ?Sized>(head: &BinaryRequestHead, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        bail!(head.protocol.is_some(), BinaryHttpError::InvalidPseudoHeader);
        write_http1_request(head.method, head.authority, head.path, head.host, regular, buf, out)
    }
    /// Serializes a validated binary HTTP response head into an HTTP/1.1 response wire block.
    #[inline] pub fn write_http1_response<S: ByteSink + ?Sized>(status: u16, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        bail!(!(100..=599).contains(&status) || status == 101, BinaryHttpError::InvalidPseudoHeader);
        let head = http1_status_prefix(status);
        write_http1_block(&[head.as_slice(), b"\r\n"], head.len() + 2, regular, buf, out)
    }
}

/// Shared RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit 2-symbol decoder.
pub mod huffman {
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;

    use super::write_atomic;
    use crate::{ByteSink, SinkOverflow};

    macro_rules! huff_items { ($($i:item)*) => { $($i)* }; }
    macro_rules! hbail {
        ($c:expr, $e:expr) => {
            if $c {
                return Err($e);
            }
        };
    }
    macro_rules! encode_bits {
        ($input:expr, $b4:ident => $emit4:expr, ($tb:ident, $tail:ident) => $emit_tail:expr) => {{
            let (mut acc, mut acc_bits) = (0u64, 0u32);
            let (pairs, rem) = $input.as_chunks::<2>();
            for &[b0, b1] in pairs {
                let (e0, e1) = (HUFFMAN_ENC[b0 as usize], HUFFMAN_ENC[b1 as usize]);
                let (l0, l1) = ((e0 & 0xff) as u32, (e1 & 0xff) as u32);
                let pair_bits = l0 + l1;
                let next = acc_bits + pair_bits;
                if next < 64 {
                    let pair_code = ((e0 >> 8) << l1) | (e1 >> 8);
                    (acc, acc_bits) = ((acc << pair_bits) | pair_code, next);
                    if acc_bits >= 32 {
                        acc_bits -= 32;
                        let $b4 = ((acc >> acc_bits) as u32).to_be_bytes();
                        $emit4
                    }
                } else {
                    (acc, acc_bits) = ((acc << l0) | (e0 >> 8), acc_bits + l0);
                    if acc_bits >= 32 {
                        acc_bits -= 32;
                        let $b4 = ((acc >> acc_bits) as u32).to_be_bytes();
                        $emit4
                    }
                    (acc, acc_bits) = ((acc << l1) | (e1 >> 8), acc_bits + l1);
                    if acc_bits >= 32 {
                        acc_bits -= 32;
                        let $b4 = ((acc >> acc_bits) as u32).to_be_bytes();
                        $emit4
                    }
                }
            }
            if let Some(&b) = rem.first() {
                let e = HUFFMAN_ENC[b as usize];
                let bits = (e & 0xff) as u32;
                (acc, acc_bits) = ((acc << bits) | (e >> 8), acc_bits + bits);
                if acc_bits >= 32 {
                    acc_bits -= 32;
                    let $b4 = ((acc >> acc_bits) as u32).to_be_bytes();
                    $emit4
                }
            }
            if acc_bits > 0 {
                let $tail = (acc_bits as usize).div_ceil(8);
                let $tb = (((acc << (32 - acc_bits)) | ((u32::MAX as u64) >> acc_bits)) as u32).to_be_bytes();
                $emit_tail
            }
        }};
    }

    /// Error returned by the shared RFC 7541/9204 Huffman decoder.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HuffmanError {
        /// Invalid Huffman code, embedded EOS symbol, or invalid/excessive padding bits.
        InvalidCode,
        /// Decoded output exceeded the caller-supplied maximum length.
        OutputTooLarge,
    }

    const HUFFMAN_CODES: [u32; 257] = [
        0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed, 0xfffffee, 0xfffffef,
        0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb,
        0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18, 0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29,
        0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6,
        0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6,
        0x7fffe7, 0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
        0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
        0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8,
        0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea,
        0x7ffff4, 0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee, 0x3fffffff,
    ];
    const HUFFMAN_LENS: [u8; 257] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6,
        6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15,
        11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21,
        21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21,
        21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
    ];

    huff_items! {
        /// Returned flag bit 0: decoded bytes are valid HTTP field-value characters with no leading/trailing OWS.
        pub const HUFF_FLAG_CLEAN_VALUE: u8 = 1 << 0;
        /// Returned flag bit 1: decoded bytes are a non-empty lowercase RFC 9110 `tchar` header name without underscores.
        pub const HUFF_FLAG_CLEAN_NAME: u8 = 1 << 1;
        /// Returned flag bit 2: decoded bytes are all strict RFC 3986 `pchar` bytes (`PCHAR_LUT == 1`).
        pub const HUFF_FLAG_CLEAN_PCHAR: u8 = 1 << 2;
        /// Returned flag bit 3: decoded bytes contain at least one underscore (`_`).
        pub const HUFF_FLAG_HAS_UNDERSCORE: u8 = 1 << 3;
        /// Returned flag bit 4: decoded bytes contain at least one OWS byte (`' '` or `'\t'`).
        pub const HUFF_FLAG_HAS_OWS: u8 = 1 << 4;
        /// Returned flag bit 5: decoded bytes are a non-empty lowercase RFC 9110 `tchar` sequence (underscores allowed).
        pub const HUFF_FLAG_LOWER_TCHAR: u8 = 1 << 5;

        const HUFFMAN_ENC: [u64; 256] = {
            let (mut t, mut i) = ([0u64; 256], 0usize);
            while i < 256 { (t[i], i) = (((HUFFMAN_CODES[i] as u64) << 8) | (HUFFMAN_LENS[i] as u64), i + 1); }
            t
        };
        const FAST_BITS: u32 = 13;
        const FAST_SIZE: usize = 1 << FAST_BITS;
        const FAST_MASK: usize = FAST_SIZE - 1;
        const FAST_SHIFT: u32 = 64 - FAST_BITS;
        const CC_SHIFT: u32 = 12;
        const CC_NOT_LOWER_TCHAR: u32 = 1 << CC_SHIFT;
        const CC_UNDERSCORE: u32 = 1 << (CC_SHIFT + 1);
        const CC_OWS: u32 = 1 << (CC_SHIFT + 2);
        const CC_NOT_PCHAR: u32 = 1 << (CC_SHIFT + 3);
        const CC_SLOW_ALL: u32 = CC_NOT_LOWER_TCHAR | CC_NOT_PCHAR;
        struct HuffmanTables {
            fast: [u32; FAST_SIZE],
            first_code: [u32; 31],
            end_code: [u32; 31],
            base_off: [u16; 31],
            slow_syms: [u16; 257],
        }
        const fn byte_char_class_u32(b: u8) -> u32 {
            let mut f = 0u32;
            if !crate::TE_TOKEN_CHARS[b as usize] || (b >= b'A' && b <= b'Z') { f |= CC_NOT_LOWER_TCHAR; }
            if b == b'_' { f |= CC_UNDERSCORE; }
            if b == b' ' || b == b'\t' { f |= CC_OWS; }
            if crate::PCHAR_LUT[b as usize] != 1 { f |= CC_NOT_PCHAR; }
            f
        }
        const fn build_tables() -> HuffmanTables {
            let (mut one, mut kraft, mut counts, mut first_code, mut end_code, mut sym) = (
                [(0u8, 0u8); FAST_SIZE],
                0u64,
                [0u16; 31],
                [u32::MAX; 31],
                [0u32; 31],
                0usize,
            );
            while sym < 257 {
                let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
                kraft += 1u64 << (30 - bits as u32);
                let b = bits as usize;
                counts[b] += 1;
                if code < first_code[b] { first_code[b] = code; }
                if code + 1 > end_code[b] { end_code[b] = code + 1; }
                if (bits as u32) <= 12 {
                    assert!(sym >= 0x20 && sym <= 0x7e);
                    let (start, span, mut i) = ((code as usize) << (FAST_BITS - bits as u32), 1usize << (FAST_BITS - bits as u32), 0);
                    while i < span { assert!(one[start + i].1 == 0); (one[start + i], i) = ((sym as u8, bits), i + 1); }
                }
                sym += 1;
            }
            assert!(kraft == (1u64 << 30));
            let (mut fast, mut idx) = ([0u32; FAST_SIZE], 0usize);
            while idx < FAST_SIZE {
                let (s0, l0) = one[idx];
                if l0 != 0 {
                    let cc0 = byte_char_class_u32(s0);
                    let rem = (FAST_BITS as u8) - l0;
                    let (s1, l1) = if rem >= 5 { one[(idx << l0) & FAST_MASK] } else { (0, 0) };
                    fast[idx] = if l1 != 0 && l1 <= rem {
                        let cc = cc0 | byte_char_class_u32(s1);
                        ((l0 + l1) as u32) | (2u32 << 6) | ((l0 as u32) << 8) | cc | ((s0 as u32) << 16) | ((s1 as u32) << 24)
                    } else {
                        (l0 as u32) | (1u32 << 6) | ((l0 as u32) << 8) | cc0 | ((s0 as u32) << 16)
                    };
                }
                idx += 1;
            }
            let (mut base_off, mut slow_syms, mut off, mut bits) = ([0u16; 31], [0u16; 257], 0usize, 13usize);
            while bits <= 30 {
                if counts[bits] > 0 { assert!(end_code[bits] - first_code[bits] == counts[bits] as u32); (base_off[bits], off) = (off as u16, off + counts[bits] as usize); }
                bits += 1;
            }
            sym = 0;
            while sym < 257 {
                let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
                if bits > 12 { slow_syms[(base_off[bits as usize] as usize) + (code - first_code[bits as usize]) as usize] = sym as u16; }
                sym += 1;
            }
            HuffmanTables { fast, first_code, end_code, base_off, slow_syms }
        }
        static TABLES: HuffmanTables = build_tables();

        /// Returns the exact byte length of `input` when RFC 7541/9204 Huffman-encoded.
        #[inline] pub fn huffman_encoded_len(input: &[u8]) -> usize { (input.iter().map(|&b| HUFFMAN_LENS[b as usize] as usize).sum::<usize>() + 7) >> 3 }

        /// Encodes `input` into `dst` if the result fits in `dst.len()`, returning bytes written or `None`.
        #[inline(always)] pub fn huffman_encode_into_slice(input: &[u8], mut dst: &mut [u8]) -> Option<usize> {
            let init_len = dst.len();
            encode_bits!(input,
                b4 => { let (chunk, rest) = dst.split_first_chunk_mut::<4>()?; *chunk = b4; dst = rest; },
                (tb, tail) => {
                    if tail > dst.len() { return None; }
                    if let Some(chunk) = dst.first_chunk_mut::<4>() { *chunk = tb; } else { for (d, &s) in dst[..tail].iter_mut().zip(&tb[..tail]) { *d = s; } }
                    dst = &mut dst[tail..];
                }
            );
            Some(init_len - dst.len())
        }

        /// Encodes `input` using the RFC 7541/9204 static Huffman code into any [`ByteSink`].
        #[inline] pub fn huffman_encode_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<(), SinkOverflow> {
            out.reserve(input.len());
            let (mut tmp, mut pos) = ([0u8; 64], 0usize);
            encode_bits!(input,
                b4 => { tmp[pos..pos + 4].copy_from_slice(&b4); pos += 4; if pos == 64 { out.try_extend_from_slice(&tmp)?; pos = 0; } },
                (tb, tail) => { tmp[pos..pos + 4].copy_from_slice(&tb); pos += tail; }
            );
            if pos > 0 { out.try_extend_from_slice(&tmp[..pos])?; }
            Ok(())
        }
        /// Encodes `input` using the RFC 7541/9204 static Huffman code, appending to `out`.
        #[cfg(feature = "alloc")]
        #[inline] pub fn huffman_encode(input: &[u8], out: &mut Vec<u8>) { let _ = huffman_encode_into(input, out); }
        #[cold] #[inline(never)] fn huffman_encode_shorter_mid<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Option<usize> {
            let mut tmp = [0u8; 512];
            let hlen = huffman_encode_into_slice(input, &mut tmp[..input.len() - 1])?;
            out.try_extend_from_slice(&tmp[..hlen]).ok()?;
            Some(hlen)
        }
        /// Single-pass Huffman encoder that writes into `out` only if the encoded length is `< input.len()`.
        #[inline] pub fn huffman_encode_shorter<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Option<usize> {
            let limit = input.len();
            if limit <= 1 { return None; }
            if limit <= 128 {
                let mut tmp = [0u8; 128];
                let hlen = huffman_encode_into_slice(input, &mut tmp[..limit - 1])?;
                out.try_extend_from_slice(&tmp[..hlen]).ok()?;
                return Some(hlen);
            }
            if limit <= 512 { return huffman_encode_shorter_mid(input, out); }
            let (start, max_out) = (out.len(), limit - 1);
            if let Some(dst) = out.try_claim_slice(max_out) {
                return match huffman_encode_into_slice(input, dst) { Some(hlen) => { out.truncate(start + hlen); Some(hlen) } None => { out.truncate(start); None } };
            }
            write_atomic(out, |o| {
                let (mut tmp, mut pos, mut total) = ([0u8; 64], 0usize, 0usize);
                encode_bits!(input,
                    b4 => {
                        if total + pos + 4 > max_out { return Err(()); }
                        tmp[pos..pos + 4].copy_from_slice(&b4); pos += 4;
                        if pos == 64 { o.try_extend_from_slice(&tmp).map_err(|_| ())?; (total, pos) = (total + 64, 0); }
                    },
                    (tb, tail) => {
                        if total + pos + tail > max_out { return Err(()); }
                        tmp[pos..pos + 4].copy_from_slice(&tb); pos += tail;
                    }
                );
                if pos > 0 { o.try_extend_from_slice(&tmp[..pos]).map_err(|_| ())?; }
                Ok(())
            }).ok()
        }
        #[cold] #[inline(never)] fn decode_slow(bits: u64, avail: u32) -> Result<(u8, u32, u32), HuffmanError> {
            let top32 = (bits >> 32) as u32;
            for len in 13usize..=30 {
                let end = TABLES.end_code[len];
                if end != 0 {
                    let code = top32 >> (32 - len);
                    if code < end {
                        hbail!((len as u32) > avail, HuffmanError::InvalidCode);
                        let sym = TABLES.slow_syms[(TABLES.base_off[len] as usize) + (code - TABLES.first_code[len]) as usize];
                        hbail!(sym == 256, HuffmanError::InvalidCode);
                        let b = sym as u8;
                        return Ok((b, len as u32, CC_SLOW_ALL | if b == b'\t' { CC_OWS } else { 0 }));
                    }
                }
            }
            Err(HuffmanError::InvalidCode)
        }
        struct BitReader<'a> { bits: u64, avail: u32, rem: &'a [u8] }
        impl<'a> BitReader<'a> {
            #[inline(always)] fn new(input: &'a [u8]) -> Self {
                if let Some((c, n)) = input.split_first_chunk::<8>() { return Self { bits: u64::from_be_bytes(*c), avail: 64, rem: n }; }
                let (mut bits, mut avail, mut rem) = (0u64, 0u32, input);
                if let Some((c, n)) = rem.split_first_chunk::<4>() { (bits, avail, rem) = ((u32::from_be_bytes(*c) as u64) << 32, 32, n); }
                if let Some((c, n)) = rem.split_first_chunk::<2>() { (bits, avail, rem) = (bits | ((u16::from_be_bytes(*c) as u64) << (48 - avail)), avail + 16, n); }
                if let Some((&b, n)) = rem.split_first() { (bits, avail, rem) = (bits | ((b as u64) << (56 - avail)), avail + 8, n); }
                Self { bits, avail, rem }
            }
            #[inline(always)] fn refill_chunk8(&mut self, chunk: &[u8; 8]) {
                let consume = ((64 - self.avail) >> 3) as usize;
                let add_bits = (consume as u32) << 3;
                let next8 = u64::from_be_bytes(*chunk) & (!0u64 << (64 - add_bits));
                (self.bits, self.avail, self.rem) = (self.bits | (next8 >> self.avail), self.avail + add_bits, &self.rem[consume..]);
            }
            #[inline(always)] fn refill(&mut self) {
                if let Some(chunk) = self.rem.first_chunk::<8>() {
                    self.refill_chunk8(chunk);
                    return;
                }
                if self.avail <= 32 { if let Some((c, n)) = self.rem.split_first_chunk::<4>() { (self.bits, self.avail, self.rem) = (self.bits | ((u32::from_be_bytes(*c) as u64) << (32 - self.avail)), self.avail + 32, n); } }
                if self.avail <= 48 { if let Some((c, n)) = self.rem.split_first_chunk::<2>() { (self.bits, self.avail, self.rem) = (self.bits | ((u16::from_be_bytes(*c) as u64) << (48 - self.avail)), self.avail + 16, n); } }
                while self.avail <= 56 { let Some((&b, n)) = self.rem.split_first() else { break }; (self.bits, self.avail, self.rem) = (self.bits | ((b as u64) << (56 - self.avail)), self.avail + 8, n); }
            }
        }
        #[inline(always)] fn finalize_flags(dst: &[u8], pos: usize, cc_acc: u32, all_vchar: bool) -> u8 {
            let (has_ows, lower_tchar, has_us) = ((cc_acc & CC_OWS) != 0, pos > 0 && (cc_acc & CC_NOT_LOWER_TCHAR) == 0, (cc_acc & CC_UNDERSCORE) != 0);
            let clean_val = all_vchar && (!has_ows || pos == 0 || (!matches!(dst[0], b' ' | b'\t') && !matches!(dst[pos - 1], b' ' | b'\t')));
            u8::from(clean_val) | (u8::from(lower_tchar && !has_us) << 1) | (u8::from((cc_acc & CC_NOT_PCHAR) == 0) << 2) | (u8::from(has_us) << 3) | (u8::from(has_ows) << 4) | (u8::from(lower_tchar) << 5)
        }
        #[inline(always)] fn decode_core<const CHUNKED: bool>(input: &[u8], dst: &mut [u8], mut rem_limit: usize, mut on_flush: impl FnMut(&[u8])) -> Result<(usize, u8), HuffmanError> {
            let (fast, mut br, max_chunk, mut cc_acc, mut all_vchar) = (&TABLES.fast, BitReader::new(input), dst.len(), 0u32, true);
            let mut limit = if CHUNKED { max_chunk.min(rem_limit) } else { max_chunk };
            let mut out = &mut dst[..limit];
            macro_rules! do_flush { () => {{ let w = limit - out.len(); on_flush(&dst[..w]); rem_limit -= w; limit = max_chunk.min(rem_limit); out = &mut dst[..limit]; }}; }
            macro_rules! maybe_flush { () => { if CHUNKED && out.len() <= 4 { do_flush!(); } }; }
            macro_rules! emit_slow {
                () => {{
                    if !br.rem.is_empty() && br.avail < 30 { br.refill(); }
                    let (sym, s, cc) = decode_slow(br.bits, br.avail)?;
                    (cc_acc, all_vchar) = (cc_acc | cc, false);
                    hbail!(out.is_empty(), HuffmanError::OutputTooLarge);
                    out[0] = sym;
                    (out, br.bits, br.avail) = (&mut out[1..], br.bits << s, br.avail - s);
                }};
            }
            loop {
                while let Some(dst4) = out.first_chunk_mut::<4>() {
                    if br.avail < 2 * FAST_BITS {
                        let Some(chunk) = br.rem.first_chunk::<8>() else { break };
                        br.refill_chunk8(chunk);
                    }
                    let e1 = fast[(br.bits >> FAST_SHIFT) as usize];
                    if e1 != 0 {
                        let (s1, c1) = (e1 & 0x3F, ((e1 >> 6) & 3) as usize);
                        (cc_acc, br.bits, br.avail) = (cc_acc | e1, br.bits.wrapping_shl(e1), br.avail - s1);
                        let e2 = fast[(br.bits >> FAST_SHIFT) as usize];
                        if e2 != 0 {
                            let (s2, c2) = (e2 & 0x3F, ((e2 >> 6) & 3) as usize);
                            let packed = (e1 >> 16) | ((e2 >> 16) << ((c1 as u32) << 3));
                            *dst4 = packed.to_le_bytes();
                            (cc_acc, out, br.bits, br.avail) = (cc_acc | e2, &mut out[(c1 + c2).min(4)..], br.bits.wrapping_shl(e2), br.avail - s2);
                            maybe_flush!();
                            continue;
                        }
                        let b1 = ((e1 >> 16) as u16).to_le_bytes();
                        (dst4[0], dst4[1]) = (b1[0], b1[1]);
                        out = &mut out[c1.min(2)..];
                        maybe_flush!();
                    }
                    emit_slow!();
                    maybe_flush!();
                }
                if !br.rem.is_empty() && br.avail < 2 * FAST_BITS { br.refill(); if br.avail >= 2 * FAST_BITS && out.len() >= 4 { continue; } }
                if CHUNKED && out.len() < limit && out.len() < 4 { do_flush!(); if br.avail >= 2 * FAST_BITS && out.len() >= 4 { continue; } }
                if br.avail < FAST_BITS { break; }
                let e = fast[(br.bits >> FAST_SHIFT) as usize];
                if e != 0 {
                    let (count, s) = (((e >> 6) & 3) as usize, e & 0x3F);
                    hbail!(out.len() < count, HuffmanError::OutputTooLarge);
                    out[0] = (e >> 16) as u8;
                    if count == 2 { out[1] = (e >> 24) as u8; }
                    (out, cc_acc, br.bits, br.avail) = (&mut out[count..], cc_acc | e, br.bits.wrapping_shl(e), br.avail - s);
                } else { emit_slow!(); }
                maybe_flush!();
                if br.rem.is_empty() && br.avail < FAST_BITS { break; }
            }
            while br.avail >= 5 {
                let e = fast[(br.bits >> FAST_SHIFT) as usize];
                let (lt, l0) = (e & 0x3F, (e >> 8) & 0xF);
                if lt != 0 && lt <= br.avail {
                    let count = ((e >> 6) & 3) as usize;
                    hbail!(out.len() < count, HuffmanError::OutputTooLarge);
                    out[0] = (e >> 16) as u8;
                    if count == 2 { out[1] = (e >> 24) as u8; }
                    (out, cc_acc, br.bits, br.avail) = (&mut out[count..], cc_acc | e, br.bits << lt, br.avail - lt);
                } else if l0 != 0 && l0 <= br.avail {
                    hbail!(out.is_empty(), HuffmanError::OutputTooLarge);
                    let s0 = (e >> 16) as u8;
                    out[0] = s0;
                    (out, cc_acc, br.bits, br.avail) = (&mut out[1..], cc_acc | byte_char_class_u32(s0), br.bits << l0, br.avail - l0);
                } else { break; }
                maybe_flush!();
            }
            hbail!(br.avail > 7 || (br.avail > 0 && (br.bits | (u64::MAX >> br.avail)) != u64::MAX), HuffmanError::InvalidCode);
            let pos = limit - out.len();
            if CHUNKED && pos > 0 { on_flush(&dst[..pos]); }
            Ok((pos, finalize_flags(dst, pos, cc_acc, all_vchar)))
        }
        #[cold] #[inline(never)] pub(crate) fn huffman_decode_slice_fallback(input: &[u8], dst: &mut [u8]) -> Result<(usize, u8), HuffmanError> {
            let cap = dst.len();
            decode_core::<false>(input, dst, cap, |_| {})
        }
        /// Fast-path Huffman decoder returning `(bytes_written << 8) | flags` in a single register,
        /// or `u64::MAX` when the caller should fall back to [`huffman_decode_into_slice_checked`].
        #[inline(never)] pub(crate) fn huffman_decode_fast_u64(input: &[u8], dst: &mut [u8]) -> u64 {
            if input.is_empty() { return (HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR) as u64; }
            let (fast, mut out_pos, mut cc) = (&TABLES.fast, 0usize, 0u32);
            let (mut bits, mut avail, mut rem) = if let Some((c, n)) = input.split_first_chunk::<8>() {
                (u64::from_be_bytes(*c), 64u32, n)
            } else {
                let (mut b, mut a, mut r) = (0u64, 0u32, input);
                if let Some((c, n)) = r.split_first_chunk::<4>() { (b, a, r) = ((u32::from_be_bytes(*c) as u64) << 32, 32, n); }
                if let Some((c, n)) = r.split_first_chunk::<2>() { (b, a, r) = (b | ((u16::from_be_bytes(*c) as u64) << (48 - a)), a + 16, n); }
                if let Some((&x, n)) = r.split_first() { (b, a, r) = (b | ((x as u64) << (56 - a)), a + 8, n); }
                (b, a, r)
            };
            while avail >= 4 * FAST_BITS {
                let Some(out8) = dst.get_mut(out_pos..out_pos + 8) else { return u64::MAX; };
                let next8 = rem.first_chunk::<8>().map(|c| u64::from_be_bytes(*c));
                let e0 = fast[(bits >> FAST_SHIFT) as usize];
                let mut out_w = (e0 >> 16) as u64;
                let mut sh = (e0 >> 3) & 24;
                let b1 = bits.wrapping_shl(e0);
                let e1 = fast[(b1 >> FAST_SHIFT) as usize];
                out_w |= ((e1 >> 16) as u64) << sh;
                sh += (e1 >> 3) & 24;
                let b2 = b1.wrapping_shl(e1);
                let e2 = fast[(b2 >> FAST_SHIFT) as usize];
                out_w |= ((e2 >> 16) as u64) << sh;
                sh += (e2 >> 3) & 24;
                let b3 = b2.wrapping_shl(e2);
                let e3 = fast[(b3 >> FAST_SHIFT) as usize];
                if e3 == 0 { return u64::MAX; }
                out_w |= ((e3 >> 16) as u64) << sh;
                sh += (e3 >> 3) & 24;
                out8.copy_from_slice(&out_w.to_le_bytes());
                out_pos += (sh >> 3) as usize;
                cc |= e0 | e1 | e2 | e3;
                bits = b3.wrapping_shl(e3);
                avail -= e0.wrapping_add(e1).wrapping_add(e2).wrapping_add(e3) & 63;
                let Some(n8) = next8 else { break };
                let used = 64 - avail;
                let consume = (used >> 3) as usize;
                let rem_bits = used & 7;
                bits = (bits | (n8 >> avail)) & (!0u64 << rem_bits);
                avail = 64 - rem_bits;
                rem = &rem[consume..];
            }
            let mut extra_bits = 0u32;
            let mut last8_val = 0u64;
            if !rem.is_empty() {
                let rem_bits = (rem.len() as u32) * 8;
                let Some(last8) = input.last_chunk::<8>() else { return u64::MAX; };
                last8_val = u64::from_be_bytes(*last8);
                let rem_aligned = last8_val << (64 - rem_bits);
                let space = 64 - avail;
                if rem_bits <= space {
                    bits |= rem_aligned >> avail;
                    avail += rem_bits;
                } else {
                    bits |= rem_aligned >> avail;
                    avail = 64;
                    extra_bits = rem_bits - space;
                }
            }
            while avail >= 2 * FAST_BITS {
                let Some(out4) = dst.get_mut(out_pos..out_pos + 4) else { return u64::MAX; };
                let e0 = fast[(bits >> FAST_SHIFT) as usize];
                let b1 = bits.wrapping_shl(e0);
                let e1 = fast[(b1 >> FAST_SHIFT) as usize];
                if e1 == 0 { return u64::MAX; }
                let sh0 = (e0 >> 3) & 24;
                let out_w = (e0 >> 16) | ((e1 >> 16) << sh0);
                out4.copy_from_slice(&out_w.to_le_bytes());
                out_pos += ((sh0 + ((e1 >> 3) & 24)) >> 3) as usize;
                cc |= e0 | e1;
                bits = b1.wrapping_shl(e1);
                avail -= e0.wrapping_add(e1) & 63;
                if extra_bits != 0 && avail + extra_bits <= 64 {
                    bits |= (last8_val << (64 - extra_bits)) >> avail;
                    avail += extra_bits;
                    extra_bits = 0;
                }
            }
            if extra_bits != 0 {
                bits |= (last8_val << (64 - extra_bits)) >> avail;
                avail += extra_bits;
            }
            while avail >= FAST_BITS {
                let e = fast[(bits >> FAST_SHIFT) as usize];
                if e == 0 { return u64::MAX; }
                let count = ((e >> 6) & 3) as usize;
                let Some(out_s) = dst.get_mut(out_pos..out_pos + count) else { return u64::MAX; };
                out_s[0] = (e >> 16) as u8;
                if count == 2 { out_s[1] = (e >> 24) as u8; }
                out_pos += count;
                cc |= e;
                bits = bits.wrapping_shl(e);
                avail -= e & 63;
            }
            while avail >= 5 {
                let e = fast[(bits >> FAST_SHIFT) as usize];
                let (lt, l0) = (e & 63, (e >> 8) & 0xF);
                if lt != 0 && lt <= avail {
                    let count = ((e >> 6) & 3) as usize;
                    let Some(out_s) = dst.get_mut(out_pos..out_pos + count) else { return u64::MAX; };
                    out_s[0] = (e >> 16) as u8;
                    if count == 2 { out_s[1] = (e >> 24) as u8; }
                    out_pos += count;
                    cc |= e;
                    bits <<= lt;
                    avail -= lt;
                } else if l0 != 0 && l0 <= avail {
                    let Some(slot) = dst.get_mut(out_pos) else { return u64::MAX; };
                    let s0 = (e >> 16) as u8;
                    *slot = s0;
                    out_pos += 1;
                    cc |= byte_char_class_u32(s0);
                    bits <<= l0;
                    avail -= l0;
                } else { break; }
            }
            if avail > 7 || (avail > 0 && (bits | (u64::MAX >> avail)) != u64::MAX) { return u64::MAX; }
            ((out_pos as u64) << 8) | (finalize_flags(dst, out_pos, cc, true) as u64)
        }
        /// Decodes RFC 7541/9204 Huffman bytes directly into `dst`, returning `(bytes_written, flags)` where
        /// flags combine [`HUFF_FLAG_CLEAN_VALUE`], [`HUFF_FLAG_CLEAN_NAME`], [`HUFF_FLAG_CLEAN_PCHAR`],
        /// [`HUFF_FLAG_HAS_UNDERSCORE`], [`HUFF_FLAG_HAS_OWS`], and [`HUFF_FLAG_LOWER_TCHAR`].
        #[inline] pub fn huffman_decode_into_slice_checked(input: &[u8], dst: &mut [u8]) -> Result<(usize, u8), HuffmanError> {
            let res = huffman_decode_fast_u64(input, dst);
            if res != u64::MAX { return Ok(((res >> 8) as usize, res as u8)); }
            huffman_decode_slice_fallback(input, dst)
        }
        /// Decodes RFC 7541/9204 Huffman bytes directly into `dst`, returning bytes written.
        #[inline] pub fn huffman_decode_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, HuffmanError> { huffman_decode_into_slice_checked(input, dst).map(|(n, _)| n) }
        #[cfg(feature = "alloc")]
        #[inline(never)] fn huffman_decode_chunked(input: &[u8], out: &mut Vec<u8>, rem_limit: usize) -> Result<(), HuffmanError> { let mut buf = [0u8; 64]; decode_core::<true>(input, &mut buf, rem_limit, |chunk| out.extend_from_slice(chunk)).map(|_| ()) }
        /// Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
        #[cfg(feature = "alloc")]
        #[inline] pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), HuffmanError> {
            let (old_len, max_possible) = (out.len(), input.len().saturating_mul(8) / 5);
            let rem_limit = max_out_len.saturating_sub(old_len);
            if max_possible <= 96 && rem_limit >= max_possible { let mut tmp = [0u8; 96]; let n = huffman_decode_into_slice(input, &mut tmp)?; out.extend_from_slice(&tmp[..n]); return Ok(()); }
            out.reserve(max_possible.min(rem_limit));
            write_atomic(out, |o| huffman_decode_chunked(input, o, rem_limit)).map(|_| ())
        }
    }
}

bh_items! {
    /// Per-header HPACK / QPACK indexing policy.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum IndexingMode {
        /// Allow static/dynamic table lookup and incremental indexing.
        #[default] Indexed,
        /// Encode as literal without updating the dynamic table.
        WithoutIndexing,
        /// Encode as literal never-indexed; intermediaries must preserve non-indexing.
        NeverIndexed,
    }
    /// Error returned by shared HPACK / QPACK prefixed-string codecs.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StringCodecError {
        /// Input ended before the length prefix or string payload completed.
        Incomplete,
        /// Length prefix overflowed `u64` or `usize`.
        IntegerOverflow,
        /// Decoded string exceeded the caller-supplied maximum byte length.
        TooLarge,
        /// Huffman payload contained an invalid code, EOS symbol, or invalid padding.
        InvalidHuffman,
    }
    impl From<prefixed_int::PrefixedIntError> for StringCodecError {
        #[inline(always)] fn from(e: prefixed_int::PrefixedIntError) -> Self { match e { prefixed_int::PrefixedIntError::Incomplete => Self::Incomplete, prefixed_int::PrefixedIntError::Overflow => Self::IntegerOverflow } }
    }
    impl From<huffman::HuffmanError> for StringCodecError {
        #[inline(always)] fn from(e: huffman::HuffmanError) -> Self { match e { huffman::HuffmanError::InvalidCode => Self::InvalidHuffman, huffman::HuffmanError::OutputTooLarge => Self::TooLarge } }
    }
    impl core::fmt::Display for StringCodecError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(match *self { Self::Incomplete => "incomplete prefixed string", Self::IntegerOverflow => "prefixed string integer overflow", Self::TooLarge => "prefixed string exceeds maximum length", Self::InvalidHuffman => "invalid Huffman string encoding" })
        }
    }
    impl core::error::Error for StringCodecError {}
    #[cold] #[inline(never)] fn encode_string_prefixed_long_huff<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, out: &mut S) -> Result<bool, SinkOverflow> {
        let max_huff = input.len() - 1;
        let max_int_len = prefixed_int::encoded_len(max_huff as u64, prefix_bits);
        if max_int_len == 0 { return Err(SinkOverflow); }
        let start = out.len();
        if let Some(dst) = max_int_len.checked_add(max_huff).and_then(|n| out.try_claim_slice(n)) {
            if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut dst[max_int_len..]) {
                let int_len = prefixed_int::encoded_len(hlen as u64, prefix_bits);
                prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, &mut SliceSink::new(&mut dst[..int_len]))?;
                if int_len < max_int_len { dst.copy_within(max_int_len..max_int_len + hlen, int_len); }
                out.truncate(start + int_len + hlen);
                return Ok(true);
            }
            out.truncate(start);
            return Ok(false);
        }
        let hlen = huffman::huffman_encoded_len(input);
        if hlen < input.len() {
            write_atomic(out, |o| {
                prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, o)?;
                huffman::huffman_encode_into(input, o)
            })?;
            return Ok(true);
        }
        Ok(false)
    }
    /// Encodes `input` as an RFC 7541/9204 prefixed string (optionally Huffman-compressed when shorter) into any [`ByteSink`].
    #[inline] pub fn encode_string_prefixed<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
        macro_rules! try_huff {
            ($n:expr) => {{
                let mut buf = [0u8; $n];
                if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut buf[..input.len() - 1]) {
                    write_atomic(out, |o| { prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, o)?; o.try_extend_from_slice(&buf[..hlen]) })?;
                    return Ok(());
                }
            }};
        }
        if use_huffman && input.len() > 1 {
            if input.len() <= 32 { try_huff!(32); }
            else if input.len() <= 128 { try_huff!(128); }
            else if encode_string_prefixed_long_huff(input, prefix_bits, h_bit_mask, first_byte_prefix, out)? { return Ok(()); }
        }
        write_atomic(out, |o| { prefixed_int::encode_into(input.len() as u64, prefix_bits, first_byte_prefix, o)?; o.try_extend_from_slice(input) })?;
        Ok(())
    }
    #[cfg(feature = "alloc")]
    #[inline(never)] fn encode_string_prefixed_vec_stack<const N: usize>(input: &[u8], prefix_h: u8, prefix_raw: u8, out: &mut Vec<u8>) {
        let mut tmp = [0u8; N];
        if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut tmp[1..input.len()]) {
            tmp[0] = prefix_h | (hlen as u8);
            let start = out.len();
            out.extend_from_slice(&tmp);
            out.truncate(start + 1 + hlen);
            return;
        }
        out.reserve(1 + input.len());
        out.push(prefix_raw | (input.len() as u8));
        out.extend_from_slice(input);
    }
    /// Encodes an RFC 7541/9204 prefixed string directly into `Vec<u8>` in a single pass.
    #[cfg(feature = "alloc")]
    #[inline] pub fn encode_string_prefixed_vec(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut Vec<u8>) {
        if use_huffman && input.len() > 1 && input.len() < ((1u16 << prefix_bits) - 1) as usize && input.len() <= 127 {
            let (ph, pr) = (first_byte_prefix | h_bit_mask, first_byte_prefix);
            if input.len() <= 32 { encode_string_prefixed_vec_stack::<32>(input, ph, pr, out); }
            else if input.len() <= 64 { encode_string_prefixed_vec_stack::<64>(input, ph, pr, out); }
            else { encode_string_prefixed_vec_stack::<128>(input, ph, pr, out); }
            return;
        }
        let _ = encode_string_prefixed(input, prefix_bits, h_bit_mask, first_byte_prefix, use_huffman, out);
    }
    #[cfg(feature = "alloc")]
    #[inline(always)] fn split_prefixed_string(buf: &[u8], prefix_bits: u8, h_bit_mask: u8) -> Result<(&[u8], usize, bool), StringCodecError> {
        let &first = buf.first().ok_or(StringCodecError::Incomplete)?;
        let (is_huff, mask) = ((first & h_bit_mask) != 0, if prefix_bits == 8 { 0xff } else { (1u8 << prefix_bits) - 1 });
        let (len, int_len) = if (first & mask) < mask { ((first & mask) as usize, 1) } else {
            let (len_u64, n) = prefixed_int::decode(buf, prefix_bits)?;
            (usize::try_from(len_u64).map_err(|_| StringCodecError::TooLarge)?, n)
        };
        let end = int_len.checked_add(len).ok_or(StringCodecError::TooLarge)?;
        bail!(buf.len() < end, StringCodecError::Incomplete);
        Ok((&buf[int_len..end], end, is_huff))
    }
    /// Decodes an RFC 7541/9204 prefixed string from `buf` into `out`, enforcing `max_out_len` and returning bytes consumed.
    #[cfg(feature = "alloc")]
    #[inline] pub fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, StringCodecError> {
        let (raw, end, is_huff) = split_prefixed_string(buf, prefix_bits, h_bit_mask)?;
        if is_huff { huffman::huffman_decode(raw, out, max_out_len)?; }
        else { bail!(out.len().saturating_add(raw.len()) > max_out_len, StringCodecError::TooLarge); out.extend_from_slice(raw); }
        Ok(end)
    }
    /// Fast non-cryptographic 64-bit hash over a byte slice for HPACK/QPACK lookup tables.
    #[inline(always)] pub const fn fast_hash_slice(s: &[u8]) -> u64 {
        let len = s.len();
        let w = if len >= 8 {
            let o = len - 8;
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]) ^ u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]])
        } else if len >= 4 {
            let o = len - 4;
            (u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64) ^ ((u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]) as u64) << 32)
        } else if len > 0 { (s[0] as u64) | ((s[len - 1] as u64) << 8) } else { 0 };
        let h = (w ^ (len as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^ (h >> 32)
    }
    /// Fast non-cryptographic 64-bit hash over a `(name, value)` pair for HPACK/QPACK exact lookup tables.
    #[inline(always)] pub const fn fast_hash_pair(name: &[u8], value: &[u8]) -> u64 {
        let (nl, vl) = (name.len(), value.len());
        let mut h = (nl as u64) | ((vl as u64) << 16);
        if nl > 0 { h ^= ((name[0] as u64) << 32) ^ ((name[nl - 1] as u64) << 40); }
        if vl > 0 {
            h ^= ((value[0] as u64) << 48) ^ ((value[vl - 1] as u64) << 56);
            if vl >= 4 { h ^= u32::from_le_bytes([value[0], value[1], value[vl - 2], value[vl - 1]]) as u64; }
        }
        let m = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        m ^ (m >> 32)
    }
    /// RFC 7541 §4.1 / RFC 9204 §3.2.1 per-entry dynamic table overhead in bytes.
    pub const DYNAMIC_ENTRY_OVERHEAD: usize = 32;
    /// Inline byte buffer capacity for [`FieldBlock`] (plus 32-byte padding = 544 bytes total).
    #[cfg(feature = "alloc")] pub const FIELD_BLOCK_INLINE_BUF: usize = 512;
    /// Padding tail in [`FieldBlock`]'s inline buffer for branchless 16/32-byte padded copies.
    #[cfg(feature = "alloc")] pub const FIELD_BLOCK_INLINE_PAD: usize = 32;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed valid lowercase non-underscore `tchar`.
    #[cfg(feature = "alloc")] pub const PROV_VALID_NAME: u8 = 1 << 0;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value is guaranteed control-free with no leading/trailing OWS.
    #[cfg(feature = "alloc")] pub const PROV_VALID_VALUE: u8 = 1 << 1;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: name is guaranteed not to be an HTTP/2 or HTTP/3 forbidden header.
    #[cfg(feature = "alloc")] pub const PROV_NON_FORBIDDEN: u8 = 1 << 2;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: value consists exclusively of strict RFC 3986 `pchar` bytes.
    #[cfg(feature = "alloc")] pub const PROV_VALID_PCHAR: u8 = 1 << 3;
    /// Provenance flag bit for [`FieldBlock::push_packed_pair_padded`]: header had the never-indexed flag set.
    #[cfg(feature = "alloc")] pub const PROV_NEVER_INDEXED: u8 = 1 << 4;
    /// Inline header span capacity for [`FieldBlock`].
    #[cfg(feature = "alloc")] pub const FIELD_BLOCK_INLINE_HDRS: usize = 24;
    #[cold] #[inline(never)] fn copy_long_cold(dst: &mut [u8], src: &[u8]) {
        let len = src.len();
        if len <= 64 { dst[..32].copy_from_slice(&src[..32]); dst[len - 32..len].copy_from_slice(&src[len - 32..len]); }
        else { dst[..len].copy_from_slice(src); }
    }
    /// Copies `src` into `dst[..src.len()]` using inline fixed-width overlapping copies for `<= 32` bytes,
    /// avoiding `memcpy@PLT` calls and caller-saved register clobbers in hot loops.
    #[inline(always)] pub(crate) fn copy_short_inline(dst: &mut [u8], src: &[u8]) {
        let len = src.len();
        if len <= 16 {
            if len >= 8 { dst[..8].copy_from_slice(&src[..8]); dst[len - 8..len].copy_from_slice(&src[len - 8..len]); }
            else if len >= 4 { dst[..4].copy_from_slice(&src[..4]); dst[len - 4..len].copy_from_slice(&src[len - 4..len]); }
            else if len > 0 { (dst[0], dst[len >> 1], dst[len - 1]) = (src[0], src[len >> 1], src[len - 1]); }
        } else if len <= 32 { dst[..16].copy_from_slice(&src[..16]); dst[len - 16..len].copy_from_slice(&src[len - 16..len]); }
        else { copy_long_cold(dst, src); }
    }
    /// Copies `len` bytes from `src[src_off..]` into `dst[dst_off..]` using branchless 32-byte padded chunks when both buffers have 32-byte tail padding.
    #[inline(always)] pub fn copy_short_padded(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) {
        if len <= 32 {
            dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]);
        } else if len <= 64 {
            dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]);
            dst[dst_off + len - 32..dst_off + len].copy_from_slice(&src[src_off + len - 32..src_off + len]);
        } else {
            copy_long_cold(&mut dst[dst_off..dst_off + len], &src[src_off..src_off + len]);
        }
    }
}

#[cfg(feature = "alloc")]
bh_items! {
    const PROV_PACK: [u64; 16] = {
        let (mut t, mut f) = ([0u64; 16], 0usize);
        while f < 16 {
            t[f] = ((f & 1) as u64) | ((((f >> 1) & 1) as u64) << 16) | ((((f >> 2) & 1) as u64) << 32) | ((((f >> 3) & 1) as u64) << 48);
            f += 1;
        }
        t
    };
    /// Mutable references to the inline storage of a [`FieldBlock`] when unspilled.
    pub struct FieldBlockInlineParts<'a> {
        /// Inline backing byte buffer (including 32-byte tail padding).
        pub buf: &'a mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
        /// Current used byte length in `buf`.
        pub buf_len: &'a mut usize,
        /// Inline decoded [`Header`] span array.
        pub headers: &'a mut [Header; FIELD_BLOCK_INLINE_HDRS],
        /// Current used header count in `headers`.
        pub hdr_len: &'a mut usize,
        /// Packed 4x16 provenance bitmask for headers `0..16`.
        pub prov_packed: &'a mut u64,
    }
    /// Decoded header block with inline scratch storage (512B buffer + 24 headers) and heap spill.
    #[derive(Clone, Debug)]
    pub struct FieldBlock {
        inline_buf: [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
        inline_buf_len: usize,
        heap_buf: Vec<u8>,
        inline_headers: [Header; FIELD_BLOCK_INLINE_HDRS],
        inline_hdr_len: usize,
        heap_headers: Vec<Header>,
        inline_prov_packed: u64,
        static_name_mask: u64,
        static_val_mask: u64,
        non_forbidden_mask: u64,
        pchar_val_mask: u64,
        never_indexed_mask: u64,
        never_indexed_extra: Vec<u64>,
        last_clean_val: Span,
    }
    const CLEAN_SPAN_NONE: Span = Span { off: u32::MAX, len: u32::MAX };
    impl Default for FieldBlock { #[inline] fn default() -> Self { Self::new() } }
    impl FieldBlock {
        /// Creates an empty [`FieldBlock`] backed purely by inline storage (zero heap allocations).
        #[inline] pub const fn new() -> Self {
            Self {
                inline_buf: [0u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], inline_buf_len: 0, heap_buf: Vec::new(),
                inline_headers: [Header { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; FIELD_BLOCK_INLINE_HDRS],
                inline_hdr_len: 0, heap_headers: Vec::new(), inline_prov_packed: 0, static_name_mask: 0, static_val_mask: 0, non_forbidden_mask: 0, pchar_val_mask: 0, never_indexed_mask: 0,
                never_indexed_extra: Vec::new(), last_clean_val: CLEAN_SPAN_NONE,
            }
        }
        /// Clears stored bytes, headers, and provenance masks while retaining any heap capacity.
        #[inline] pub fn clear(&mut self) {
            let had_hi = self.inline_hdr_len > 16 || !self.heap_headers.is_empty();
            (self.inline_buf_len, self.inline_hdr_len, self.inline_prov_packed, self.never_indexed_mask, self.last_clean_val) = (0, 0, 0, 0, CLEAN_SPAN_NONE);
            if had_hi { (self.static_name_mask, self.static_val_mask, self.non_forbidden_mask, self.pchar_val_mask) = (0, 0, 0, 0); }
            if !self.heap_buf.is_empty() { self.heap_buf.clear(); }
            if !self.heap_headers.is_empty() { self.heap_headers.clear(); }
            if !self.never_indexed_extra.is_empty() { self.never_indexed_extra.clear(); }
        }
        /// Returns the contiguous backing byte buffer.
        #[inline(always)] pub fn buffer(&self) -> &[u8] { if self.heap_buf.is_empty() { &self.inline_buf[..self.inline_buf_len] } else { &self.heap_buf } }
        /// Returns the decoded [`Header`] span slice.
        #[inline(always)] pub fn headers(&self) -> &[Header] { if self.heap_headers.is_empty() { &self.inline_headers[..self.inline_hdr_len] } else { &self.heap_headers } }
        /// Returns the number of decoded headers.
        #[inline(always)] pub fn len(&self) -> usize { if self.heap_headers.is_empty() { self.inline_hdr_len } else { self.heap_headers.len() } }
        /// Returns `true` if no headers are stored.
        #[inline(always)] pub fn is_empty(&self) -> bool { self.len() == 0 }
        /// Returns static-table provenance bitmasks `(static_name_mask, static_val_mask)`.
        #[inline(always)] pub const fn static_masks(&self) -> (u64, u64) {
            let p = self.inline_prov_packed;
            (self.static_name_mask | (p & 0xFFFF), self.static_val_mask | ((p >> 16) & 0xFFFF))
        }
        /// Returns full per-header validation provenance bitmasks.
        #[inline(always)] pub const fn validation_provenance(&self) -> ValidationProvenance {
            let p = self.inline_prov_packed;
            ValidationProvenance {
                valid_name: self.static_name_mask | (p & 0xFFFF),
                valid_value: self.static_val_mask | ((p >> 16) & 0xFFFF),
                non_forbidden: self.non_forbidden_mask | ((p >> 32) & 0xFFFF),
                valid_pchar: self.pchar_val_mask | (p >> 48),
            }
        }
        /// Returns `true` if the decoded header at `index` had the never-indexed flag set.
        #[inline] pub fn is_never_indexed(&self, index: usize) -> bool {
            if index >= self.len() { false } else if index < 64 { (self.never_indexed_mask & (1u64 << index)) != 0 }
            else { self.never_indexed_extra.get((index - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((index - 64) & 63))) != 0) }
        }
        /// Returns `(name, value)` byte slices for header `index`.
        #[inline] pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> { let h = self.headers().get(index)?; let buf = self.buffer(); Some((h.name.as_slice(buf), h.value.as_slice(buf))) }
        /// Iterates over decoded `(name, value)` byte slices.
        #[inline] pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> { let buf = self.buffer(); self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf))) }
        #[cold] #[inline(never)] fn spill_buf(&mut self, extra: usize) { self.heap_buf.reserve(self.inline_buf_len + extra); self.heap_buf.extend_from_slice(&self.inline_buf[..self.inline_buf_len]); }
        #[cold] #[inline(never)] fn spill_headers(&mut self) { self.heap_headers.reserve(FIELD_BLOCK_INLINE_HDRS * 2); self.heap_headers.extend_from_slice(&self.inline_headers[..self.inline_hdr_len]); }
        #[cold] #[inline(never)] fn mark_never_indexed_extra(&mut self, idx: usize) {
            let (word, bit) = ((idx - 64) >> 6, (idx - 64) & 63);
            if self.never_indexed_extra.len() <= word { self.never_indexed_extra.resize(word + 1, 0); }
            self.never_indexed_extra[word] |= 1u64 << bit;
        }
        #[cold] #[inline(never)] fn append_bytes_heap(&mut self, bytes: &[u8]) -> Span {
            if self.heap_buf.is_empty() { self.spill_buf(bytes.len()); }
            let start = self.heap_buf.len();
            self.heap_buf.extend_from_slice(bytes);
            Span { off: start as u32, len: bytes.len() as u32 }
        }
        /// Appends raw bytes to the backing buffer, spilling to heap only if inline capacity is exceeded.
        #[inline(always)] pub fn append_bytes(&mut self, bytes: &[u8]) -> Span {
            let len = bytes.len();
            if self.heap_buf.is_empty() {
                let start = self.inline_buf_len;
                if start + len <= FIELD_BLOCK_INLINE_BUF {
                    if len <= 32 { copy_short_inline(&mut self.inline_buf[start..start + len], bytes); } else { self.inline_buf[start..start + len].copy_from_slice(bytes); }
                    self.inline_buf_len = start + len;
                    return Span { off: start as u32, len: len as u32 };
                }
            }
            self.append_bytes_heap(bytes)
        }
        /// Appends `len` bytes from a 32-byte tail-padded buffer using branchless [`copy_short_padded`].
        #[inline(always)] pub fn append_bytes_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize) -> Span {
            if self.heap_buf.is_empty() {
                let start = self.inline_buf_len;
                if start + len <= FIELD_BLOCK_INLINE_BUF {
                    copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len);
                    self.inline_buf_len = start + len;
                    return Span { off: start as u32, len: len as u32 };
                }
            }
            self.append_bytes_heap(&src_padded[src_off..src_off + len])
        }
        #[cold] #[inline(never)] fn set_prov_masks_hi(&mut self, i: usize, flags: u8) {
            (self.static_name_mask, self.static_val_mask, self.non_forbidden_mask, self.pchar_val_mask, self.never_indexed_mask) = (
                self.static_name_mask | (u64::from((flags & 1) != 0) << i), self.static_val_mask | (u64::from((flags & 2) != 0) << i),
                self.non_forbidden_mask | (u64::from((flags & 4) != 0) << i), self.pchar_val_mask | (u64::from((flags & 8) != 0) << i),
                self.never_indexed_mask | (u64::from((flags & 16) != 0) << i),
            );
        }
        #[inline(always)] fn set_prov_flags(&mut self, i: usize, flags: u8) {
            if i < 16 {
                self.inline_prov_packed |= PROV_PACK[(flags & 0x0F) as usize] << i;
                if (flags & 16) != 0 { self.never_indexed_mask |= 1u64 << i; }
            } else {
                self.set_prov_masks_hi(i, flags);
            }
        }
        #[cold] #[inline(never)] fn push_span_header_slow(&mut self, hdr: Header, flags: u8) {
            let idx = if self.heap_headers.is_empty() { let i = self.inline_hdr_len; self.spill_headers(); self.heap_headers.push(hdr); i } else { let i = self.heap_headers.len(); self.heap_headers.push(hdr); i };
            if idx < 64 { self.set_prov_flags(idx, flags); }
            else if (flags & 16) != 0 { self.mark_never_indexed_extra(idx); }
        }
        /// Appends a pre-built [`Header`] span and updates full provenance and never-indexed bitmasks.
        #[inline(always)] pub fn push_span_header_provenance(&mut self, hdr: Header, static_name: bool, static_val: bool, non_forbidden: bool, valid_pchar: bool, never_indexed: bool) {
            let flags = u8::from(static_name) | (u8::from(static_val) << 1) | (u8::from(non_forbidden) << 2) | (u8::from(valid_pchar) << 3) | (u8::from(never_indexed) << 4);
            let i = self.inline_hdr_len;
            if self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
                (self.inline_headers[i], self.inline_hdr_len) = (hdr, i + 1);
                self.set_prov_flags(i, flags);
                return;
            }
            self.push_span_header_slow(hdr, flags);
        }
        /// Appends a pre-built [`Header`] span and updates static/never-indexed provenance masks.
        #[inline(always)] pub fn push_span_header(&mut self, hdr: Header, static_name: bool, static_val: bool, never_indexed: bool) {
            let clean_val = static_val || { let c = hdr.value == self.last_clean_val; self.last_clean_val = CLEAN_SPAN_NONE; c };
            self.push_span_header_provenance(hdr, static_name, clean_val, false, false, never_indexed);
        }
        /// Appends a `(name, value)` pair with explicit static and never-indexed provenance flags.
        #[inline(always)] pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
            let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
            self.push_span_header(Header { name: ns, value: vs }, static_name, static_val, never_indexed);
        }
        /// Appends a `(name, value)` pair with default (non-static, indexable) flags.
        #[inline] pub fn push(&mut self, name: &[u8], value: &[u8]) { self.push_with_flags(name, value, false, false, false); }
        #[cold] #[inline(never)] fn push_packed_pair_slow(&mut self, pair: &[u8], name_len: usize, flags: u8) {
            let (val_len, start) = (pair.len() - name_len, self.append_bytes(pair).off);
            self.push_span_header_provenance(
                Header { name: Span { off: start, len: name_len as u32 }, value: Span { off: start + name_len as u32, len: val_len as u32 } },
                (flags & PROV_VALID_NAME) != 0, (flags & PROV_VALID_VALUE) != 0, (flags & PROV_NON_FORBIDDEN) != 0, (flags & PROV_VALID_PCHAR) != 0, (flags & PROV_NEVER_INDEXED) != 0,
            );
        }
        /// Returns mutable references to inline storage when neither buffer nor header list has spilled to heap.
        #[inline(always)] pub fn inline_parts_mut(&mut self) -> Option<FieldBlockInlineParts<'_>> {
            if self.heap_buf.is_empty() && self.heap_headers.is_empty() {
                Some(FieldBlockInlineParts {
                    buf: &mut self.inline_buf,
                    buf_len: &mut self.inline_buf_len,
                    headers: &mut self.inline_headers,
                    hdr_len: &mut self.inline_hdr_len,
                    prov_packed: &mut self.inline_prov_packed,
                })
            } else {
                None
            }
        }
        /// Appends a contiguous `pair` (`name || value`) from a 32-byte tail-padded buffer for an indexed header (never `never_indexed`).
        #[inline(always)] pub fn push_packed_pair_indexed(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
            let (i, start) = (self.inline_hdr_len, self.inline_buf_len);
            if self.heap_buf.is_empty() && start + len <= FIELD_BLOCK_INLINE_BUF && self.heap_headers.is_empty() && i < 16 {
                copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len);
                (self.inline_buf_len, self.inline_hdr_len) = (start + len, i + 1);
                self.inline_headers[i] = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: (len - name_len) as u32 } };
                self.inline_prov_packed |= PROV_PACK[(flags & 0x0F) as usize] << i;
                return;
            }
            self.push_packed_pair_padded(src_padded, src_off, len, name_len, flags);
        }
        /// Appends a contiguous `pair` (`name || value`) from a 32-byte tail-padded buffer using branchless [`copy_short_padded`].
        #[inline(always)] pub fn push_packed_pair_padded(&mut self, src_padded: &[u8], src_off: usize, len: usize, name_len: usize, flags: u8) {
            let (val_len, i, start) = (len - name_len, self.inline_hdr_len, self.inline_buf_len);
            if self.heap_buf.is_empty() && start + len <= FIELD_BLOCK_INLINE_BUF && self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
                copy_short_padded(&mut self.inline_buf, start, src_padded, src_off, len);
                (self.inline_buf_len, self.inline_hdr_len) = (start + len, i + 1);
                self.inline_headers[i] = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: val_len as u32 } };
                self.set_prov_flags(i, flags);
                return;
            }
            self.push_packed_pair_slow(&src_padded[src_off..src_off + len], name_len, flags);
        }
        /// Appends a contiguous `pair` (`name || value`) split at `name_len` with provenance flags.
        #[inline(always)] pub fn push_packed_pair(&mut self, pair: &[u8], name_len: usize, static_name: bool, static_val: bool, never_indexed: bool) {
            let (len, val_len, i, start) = (pair.len(), pair.len() - name_len, self.inline_hdr_len, self.inline_buf_len);
            let flags = u8::from(static_name) | (u8::from(static_val) << 1) | (u8::from(never_indexed) << 4);
            if self.heap_buf.is_empty() && start + len <= FIELD_BLOCK_INLINE_BUF && self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
                copy_short_inline(&mut self.inline_buf[start..start + len], pair);
                (self.inline_buf_len, self.inline_hdr_len) = (start + len, i + 1);
                self.inline_headers[i] = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: val_len as u32 } };
                self.set_prov_flags(i, flags);
                return;
            }
            self.push_packed_pair_slow(pair, name_len, flags);
        }
        /// Appends `(name, val_prefix || value)` directly into the backing buffer.
        #[inline] pub fn push_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Header {
            let ns = self.append_bytes(name);
            let vs = if val_prefix.is_empty() { self.append_bytes(value) } else { let (p, v) = (self.append_bytes(val_prefix), self.append_bytes(value)); Span { off: p.off, len: p.len + v.len } };
            let hdr = Header { name: ns, value: vs };
            self.push_span_header(hdr, false, false, false);
            hdr
        }
        /// Appends `(name.to_ascii_lowercase(), value)` directly into the backing buffer.
        #[inline] pub fn push_lower_name(&mut self, name: &[u8], value: &[u8]) -> Header {
            let ns = self.append_bytes(name);
            if self.heap_buf.is_empty() { self.inline_buf[ns.as_range()].make_ascii_lowercase(); } else { self.heap_buf[ns.as_range()].make_ascii_lowercase(); }
            let hdr = Header { name: ns, value: self.append_bytes(value) };
            self.push_span_header(hdr, false, false, false);
            hdr
        }
        #[inline(always)] fn decode_huffman_inline(&mut self, raw: &[u8], max_add: usize, bound: usize) -> Result<Option<(Span, u8)>, StringCodecError> {
            let start = self.inline_buf_len;
            if self.heap_buf.is_empty() && start.saturating_add(bound) <= FIELD_BLOCK_INLINE_BUF {
                let cap = max_add.min(FIELD_BLOCK_INLINE_BUF - start);
                let res = huffman::huffman_decode_fast_u64(raw, &mut self.inline_buf[start..start + cap]);
                if res != u64::MAX {
                    let (n, flags) = ((res >> 8) as usize, res as u8);
                    self.inline_buf_len = start + n;
                    return Ok(Some((Span { off: start as u32, len: n as u32 }, flags)));
                }
                let (n, flags) = huffman::huffman_decode_slice_fallback(raw, &mut self.inline_buf[start..start + cap])?;
                self.inline_buf_len = start + n;
                return Ok(Some((Span { off: start as u32, len: n as u32 }, flags)));
            }
            Ok(None)
        }
        #[cold] #[inline(never)] fn decode_huffman_slow(&mut self, raw: &[u8], max_add: usize) -> Result<(Span, u8), StringCodecError> {
            let max_possible = raw.len().saturating_mul(8) / 5;
            if let Some(res) = self.decode_huffman_inline(raw, max_add, max_possible.min(max_add))? { return Ok(res); }
            if self.heap_buf.is_empty() { self.spill_buf(max_possible.min(max_add)); }
            let start = self.heap_buf.len();
            huffman::huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add))?;
            Ok((Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 }, 0))
        }
        /// Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed, huffman_flags)`.
        #[inline(always)] pub fn decode_string_with_flags<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize, u8), StringCodecError> {
            let (raw, end, is_huff) = split_prefixed_string(buf, PREFIX_BITS, H_BIT_MASK)?;
            if !is_huff { bail!(raw.len() > max_add, StringCodecError::TooLarge); return Ok((self.append_bytes(raw), end, 0)); }
            let (span, flags) = match self.decode_huffman_inline(raw, max_add, raw.len().saturating_mul(2).min(max_add))? { Some(r) => r, None => self.decode_huffman_slow(raw, max_add)? };
            Ok((span, end, flags))
        }
        /// Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed)`.
        #[inline(always)] pub fn decode_string_into<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize), StringCodecError> {
            let (sp, end, flags) = self.decode_string_with_flags::<PREFIX_BITS, H_BIT_MASK>(buf, max_add)?;
            if (flags & huffman::HUFF_FLAG_CLEAN_VALUE) != 0 { self.last_clean_val = sp; }
            Ok((sp, end))
        }
    }
    /// Entry metadata stored inside [`DynamicArena`]'s power-of-2 ring buffer.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ArenaEntry<M: Copy + Default> {
        /// Byte offset into the flat arena buffer.
        pub off: u32,
        /// Name length in bytes.
        pub name_len: u32,
        /// Value length in bytes.
        pub val_len: u32,
        /// Protocol-specific metadata (e.g., HPACK `static_idx: u8` or QPACK `ref_count: u32`).
        pub meta: M,
    }
    impl<M: Copy + Default> ArenaEntry<M> {
        /// Returns the RFC 7541/9204 entry size (`name_len + val_len + 32`).
        #[inline(always)] pub const fn size(self) -> usize { (self.name_len as usize) + (self.val_len as usize) + DYNAMIC_ENTRY_OVERHEAD }
    }
    /// Shared flat-arena FIFO ring buffer for HPACK and QPACK dynamic tables with 32-byte readable tail padding.
    #[derive(Clone, Debug)]
    pub struct DynamicArena<M: Copy + Default = u32> { buf: Vec<u8>, data_len: usize, entries: Vec<ArenaEntry<M>>, head: usize, count: usize, size: usize, capacity: usize, inserted: u64, dropped: u64 }
    impl<M: Copy + Default> DynamicArena<M> {
        /// Creates an empty [`DynamicArena`] with `capacity` bytes.
        #[inline] pub const fn new(capacity: usize) -> Self { Self { buf: Vec::new(), data_len: 0, entries: Vec::new(), head: 0, count: 0, size: 0, capacity, inserted: 0, dropped: 0 } }
        /// Returns the current byte size of resident entries (including 32-byte RFC overhead each).
        #[inline(always)] pub const fn size(&self) -> usize { self.size }
        /// Returns the active capacity in bytes.
        #[inline(always)] pub const fn capacity(&self) -> usize { self.capacity }
        /// Returns the number of resident entries.
        #[inline(always)] pub const fn len(&self) -> usize { self.count }
        /// Returns `true` if no entries are resident.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.count == 0 }
        /// Returns the total number of entries ever inserted.
        #[inline(always)] pub const fn insert_count(&self) -> u64 { self.inserted }
        /// Returns the total number of entries evicted.
        #[inline(always)] pub const fn dropped_count(&self) -> u64 { self.dropped }
        /// Returns the active backing byte arena (excluding readable tail padding).
        #[inline(always)] pub fn buffer(&self) -> &[u8] { &self.buf[..self.data_len] }
        /// Returns the full backing byte arena including 32 bytes of readable tail padding.
        #[inline(always)] pub fn padded_buffer(&self) -> &[u8] { if self.data_len == 0 { &[0u8; FIELD_BLOCK_INLINE_PAD] } else { &self.buf[..self.data_len + FIELD_BLOCK_INLINE_PAD] } }
        /// Returns raw ring-buffer parts `(entries, padded_buffer, head, count)` for hoisted tight-loop lookups.
        #[inline(always)] pub fn ring_parts(&self) -> (&[ArenaEntry<M>], &[u8], usize, usize) {
            (&self.entries, self.padded_buffer(), self.head, self.count)
        }
        /// Updates `capacity` and evicts oldest entries until `size <= new_capacity`.
        #[inline] pub fn set_capacity(&mut self, new_capacity: usize) { self.capacity = new_capacity; self.evict_to(new_capacity); }
        /// Clears all resident entries while keeping `capacity` and monotonic `inserted` count.
        #[inline] pub fn clear(&mut self) { self.dropped += self.count as u64; (self.count, self.head, self.size, self.data_len) = (0, 0, 0, 0); }
        /// Looks up metadata by newest-first index (`0` = most recently inserted, HPACK style).
        #[inline(always)] pub fn get_newest_meta(&self, newest_idx: usize) -> Option<ArenaEntry<M>> { if newest_idx >= self.count { return None; } Some(self.entries[self.head.wrapping_add(self.count - 1 - newest_idx) & (self.entries.len() - 1)]) }
        /// Looks up `(name, value)` by newest-first index (`0` = most recently inserted, HPACK style).
        #[inline] pub fn get_newest(&self, newest_idx: usize) -> Option<(&[u8], &[u8])> { let e = self.get_newest_meta(newest_idx)?; let (s, nl) = (e.off as usize, e.name_len as usize); let kv = self.buffer().get(s..s + nl + e.val_len as usize)?; Some((&kv[..nl], &kv[nl..])) }
        /// Looks up contiguous `(name_and_value, name_len, meta)` by newest-first index.
        #[inline(always)] pub fn get_newest_packed(&self, newest_idx: usize) -> Option<(&[u8], usize, M)> { let e = self.get_newest_meta(newest_idx)?; let (s, nl) = (e.off as usize, e.name_len as usize); Some((&self.buf[s..s + nl + e.val_len as usize], nl, e.meta)) }
        /// Looks up metadata by oldest-first relative index (`0` = oldest resident entry).
        #[inline(always)] pub fn get_oldest_meta(&self, oldest_idx: usize) -> Option<ArenaEntry<M>> { if oldest_idx >= self.count { return None; } Some(self.entries[self.head.wrapping_add(oldest_idx) & (self.entries.len() - 1)]) }
        /// Looks up metadata by monotonic absolute index (`dropped_count <= abs_idx < insert_count`, QPACK style).
        #[inline(always)] pub fn get_absolute_meta(&self, abs_idx: u64) -> Option<ArenaEntry<M>> { self.get_oldest_meta(usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?) }
        /// Looks up mutable metadata by monotonic absolute index (e.g. for QPACK `ref_count`).
        #[inline(always)] pub fn meta_mut_absolute(&mut self, abs_idx: u64) -> Option<&mut M> { let rel = usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?; if rel >= self.count { return None; } let slot = self.head.wrapping_add(rel) & (self.entries.len() - 1); Some(&mut self.entries[slot].meta) }
        /// Looks up `(name, value)` by monotonic absolute index.
        #[inline] pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> { let e = self.get_absolute_meta(abs_idx)?; let (s, nl) = (e.off as usize, e.name_len as usize); let kv = self.buffer().get(s..s + nl + e.val_len as usize)?; Some((&kv[..nl], &kv[nl..])) }
        /// Looks up contiguous `(name_and_value, name_len, val_len)` by monotonic absolute index.
        #[inline(always)] pub fn get_absolute_packed(&self, abs_idx: u64) -> Option<(&[u8], usize, usize)> { let e = self.get_absolute_meta(abs_idx)?; let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize); Some((&self.buf[s..s + nl + vl], nl, vl)) }
        /// Iterates resident [`ArenaEntry`] items from oldest to newest.
        #[inline] pub fn iter_oldest_to_newest(&self) -> impl Iterator<Item = ArenaEntry<M>> + '_ { let mask = self.entries.len().wrapping_sub(1); (0..self.count).map(move |i| self.entries[self.head.wrapping_add(i) & mask]) }
        #[cold] #[inline(never)] fn grow_entries(&mut self) {
            let mut next = vec![ArenaEntry::<M>::default(); (self.entries.len() * 2).max(16)];
            if self.count > 0 {
                let tail = self.entries.len() - self.head;
                if tail >= self.count { next[..self.count].copy_from_slice(&self.entries[self.head..self.head + self.count]); }
                else { next[..tail].copy_from_slice(&self.entries[self.head..]); next[tail..self.count].copy_from_slice(&self.entries[..self.count - tail]); }
            }
            (self.entries, self.head) = (next, 0);
        }
        #[cold] #[inline(never)] fn ensure_buf_len(&mut self, needed: usize) {
            let target = if self.buf.is_empty() {
                needed.max(self.capacity.min(512) + FIELD_BLOCK_INLINE_PAD)
            } else {
                needed.max(self.buf.len().saturating_mul(2))
            };
            self.buf.resize(target, 0);
        }
        #[cold] #[inline(never)] fn compact(&mut self, dead: usize) {
            self.buf.copy_within(dead..self.data_len, 0);
            self.data_len -= dead;
            let mask = self.entries.len() - 1;
            for i in 0..self.count { self.entries[self.head.wrapping_add(i) & mask].off -= dead as u32; }
        }
        fn evict_entries_to(&mut self, limit: usize) {
            let mask = self.entries.len().wrapping_sub(1);
            while self.size > limit && self.count > 0 {
                let old = self.entries[self.head];
                (self.head, self.count, self.size, self.dropped) = (self.head.wrapping_add(1) & mask, self.count - 1, self.size - old.size(), self.dropped + 1);
            }
        }
        /// Evicts oldest entries until `self.size <= limit`, resetting the arena write cursor if empty.
        pub fn evict_to(&mut self, limit: usize) { self.evict_entries_to(limit); if self.count == 0 { self.data_len = 0; self.head = 0; } }
        #[inline] fn push_entry(&mut self, off: u32, name_len: usize, val_len: usize, entry_size: usize, meta: M) -> u64 {
            if self.count == self.entries.len() { self.grow_entries(); }
            let slot = self.head.wrapping_add(self.count) & (self.entries.len() - 1);
            self.entries[slot] = ArenaEntry { off, name_len: name_len as u32, val_len: val_len as u32, meta };
            let abs = self.inserted;
            (self.count, self.size, self.inserted) = (self.count + 1, self.size + entry_size, abs + 1);
            abs
        }
        /// Inserts `(name, value)` with `meta`, evicting oldest entries as needed.
        #[inline] pub fn insert(&mut self, name: &[u8], value: &[u8], meta: M, clear_on_oversize: bool) -> Option<u64> {
            let entry_size = name.len().saturating_add(value.len()).saturating_add(DYNAMIC_ENTRY_OVERHEAD);
            if entry_size > self.capacity { if clear_on_oversize { self.clear(); } return None; }
            if self.size + entry_size > self.capacity { self.evict_to(self.capacity - entry_size); }
            if self.count > 0 { let dead = self.entries[self.head].off as usize; if dead >= self.capacity && dead > 0 { self.compact(dead); } }
            let off = self.data_len;
            let add = name.len() + value.len();
            if u32::try_from(off).is_err() || u32::try_from(name.len()).is_err() || u32::try_from(value.len()).is_err() { return None; }
            let needed = off + add + FIELD_BLOCK_INLINE_PAD;
            if needed > self.buf.len() { self.ensure_buf_len(needed); }
            copy_short_inline(&mut self.buf[off..off + name.len()], name);
            copy_short_inline(&mut self.buf[off + name.len()..off + add], value);
            self.data_len = off + add;
            Some(self.push_entry(off as u32, name.len(), value.len(), entry_size, meta))
        }
        /// Inserts a new entry copying name (and optionally value) from an existing resident entry at encoder-relative index `rel_idx`.
        pub fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>, meta: M) -> Option<u64> {
            let src = self.get_absolute_meta(self.inserted.checked_sub(rel_idx.checked_add(1)?)?)?;
            let (name_len, val_len) = (src.name_len as usize, override_val.map_or(src.val_len as usize, <[u8]>::len));
            let entry_size = name_len.saturating_add(val_len).saturating_add(DYNAMIC_ENTRY_OVERHEAD);
            if entry_size > self.capacity || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err() { return None; }
            let (src_start, dst_off) = (src.off as usize, self.data_len);
            let add = name_len + val_len;
            let needed = dst_off + add + FIELD_BLOCK_INLINE_PAD;
            if needed > self.buf.len() { self.ensure_buf_len(needed); }
            self.buf.copy_within(src_start..src_start + name_len, dst_off);
            match override_val {
                Some(v) => copy_short_inline(&mut self.buf[dst_off + name_len..dst_off + add], v),
                None => self.buf.copy_within(src_start + name_len..src_start + add, dst_off + name_len),
            }
            self.data_len = dst_off + add;
            self.evict_entries_to(self.capacity - entry_size);
            let new_off = if self.count == 0 {
                self.buf.copy_within(dst_off..self.data_len, 0);
                self.data_len = add;
                self.head = 0;
                0
            } else {
                let dead = self.entries[self.head].off as usize;
                if dead >= self.capacity && dead > 0 {
                    self.compact(dead);
                    dst_off - dead
                } else {
                    dst_off
                }
            };
            Some(self.push_entry(u32::try_from(new_off).ok()?, name_len, val_len, entry_size, meta))
        }
    }
    /// Shared 2-way set-associative O(1) hash index for HPACK and QPACK dynamic tables.
    #[derive(Clone, Debug)]
    pub struct TwoWayIndex { buckets: Vec<[u64; 2]>, bucket_count: usize }
    impl TwoWayIndex {
        /// Creates an empty, lazily allocated [`TwoWayIndex`] with `bucket_count` (must be a power of 2).
        #[inline] pub const fn new(bucket_count: usize) -> Self { Self { buckets: Vec::new(), bucket_count } }
        /// Returns `true` if no entries have been indexed yet.
        #[inline(always)] pub fn is_empty(&self) -> bool { self.buckets.is_empty() }
        /// Clears all indexed tags while retaining allocation.
        #[inline] pub fn clear(&mut self) { self.buckets.fill([0, 0]); }
        /// Inserts `tag` (non-zero, e.g. `abs_idx + 1`) into the 2-way bucket selected by `hash`.
        #[inline(always)] pub fn insert(&mut self, hash: usize, tag: u64) { if self.buckets.is_empty() { self.buckets.resize(self.bucket_count, [0, 0]); } let b = hash & (self.bucket_count - 1); self.buckets[b] = [tag, self.buckets[b][0]]; }
        /// Returns the 2 candidate tags `[newest, older]` for `hash` (or `[0, 0]` if empty).
        #[inline(always)] pub fn get(&self, hash: usize) -> [u64; 2] { if self.buckets.is_empty() { [0, 0] } else { self.buckets[hash & (self.bucket_count - 1)] } }
    }
    const INTMAP_EMPTY: u64 = u64::MAX;
    static INTMAP_SEED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    #[inline(always)] const fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
    #[cold] #[inline(never)] fn next_intmap_seed() -> u64 {
        use core::sync::atomic::Ordering;
        let prev = INTMAP_SEED.load(Ordering::Relaxed);
        if prev == 0 {
            let entropy = 0x243f_6a88_85a3_08d3u64 ^ ((&prev as *const u64 as usize) as u64);
            #[cfg(feature = "std")]
            let entropy = {
                use core::hash::{BuildHasher, Hasher};
                let mut h = std::collections::hash_map::RandomState::new().build_hasher();
                h.write_u64(entropy);
                entropy ^ h.finish()
            };
            let _ = INTMAP_SEED.compare_exchange(0, splitmix64(entropy) | 1, Ordering::Relaxed, Ordering::Relaxed);
        }
        let cur = INTMAP_SEED.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        splitmix64(cur) | 1
    }
    /// Lazily allocated O(1) open-addressed integer map keyed by `u64` (per-instance keyed hashing, cache-line-compact key array, backward-shift deletion, zero tombstones).
    #[derive(Clone, Debug)]
    pub struct IntMap<V> { keys: Vec<u64>, vals: Vec<Option<V>>, max_val: Option<Box<V>>, len: usize, seed: u64 }
    impl<V> Default for IntMap<V> { #[inline] fn default() -> Self { Self::new() } }
    impl<V> IntMap<V> {
        /// Creates an empty, lazily allocated [`IntMap`] (zero heap allocation until first insert; keyed per instance on first allocation).
        #[inline(always)] pub const fn new() -> Self { Self { keys: Vec::new(), vals: Vec::new(), max_val: None, len: 0, seed: 0 } }
        /// Creates an empty, lazily allocated [`IntMap`] with an explicit deterministic `seed`.
        #[inline(always)] pub const fn with_seed(seed: u64) -> Self { Self { keys: Vec::new(), vals: Vec::new(), max_val: None, len: 0, seed: splitmix64(seed) | 1 } }
        /// Returns the number of entries stored in this map.
        #[inline(always)] pub const fn len(&self) -> usize { self.len }
        /// Returns `true` if this map contains no entries.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.len == 0 }
        /// Returns the allocated hash-table slot capacity.
        #[inline(always)] pub fn capacity(&self) -> usize { self.keys.len() }
        /// Clears all entries while retaining backing slot capacity.
        #[inline] pub fn clear(&mut self) {
            if self.len > 0 {
                for (k, v) in self.keys.iter_mut().zip(&mut self.vals) {
                    if *k != INTMAP_EMPTY { (*k, *v) = (INTMAP_EMPTY, None); }
                }
                self.max_val = None;
                self.len = 0;
            }
        }
        #[inline(always)] const fn bucket(key: u64, seed: u64, mask: usize) -> usize {
            let r = ((key ^ seed) as u128).wrapping_mul(seed as u128);
            (((r as u64) ^ ((r >> 64) as u64)) as usize) & mask
        }
        #[cold] #[inline(never)] fn get_max(&self) -> Option<&V> { self.max_val.as_deref() }
        #[cold] #[inline(never)] fn get_mut_max(&mut self) -> Option<&mut V> { self.max_val.as_deref_mut() }
        #[cold] #[inline(never)] fn insert_max(&mut self, value: V) -> Option<V> {
            match &mut self.max_val { Some(b) => Some(core::mem::replace(b, value)), None => { self.max_val = Some(Box::new(value)); self.len += 1; None } }
        }
        #[cold] #[inline(never)] fn remove_max(&mut self) -> Option<V> {
            let prev = self.max_val.take().map(|b| *b);
            if prev.is_some() { self.len -= 1; }
            prev
        }
        #[inline(always)] fn find_slot(&self, key: u64) -> Option<usize> {
            let keys = self.keys.as_slice();
            if keys.is_empty() { return None; }
            let mask = keys.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            loop {
                let k = keys[i];
                if k == key { return Some(i); }
                if k == INTMAP_EMPTY { return None; }
                i = (i + 1) & mask;
            }
        }
        /// Returns a shared reference to the value for `key`, if present.
        #[inline(always)] pub fn get(&self, key: u64) -> Option<&V> {
            if self.len == 0 { return None; }
            if key == INTMAP_EMPTY { return self.get_max(); }
            self.find_slot(key).and_then(|i| self.vals.get(i)?.as_ref())
        }
        /// Returns `true` if `key` is present in this map.
        #[inline(always)] pub fn contains_key(&self, key: u64) -> bool {
            if self.len == 0 { return false; }
            if key == INTMAP_EMPTY { return self.max_val.is_some(); }
            self.find_slot(key).is_some()
        }
        /// Returns a mutable reference to the value for `key`, if present.
        #[inline(always)] pub fn get_mut(&mut self, key: u64) -> Option<&mut V> {
            if self.len == 0 { return None; }
            if key == INTMAP_EMPTY { return self.get_mut_max(); }
            let i = self.find_slot(key)?;
            self.vals.get_mut(i)?.as_mut()
        }
        #[cold] #[inline(never)] fn grow(&mut self) {
            if self.seed == 0 { self.seed = next_intmap_seed(); }
            let new_cap = (self.keys.len() * 2).max(16);
            let mut next_keys = vec![INTMAP_EMPTY; new_cap];
            let mut next_vals: Vec<Option<V>> = Vec::with_capacity(new_cap);
            next_vals.resize_with(new_cap, || None);
            let (mask, seed) = (new_cap - 1, self.seed);
            for (k, v) in self.keys.drain(..).zip(self.vals.drain(..)) {
                if k != INTMAP_EMPTY {
                    let mut i = Self::bucket(k, seed, mask);
                    while next_keys[i] != INTMAP_EMPTY { i = (i + 1) & mask; }
                    (next_keys[i], next_vals[i]) = (k, v);
                }
            }
            (self.keys, self.vals) = (next_keys, next_vals);
        }
        /// Inserts `(key, value)`, returning the previous value if `key` was already present.
        #[inline] pub fn insert(&mut self, key: u64, value: V) -> Option<V> {
            if key == INTMAP_EMPTY { return self.insert_max(value); }
            if !self.keys.is_empty() {
                let mask = self.keys.len() - 1;
                let mut i = Self::bucket(key, self.seed, mask);
                loop {
                    let k = self.keys[i];
                    if k == key { return self.vals[i].replace(value); }
                    if k == INTMAP_EMPTY {
                        if (self.len + 1) * 4 <= self.keys.len() * 3 { (self.keys[i], self.vals[i], self.len) = (key, Some(value), self.len + 1); return None; }
                        break;
                    }
                    i = (i + 1) & mask;
                }
            }
            self.grow();
            let mask = self.keys.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            while self.keys[i] != INTMAP_EMPTY { i = (i + 1) & mask; }
            (self.keys[i], self.vals[i], self.len) = (key, Some(value), self.len + 1);
            None
        }
        /// Returns a mutable reference to the entry for `key`, inserting `f()` if absent.
        #[inline] pub fn get_or_insert_with<F: FnOnce() -> V>(&mut self, key: u64, f: F) -> &mut V {
            if key == INTMAP_EMPTY {
                if self.max_val.is_none() { self.max_val = Some(Box::new(f())); self.len += 1; }
                return self.max_val.as_deref_mut().unwrap();
            }
            if !self.keys.is_empty() {
                let mask = self.keys.len() - 1;
                let mut i = Self::bucket(key, self.seed, mask);
                loop {
                    let k = self.keys[i];
                    if k == key { return self.vals[i].as_mut().unwrap(); }
                    if k == INTMAP_EMPTY {
                        if (self.len + 1) * 4 <= self.keys.len() * 3 {
                            (self.keys[i], self.vals[i], self.len) = (key, Some(f()), self.len + 1);
                            return self.vals[i].as_mut().unwrap();
                        }
                        break;
                    }
                    i = (i + 1) & mask;
                }
            }
            self.grow();
            let mask = self.keys.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            while self.keys[i] != INTMAP_EMPTY { i = (i + 1) & mask; }
            (self.keys[i], self.vals[i], self.len) = (key, Some(f()), self.len + 1);
            self.vals[i].as_mut().unwrap()
        }
        /// Removes `key` using backward-shift deletion (zero tombstones), returning its value if present.
        #[inline] pub fn remove(&mut self, key: u64) -> Option<V> {
            if key == INTMAP_EMPTY { return self.remove_max(); }
            let i = self.find_slot(key)?;
            let (removed, mask, seed) = (self.vals[i].take(), self.keys.len() - 1, self.seed);
            (self.keys[i], self.len) = (INTMAP_EMPTY, self.len - 1);
            let (mut hole, mut cur) = (i, (i + 1) & mask);
            while self.keys[cur] != INTMAP_EMPTY {
                let k = self.keys[cur];
                let home = Self::bucket(k, seed, mask);
                if (hole.wrapping_sub(home) & mask) < (cur.wrapping_sub(home) & mask) {
                    (self.keys[hole], self.vals[hole], self.keys[cur]) = (k, self.vals[cur].take(), INTMAP_EMPTY);
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            removed
        }
        /// Visits every `(key, &mut value)` entry in arbitrary order.
        #[inline] pub fn for_each_mut(&mut self, mut f: impl FnMut(u64, &mut V)) {
            let _ = self.try_for_each_mut::<core::convert::Infallible>(|k, v| { f(k, v); Ok(()) });
        }
        /// Fallibly visits every `(key, &mut value)` entry in arbitrary order.
        #[inline] pub fn try_for_each_mut<E>(&mut self, mut f: impl FnMut(u64, &mut V) -> Result<(), E>) -> Result<(), E> {
            if let Some(v) = self.max_val.as_deref_mut() { f(INTMAP_EMPTY, v)?; }
            for (&k, v) in self.keys.iter().zip(&mut self.vals) {
                if k != INTMAP_EMPTY { if let Some(val) = v.as_mut() { f(k, val)?; } }
            }
            Ok(())
        }
    }
    /// Lazily allocated O(1) open-addressed integer set keyed by `u64`.
    #[derive(Clone, Debug, Default)]
    pub struct IntSet { inner: IntMap<()> }
    impl IntSet {
        /// Creates an empty [`IntSet`].
        #[inline(always)] pub const fn new() -> Self { Self { inner: IntMap::new() } }
        /// Creates an empty [`IntSet`] with an explicit deterministic `seed`.
        #[inline(always)] pub const fn with_seed(seed: u64) -> Self { Self { inner: IntMap::with_seed(seed) } }
        /// Returns the number of keys in this set.
        #[inline(always)] pub const fn len(&self) -> usize { self.inner.len() }
        /// Returns `true` if this set is empty.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.inner.is_empty() }
        /// Returns `true` if `key` is in this set.
        #[inline(always)] pub fn contains(&self, key: u64) -> bool { self.inner.contains_key(key) }
        /// Inserts `key`, returning `true` if it was newly added.
        #[inline] pub fn insert(&mut self, key: u64) -> bool { self.inner.insert(key, ()).is_none() }
        /// Removes `key`, returning `true` if it was present.
        #[inline] pub fn remove(&mut self, key: u64) -> bool { self.inner.remove(key).is_some() }
    }
}
