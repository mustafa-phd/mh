//! Shared binary HTTP (HTTP/2 & HTTP/3) header validation, framing, body tracking, Huffman/string codecs,
//! HTTP/1.1 translation, and HPACK/QPACK arena/scratch primitives.

pub use crate::codec::*;
pub use crate::huffman;

use crate::{
    _swar, bail_if, compact_items, host_valid, http1_status_prefix, is_all_vchar_sp, is_connect_2xx, is_ctl_byte, is_no_body_response, is_obscured_security_name, parse_content_length, span_bytes, swar_bad_vchar8,
    tchar_name_valid_no_us,
    uri::{bad_pchar, has_non_empty_port, pchar_valid, scheme_valid, swar_bad_path_fast4, swar_bad_path_fast8},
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
    enum SfVal { Int(i64), Bool(bool), Other }
    #[inline(always)] fn sf_skip_sp(s: &[u8], i: &mut usize) { while *i < s.len() && s[*i] == b' ' { *i += 1; } }
    #[inline(always)] fn sf_skip_ows(s: &[u8], i: &mut usize) { while *i < s.len() && matches!(s[*i], b' ' | b'\t') { *i += 1; } }
    fn sf_parse_key<'a>(s: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
        let start = *i;
        let &b0 = s.get(start)?;
        if !(b0.is_ascii_lowercase() || b0 == b'*') { return None; }
        *i += 1;
        while let Some(&b) = s.get(*i) {
            if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*') { *i += 1; } else { break; }
        }
        Some(&s[start..*i])
    }
    fn sf_parse_int_or_dec(s: &[u8], i: &mut usize, allow_dec: bool) -> Option<SfVal> {
        let neg = s.get(*i) == Some(&b'-');
        if neg { *i += 1; }
        let (mut val, mut int_digits) = (0i64, 0u8);
        while let Some(&b) = s.get(*i) {
            let d = b.wrapping_sub(b'0');
            if d > 9 { break; }
            int_digits += 1;
            if int_digits > 15 { return None; }
            val = val * 10 + d as i64;
            *i += 1;
        }
        if int_digits == 0 { return None; }
        if s.get(*i) == Some(&b'.') {
            if !allow_dec || int_digits > 12 { return None; }
            *i += 1;
            let mut frac = 0u8;
            while let Some(&b) = s.get(*i) {
                if !b.is_ascii_digit() { break; }
                frac += 1;
                if frac > 3 { return None; }
                *i += 1;
            }
            if frac == 0 { return None; }
            return Some(SfVal::Other);
        }
        Some(SfVal::Int(if neg { -val } else { val }))
    }
    fn sf_parse_bare_item(s: &[u8], i: &mut usize) -> Option<SfVal> {
        let &b = s.get(*i)?;
        match b {
            b'-' | b'0'..=b'9' => sf_parse_int_or_dec(s, i, true),
            b'?' => {
                *i += 1;
                let res = match *s.get(*i)? { b'0' => SfVal::Bool(false), b'1' => SfVal::Bool(true), _ => return None };
                *i += 1;
                Some(res)
            }
            b'"' => {
                *i += 1;
                while let Some(&c) = s.get(*i) {
                    if c == b'\\' {
                        *i += 1;
                        if !matches!(s.get(*i), Some(b'"' | b'\\')) { return None; }
                        *i += 1;
                    } else if c == b'"' {
                        *i += 1;
                        return Some(SfVal::Other);
                    } else if !(0x20..=0x7e).contains(&c) {
                        return None;
                    } else {
                        *i += 1;
                    }
                }
                None
            }
            b':' => {
                *i += 1;
                while let Some(&c) = s.get(*i) {
                    if c == b':' { *i += 1; return Some(SfVal::Other); }
                    if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) { return None; }
                    *i += 1;
                }
                None
            }
            b'@' => {
                *i += 1;
                sf_parse_int_or_dec(s, i, false)?;
                Some(SfVal::Other)
            }
            b'%' => {
                *i += 1;
                if s.get(*i) != Some(&b'"') { return None; }
                *i += 1;
                while let Some(&c) = s.get(*i) {
                    if c == b'"' { *i += 1; return Some(SfVal::Other); }
                    if c == b'%' {
                        let h = s.get(*i + 1..*i + 3)?;
                        if !h.iter().all(|&x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) { return None; }
                        *i += 3;
                    } else if !(0x20..=0x7e).contains(&c) {
                        return None;
                    } else {
                        *i += 1;
                    }
                }
                None
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'*' => {
                *i += 1;
                while let Some(&c) = s.get(*i) {
                    if TE_TOKEN_CHARS[c as usize] || matches!(c, b':' | b'/') { *i += 1; } else { break; }
                }
                Some(SfVal::Other)
            }
            _ => None,
        }
    }
    fn sf_parse_params(s: &[u8], i: &mut usize) -> Option<()> {
        while s.get(*i) == Some(&b';') {
            *i += 1;
            sf_skip_sp(s, i);
            sf_parse_key(s, i)?;
            if s.get(*i) == Some(&b'=') {
                *i += 1;
                sf_parse_bare_item(s, i)?;
            }
        }
        Some(())
    }
    fn sf_parse_inner_list(s: &[u8], i: &mut usize) -> Option<()> {
        *i += 1;
        sf_skip_sp(s, i);
        while s.get(*i) != Some(&b')') {
            sf_parse_bare_item(s, i)?;
            sf_parse_params(s, i)?;
            let mut sp = false;
            while s.get(*i) == Some(&b' ') { *i += 1; sp = true; }
            if s.get(*i) == Some(&b')') { break; }
            if !sp { return None; }
        }
        *i += 1;
        sf_parse_params(s, i)
    }
    impl ExtensiblePriority {
        /// Default RFC 9218 priority (`urgency = 3`, `incremental = false`).
        pub const DEFAULT: Self = Self { urgency: 3, incremental: false };
        /// Creates a validated [`ExtensiblePriority`], clamping `urgency` to `0..=7`.
        #[inline(always)] pub const fn new(urgency: u8, incremental: bool) -> Self { Self { urgency: if urgency > 7 { 7 } else { urgency }, incremental } }
        /// Parses an RFC 9218 §4 / RFC 9651 §4.2.2 Structured Fields Dictionary into `self` in a single O(n) pass.
        fn parse_into(&mut self, input: &[u8]) -> Option<()> {
            let mut i = 0usize;
            sf_skip_ows(input, &mut i);
            if i == input.len() { return Some(()); }
            loop {
                let key = sf_parse_key(input, &mut i)?;
                let val = if input.get(i) == Some(&b'=') {
                    i += 1;
                    if input.get(i) == Some(&b'(') {
                        sf_parse_inner_list(input, &mut i)?;
                        SfVal::Other
                    } else {
                        let v = sf_parse_bare_item(input, &mut i)?;
                        sf_parse_params(input, &mut i)?;
                        v
                    }
                } else {
                    sf_parse_params(input, &mut i)?;
                    SfVal::Bool(true)
                };
                if key == b"u" {
                    self.urgency = match val { SfVal::Int(n) if (0..=7).contains(&n) => n as u8, _ => Self::DEFAULT.urgency };
                } else if key == b"i" {
                    self.incremental = match val { SfVal::Bool(b) => b, _ => Self::DEFAULT.incremental };
                }
                sf_skip_ows(input, &mut i);
                if i == input.len() { return Some(()); }
                if input[i] != b',' { return None; }
                i += 1;
                sf_skip_ows(input, &mut i);
                if i == input.len() { return None; }
            }
        }
        /// Parses an RFC 9218 §4 Structured Fields Dictionary (`Priority` header or `PRIORITY_UPDATE` payload) in a single O(n) pass.
        ///
        /// Returns `None` if `input` violates RFC 9651 §4.2.2 Structured Field Dictionary syntax.
        /// Unknown dictionary members, parameters, or out-of-range values are ignored per RFC 9218 §4,
        /// while later duplicate keys overwrite earlier ones (resetting to defaults if invalid).
        #[inline] pub fn parse(input: &[u8]) -> Option<Self> {
            let mut out = Self::DEFAULT;
            out.parse_into(input)?;
            Some(out)
        }
        /// Parses multiple `Priority` header field values in order per RFC 9110 §5.3 / RFC 9651 §4.2.
        ///
        /// Returns `None` if any header value violates RFC 9651 Dictionary syntax.
        #[inline] pub fn parse_headers<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Option<Self> {
            let mut out = Self::DEFAULT;
            for v in values { out.parse_into(v)?; }
            Some(out)
        }
        /// Parses multiple `Priority` header field values in order, falling back to [`Self::DEFAULT`] if any value is malformed.
        #[inline] pub fn parse_headers_or_default<'a, I: IntoIterator<Item = &'a [u8]>>(values: I) -> Self { Self::parse_headers(values).unwrap_or_default() }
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
    #[inline(always)] fn check_eol_at(s: &[u8], i: usize, strict_crlf: bool) -> Result<(usize, usize, bool), SecureError> {
        if s[i] == b'\r' {
            if s.get(i + 1) == Some(&b'\n') { Ok((i, i + 2, true)) }
            else { Err(if strict_crlf { SecureError::BareLineEnding } else { SecureError::Parse(ParseError::Invalid) }) }
        } else if strict_crlf {
            Err(SecureError::BareLineEnding)
        } else {
            Ok((i, i + 1, false))
        }
    }
    #[inline(always)] fn find_eol_swar(s: &[u8], mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, usize, bool), SecureError> {
        while i + 8 <= s.len() {
            let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
            let m = _swar::word_has_mask(w, b'\r') | _swar::word_has_mask(w, b'\n');
            if m != 0 { return check_eol_at(s, i + (m.trailing_zeros() >> 3) as usize, strict_crlf); }
            i += 8;
        }
        while i < s.len() {
            if matches!(s[i], b'\r' | b'\n') { return check_eol_at(s, i, strict_crlf); }
            i += 1;
        }
        Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) })
    }
    #[inline(always)] fn find_colon_or_eol_swar(s: &[u8], mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<usize, SecureError> {
        while i + 8 <= s.len() {
            let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
            let m = _swar::word_has_mask(w, b':') | _swar::word_has_mask(w, b'\r') | _swar::word_has_mask(w, b'\n');
            if m != 0 {
                let idx = i + (m.trailing_zeros() >> 3) as usize;
                if s[idx] == b':' { return Ok(idx); }
                return Err(if check_eol_at(s, idx, strict_crlf).is_ok() { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding });
            }
            i += 8;
        }
        while i < s.len() {
            if s[i] == b':' { return Ok(i); }
            if matches!(s[i], b'\r' | b'\n') { return Err(if check_eol_at(s, i, strict_crlf).is_ok() { SecureError::MalformedHeaderName } else { SecureError::BareLineEnding }); }
            i += 1;
        }
        Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) })
    }
    #[inline(always)] fn scan_val_eol_swar(s: &[u8], mut i: usize, strict_crlf: bool, truncated_large: bool) -> Result<(usize, usize, bool, bool), SecureError> {
        let mut val_bad = false;
        while i + 8 <= s.len() {
            let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
            let bad = swar_bad_vchar8(w);
            if bad == 0 { i += 8; continue; }
            let idx = i + (bad.trailing_zeros() >> 3) as usize;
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
        let truncated_large = raw.len() > cfg.max_head;
        let head = &raw[..raw.len().min(cfg.max_head)];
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
            if pos >= head.len() {
                return Err(if truncated_large { SecureError::TooLarge } else { SecureError::Parse(ParseError::Invalid) });
            }
            if head[pos] == b'\r' {
                if head.get(pos + 1) == Some(&b'\n') { pos += 2; break; }
                if pos + 1 == head.len() && truncated_large && raw.get(pos + 1) == Some(&b'\n') { return Err(SecureError::TooLarge); }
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
            let colon = find_colon_or_eol_swar(head, pos, cfg.strict_crlf, truncated_large)?;
            let name_bytes = &head[pos..colon];
            bail_if!(name_bytes.is_empty(), SecureError::MalformedHeaderName);
            let has_us = tchar_name_valid_no_us(name_bytes)?;
            let mut vs = colon + 1;
            while vs < head.len() && matches!(head[vs], b' ' | b'\t') { vs += 1; }
            let (eol, next_pos, crlf, val_bad) = scan_val_eol_swar(head, vs, cfg.strict_crlf, truncated_large)?;
            bail_if!(val_bad, SecureError::Parse(ParseError::Invalid));
            let mut ve = eol;
            while ve > vs && matches!(head[ve - 1], b' ' | b'\t') { ve -= 1; }
            let (ns, vs_span) = (Span { off: pos as u32, len: (colon - pos) as u32 }, Span { off: vs as u32, len: (ve - vs) as u32 });
            if !has_us { framing.record_crlf(crlf); framing.header_no_us(head, ns, vs_span, ver); } else { framing.header(head, ns, vs_span, ver, crlf); }
            pos = next_pos;
        }
        let meta = framing.finish(head, Some(method), Some(path), ver, None)?;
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
    #[inline] pub fn is_valid_strict_pchar(value: &[u8]) -> bool {
        let len = value.len();
        if len >= 16 {
            let (chunks, rem) = value.as_chunks::<16>();
            if chunks.iter().all(|c| u128::from_ne_bytes(bad_pchar(c)) == 0)
                && (rem.is_empty() || u128::from_ne_bytes(bad_pchar(value[len - 16..].try_into().unwrap())) == 0)
            {
                return true;
            }
        } else if len >= 8 {
            if (swar_bad_path_fast8(u64::from_ne_bytes(value[..8].try_into().unwrap()))
                | swar_bad_path_fast8(u64::from_ne_bytes(value[len - 8..].try_into().unwrap())))
                == 0
            {
                return true;
            }
        } else if len >= 4
            && (swar_bad_path_fast4(u32::from_ne_bytes(value[..4].try_into().unwrap()))
                | swar_bad_path_fast4(u32::from_ne_bytes(value[len - 4..].try_into().unwrap())))
                == 0
        {
            return true;
        }
        value.iter().all(|&b| PCHAR_LUT[b as usize] == 1)
    }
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
    #[inline(always)] fn eq_ascii_ci_fast(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; }
        let len = a.len();
        if len >= 8 {
            let mut i = 0usize;
            while i + 8 <= len {
                let (wa, wb) = (u64::from_ne_bytes(a[i..i + 8].try_into().unwrap()), u64::from_ne_bytes(b[i..i + 8].try_into().unwrap()));
                let diff = wa ^ wb;
                if diff != 0 && ((diff & !0x2020_2020_2020_2020) != 0 || !a[i..i + 8].eq_ignore_ascii_case(&b[i..i + 8])) { return false; }
                i += 8;
            }
            if i == len { return true; }
            return a[len - 8..].eq_ignore_ascii_case(&b[len - 8..]);
        }
        a.eq_ignore_ascii_case(b)
    }
    #[cold] #[inline(never)] fn validate_connect_request<const CHECK_PATH_VALUE: bool>(
        buf: &[u8],
        pseudos: (Option<Span>, Option<Span>, Option<Span>, Option<Span>),
        content_length: Option<u64>,
        path_pchar_clean: bool,
        cfg: &SecureConfig,
    ) -> Result<(), BinaryHttpError> {
        let (scheme, authority, path, protocol) = pseudos;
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
    /// Validates a decoded HTTP/2 or HTTP/3 request header block.
    #[inline(never)] pub fn validate_request<const STATIC_MASKS: bool, const CHECK_PATH_VALUE: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryRequestHead, BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut method, mut scheme, mut authority, mut path, mut protocol, mut host, mut priority, mut content_length, mut idx) = (None, None, None, None, None, None, None, None, 0usize);
        let (mut host_eq_auth, mut path_pchar_clean) = (false, false);
        while idx < headers.len() {
            let h = headers[idx];
            let name = span_bytes(buf, h.name)?;
            if name.first() != Some(&b':') { break; }
            let value = span_bytes(buf, h.value)?;
            match name {
                b":method" if method.is_none() => {
                    if !matches!(value, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH" | b"CONNECT") || value.len() > cfg.max_value { validate_value_cold(value, cfg)?; validate_method(buf, h.value, cfg)?; }
                    method = Some(h.value);
                }
                b":scheme" if scheme.is_none() => {
                    if (value != b"https" && value != b"http") || value.len() > cfg.max_value { validate_value_cold(value, cfg)?; bail_if!(!scheme_valid(value), BinaryHttpError::InvalidPseudoHeader); }
                    scheme = Some(h.value);
                }
                b":authority" if authority.is_none() => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if !host_valid(value) { validate_value_cold(value, cfg)?; return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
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
        let (mut vn, mut vv, mut nf) = if STATIC_MASKS && regular_start < 64 {
            (prov.valid_name >> regular_start, prov.valid_value >> regular_start, prov.non_forbidden >> regular_start)
        } else {
            (0u64, 0u64, 0u64)
        };
        for &h in &headers[regular_start..] {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf) = if STATIC_MASKS { ((vn & 1) != 0, (vv & 1) != 0, (nf & 1) != 0) } else { (false, false, false) };
            if STATIC_MASKS { (vn, vv, nf) = (vn >> 1, vv >> 1, nf >> 1); }
            validate_name_checked(name, is_sn, cfg)?;
            match (name.len(), name[0]) {
                (4, b'h') if name == b"host" => {
                    bail_if!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if let Some(a) = authority {
                        if value == a.as_slice(buf) {
                            host_eq_auth = true;
                        } else if !host_valid(value) {
                            if !is_sv { validate_value_cold(value, cfg)?; }
                            bail_if!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                            return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                        }
                    } else if !host_valid(value) {
                        if !is_sv { validate_value_cold(value, cfg)?; }
                        bail_if!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                        return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
                    }
                    bail_if!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                    host = Some(h.value);
                }
                (8, b'p') if name == b"priority" => {
                    validate_regular_val(name, value, is_sv, is_nf, cfg)?;
                    if priority.is_none() { priority = Some(h.value); }
                }
                (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut content_length, cfg)?,
                _ => validate_regular_val(name, value, is_sv, is_nf, cfg)?,
            }
        }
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
                let scheme_sl = scheme_span.as_slice(buf);
                if scheme_sl.eq_ignore_ascii_case(b"http") || scheme_sl.eq_ignore_ascii_case(b"https") {
                    return Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost));
                }
            }
        }
        if let (Some(a), Some(h)) = (authority, host) {
            if !host_eq_auth {
                bail_if!(!eq_ascii_ci_fast(a.as_slice(buf), h.as_slice(buf)), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch));
            }
        }
        Ok(BinaryRequestHead { method: method_span, scheme, authority, path, protocol, host, priority, content_length, regular_start, header_count: headers.len() })
    }
    #[cold] #[inline(never)] fn validate_response_status_slow(h0: Header, buf: &[u8], cfg: &SecureConfig) -> Result<u16, BinaryHttpError> {
        let (name, value) = (span_bytes(buf, h0.name)?, span_bytes(buf, h0.value)?);
        bail_if!(name != b":status", BinaryHttpError::InvalidPseudoHeader);
        if let Some(c) = parse_status(value) {
            if 3 <= cfg.max_value { return Ok(c); }
        }
        validate_value_cold(value, cfg)?;
        Err(BinaryHttpError::InvalidPseudoHeader)
    }
    /// Validates a decoded HTTP/2 or HTTP/3 response header block.
    #[inline(never)] pub fn validate_response<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<BinaryResponseHead, BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let Some((&h0, rest)) = headers.split_first() else { return Err(BinaryHttpError::InvalidPseudoHeader); };
        let (n0, v0) = (span_bytes(buf, h0.name)?, span_bytes(buf, h0.value)?);
        let code = if n0 == b":status" {
            match parse_status(v0) {
                Some(c) if 3 <= cfg.max_value => c,
                _ => validate_response_status_slow(h0, buf, cfg)?,
            }
        } else {
            return validate_response_status_slow(h0, buf, cfg).map(|_| unreachable!());
        };
        let (mut vn, mut vv, mut nf) = if STATIC_MASKS { (prov.valid_name >> 1, prov.valid_value >> 1, prov.non_forbidden >> 1) } else { (0u64, 0u64, 0u64) };
        let mut content_length = None;
        for &h in rest {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf) = if STATIC_MASKS { ((vn & 1) != 0, (vv & 1) != 0, (nf & 1) != 0) } else { (false, false, false) };
            if STATIC_MASKS { (vn, vv, nf) = (vn >> 1, vv >> 1, nf >> 1); }
            validate_name_checked(name, is_sn, cfg)?;
            if name.len() == 14 && name == b"content-length" { parse_cl_checked(value, &mut content_length, cfg)?; }
            else { validate_regular_val(name, value, is_sv, is_nf, cfg)?; }
        }
        bail_if!((code < 200 || code == 204) && content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
        Ok(BinaryResponseHead { status: code, content_length, regular_start: 1, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 trailing header block.
    #[inline(never)] pub fn validate_trailers<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], provenance: impl Into<ValidationProvenance>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        let prov = provenance.into();
        bail_if!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut vn, mut vv, mut nf) = if STATIC_MASKS { (prov.valid_name, prov.valid_value, prov.non_forbidden) } else { (0u64, 0u64, 0u64) };
        for &h in headers {
            let (name, value) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            bail_if!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            let (is_sn, is_sv, is_nf) = if STATIC_MASKS { ((vn & 1) != 0, (vv & 1) != 0, (nf & 1) != 0) } else { (false, false, false) };
            if STATIC_MASKS { (vn, vv, nf) = (vn >> 1, vv >> 1, nf >> 1); }
            validate_name_checked(name, is_sn, cfg)?;
            validate_regular_val(name, value, is_sv, is_nf, cfg)?;
            let forbid_trl = match (name.len(), name[0]) {
                (2, b't') => name == b"te",
                (4, b'h') => name == b"host",
                (14, b'c') => name == b"content-length",
                _ => false,
            };
            bail_if!(forbid_trl, BinaryHttpError::ForbiddenHeader);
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
    #[inline(always)] fn write_http1_block<S: ByteSink + ?Sized>(prefix: &[&[u8]], prefix_len: usize, headers: &[Header], buf: &[u8], forbid_cl: bool, max_hosts: usize, out: &mut S) -> Result<(), BinaryHttpError> {
        let (mut total, mut cookies, mut hosts) = (prefix_len + 2, 0usize, 0usize);
        for h in headers {
            let (name, val) = (span_bytes(buf, h.name)?, span_bytes(buf, h.value)?);
            validate_h1_emit_header(name, val)?;
            if name.len() == 4 && name == b"host" {
                hosts += 1;
                bail_if!(hosts > max_hosts, BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                bail_if!(!host_valid(val), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            } else if forbid_cl && name.len() == 14 && name == b"content-length" {
                return Err(BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
            } else if name.len() == 6 && name == b"cookie" {
                cookies += 1;
            }
            total = total.checked_add(name.len() + val.len() + 4).ok_or(BinaryHttpError::BufferTooSmall)?;
        }
        if cookies > 1 { return write_http1_multi_cookie(prefix, total, headers, buf, out); }
        write_http1_head(prefix, total, headers.iter().map(|h| (h.name.as_slice(buf), h.value.as_slice(buf))), out)?;
        Ok(())
    }
    /// Serializes a validated binary HTTP request head into an HTTP/1.1 request wire block.
    ///
    /// Rejects Extended `CONNECT` (`CONNECT` with `:path`), Host-less requests, duplicate `Host` headers,
    /// malformed request targets, invalid headers, and plain `CONNECT` without a valid `host:port` authority.
    #[inline] pub fn write_http1_request<S: ByteSink + ?Sized>(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        let m = span_bytes(buf, method)?;
        bail_if!(m.is_empty() || !m.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), BinaryHttpError::HeaderSecurity(SecureError::MalformedMethod));
        let is_connect = m == b"CONNECT";
        let target = if is_connect {
            bail_if!(path.is_some(), BinaryHttpError::InvalidPseudoHeader);
            let auth = span_bytes(buf, authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail_if!(!host_valid(auth) || !has_non_empty_port(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            auth
        } else {
            let t = span_bytes(buf, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail_if!(t.is_empty(), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
            if t[0] != b'/' {
                bail_if!(!(t == b"*" && m == b"OPTIONS"), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
            } else {
                bail_if!((t.len() > 1 && t[1] == b'/') || (t.len() > 1 && !pchar_valid(&t[1..], false)), BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
            }
            t
        };
        let auth_bytes = match (host, authority) {
            (None, Some(a)) => { let auth = span_bytes(buf, a)?; bail_if!(!host_valid(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); Some(auth) }
            (Some(h), _) => { bail_if!(!host_valid(span_bytes(buf, h)?), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); None }
            (None, None) => return Err(BinaryHttpError::HeaderSecurity(SecureError::MissingHost)),
        };
        let base_len = m.len() + 1 + target.len() + 11;
        if let Some(auth) = auth_bytes { write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\nhost: ", auth, b"\r\n"], base_len + 8 + auth.len(), regular, buf, is_connect, 0, out) }
        else { write_http1_block(&[m, b" ", target, b" HTTP/1.1\r\n"], base_len, regular, buf, is_connect, 1, out) }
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
        write_http1_block(&[head.as_slice(), b"\r\n"], head.len() + 2, regular, buf, status < 200 || status == 204, usize::MAX, out)
    }
}
