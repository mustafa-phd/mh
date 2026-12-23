//! Shared binary HTTP (HTTP/2 & HTTP/3) header validation, framing, body tracking, Huffman/string codecs,
//! HTTP/1.1 translation, and HPACK/QPACK arena/scratch primitives.

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};

use crate::{
    has_non_empty_port, host_valid, normalized_eq_security, parse_content_length, pchar_valid, prefixed_int, scheme_valid, stripped_eq_security, validate_method, value_control_free, ByteSink, Header, ParseError,
    SecureConfig, SecureError, SinkOverflow, Span, TE_TOKEN_CHARS,
};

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
                #[doc = "Serializes this validated request head into an HTTP/1.1 request wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut impl $crate::ByteSink) -> Result<(), $err> {
                    if self.protocol.is_some() { return Err(<$err>::InvalidPseudoHeader); }
                    $crate::binary_http::write_http1_request(self.method, self.authority, self.path, self.host, self.regular_headers(sc), sc.buffer(), out).map_err(map_err)
                }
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
                #[doc = "Serializes this validated response head into an HTTP/1.1 response wire block."] pub fn write_http1(&self, sc: &$scratch, out: &mut impl $crate::ByteSink) -> Result<(), $err> { $crate::binary_http::write_http1_response(self.status, self.regular_headers(sc), sc.buffer(), out).map_err(map_err) }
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
        /// Parsed `content-length` value, if present.
        pub content_length: Option<u64>,
        /// Start index of regular (non-pseudo) headers in the header slice.
        pub regular_start: usize,
        /// Total number of headers (pseudo + regular) in the block.
        pub header_count: usize,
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

    const OBSCURED_SEC_NAMES: [&[u8]; 9] = [b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade", b"keep-alive", b"proxy-connection", b"te"];
    const LOWER_NAME_LUT: [u8; 256] = {
        let (mut t, mut i) = ([2u8; 256], 0);
        while i < 256 { if TE_TOKEN_CHARS[i] && !(i >= b'A' as usize && i <= b'Z' as usize) { t[i] = if i == b'_' as usize { 1 } else { 0 }; } i += 1; }
        t
    };
    #[inline(always)] fn span_slice(buf: &[u8], s: Span) -> Result<&[u8], BinaryHttpError> {
        s.get(buf).ok_or(BinaryHttpError::HeaderSecurity(SecureError::Parse(ParseError::Invalid)))
    }
    #[inline(always)] const fn swar_in_ascii_range(w: u64, lo_splat: u64) -> bool { ((w & 0x8080_8080_8080_8080) | (w.wrapping_sub(lo_splat) & 0x8080_8080_8080_8080) | (w.wrapping_add(0x0101_0101_0101_0101) & 0x8080_8080_8080_8080)) == 0 }
    #[inline(always)] const fn swar_lower_name8(w: u64) -> bool {
        (w & 0x8080_8080_8080_8080) == 0 && (((w.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !w.wrapping_add(0x0505_0505_0505_0505)) | !(w ^ 0x2d2d_2d2d_2d2d_2d2d).wrapping_add(0x7f7f_7f7f_7f7f_7f7f)) & 0x8080_8080_8080_8080) == 0x8080_8080_8080_8080
    }
    #[inline(always)] fn bad_vchar16(c: &[u8; 16]) -> bool {
        let mut acc = 0u8;
        for &b in c { acc |= b.wrapping_sub(0x20).saturating_sub(0x5e); }
        acc != 0
    }
    #[inline(always)] fn bad_lower_name16(c: &[u8; 16]) -> bool {
        let mut acc = 0u8;
        for &b in c { acc |= b.wrapping_sub(b'a').saturating_sub(25).min(b ^ b'-'); }
        acc != 0
    }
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
    #[cold] #[inline(never)] fn validate_name_slow(name: &[u8], strict_no_underscores: bool) -> Result<(), BinaryHttpError> {
        validate_name_bytes(name, name, strict_no_underscores)
    }
    #[inline(always)] fn validate_name(name: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
        bail!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let len = name.len();
        if len >= 16 {
            let (chunks, _) = name.as_chunks::<16>();
            for c in chunks { if bad_lower_name16(c) { return validate_name_slow(name, cfg.strict_no_underscores); } }
            if bad_lower_name16(name[len - 16..].try_into().unwrap()) { return validate_name_slow(name, cfg.strict_no_underscores); }
            return Ok(());
        }
        if len >= 8 {
            let (w0, w1) = (u64::from_ne_bytes(name[..8].try_into().unwrap()), u64::from_ne_bytes(name[len - 8..].try_into().unwrap()));
            return if swar_lower_name8(w0) && swar_lower_name8(w1) { Ok(()) } else { validate_name_slow(name, cfg.strict_no_underscores) };
        }
        validate_name_bytes(name, name, cfg.strict_no_underscores)
    }
    #[cold] #[inline(never)] fn validate_value_slow(value: &[u8]) -> Result<(), BinaryHttpError> {
        if let (Some(&f), Some(&l)) = (value.first(), value.last()) { bail!(matches!(f, b' ' | b'\t') || matches!(l, b' ' | b'\t'), BinaryHttpError::InvalidHeaderValue); }
        bail!(!value_control_free(value), BinaryHttpError::InvalidHeaderValue);
        Ok(())
    }
    #[inline(always)] fn validate_value(value: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let len = value.len();
        if len >= 16 {
            let (chunks, _) = value.as_chunks::<16>();
            for c in chunks { if bad_vchar16(c) { return validate_value_slow(value); } }
            if bad_vchar16(value[len - 16..].try_into().unwrap()) { return validate_value_slow(value); }
            bail!(matches!(value[0], b' ' | b'\t') || matches!(value[len - 1], b' ' | b'\t'), BinaryHttpError::InvalidHeaderValue);
            return Ok(());
        }
        if len == 0 { return Ok(()); }
        bail!(matches!(value[0], b' ' | b'\t') || matches!(value[len - 1], b' ' | b'\t'), BinaryHttpError::InvalidHeaderValue);
        if len >= 8 {
            let (w0, w1) = (u64::from_ne_bytes(value[..8].try_into().unwrap()), u64::from_ne_bytes(value[len - 8..].try_into().unwrap()));
            return if swar_in_ascii_range(w0, 0x2020_2020_2020_2020) && swar_in_ascii_range(w1, 0x2020_2020_2020_2020) { Ok(()) } else { validate_value_slow(value) };
        }
        if value.iter().all(|&b| b.wrapping_sub(0x20) <= 0x5e) { Ok(()) } else { validate_value_slow(value) }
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
        match (name.len(), name[0]) {
            (2, b't') => name == b"te" && value != b"trailers",
            (7, b'u') => name == b"upgrade",
            (10, b'c') => name == b"connection",
            (10, b'k') => name == b"keep-alive",
            (16, b'p') => name == b"proxy-connection",
            (17, b't') => name == b"transfer-encoding",
            _ => false,
        }
    }
    #[inline(always)] fn validate_regular_header(name: &[u8], value: &[u8], static_name: bool, static_val: bool, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        if static_name {
            bail!(name.is_empty(), BinaryHttpError::InvalidHeaderName);
            bail!(name.len() > cfg.max_name, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        } else {
            validate_name(name, cfg)?;
        }
        bail!(is_forbidden_regular(name, value), BinaryHttpError::ForbiddenHeader);
        if static_val { bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); Ok(()) } else { validate_value(value, cfg) }
    }
    #[inline(always)] fn parse_cl_checked(value: &[u8], current: &mut Option<u64>, cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(current.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateContentLength));
        let cl = parse_content_length(value).ok_or(BinaryHttpError::HeaderSecurity(SecureError::MalformedContentLength))?;
        bail!(cl > cfg.max_content_length, BinaryHttpError::HeaderSecurity(SecureError::ContentLengthTooLarge));
        *current = Some(cl);
        Ok(())
    }
    /// Validates a binary HTTP `:path` pseudo-header value against RFC 3986 pchar rules.
    #[inline] pub fn path_valid(path: &[u8], method: &[u8], cfg: &SecureConfig) -> Result<(), BinaryHttpError> {
        bail!(path.is_empty(), BinaryHttpError::InvalidPseudoHeader);
        bail!(path.len() > cfg.max_target, BinaryHttpError::HeaderSecurity(SecureError::TargetTooLarge));
        if path[0] != b'/' { return if path == b"*" && method == b"OPTIONS" { Ok(()) } else { Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget)) }; }
        bail!(path.len() > 1 && path[1] == b'/', BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget));
        if path.len() == 1 || pchar_valid(&path[1..], cfg.allow_browser_target) { return Ok(()); }
        Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedRequestTarget))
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
        let (mut method_sl, mut path_sl, mut auth_sl, mut host_sl, mut host_eq_auth) = (b"".as_slice(), b"".as_slice(), b"".as_slice(), b"".as_slice(), false);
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
                    scheme = Some(h.value);
                }
                b":authority" if authority.is_none() => {
                    bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
                    if !host_valid(value) { validate_value_cold(value, cfg)?; return Err(BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
                    (authority, auth_sl) = (Some(h.value), value);
                }
                b":path" if path.is_none() => { bail!(value.len() > cfg.max_value, BinaryHttpError::HeaderSecurity(SecureError::TooLarge)); (path, path_sl) = (Some(h.value), value); }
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
            let ((name, value), (is_sn, is_sv)) = ((span_slice(buf, h.name)?, span_slice(buf, h.value)?), static_flags::<STATIC_MASKS>(idx, static_masks));
            bail!(name.first() == Some(&b':'), BinaryHttpError::InvalidPseudoHeader);
            validate_regular_header(name, value, is_sn, is_sv, cfg)?;
            match (name.len(), name[0]) {
                (4, b'h') if name == b"host" => {
                    bail!(host.is_some(), BinaryHttpError::HeaderSecurity(SecureError::DuplicateHost));
                    if authority.is_some() && value == auth_sl { host_eq_auth = true; } else { bail!(!host_valid(value), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost)); }
                    (host, host_sl) = (Some(h.value), value);
                }
                (14, b'c') if name == b"content-length" => parse_cl_checked(value, &mut content_length, cfg)?,
                _ => {}
            }
            idx += 1;
        }
        let method_span = method.ok_or(BinaryHttpError::InvalidPseudoHeader)?;
        if method_sl == b"CONNECT" {
            bail!(authority.is_none(), BinaryHttpError::InvalidPseudoHeader);
            bail!(content_length.is_some(), BinaryHttpError::HeaderSecurity(SecureError::UnexpectedBody));
            if protocol.is_some() {
                bail!(scheme.is_none() || path.is_none(), BinaryHttpError::InvalidPseudoHeader);
                if let Err(e) = path_valid(path_sl, method_sl, cfg) { if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; } return Err(e); }
            } else {
                bail!(scheme.is_some() || path.is_some(), BinaryHttpError::InvalidPseudoHeader);
                bail!(!has_non_empty_port(auth_sl), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            }
        } else {
            bail!(protocol.is_some() || scheme.is_none() || path.is_none(), BinaryHttpError::InvalidPseudoHeader);
            if let Err(e) = path_valid(path_sl, method_sl, cfg) { if CHECK_PATH_VALUE { validate_value_cold(path_sl, cfg)?; } return Err(e); }
        }
        if authority.is_some() && host.is_some() && !host_eq_auth { bail!(!auth_sl.eq_ignore_ascii_case(host_sl), BinaryHttpError::HeaderSecurity(SecureError::HostAuthorityMismatch)); }
        Ok(BinaryRequestHead { method: method_span, scheme, authority, path, protocol, host, content_length, regular_start, header_count: headers.len() })
    }
    /// Validates a decoded HTTP/2 or HTTP/3 response header block.
    #[inline] pub fn validate_response<const STATIC_MASKS: bool>(headers: &[Header], buf: &[u8], static_masks: (u64, u64), cfg: &SecureConfig) -> Result<BinaryResponseHead, BinaryHttpError> {
        bail!(headers.len() > cfg.max_headers, BinaryHttpError::HeaderSecurity(SecureError::TooLarge));
        let (mut status, mut content_length, mut in_pseudo, mut regular_start) = (None, None, true, headers.len());
        for (idx, h) in headers.iter().enumerate() {
            let (name, value) = (span_slice(buf, h.name)?, span_slice(buf, h.value)?);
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
            let (name, value) = (span_slice(buf, h.name)?, span_slice(buf, h.value)?);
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
    #[inline] fn write_regular_http1<S: ByteSink + ?Sized>(headers: &[Header], buf: &[u8], out: &mut S) -> Result<(), SinkOverflow> {
        let cookies = headers.iter().filter(|h| h.name.get(buf) == Some(b"cookie".as_slice())).count();
        for h in headers {
            let (Some(name), Some(val)) = (h.name.get(buf), h.value.get(buf)) else { continue };
            if cookies > 1 && name == b"cookie" { continue; }
            for s in [name, b": ", val, b"\r\n"] { out.try_extend_from_slice(s)?; }
        }
        if cookies > 1 {
            out.try_extend_from_slice(b"cookie: ")?;
            let mut first = true;
            for h in headers {
                if h.name.get(buf) == Some(b"cookie".as_slice()) {
                    if let Some(val) = h.value.get(buf) {
                        if !first { out.try_extend_from_slice(b"; ")?; }
                        out.try_extend_from_slice(val)?;
                        first = false;
                    }
                }
            }
            out.try_extend_from_slice(b"\r\n")?;
        }
        out.try_extend_from_slice(b"\r\n")
    }
    /// Serializes a validated binary HTTP request head into an HTTP/1.1 request wire block.
    ///
    /// Rejects Extended `CONNECT` (`CONNECT` with `:path`) and plain `CONNECT` without a valid `host:port` authority.
    #[inline] pub fn write_http1_request<S: ByteSink + ?Sized>(method: Span, authority: Option<Span>, path: Option<Span>, host: Option<Span>, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        let m = span_slice(buf, method)?;
        let target = if m == b"CONNECT" {
            bail!(path.is_some(), BinaryHttpError::InvalidPseudoHeader);
            let auth = span_slice(buf, authority.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?;
            bail!(!host_valid(auth) || !has_non_empty_port(auth), BinaryHttpError::HeaderSecurity(SecureError::MalformedHost));
            auth
        } else {
            span_slice(buf, path.ok_or(BinaryHttpError::InvalidPseudoHeader)?)?
        };
        let auth_bytes = match (host, authority) { (None, Some(a)) => Some(span_slice(buf, a)?), _ => None };
        for s in [m, b" ", target, b" HTTP/1.1\r\n"] { out.try_extend_from_slice(s)?; }
        if let Some(auth) = auth_bytes { for s in [b"host: ".as_slice(), auth, b"\r\n"] { out.try_extend_from_slice(s)?; } }
        write_regular_http1(regular, buf, out)?;
        Ok(())
    }
    /// Serializes a [`BinaryRequestHead`] into an HTTP/1.1 request wire block, explicitly rejecting Extended `CONNECT`.
    #[inline] pub fn write_http1_request_head<S: ByteSink + ?Sized>(head: &BinaryRequestHead, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        bail!(head.protocol.is_some(), BinaryHttpError::InvalidPseudoHeader);
        write_http1_request(head.method, head.authority, head.path, head.host, regular, buf, out)
    }
    /// Serializes a validated binary HTTP response head into an HTTP/1.1 response wire block.
    #[inline] pub fn write_http1_response<S: ByteSink + ?Sized>(status: u16, regular: &[Header], buf: &[u8], out: &mut S) -> Result<(), BinaryHttpError> {
        out.try_extend_from_slice(&[b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'0' + (status / 100) as u8, b'0' + ((status / 10) % 10) as u8, b'0' + (status % 10) as u8, b' ', b'\r', b'\n'])?;
        write_regular_http1(regular, buf, out)?;
        Ok(())
    }
}

/// Shared RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit 2-symbol decoder.
pub mod huffman {
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;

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
        ($input:expr, $b4:ident => $emit4:expr, $tail:ident => $pre_tail:expr, $b1:ident => $emit1:expr) => {{
            let (mut acc, mut acc_bits) = (0u64, 0u32);
            for &b in $input {
                let e = HUFFMAN_ENC[b as usize];
                let bits = (e & 0xff) as u32;
                (acc, acc_bits) = ((acc << bits) | (e >> 8), acc_bits + bits);
                if acc_bits >= 32 {
                    acc_bits -= 32;
                    let $b4 = ((acc >> acc_bits) as u32).to_be_bytes();
                    $emit4
                }
            }
            let $tail = (acc_bits as usize).div_ceil(8);
            $pre_tail
            while acc_bits >= 8 {
                acc_bits -= 8;
                let $b1 = (acc >> acc_bits) as u8;
                $emit1
            }
            if acc_bits > 0 {
                let p = 8 - acc_bits;
                let $b1 = ((acc << p) | ((1u64 << p) - 1)) as u8;
                $emit1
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
        const HUFFMAN_ENC: [u64; 256] = {
            let (mut t, mut i) = ([0u64; 256], 0usize);
            while i < 256 { (t[i], i) = (((HUFFMAN_CODES[i] as u64) << 8) | (HUFFMAN_LENS[i] as u64), i + 1); }
            t
        };
        struct HuffmanTables { fast12: [u32; 4096], first_code: [u32; 31], end_code: [u32; 31], base_off: [u16; 31], slow_syms: [u16; 173] }
        const fn build_tables() -> HuffmanTables {
            let (mut one, mut kraft, mut counts, mut first_code, mut end_code, mut sym) = ([(0u8, 0u8); 4096], 0u64, [0u16; 31], [u32::MAX; 31], [0u32; 31], 0usize);
            while sym < 257 {
                let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
                kraft += 1u64 << (30 - bits as u32);
                let b = bits as usize;
                counts[b] += 1;
                if code < first_code[b] { first_code[b] = code; }
                if code + 1 > end_code[b] { end_code[b] = code + 1; }
                if bits <= 12 {
                    let (start, span, mut i) = ((code as usize) << (12 - bits), 1usize << (12 - bits), 0);
                    while i < span { assert!(one[start + i].1 == 0); (one[start + i], i) = ((sym as u8, bits), i + 1); }
                }
                sym += 1;
            }
            assert!(kraft == (1u64 << 30));
            let (mut fast12, mut idx) = ([0u32; 4096], 0usize);
            while idx < 4096 {
                let (s0, l0) = one[idx];
                if l0 != 0 {
                    let rem = 12 - l0;
                    let (s1, l1) = if rem >= 5 { one[(idx << l0) & 0xFFF] } else { (0, 0) };
                    fast12[idx] = if l1 != 0 && l1 <= rem { (s0 as u32) | ((s1 as u32) << 8) | ((l0 as u32) << 16) | (1u32 << 20) | (((l0 + l1) as u32) << 24) } else { (s0 as u32) | ((l0 as u32) << 16) | ((l0 as u32) << 24) };
                }
                idx += 1;
            }
            let (mut base_off, mut slow_syms, mut off, mut bits) = ([0u16; 31], [0u16; 173], 0usize, 13usize);
            while bits <= 30 {
                if counts[bits] > 0 { assert!(end_code[bits] - first_code[bits] == counts[bits] as u32); (base_off[bits], off) = (off as u16, off + counts[bits] as usize); }
                bits += 1;
            }
            assert!(off == 173);
            sym = 0;
            while sym < 257 {
                let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
                if bits >= 13 { slow_syms[(base_off[bits as usize] as usize) + (code - first_code[bits as usize]) as usize] = sym as u16; }
                sym += 1;
            }
            HuffmanTables { fast12, first_code, end_code, base_off, slow_syms }
        }
        static TABLES: HuffmanTables = build_tables();

        /// Returns the exact byte length of `input` when RFC 7541/9204 Huffman-encoded.
        #[inline] pub fn huffman_encoded_len(input: &[u8]) -> usize { (input.iter().map(|&b| HUFFMAN_LENS[b as usize] as usize).sum::<usize>() + 7) >> 3 }

        /// Encodes `input` into `dst` if the result fits in `dst.len()`, returning bytes written or `None`.
        #[inline] pub fn huffman_encode_into_slice(input: &[u8], dst: &mut [u8]) -> Option<usize> {
            let (mut pos, len) = (0usize, dst.len());
            encode_bits!(input,
                b4 => { if pos + 4 > len { return None; } dst[pos..pos + 4].copy_from_slice(&b4); pos += 4; },
                tail => if pos + tail > len { return None; },
                b1 => { (dst[pos], pos) = (b1, pos + 1); }
            );
            Some(pos)
        }

        /// Encodes `input` using the RFC 7541/9204 static Huffman code into any [`ByteSink`].
        #[inline] pub fn huffman_encode_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<(), SinkOverflow> {
            out.reserve(input.len());
            let (mut tmp, mut pos) = ([0u8; 64], 0usize);
            encode_bits!(input,
                b4 => {
                    tmp[pos..pos + 4].copy_from_slice(&b4);
                    pos += 4;
                    if pos == 64 {
                        out.try_extend_from_slice(&tmp)?;
                        pos = 0;
                    }
                },
                _tail => {},
                b1 => { (tmp[pos], pos) = (b1, pos + 1); }
            );
            if pos > 0 { out.try_extend_from_slice(&tmp[..pos])?; }
            Ok(())
        }

        /// Encodes `input` using the RFC 7541/9204 static Huffman code, appending to `out`.
        #[cfg(feature = "alloc")]
        #[inline] pub fn huffman_encode(input: &[u8], out: &mut Vec<u8>) {
            let _ = huffman_encode_into(input, out);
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
            let hlen = huffman_encoded_len(input);
            if hlen >= limit { return None; }
            let start = out.len();
            if huffman_encode_into(input, out).is_err() {
                out.truncate(start);
                return None;
            }
            Some(hlen)
        }

        #[cold] #[inline(never)] fn decode_slow(bits: u64, avail: u32) -> Result<(u8, u32), HuffmanError> {
            let top32 = (bits >> 32) as u32;
            for len in 13..=30 {
                let end = TABLES.end_code[len];
                if end != 0 {
                    let code = top32 >> (32 - len);
                    if code < end {
                        hbail!((len as u32) > avail, HuffmanError::InvalidCode);
                        let sym = TABLES.slow_syms[(TABLES.base_off[len] as usize) + (code - TABLES.first_code[len]) as usize];
                        return if sym == 256 { Err(HuffmanError::InvalidCode) } else { Ok((sym as u8, len as u32)) };
                    }
                }
            }
            Err(HuffmanError::InvalidCode)
        }

        struct BitReader<'a> { bits: u64, avail: u32, rem: &'a [u8] }
        impl<'a> BitReader<'a> {
            #[inline(always)] fn new(input: &'a [u8]) -> Self {
                let (mut bits, mut avail, mut rem) = (0u64, 0u32, input);
                if let Some((chunk, next)) = rem.split_first_chunk::<8>() {
                    (bits, avail, rem) = (u64::from_be_bytes(*chunk), 64, next);
                } else {
                    while let Some((&b, next)) = rem.split_first() { (bits, avail, rem) = (bits | ((b as u64) << (56 - avail)), avail + 8, next); }
                }
                Self { bits, avail, rem }
            }
            #[inline(always)] fn refill(&mut self) {
                if let Some(chunk) = self.rem.first_chunk::<8>() {
                    let next8 = u64::from_be_bytes(*chunk);
                    if self.avail == 0 {
                        (self.bits, self.avail, self.rem) = (next8, 64, &self.rem[8..]);
                    } else {
                        let consume = ((64 - self.avail) >> 3) as usize;
                        let add_bits = (consume as u32) << 3;
                        (self.bits, self.avail, self.rem) = (self.bits | ((next8 & (!0u64 << (64 - add_bits))) >> self.avail), self.avail + add_bits, &self.rem[consume..]);
                    }
                } else {
                    if self.avail <= 32 {
                        if let Some((c, n)) = self.rem.split_first_chunk::<4>() {
                            (self.bits, self.avail, self.rem) = (self.bits | ((u32::from_be_bytes(*c) as u64) << (32 - self.avail)), self.avail + 32, n);
                        }
                    }
                    while self.avail <= 56 {
                        let Some((&b, n)) = self.rem.split_first() else { break };
                        (self.bits, self.avail, self.rem) = (self.bits | ((b as u64) << (56 - self.avail)), self.avail + 8, n);
                    }
                }
            }
            #[inline(always)] fn verify_eos_padding(&self) -> Result<(), HuffmanError> {
                hbail!(self.avail > 7 || (self.avail > 0 && (self.bits | (u64::MAX >> self.avail)) != u64::MAX), HuffmanError::InvalidCode);
                Ok(())
            }
        }

        /// Decodes RFC 7541/9204 Huffman bytes directly into `dst`, returning bytes written.
        #[inline] pub fn huffman_decode_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, HuffmanError> {
            let (fast12, mut br, mut out_pos) = (&TABLES.fast12, BitReader::new(input), 0usize);
            macro_rules! emit_checked {
                ($e:expr, $shift:expr) => {{
                    let count = 1 + ((($e >> 20) & 1) as usize);
                    hbail!(out_pos + count > dst.len(), HuffmanError::OutputTooLarge);
                    dst[out_pos] = $e as u8;
                    if count == 2 { dst[out_pos + 1] = ($e >> 8) as u8; }
                    (out_pos, br.bits, br.avail) = (out_pos + count, br.bits << $shift, br.avail - $shift);
                }};
            }
            loop {
                let mut hit_long = false;
                while br.avail >= 24 && out_pos + 4 <= dst.len() {
                    let d = &mut dst[out_pos..out_pos + 4];
                    let e1 = fast12[(br.bits >> 52) as usize];
                    if e1 == 0 { hit_long = true; break; }
                    let (s1, c1) = (e1 >> 24, 1 + (((e1 >> 20) & 1) as usize));
                    (br.bits, br.avail, d[0], d[1]) = (br.bits << s1, br.avail - s1, e1 as u8, (e1 >> 8) as u8);
                    let e2 = fast12[(br.bits >> 52) as usize];
                    if e2 == 0 { out_pos += c1; hit_long = true; break; }
                    let s2 = e2 >> 24;
                    (br.bits, br.avail, d[c1], d[c1 + 1]) = (br.bits << s2, br.avail - s2, e2 as u8, (e2 >> 8) as u8);
                    out_pos += c1 + 1 + (((e2 >> 20) & 1) as usize);
                }
                if !br.rem.is_empty() && br.avail <= 56 {
                    br.refill();
                    if !hit_long && br.avail >= 24 && out_pos + 4 <= dst.len() { continue; }
                }
                while br.avail >= 12 {
                    let e = fast12[(br.bits >> 52) as usize];
                    if e != 0 { emit_checked!(e, e >> 24); } else {
                        if br.avail < 30 && !br.rem.is_empty() { break; }
                        let (sym, shift) = decode_slow(br.bits, br.avail)?;
                        hbail!(out_pos >= dst.len(), HuffmanError::OutputTooLarge);
                        (dst[out_pos], out_pos, br.bits, br.avail) = (sym, out_pos + 1, br.bits << shift, br.avail - shift);
                    }
                }
                if br.rem.is_empty() { break; }
            }
            while br.avail >= 5 {
                let e = fast12[(br.bits >> 52) as usize];
                let (lt, l0) = (e >> 24, (e >> 16) & 0xF);
                if lt != 0 && lt <= br.avail { emit_checked!(e, lt); }
                else if l0 != 0 && l0 <= br.avail { hbail!(out_pos >= dst.len(), HuffmanError::OutputTooLarge); (dst[out_pos], out_pos, br.bits, br.avail) = (e as u8, out_pos + 1, br.bits << l0, br.avail - l0); }
                else { break; }
            }
            br.verify_eos_padding()?;
            Ok(out_pos)
        }

        #[cfg(feature = "alloc")]
        #[inline(never)] fn huffman_decode_chunked(input: &[u8], out: &mut Vec<u8>, rem_limit: usize) -> Result<(), HuffmanError> {
            let (fast12, mut br) = (&TABLES.fast12, BitReader::new(input));
            let (mut buf, mut pos, mut written) = ([0u8; 64], 0usize, 0usize);
            macro_rules! flush_if_near {
                () => {
                    if pos >= 60 {
                        out.extend_from_slice(&buf[..pos]);
                        pos = 0;
                    }
                };
            }
            macro_rules! emit_checked {
                ($e:expr, $shift:expr) => {{
                    let count = 1 + ((($e >> 20) & 1) as usize);
                    hbail!(written + count > rem_limit, HuffmanError::OutputTooLarge);
                    buf[pos] = $e as u8;
                    if count == 2 { buf[pos + 1] = ($e >> 8) as u8; }
                    (pos, written, br.bits, br.avail) = (pos + count, written + count, br.bits << $shift, br.avail - $shift);
                    flush_if_near!();
                }};
            }
            loop {
                let mut hit_long = false;
                while br.avail >= 24 && pos + 4 <= 64 && written + 4 <= rem_limit {
                    let d = &mut buf[pos..pos + 4];
                    let e1 = fast12[(br.bits >> 52) as usize];
                    if e1 == 0 { hit_long = true; break; }
                    let (s1, c1) = (e1 >> 24, 1 + (((e1 >> 20) & 1) as usize));
                    (br.bits, br.avail, d[0], d[1]) = (br.bits << s1, br.avail - s1, e1 as u8, (e1 >> 8) as u8);
                    let e2 = fast12[(br.bits >> 52) as usize];
                    if e2 == 0 { pos += c1; written += c1; hit_long = true; break; }
                    let (s2, c2) = (e2 >> 24, 1 + (((e2 >> 20) & 1) as usize));
                    (br.bits, br.avail, d[c1], d[c1 + 1]) = (br.bits << s2, br.avail - s2, e2 as u8, (e2 >> 8) as u8);
                    pos += c1 + c2;
                    written += c1 + c2;
                }
                if pos >= 60 {
                    out.extend_from_slice(&buf[..pos]);
                    pos = 0;
                }
                if !br.rem.is_empty() && br.avail <= 56 {
                    br.refill();
                    if !hit_long && br.avail >= 24 && pos + 4 <= 64 && written + 4 <= rem_limit { continue; }
                }
                while br.avail >= 12 {
                    let e = fast12[(br.bits >> 52) as usize];
                    if e != 0 { emit_checked!(e, e >> 24); } else {
                        if br.avail < 30 && !br.rem.is_empty() { break; }
                        let (sym, shift) = decode_slow(br.bits, br.avail)?;
                        hbail!(written >= rem_limit, HuffmanError::OutputTooLarge);
                        (buf[pos], pos, written, br.bits, br.avail) = (sym, pos + 1, written + 1, br.bits << shift, br.avail - shift);
                        flush_if_near!();
                    }
                }
                if br.rem.is_empty() { break; }
            }
            while br.avail >= 5 {
                let e = fast12[(br.bits >> 52) as usize];
                let (lt, l0) = (e >> 24, (e >> 16) & 0xF);
                if lt != 0 && lt <= br.avail { emit_checked!(e, lt); }
                else if l0 != 0 && l0 <= br.avail {
                    hbail!(written >= rem_limit, HuffmanError::OutputTooLarge);
                    (buf[pos], pos, written, br.bits, br.avail) = (e as u8, pos + 1, written + 1, br.bits << l0, br.avail - l0);
                    flush_if_near!();
                }
                else { break; }
            }
            br.verify_eos_padding()?;
            if pos > 0 { out.extend_from_slice(&buf[..pos]); }
            Ok(())
        }

        /// Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
        #[cfg(feature = "alloc")]
        #[inline] pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), HuffmanError> {
            let old_len = out.len();
            let rem_limit = max_out_len.saturating_sub(old_len);
            let max_possible = input.len().saturating_mul(8) / 5;
            if max_possible <= 96 && rem_limit >= max_possible {
                let mut tmp = [0u8; 96];
                let n = huffman_decode_into_slice(input, &mut tmp)?;
                out.extend_from_slice(&tmp[..n]);
                return Ok(());
            }
            out.reserve(max_possible.min(rem_limit));
            let res = huffman_decode_chunked(input, out, rem_limit);
            if res.is_err() { out.truncate(old_len); }
            res
        }
    }
}

/// Per-header HPACK / QPACK indexing policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum IndexingMode {
    /// Allow static/dynamic table lookup and incremental indexing.
    #[default]
    Indexed,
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

impl core::fmt::Display for StringCodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Self::Incomplete => "incomplete prefixed string",
            Self::IntegerOverflow => "prefixed string integer overflow",
            Self::TooLarge => "prefixed string exceeds maximum length",
            Self::InvalidHuffman => "invalid Huffman string encoding",
        })
    }
}

impl core::error::Error for StringCodecError {}

/// Encodes `input` as an RFC 7541/9204 prefixed string (optionally Huffman-compressed when shorter) into any [`ByteSink`].
#[inline]
pub fn encode_string_prefixed<S: ByteSink + ?Sized>(input: &[u8], prefix_bits: u8, h_bit_mask: u8, first_byte_prefix: u8, use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
    if use_huffman && input.len() > 1 {
        if input.len() <= 128 {
            let mut tmp = [0u8; 128];
            if let Some(hlen) = huffman::huffman_encode_into_slice(input, &mut tmp[..input.len() - 1]) {
                prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, out)?;
                return out.try_extend_from_slice(&tmp[..hlen]);
            }
        } else {
            let hlen = huffman::huffman_encoded_len(input);
            if hlen < input.len() {
                prefixed_int::encode_into(hlen as u64, prefix_bits, first_byte_prefix | h_bit_mask, out)?;
                return huffman::huffman_encode_into(input, out);
            }
        }
    }
    prefixed_int::encode_into(input.len() as u64, prefix_bits, first_byte_prefix, out)?;
    out.try_extend_from_slice(input)
}

/// Decodes an RFC 7541/9204 prefixed string from `buf` into `out`, enforcing `max_out_len` and returning bytes consumed.
#[cfg(feature = "alloc")]
#[inline]
pub fn decode_string_prefixed(buf: &[u8], prefix_bits: u8, h_bit_mask: u8, out: &mut Vec<u8>, max_out_len: usize) -> Result<usize, StringCodecError> {
    let &first = buf.first().ok_or(StringCodecError::Incomplete)?;
    let (len_u64, int_len) = prefixed_int::decode(buf, prefix_bits).map_err(|e| match e {
        prefixed_int::PrefixedIntError::Incomplete => StringCodecError::Incomplete,
        prefixed_int::PrefixedIntError::Overflow => StringCodecError::IntegerOverflow,
    })?;
    let len = usize::try_from(len_u64).map_err(|_| StringCodecError::TooLarge)?;
    let end = int_len.checked_add(len).ok_or(StringCodecError::TooLarge)?;
    bail!(buf.len() < end, StringCodecError::Incomplete);
    let raw = &buf[int_len..end];
    if (first & h_bit_mask) != 0 {
        huffman::huffman_decode(raw, out, max_out_len).map_err(|e| match e {
            huffman::HuffmanError::InvalidCode => StringCodecError::InvalidHuffman,
            huffman::HuffmanError::OutputTooLarge => StringCodecError::TooLarge,
        })?;
    } else {
        bail!(out.len().saturating_add(raw.len()) > max_out_len, StringCodecError::TooLarge);
        out.extend_from_slice(raw);
    }
    Ok(end)
}

/// Fast non-cryptographic 64-bit hash over a byte slice for HPACK/QPACK lookup tables.
#[inline(always)]
pub const fn fast_hash_slice(s: &[u8]) -> u64 {
    let len = s.len();
    let w = if len >= 8 {
        let a = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        let o = len - 8;
        let b = u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]]);
        a ^ b
    } else if len >= 4 {
        let a = u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64;
        let o = len - 4;
        let b = u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]) as u64;
        a ^ (b << 32)
    } else if len > 0 {
        (s[0] as u64) | ((s[len - 1] as u64) << 8)
    } else {
        0
    };
    let h = (w ^ (len as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^ (h >> 32)
}

/// Fast non-cryptographic 64-bit hash over a `(name, value)` pair for HPACK/QPACK exact lookup tables.
#[inline(always)]
pub const fn fast_hash_pair(name: &[u8], value: &[u8]) -> u64 {
    let (nl, vl) = (name.len(), value.len());
    let mut h = (nl as u64) | ((vl as u64) << 16);
    if nl > 0 {
        h ^= ((name[0] as u64) << 32) ^ ((name[nl - 1] as u64) << 40);
    }
    if vl > 0 {
        h ^= ((value[0] as u64) << 48) ^ ((value[vl - 1] as u64) << 56);
        if vl >= 4 {
            h ^= u32::from_le_bytes([value[0], value[1], value[vl - 2], value[vl - 1]]) as u64;
        }
    }
    let m = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    m ^ (m >> 32)
}

/// RFC 7541 §4.1 / RFC 9204 §3.2.1 per-entry dynamic table overhead in bytes.
pub const DYNAMIC_ENTRY_OVERHEAD: usize = 32;

/// Inline byte buffer capacity for [`FieldBlock`] (plus 32-byte padding = 544 bytes total).
#[cfg(feature = "alloc")]
pub const FIELD_BLOCK_INLINE_BUF: usize = 512;
/// Padding tail in [`FieldBlock`]'s inline buffer for branchless 16/32-byte padded copies.
#[cfg(feature = "alloc")]
pub const FIELD_BLOCK_INLINE_PAD: usize = 32;
/// Inline header span capacity for [`FieldBlock`].
#[cfg(feature = "alloc")]
pub const FIELD_BLOCK_INLINE_HDRS: usize = 24;

#[cold]
#[inline(never)]
fn copy_long_cold(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    if len <= 64 {
        dst[..32].copy_from_slice(&src[..32]);
        dst[len - 32..len].copy_from_slice(&src[len - 32..len]);
    } else {
        dst[..len].copy_from_slice(src);
    }
}

/// Copies `src` into `dst[..src.len()]` using inline fixed-width overlapping copies for `<= 32` bytes,
/// avoiding `memcpy@PLT` calls and caller-saved register clobbers in hot loops.
#[inline(always)]
pub(crate) fn copy_short_inline(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    if len <= 16 {
        if len >= 8 {
            dst[..8].copy_from_slice(&src[..8]);
            dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
        } else if len >= 4 {
            dst[..4].copy_from_slice(&src[..4]);
            dst[len - 4..len].copy_from_slice(&src[len - 4..len]);
        } else if len > 0 {
            dst[0] = src[0];
            dst[len >> 1] = src[len >> 1];
            dst[len - 1] = src[len - 1];
        }
    } else if len <= 32 {
        dst[..16].copy_from_slice(&src[..16]);
        dst[len - 16..len].copy_from_slice(&src[len - 16..len]);
    } else {
        copy_long_cold(dst, src);
    }
}

/// Copies `len` bytes from `src[src_off..]` into `dst[dst_off..]` using padded 16/32-byte chunks when both buffers have 32-byte tail padding.
#[inline(always)]
pub fn copy_short_padded(dst: &mut [u8], dst_off: usize, src: &[u8], src_off: usize, len: usize) {
    if len <= 16 {
        dst[dst_off..dst_off + 16].copy_from_slice(&src[src_off..src_off + 16]);
    } else if len <= 32 {
        dst[dst_off..dst_off + 32].copy_from_slice(&src[src_off..src_off + 32]);
    } else {
        copy_long_cold(&mut dst[dst_off..dst_off + len], &src[src_off..src_off + len]);
    }
}

/// Reusable inline-first scratch buffer for decoded HPACK/QPACK field blocks.
///
/// Stores up to 512 header bytes (`[u8; 544]` with 32-byte copy padding) and 24 [`Header`] spans
/// inline with zero heap allocations on construction, spilling lazily to `Vec` only on overflow.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct FieldBlock {
    inline_buf: [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
    inline_buf_len: usize,
    heap_buf: Vec<u8>,
    inline_headers: [Header; FIELD_BLOCK_INLINE_HDRS],
    inline_hdr_len: usize,
    heap_headers: Vec<Header>,
    static_name_mask: u64,
    static_val_mask: u64,
    never_indexed_mask: u64,
    never_indexed_extra: Vec<u64>,
}

#[cfg(feature = "alloc")]
impl Default for FieldBlock {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "alloc")]
impl FieldBlock {
    /// Creates an empty [`FieldBlock`] backed purely by inline storage (zero heap allocations).
    #[inline]
    pub const fn new() -> Self {
        Self {
            inline_buf: [0u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD],
            inline_buf_len: 0,
            heap_buf: Vec::new(),
            inline_headers: [Header { name: Span { off: 0, len: 0 }, value: Span { off: 0, len: 0 } }; FIELD_BLOCK_INLINE_HDRS],
            inline_hdr_len: 0,
            heap_headers: Vec::new(),
            static_name_mask: 0,
            static_val_mask: 0,
            never_indexed_mask: 0,
            never_indexed_extra: Vec::new(),
        }
    }

    /// Clears stored bytes, headers, and provenance masks while retaining any heap capacity.
    #[inline]
    pub fn clear(&mut self) {
        (self.inline_buf_len, self.inline_hdr_len, self.static_name_mask, self.static_val_mask, self.never_indexed_mask) = (0, 0, 0, 0, 0);
        if !self.heap_buf.is_empty() {
            self.heap_buf.clear();
        }
        if !self.heap_headers.is_empty() {
            self.heap_headers.clear();
        }
        if !self.never_indexed_extra.is_empty() {
            self.never_indexed_extra.clear();
        }
    }

    /// Returns the contiguous backing byte buffer.
    #[inline(always)]
    pub fn buffer(&self) -> &[u8] {
        if self.heap_buf.is_empty() {
            &self.inline_buf[..self.inline_buf_len]
        } else {
            &self.heap_buf
        }
    }

    /// Returns the decoded [`Header`] span slice.
    #[inline(always)]
    pub fn headers(&self) -> &[Header] {
        if self.heap_headers.is_empty() {
            &self.inline_headers[..self.inline_hdr_len]
        } else {
            &self.heap_headers
        }
    }

    /// Returns the number of decoded headers.
    #[inline(always)]
    pub fn len(&self) -> usize {
        if self.heap_headers.is_empty() {
            self.inline_hdr_len
        } else {
            self.heap_headers.len()
        }
    }

    /// Returns `true` if no headers are stored.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns static-table provenance bitmasks `(static_name_mask, static_val_mask)`.
    #[inline(always)]
    pub const fn static_masks(&self) -> (u64, u64) {
        (self.static_name_mask, self.static_val_mask)
    }

    /// Returns `true` if the decoded header at `index` had the never-indexed flag set.
    #[inline]
    pub fn is_never_indexed(&self, index: usize) -> bool {
        if index >= self.len() {
            false
        } else if index < 64 {
            (self.never_indexed_mask & (1u64 << index)) != 0
        } else {
            self.never_indexed_extra.get((index - 64) >> 6).is_some_and(|&w| (w & (1u64 << ((index - 64) & 63))) != 0)
        }
    }

    /// Returns `(name, value)` byte slices for header `index`.
    #[inline]
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let h = self.headers().get(index)?;
        let buf = self.buffer();
        Some((h.name.as_slice(buf), h.value.as_slice(buf)))
    }

    /// Iterates over decoded `(name, value)` byte slices.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let buf = self.buffer();
        self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf)))
    }

    /// Iterates over decoded `(name, value, never_indexed)` tuples.
    #[inline]
    pub fn iter_with_flags(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        let buf = self.buffer();
        self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
    }

    #[cold]
    #[inline(never)]
    fn spill_buf(&mut self, extra: usize) {
        self.heap_buf.reserve(self.inline_buf_len + extra);
        self.heap_buf.extend_from_slice(&self.inline_buf[..self.inline_buf_len]);
    }

    #[cold]
    #[inline(never)]
    fn spill_headers(&mut self) {
        self.heap_headers.reserve(FIELD_BLOCK_INLINE_HDRS * 2);
        self.heap_headers.extend_from_slice(&self.inline_headers[..self.inline_hdr_len]);
    }

    #[cold]
    #[inline(never)]
    fn mark_never_indexed_extra(&mut self, idx: usize) {
        let (word, bit) = ((idx - 64) >> 6, (idx - 64) & 63);
        if self.never_indexed_extra.len() <= word {
            self.never_indexed_extra.resize(word + 1, 0);
        }
        self.never_indexed_extra[word] |= 1u64 << bit;
    }

    #[cold]
    #[inline(never)]
    fn append_bytes_heap(&mut self, bytes: &[u8]) -> Span {
        if self.heap_buf.is_empty() {
            self.spill_buf(bytes.len());
        }
        let start = self.heap_buf.len();
        self.heap_buf.extend_from_slice(bytes);
        Span { off: start as u32, len: bytes.len() as u32 }
    }

    /// Appends raw bytes to the backing buffer, spilling to heap only if inline capacity is exceeded.
    #[inline(always)]
    pub fn append_bytes(&mut self, bytes: &[u8]) -> Span {
        let len = bytes.len();
        if self.heap_buf.is_empty() {
            let start = self.inline_buf_len;
            if start + len <= FIELD_BLOCK_INLINE_BUF {
                if len <= 32 {
                    copy_short_inline(&mut self.inline_buf[start..start + len], bytes);
                } else {
                    self.inline_buf[start..start + len].copy_from_slice(bytes);
                }
                self.inline_buf_len = start + len;
                return Span { off: start as u32, len: len as u32 };
            }
        }
        self.append_bytes_heap(bytes)
    }

    #[cold]
    #[inline(never)]
    fn push_span_header_slow(&mut self, hdr: Header, static_name: bool, static_val: bool, never_indexed: bool) {
        let idx = if self.heap_headers.is_empty() {
            let i = self.inline_hdr_len;
            self.spill_headers();
            self.heap_headers.push(hdr);
            i
        } else {
            let i = self.heap_headers.len();
            self.heap_headers.push(hdr);
            i
        };
        if idx < 64 {
            self.static_name_mask |= u64::from(static_name) << idx;
            self.static_val_mask |= u64::from(static_val) << idx;
            self.never_indexed_mask |= u64::from(never_indexed) << idx;
        } else if never_indexed {
            self.mark_never_indexed_extra(idx);
        }
    }

    /// Appends a pre-built [`Header`] span and updates static/never-indexed provenance masks.
    #[inline(always)]
    pub fn push_span_header(&mut self, hdr: Header, static_name: bool, static_val: bool, never_indexed: bool) {
        let i = self.inline_hdr_len;
        if self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
            self.inline_headers[i] = hdr;
            self.inline_hdr_len = i + 1;
            self.static_name_mask |= u64::from(static_name) << i;
            self.static_val_mask |= u64::from(static_val) << i;
            self.never_indexed_mask |= u64::from(never_indexed) << i;
            return;
        }
        self.push_span_header_slow(hdr, static_name, static_val, never_indexed);
    }

    /// Appends a `(name, value)` pair with explicit static and never-indexed provenance flags.
    #[inline(always)]
    pub fn push_with_flags(&mut self, name: &[u8], value: &[u8], static_name: bool, static_val: bool, never_indexed: bool) {
        let (ns, vs) = (self.append_bytes(name), self.append_bytes(value));
        self.push_span_header(Header { name: ns, value: vs }, static_name, static_val, never_indexed);
    }

    /// Appends a `(name, value)` pair with default (non-static, indexable) flags.
    #[inline]
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.push_with_flags(name, value, false, false, false);
    }

    #[cold]
    #[inline(never)]
    fn push_packed_pair_slow(&mut self, pair: &[u8], name_len: usize, static_name: bool, static_val: bool, never_indexed: bool) {
        let val_len = pair.len() - name_len;
        let start = self.append_bytes(pair).off;
        self.push_span_header(Header { name: Span { off: start, len: name_len as u32 }, value: Span { off: start + name_len as u32, len: val_len as u32 } }, static_name, static_val, never_indexed);
    }

    /// Appends a contiguous `pair` (`name || value`) split at `name_len` with provenance flags.
    #[inline(always)]
    pub fn push_packed_pair(&mut self, pair: &[u8], name_len: usize, static_name: bool, static_val: bool, never_indexed: bool) {
        let len = pair.len();
        let val_len = len - name_len;
        let i = self.inline_hdr_len;
        let start = self.inline_buf_len;
        if self.heap_buf.is_empty() && start + len <= FIELD_BLOCK_INLINE_BUF && self.heap_headers.is_empty() && i < FIELD_BLOCK_INLINE_HDRS {
            copy_short_inline(&mut self.inline_buf[start..start + len], pair);
            self.inline_buf_len = start + len;
            self.inline_headers[i] = Header { name: Span { off: start as u32, len: name_len as u32 }, value: Span { off: (start + name_len) as u32, len: val_len as u32 } };
            self.inline_hdr_len = i + 1;
            self.static_name_mask |= u64::from(static_name) << i;
            self.static_val_mask |= u64::from(static_val) << i;
            self.never_indexed_mask |= u64::from(never_indexed) << i;
            return;
        }
        self.push_packed_pair_slow(pair, name_len, static_name, static_val, never_indexed);
    }

    /// Appends `(name, val_prefix || value)` directly into the backing buffer.
    #[inline]
    pub fn push_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Header {
        let ns = self.append_bytes(name);
        let vs = if val_prefix.is_empty() {
            self.append_bytes(value)
        } else {
            let p = self.append_bytes(val_prefix);
            let v = self.append_bytes(value);
            Span { off: p.off, len: p.len + v.len }
        };
        let hdr = Header { name: ns, value: vs };
        self.push_span_header(hdr, false, false, false);
        hdr
    }

    /// Appends `(name.to_ascii_lowercase(), value)` directly into the backing buffer.
    #[inline]
    pub fn push_lower_name(&mut self, name: &[u8], value: &[u8]) -> Header {
        let ns = self.append_bytes(name);
        if self.heap_buf.is_empty() {
            self.inline_buf[ns.as_range()].make_ascii_lowercase();
        } else {
            self.heap_buf[ns.as_range()].make_ascii_lowercase();
        }
        let vs = self.append_bytes(value);
        let hdr = Header { name: ns, value: vs };
        self.push_span_header(hdr, false, false, false);
        hdr
    }

    #[cold]
    #[inline(never)]
    fn decode_huffman_heap(&mut self, raw: &[u8], max_add: usize, max_possible: usize) -> Result<Span, StringCodecError> {
        if self.heap_buf.is_empty() {
            self.spill_buf(max_possible);
        }
        let start = self.heap_buf.len();
        huffman::huffman_decode(raw, &mut self.heap_buf, start.saturating_add(max_add)).map_err(|e| match e {
            huffman::HuffmanError::InvalidCode => StringCodecError::InvalidHuffman,
            huffman::HuffmanError::OutputTooLarge => StringCodecError::TooLarge,
        })?;
        Ok(Span { off: start as u32, len: (self.heap_buf.len() - start) as u32 })
    }

    /// Decodes an RFC 7541/9204 prefixed string directly into this [`FieldBlock`], returning `(span, bytes_consumed)`.
    #[inline(always)]
    pub fn decode_string_into<const PREFIX_BITS: u8, const H_BIT_MASK: u8>(&mut self, buf: &[u8], max_add: usize) -> Result<(Span, usize), StringCodecError> {
        let &first = buf.first().ok_or(StringCodecError::Incomplete)?;
        let is_huff = (first & H_BIT_MASK) != 0;
        let mask: u8 = if PREFIX_BITS == 8 { 0xff } else { (1u8 << PREFIX_BITS) - 1 };
        let low = first & mask;
        let (len, int_len) = if low < mask {
            (low as usize, 1)
        } else {
            let (len_u64, n) = prefixed_int::decode(buf, PREFIX_BITS).map_err(|e| match e {
                prefixed_int::PrefixedIntError::Incomplete => StringCodecError::Incomplete,
                prefixed_int::PrefixedIntError::Overflow => StringCodecError::IntegerOverflow,
            })?;
            (usize::try_from(len_u64).map_err(|_| StringCodecError::TooLarge)?, n)
        };
        let end = int_len.checked_add(len).ok_or(StringCodecError::TooLarge)?;
        bail!(buf.len() < end, StringCodecError::Incomplete);
        let raw = &buf[int_len..end];
        if !is_huff {
            bail!(raw.len() > max_add, StringCodecError::TooLarge);
            return Ok((self.append_bytes(raw), end));
        }
        let max_possible = raw.len().saturating_mul(8) / 5;
        if self.heap_buf.is_empty() {
            let start = self.inline_buf_len;
            if start + max_possible <= FIELD_BLOCK_INLINE_BUF {
                let cap = max_add.min(FIELD_BLOCK_INLINE_BUF - start);
                let n = huffman::huffman_decode_into_slice(raw, &mut self.inline_buf[start..start + cap]).map_err(|e| match e {
                    huffman::HuffmanError::InvalidCode => StringCodecError::InvalidHuffman,
                    huffman::HuffmanError::OutputTooLarge => StringCodecError::TooLarge,
                })?;
                self.inline_buf_len = start + n;
                return Ok((Span { off: start as u32, len: n as u32 }, end));
            }
        }
        Ok((self.decode_huffman_heap(raw, max_add, max_possible)?, end))
    }
}

/// Entry metadata stored inside [`DynamicArena`]'s power-of-2 ring buffer.
#[cfg(feature = "alloc")]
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

#[cfg(feature = "alloc")]
impl<M: Copy + Default> ArenaEntry<M> {
    /// Returns the RFC 7541/9204 entry size (`name_len + val_len + 32`).
    #[inline(always)]
    pub const fn size(self) -> usize {
        (self.name_len as usize) + (self.val_len as usize) + DYNAMIC_ENTRY_OVERHEAD
    }
}

/// Shared flat-arena FIFO ring buffer for HPACK and QPACK dynamic tables.
///
/// Supports O(1) newest-first (HPACK) and absolute/oldest-first (QPACK) indexing,
/// lazy `copy_within` compaction, per-entry metadata `M` (e.g. QPACK `ref_count`),
/// and safe self-referential inserts (`insert_from_self`) without self-eviction panics.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct DynamicArena<M: Copy + Default = u32> {
    buf: Vec<u8>,
    entries: Vec<ArenaEntry<M>>,
    head: usize,
    count: usize,
    size: usize,
    capacity: usize,
    inserted: u64,
    dropped: u64,
}

#[cfg(feature = "alloc")]
impl<M: Copy + Default> DynamicArena<M> {
    /// Creates an empty [`DynamicArena`] with `capacity` bytes.
    #[inline]
    pub const fn new(capacity: usize) -> Self {
        Self { buf: Vec::new(), entries: Vec::new(), head: 0, count: 0, size: 0, capacity, inserted: 0, dropped: 0 }
    }

    /// Returns the current byte size of resident entries (including 32-byte RFC overhead each).
    #[inline(always)]
    pub const fn size(&self) -> usize {
        self.size
    }
    /// Returns the active capacity in bytes.
    #[inline(always)]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
    /// Returns the number of resident entries.
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Returns `true` if no entries are resident.
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Returns the total number of entries ever inserted.
    #[inline(always)]
    pub const fn insert_count(&self) -> u64 {
        self.inserted
    }
    /// Returns the total number of entries evicted.
    #[inline(always)]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped
    }
    /// Returns the raw backing byte arena.
    #[inline(always)]
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    /// Updates `capacity` and evicts oldest entries until `size <= new_capacity`.
    #[inline]
    pub fn set_capacity(&mut self, new_capacity: usize) {
        self.capacity = new_capacity;
        self.evict_to(new_capacity);
    }

    /// Clears all resident entries while keeping `capacity` and monotonic `inserted` count.
    #[inline]
    pub fn clear(&mut self) {
        self.dropped += self.count as u64;
        (self.count, self.head, self.size) = (0, 0, 0);
        self.buf.clear();
    }

    /// Looks up metadata by newest-first index (`0` = most recently inserted, HPACK style).
    #[inline(always)]
    pub fn get_newest_meta(&self, newest_idx: usize) -> Option<ArenaEntry<M>> {
        if newest_idx >= self.count {
            return None;
        }
        let oldest_idx = self.count - 1 - newest_idx;
        Some(self.entries[self.head.wrapping_add(oldest_idx) & (self.entries.len() - 1)])
    }

    /// Looks up `(name, value)` by newest-first index (`0` = most recently inserted, HPACK style).
    #[inline]
    pub fn get_newest(&self, newest_idx: usize) -> Option<(&[u8], &[u8])> {
        let e = self.get_newest_meta(newest_idx)?;
        let (s, nl) = (e.off as usize, e.name_len as usize);
        let kv = self.buf.get(s..s + nl + e.val_len as usize)?;
        Some((&kv[..nl], &kv[nl..]))
    }

    /// Looks up contiguous `(name_and_value, name_len, meta)` by newest-first index.
    #[inline(always)]
    pub fn get_newest_packed(&self, newest_idx: usize) -> Option<(&[u8], usize, M)> {
        let e = self.get_newest_meta(newest_idx)?;
        let (s, nl) = (e.off as usize, e.name_len as usize);
        Some((&self.buf[s..s + nl + e.val_len as usize], nl, e.meta))
    }

    /// Looks up metadata by oldest-first relative index (`0` = oldest resident entry).
    #[inline(always)]
    pub fn get_oldest_meta(&self, oldest_idx: usize) -> Option<ArenaEntry<M>> {
        if oldest_idx >= self.count {
            return None;
        }
        Some(self.entries[self.head.wrapping_add(oldest_idx) & (self.entries.len() - 1)])
    }

    /// Looks up metadata by monotonic absolute index (`dropped_count <= abs_idx < insert_count`, QPACK style).
    #[inline(always)]
    pub fn get_absolute_meta(&self, abs_idx: u64) -> Option<ArenaEntry<M>> {
        let rel = usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?;
        self.get_oldest_meta(rel)
    }

    /// Looks up mutable metadata by monotonic absolute index (e.g. for QPACK `ref_count`).
    #[inline(always)]
    pub fn meta_mut_absolute(&mut self, abs_idx: u64) -> Option<&mut M> {
        let rel = usize::try_from(abs_idx.checked_sub(self.dropped)?).ok()?;
        if rel >= self.count {
            return None;
        }
        let slot = self.head.wrapping_add(rel) & (self.entries.len() - 1);
        Some(&mut self.entries[slot].meta)
    }

    /// Looks up `(name, value)` by monotonic absolute index.
    #[inline]
    pub fn get_absolute(&self, abs_idx: u64) -> Option<(&[u8], &[u8])> {
        let e = self.get_absolute_meta(abs_idx)?;
        let (s, nl) = (e.off as usize, e.name_len as usize);
        let kv = self.buf.get(s..s + nl + e.val_len as usize)?;
        Some((&kv[..nl], &kv[nl..]))
    }

    /// Looks up contiguous `(name_and_value, name_len, val_len)` by monotonic absolute index.
    #[inline(always)]
    pub fn get_absolute_packed(&self, abs_idx: u64) -> Option<(&[u8], usize, usize)> {
        let e = self.get_absolute_meta(abs_idx)?;
        let (s, nl, vl) = (e.off as usize, e.name_len as usize, e.val_len as usize);
        Some((&self.buf[s..s + nl + vl], nl, vl))
    }

    /// Iterates resident [`ArenaEntry`] items from oldest to newest.
    #[inline]
    pub fn iter_oldest_to_newest(&self) -> impl Iterator<Item = ArenaEntry<M>> + '_ {
        let mask = self.entries.len().wrapping_sub(1);
        (0..self.count).map(move |i| self.entries[self.head.wrapping_add(i) & mask])
    }

    #[cold]
    #[inline(never)]
    fn grow_entries(&mut self) {
        let new_cap = (self.entries.len() * 2).max(16);
        let mut next = vec![ArenaEntry::<M>::default(); new_cap];
        if self.count > 0 {
            let tail = self.entries.len() - self.head;
            if tail >= self.count {
                next[..self.count].copy_from_slice(&self.entries[self.head..self.head + self.count]);
            } else {
                next[..tail].copy_from_slice(&self.entries[self.head..]);
                next[tail..self.count].copy_from_slice(&self.entries[..self.count - tail]);
            }
        }
        self.entries = next;
        self.head = 0;
    }

    #[cold]
    #[inline(never)]
    fn compact(&mut self, dead: usize) {
        self.buf.copy_within(dead.., 0);
        self.buf.truncate(self.buf.len() - dead);
        let mask = self.entries.len() - 1;
        for i in 0..self.count {
            self.entries[self.head.wrapping_add(i) & mask].off -= dead as u32;
        }
    }

    fn evict_entries_to(&mut self, limit: usize) {
        let mask = self.entries.len().wrapping_sub(1);
        while self.size > limit && self.count > 0 {
            let old = self.entries[self.head];
            self.head = self.head.wrapping_add(1) & mask;
            self.count -= 1;
            self.size -= old.size();
            self.dropped += 1;
        }
    }

    /// Evicts oldest entries until `self.size <= limit`, clearing the arena buffer if empty.
    pub fn evict_to(&mut self, limit: usize) {
        self.evict_entries_to(limit);
        if self.count == 0 {
            self.buf.clear();
            self.head = 0;
        }
    }

    #[inline]
    fn push_entry(&mut self, off: u32, name_len: usize, val_len: usize, entry_size: usize, meta: M) -> u64 {
        if self.count == self.entries.len() {
            self.grow_entries();
        }
        let slot = self.head.wrapping_add(self.count) & (self.entries.len() - 1);
        self.entries[slot] = ArenaEntry { off, name_len: name_len as u32, val_len: val_len as u32, meta };
        self.count += 1;
        self.size += entry_size;
        let abs = self.inserted;
        self.inserted += 1;
        abs
    }

    /// Inserts `(name, value)` with `meta`, evicting oldest entries as needed.
    ///
    /// Returns `Some(abs_idx)` on success, or `None` if `entry_size > capacity` (in which case
    /// `clear_on_oversize` controls whether the table is cleared per RFC 7541 §4.4 vs left intact per RFC 9204).
    #[inline]
    pub fn insert(&mut self, name: &[u8], value: &[u8], meta: M, clear_on_oversize: bool) -> Option<u64> {
        let entry_size = name.len().saturating_add(value.len()).saturating_add(DYNAMIC_ENTRY_OVERHEAD);
        if entry_size > self.capacity {
            if clear_on_oversize {
                self.clear();
            }
            return None;
        }
        if self.size + entry_size > self.capacity {
            self.evict_to(self.capacity - entry_size);
        }
        if self.count > 0 {
            let dead = self.entries[self.head].off as usize;
            if dead >= self.capacity && dead > 0 {
                self.compact(dead);
            }
        }
        if u32::try_from(self.buf.len()).is_err() || u32::try_from(name.len()).is_err() || u32::try_from(value.len()).is_err() {
            return None;
        }
        if self.buf.capacity() == 0 {
            self.buf.reserve(self.capacity.min(512));
        }
        let off = self.buf.len() as u32;
        self.buf.reserve(name.len() + value.len());
        self.buf.extend_from_slice(name);
        self.buf.extend_from_slice(value);
        Some(self.push_entry(off, name.len(), value.len(), entry_size, meta))
    }

    /// Inserts a new entry copying name (and optionally value) from an existing resident entry at
    /// encoder-relative index `rel_idx` (`abs = insert_count - rel_idx - 1`).
    ///
    /// Copies source bytes BEFORE eviction so self-eviction never invalidates or panics.
    pub fn insert_from_self(&mut self, rel_idx: u64, override_val: Option<&[u8]>, meta: M) -> Option<u64> {
        let abs = self.inserted.checked_sub(rel_idx.checked_add(1)?)?;
        let src = self.get_absolute_meta(abs)?;
        let (name_len, val_len) = (src.name_len as usize, override_val.map_or(src.val_len as usize, <[u8]>::len));
        let entry_size = name_len.saturating_add(val_len).saturating_add(DYNAMIC_ENTRY_OVERHEAD);
        if entry_size > self.capacity || u32::try_from(name_len).is_err() || u32::try_from(val_len).is_err() {
            return None;
        }
        let (src_start, dst_off) = (src.off as usize, self.buf.len());
        self.buf.reserve(name_len + val_len);
        self.buf.extend_from_within(src_start..src_start + name_len);
        match override_val {
            Some(v) => self.buf.extend_from_slice(v),
            None => self.buf.extend_from_within(src_start + name_len..src_start + name_len + val_len),
        }
        self.evict_entries_to(self.capacity - entry_size);
        let new_off = if self.count == 0 {
            self.buf.copy_within(dst_off.., 0);
            self.buf.truncate(name_len + val_len);
            self.head = 0;
            0usize
        } else {
            let dead = self.entries[self.head].off as usize;
            if dead >= self.capacity && dead > 0 {
                self.compact(dead);
                dst_off - dead
            } else {
                dst_off
            }
        };
        let off = u32::try_from(new_off).ok()?;
        Some(self.push_entry(off, name_len, val_len, entry_size, meta))
    }
}

/// Shared 2-way set-associative O(1) hash index for HPACK and QPACK dynamic tables.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct TwoWayIndex {
    buckets: Vec<[u64; 2]>,
    bucket_count: usize,
}

#[cfg(feature = "alloc")]
impl TwoWayIndex {
    /// Creates an empty, lazily allocated [`TwoWayIndex`] with `bucket_count` (must be a power of 2).
    #[inline]
    pub const fn new(bucket_count: usize) -> Self {
        Self { buckets: Vec::new(), bucket_count }
    }

    /// Returns `true` if no entries have been indexed yet.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Clears all indexed tags while retaining allocation.
    #[inline]
    pub fn clear(&mut self) {
        self.buckets.fill([0, 0]);
    }

    /// Inserts `tag` (non-zero, e.g. `abs_idx + 1`) into the 2-way bucket selected by `hash`.
    #[inline(always)]
    pub fn insert(&mut self, hash: usize, tag: u64) {
        if self.buckets.is_empty() {
            self.buckets.resize(self.bucket_count, [0, 0]);
        }
        let b = hash & (self.bucket_count - 1);
        self.buckets[b] = [tag, self.buckets[b][0]];
    }

    /// Returns the 2 candidate tags `[newest, older]` for `hash` (or `[0, 0]` if empty).
    #[inline(always)]
    pub fn get(&self, hash: usize) -> [u64; 2] {
        if self.buckets.is_empty() {
            return [0, 0];
        }
        self.buckets[hash & (self.bucket_count - 1)]
    }
}
