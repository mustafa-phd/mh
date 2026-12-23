//! Standalone, zero-dependency, `no_std`-capable HTTP/1.x head security validator.
//!
//! # Request validation, `SecureConfig`, and `ConnectionSignals`
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_request_headers_strict};
//! let raw = b"GET /ws HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
//! let hs = [
//!     Header { name: Span { off: 18, len: 4 }, value: Span { off: 24, len: 6 } },
//!     Header { name: Span { off: 32, len: 10 }, value: Span { off: 44, len: 19 } },
//!     Header { name: Span { off: 65, len: 7 }, value: Span { off: 74, len: 9 } },
//! ];
//! let cfg = SecureConfig::new().with_max_headers(32).with_max_content_length(1 << 20);
//! let m = validate_request_headers_strict(raw, &hs, &cfg, Some(Span { off: 4, len: 3 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
//! assert!(m.should_keep_alive_request(1) && m.is_protocol_upgrade());
//! ```
//!
//! # Response validation and RFC 9110 framing
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_response_headers};
//! let cfg = SecureConfig::new();
//! let r = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
//! let rh = [Header { name: Span { off: 17, len: 14 }, value: Span { off: 33, len: 1 } }];
//! let rm = validate_response_headers(r, &rh, &cfg, 1, Some(200)).unwrap();
//! assert_eq!((rm.content_length, rm.should_keep_alive_response(1, Some(200))), (Some(4), true));
//! let r304 = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n";
//! let rh304 = [Header { name: Span { off: 27, len: 14 }, value: Span { off: 43, len: 2 } }];
//! let m304 = validate_response_headers(r304, &rh304, &cfg, 1, Some(304)).unwrap();
//! assert_eq!((m304.content_length, m304.should_keep_alive_response(1, Some(304))), (Some(42), true));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

macro_rules! pub_structs {
    ($($(#[$a:meta])* struct $n:ident { $($f:ident: $t:ty),* } impl { $($m:item)* })*) => {
        $($(#[$a])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $n { $(pub $f: $t,)* } impl $n { $($m)* })*
    };
}
pub_structs! {
    /// Byte span (`off`, `len`) into the caller's buffer (8 bytes, `#[repr(C)]`).
    #[repr(C)] #[derive(Default)] struct Span { off: u32, len: u32 } impl {
        /// Returns the byte slice covered by this span in `buf`.
        #[inline] pub fn as_slice(self, buf: &[u8]) -> &[u8] { &buf[self.as_range()] }
        /// Returns the byte slice covered by this span in `buf`, or `None` if out of bounds.
        #[inline] pub fn get(self, buf: &[u8]) -> Option<&[u8]> { buf.get(self.off as usize..(self.off as usize).checked_add(self.len as usize)?) }
        /// Returns `true` when this span has zero length.
        #[inline] pub const fn is_empty(self) -> bool { self.len == 0 }
        /// Returns the `start..end` byte index range of this span.
        #[inline] pub fn as_range(self) -> core::ops::Range<usize> { let s = self.off as usize; s..s.checked_add(self.len as usize).expect("span range overflow") }
    }
    /// One parsed header as name/value spans.
    #[repr(C)] #[derive(Default)] struct Header { name: Span, value: Span } impl {}
    /// Framing metadata returned by secure head validators.
    struct SecureMetadata { content_length: Option<u64>, is_chunked: bool, host: Option<Span>, upgrade: Option<Span>, h2c_upgrade: bool, connection: ConnectionSignals } impl {
        /// Returns `true` when the request connection should persist for HTTP minor version `v`.
        pub const fn should_keep_alive_request(&self, v: u8) -> bool { self.connection.persists(v) }
        /// Returns `true` when the response connection should persist for version `v` and status `s`.
        pub const fn should_keep_alive_response(&self, v: u8, s: Option<u16>) -> bool { self.connection.persists(v) && (self.content_length.is_some() || self.is_chunked || matches!(s, Some(c) if no_body_status(c))) }
        /// Returns `true` when both `Upgrade` and `Connection: upgrade` are present.
        pub const fn is_protocol_upgrade(&self) -> bool { self.upgrade.is_some() && self.connection.has_upgrade() }
    }
    /// `Complete` payload of `parse_request_secure`.
    struct SecureOutcome { consumed: usize, method: Span, path: Span, version: u8, header_count: usize, content_length: Option<u64>, is_chunked: bool, host: Option<Span>, upgrade: Option<Span>, h2c_upgrade: bool, connection: ConnectionSignals } impl {
        /// Returns `true` when the request connection should persist.
        pub const fn should_keep_alive(&self) -> bool { self.connection.persists(self.version) }
        /// Returns `true` when both `Upgrade` and `Connection: upgrade` are present.
        pub const fn is_protocol_upgrade(&self) -> bool { self.upgrade.is_some() && self.connection.has_upgrade() }
    }
    /// `Complete` payload of `parse_response_secure`.
    struct SecureResponseOutcome { consumed: usize, version: u8, code: u16, reason: Span, header_count: usize, content_length: Option<u64>, is_chunked: bool, upgrade: Option<Span>, h2c_upgrade: bool, connection: ConnectionSignals } impl {
        /// Returns `true` when `Connection` and HTTP version allow persistence for a bodyless response (e.g. `HEAD`).
        pub const fn should_keep_alive_without_body(&self) -> bool { self.connection.persists(self.version) }
        /// Returns `true` when the response connection should persist given its framing and status code.
        pub const fn should_keep_alive(&self) -> bool { self.should_keep_alive_without_body() && (self.content_length.is_some() || self.is_chunked || no_body_status(self.code)) }
        /// Returns `true` when the response is a `101 Switching Protocols` upgrade.
        pub const fn is_protocol_upgrade(&self) -> bool { self.code == 101 && self.upgrade.is_some() && self.connection.has_upgrade() }
    }
}
macro_rules! pub_enums {
    ($($(#[$a:meta])* enum $n:ident { $($v:ident $(($t:ty))?),* })*) => {
        $($(#[$a])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum $n { $($v $(($t))?,)* })*
    };
}
pub_enums! {
    /// Syntax-parse failure, mirroring `marbhttp-header::Error`.
    enum ParseError { Incomplete, Invalid, TooManyHeaders }
    /// Result of `parse_request_secure`.
    enum SecureStatus { Complete(SecureOutcome), Partial }
    /// Result of `parse_response_secure`.
    enum SecureResponseStatus { Complete(SecureResponseOutcome), Partial }
    /// Security-relevant header-name classification returned by [`classify_name`].
    enum NameKind { Other, Host, Connection, Upgrade, ContentLength, Http2Settings, TransferEncoding }
}

macro_rules! define_secure_config {
    ($($f:ident: $t:ty = $d:expr, $w:ident, $doc:literal;)*) => {
        /// Tunable fail-closed configuration for secure HTTP/1.x head validation.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct SecureConfig { $(#[doc = $doc] pub $f: $t,)* }
        impl SecureConfig {
            /// Creates a fail-closed configuration with default security limits.
            pub const fn new() -> Self { Self { $($f: $d,)* } }
            /// Returns `true` if any response leniency option is enabled.
            pub const fn has_response_leniency(&self) -> bool { self.allow_spaces_after_response_header_name || self.allow_multiple_spaces_in_response_status || self.allow_relaxed_response_header_values }
            $(#[doc = $doc] pub const fn $w(mut self, $f: $t) -> Self { self.$f = $f; self })*
        }
        impl Default for SecureConfig { fn default() -> Self { Self::new() } }
    };
}
define_secure_config! {
    max_head: usize = 65_536, with_max_head, "Maximum consumed header length in bytes (default 65,536).";
    max_headers: usize = 48, with_max_headers, "Maximum header count (default 48).";
    max_name: usize = 256, with_max_name, "Maximum header-name length in bytes (default 256).";
    max_value: usize = 65_536, with_max_value, "Maximum header-value length in bytes (default 65,536).";
    strict_no_underscores: bool = true, with_strict_no_underscores, "Reject any header name containing `_` (default true).";
    allow_te_list: bool = false, with_allow_te_list, "Accept a Transfer-Encoding list ending in a single `chunked` (default false).";
    strict_crlf: bool = true, with_strict_crlf, "Reject bare LF/CR line endings (default true).";
    max_leading_empty_lines: usize = 1, with_max_leading_empty_lines, "Maximum leading empty lines before the request line (default 1).";
    max_content_length: u64 = i64::MAX as u64, with_max_content_length, "Maximum Content-Length value (default 2^63 - 1).";
    allow_any_method: bool = false, with_allow_any_method, "Accept any token method instead of the nine known methods (default false).";
    max_target: usize = 65_536, with_max_target, "Maximum request-target length in bytes (default 65,536).";
    allow_browser_target: bool = false, with_allow_browser_target, "Accept extra unencoded printable browser target chars (default false).";
    allow_spaces_after_response_header_name: bool = false, with_allow_spaces_after_response_header_name, "Accept spaces/tabs before `:` in responses (default false).";
    allow_multiple_spaces_in_response_status: bool = false, with_allow_multiple_spaces_in_response_status, "Accept multiple SP in response status lines (default false).";
    allow_relaxed_response_header_values: bool = false, with_allow_relaxed_response_header_values, "Accept non-dangerous control bytes in response values (default false).";
}

macro_rules! define_secure_error {
    ($($(#[$a:meta])* $v:ident => $msg:literal;)*) => {
        /// Granular rejection error from secure HTTP/1.x head validation.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum SecureError { Parse(ParseError), $($(#[$a])* $v,)* }
        impl core::fmt::Display for SecureError {
            #[allow(deprecated)]
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self { Self::Parse(e) => core::fmt::Display::fmt(e, f), $(Self::$v => f.write_str($msg),)* }
            }
        }
        impl core::error::Error for SecureError { fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { if let Self::Parse(e) = self { Some(e) } else { None } } }
    };
}
define_secure_error! {
    TooLarge => "HTTP header section exceeds configured limit";
    DuplicateContentLength => "duplicate Content-Length header";
    DuplicateTransferEncoding => "duplicate Transfer-Encoding header";
    ContentLengthAndTransferEncoding => "conflicting Content-Length and Transfer-Encoding headers";
    DuplicateHost => "duplicate Host header";
    MissingHost => "missing Host header";
    #[deprecated(since = "0.1.1", note = "unused variant; no parser or validator constructs it")]
    MissingBodyLength => "missing body length header";
    UnknownMethod => "unknown HTTP method";
    MalformedMethod => "malformed HTTP method";
    HostAuthorityMismatch => "Host header does not match request-target authority";
    UnderscoreInHeaderName => "underscore not allowed in header name";
    MalformedContentLength => "malformed Content-Length header";
    ContentLengthTooLarge => "Content-Length exceeds configured maximum";
    MalformedTransferEncoding => "malformed Transfer-Encoding header";
    MalformedHost => "malformed Host header";
    MalformedRequestTarget => "malformed request-target";
    MalformedHeaderName => "malformed header name";
    MalformedHeaderValue => "malformed header value";
    BareLineEnding => "bare line ending not allowed";
    UnexpectedBody => "unexpected body framing header for method or status";
    TooManyLeadingEmptyLines => "too many leading empty lines";
    ConnectionListsFramingHeader => "Connection header lists forbidden framing header";
    TargetTooLarge => "request-target exceeds configured maximum length";
}

macro_rules! m {
    (ok $c:expr, $e:expr) => { if !$c { return Err($e); } };
    (le $t:ty, $s:expr, $o:expr) => { <$t>::from_le_bytes($s[$o..$o + core::mem::size_of::<$t>()].try_into().unwrap()) };
    (eq4 $s:expr, $o:expr, $k:expr) => { (m!(le u32, $s, $o) | 0x2020_2020) == u32::from_le_bytes(*$k) };
    (eq7 $s:expr, $a:expr, $b:expr) => { $s.len() == 7 && m!(eq4 $s, 0, $a) && m!(eq4 $s, 3, $b) };
    (eq8 $s:expr, $o:expr, $k:expr) => { (m!(le u64, $s, $o) | _swar::LOWER) == _swar::pack8($k, 0) };
    (m16 $i:ident => $e:expr) => {{ let mut r = [0u8; 16]; for $i in 0..16 { r[$i] = $e; } r }};
    (c16 $s:expr, $o:expr) => { <&_ as TryInto<&[u8; 16]>>::try_into(&$s[$o..$o + 16]).unwrap() };
    (or16 $a:expr, $b:expr) => {{ let (x, y) = ($a, $b); m!(m16 i => x[i] | y[i]) }};
    (nz $a:expr) => { u128::from_ne_bytes($a) != 0 };
    (mnz $a:expr, $l:expr) => {{ let (x, m) = ($a, LEN_MASK[$l]); m!(nz m!(m16 i => x[i] & m[i])) }};
    (bits $($n:ident = $s:expr),*) => { $(const $n: u16 = 1 << $s;)* };
    (tbl $t:ty, $d:expr, |$b:ident| $e:expr) => {{ let (mut t, mut i) = ([$d; 256], 0); while i < 256 { let $b = i as u8; t[i] = $e; i += 1; } t }};
    (items $($f:item)*) => { $($f)* };
}

m!(items
    impl core::fmt::Display for ParseError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { Self::Incomplete => "incomplete HTTP message", Self::Invalid => "invalid HTTP syntax", Self::TooManyHeaders => "too many HTTP headers" }) } }
    impl core::error::Error for ParseError {}
    /// 1-byte bitfield of `Connection` header tokens observed during validation.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)] pub struct ConnectionSignals(u8);
    impl ConnectionSignals {
        /// Returns `true` if `Connection` included `keep-alive`.
        #[inline] pub const fn has_keep_alive(self) -> bool { (self.0 & 1) != 0 }
        /// Returns `true` if `Connection` included `close`.
        #[inline] pub const fn has_close(self) -> bool { (self.0 & 2) != 0 }
        /// Returns `true` if `Connection` included `upgrade`.
        #[inline] pub const fn has_upgrade(self) -> bool { (self.0 & 4) != 0 }
        #[inline] const fn persists(self, v: u8) -> bool { !self.has_close() && (v >= 1 || self.has_keep_alive()) }
    }
    #[inline] const fn no_body_status(c: u16) -> bool { c < 200 || c == 204 || c == 304 }
    /// Case-insensitive ASCII byte equality.
    #[inline] pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool { a.eq_ignore_ascii_case(b) }
);

/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    m!(items
        pub const fn pack8(s: &[u8], at: usize) -> u64 { let (mut w, mut i) = (0u64, 0); while i < 8 { if at + i < s.len() { w |= (s[at + i] as u64) << (8 * i); } i += 1; } w }
        pub const NAME_HOST: u64 = pack8(b"host", 0);
        const CL: (u64, u64) = (pack8(b"content-length", 0), pack8(b"content-length", 6));
        const TE: (u64, u64) = (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 9));
        pub(crate) const LOWER: u64 = 0x2020_2020_2020_2020;
        const H8: u64 = 0x8080_8080_8080_8080;
        #[inline(always)] pub fn word_has_mask(w: u64, c: u8) -> u64 { let z = w ^ (c as u64 * 0x0101_0101_0101_0101); z.wrapping_sub(0x0101_0101_0101_0101) & !z & H8 }
        #[inline(always)] pub fn is_content_length_14(n: &[u8]) -> bool { n.len() == 14 && (m!(le u64, n, 0) | 0x0020_2020_2020_2020) == CL.0 && (m!(le u64, n, 6) | 0x2020_2020_2020_0020) == CL.1 }
        #[inline(always)] pub fn is_transfer_encoding_17(n: &[u8]) -> bool { n.len() == 17 && n[8] == b'-' && (m!(le u64, n, 0) | LOWER) == TE.0 && (m!(le u64, n, 9) | LOWER) == TE.1 }
    );
}

/// The RFC 9110 tchar table, used for header-name validation.
pub const TE_TOKEN_CHARS: [bool; 256] =
    m!(tbl bool, false, |b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'));
const HOST_FAST: [u8; 256] = m!(tbl u8, 0, |b| match b { b'.' => 2, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' => 1, _ => 0 });
const LEN_MASK: [[u8; 16]; 17] = {
    let (mut t, mut l) = ([[0u8; 16]; 17], 0);
    while l <= 16 {
        let mut i = 0;
        while i < l {
            (t[l][i], i) = (0xff, i + 1);
        }
        l += 1;
    }
    t
};
m!(items
    fn is_unres(b: u8) -> bool { matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=') }
    #[inline(always)] fn bad_alnum(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i] ^ b'-')) }
    #[inline(always)] fn bad_host(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i].wrapping_sub(b'-').saturating_sub(1))) }
    #[inline(always)] fn dot_mask_16(c: &[u8; 16]) -> u16 { let (d, mut mask) = (m!(m16 i => u8::from(c[i] == b'.')), 0u16); for (i, &x) in d.iter().enumerate() { mask |= (x as u16) << i; } mask }
    #[inline(always)] fn bad_val(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => c[i].wrapping_sub(0x20).saturating_sub(0x5e)) }
    #[inline(always)] fn bad_pchar(c: &[u8; 16]) -> [u8; 16] { m!(m16 i => (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(0x26).saturating_sub(25) | u8::from((c[i] | 2) == b'>')).min(c[i] ^ b'_')) }
    #[inline(always)] fn scan_ge16(v: &[u8], f: fn(&[u8; 16]) -> [u8; 16]) -> bool {
        let l = v.len();
        if l <= 32 {
            return !m!(nz if l == 16 { f(m!(c16 v, 0)) } else { m!(or16 f(m!(c16 v, 0)), f(m!(c16 v, l - 16))) });
        }
        let mut s = v;
        while s.len() >= 64 {
            let (a, b, c, d) = (f(m!(c16 s, 0)), f(m!(c16 s, 16)), f(m!(c16 s, 32)), f(m!(c16 s, 48)));
            if m!(nz m!(or16 m!(or16 a, b), m!(or16 c, d))) { return false; }
            s = &s[64..];
        }
        if s.len() >= 32 {
            if m!(nz m!(or16 f(m!(c16 s, 0)), f(m!(c16 s, 16)))) { return false; }
            s = &s[32..];
        }
        if s.len() >= 16 {
            if m!(nz f(m!(c16 s, 0))) { return false; }
            s = &s[16..];
        }
        s.is_empty() || !m!(nz f(m!(c16 v, l - 16)))
    }
    #[inline(always)] fn classify_name_kind(n: &[u8]) -> NameKind {
        use NameKind::*;
        let nl = n.len();
        if nl <= 10 {
            if nl == 4 && m!(eq4 n, 0, b"host") { return Host; }
            if nl == 10 && m!(eq8 n, 0, b"connecti") && (m!(le u16, n, 8) | 0x2020) == u16::from_le_bytes(*b"on") { return Connection; }
            if nl == 7 && m!(eq4 n, 0, b"upgr") && m!(eq4 n, 3, b"rade") { return Upgrade; }
        } else if nl == 14 {
            if _swar::is_content_length_14(n) { return ContentLength; }
            if n[4] == b'2' && n[5] == b'-' && m!(eq4 n, 0, b"http") && m!(eq8 n, 6, b"settings") { return Http2Settings; }
        } else if nl == 17 && _swar::is_transfer_encoding_17(n) {
            return TransferEncoding;
        }
        Other
    }
    #[cold] fn validate_tchar_slow(n: &[u8]) -> Result<bool, SecureError> { m!(ok n.iter().all(|&b| TE_TOKEN_CHARS[b as usize]), SecureError::MalformedHeaderName); Ok(n.contains(&b'_')) }
    #[inline(always)] fn classify_name_trusted_with<R>(b: &[u8], no: usize, nl: usize, mut on_kind: impl FnMut(NameKind) -> R) -> Option<R> {
        use NameKind::*;
        if nl == 0 { return None; }
        if nl <= 8 {
            if no + 8 > b.len() { return None; }
            let w0 = m!(le u64, b, no) & (u64::MAX >> (64 - 8 * nl));
            if _swar::word_has_mask(w0, b'_') != 0 { return None; }
            return Some(if nl == 4 && (w0 | 0x2020_2020) == _swar::NAME_HOST { on_kind(Host) }
                else if nl == 7 && (w0 | 0x0020_2020_2020_2020) == _swar::pack8(b"upgrade", 0) { on_kind(Upgrade) }
                else { on_kind(Other) });
        }
        if nl <= 16 {
            if no + 16 > b.len() { return None; }
            let (w0, w1) = (m!(le u64, b, no), m!(le u64, b, no + 8) & (u64::MAX >> (64 - 8 * (nl - 8))));
            if (_swar::word_has_mask(w0, b'_') | _swar::word_has_mask(w1, b'_')) != 0 { return None; }
            return Some(if nl == 10 && (w0 | _swar::LOWER) == _swar::pack8(b"connecti", 0) && (w1 | 0x2020) == _swar::pack8(b"on", 0) { on_kind(Connection) }
                else if nl == 14 {
                    let f1 = w1 | 0x0000_2020_2020_2020;
                    if (w0 | 0x0020_2020_2020_2020) == _swar::pack8(b"content-", 0) && f1 == _swar::pack8(b"length", 0) { on_kind(ContentLength) }
                    else if (w0 | 0x2020_0000_2020_2020) == _swar::pack8(b"http2-se", 0) && f1 == _swar::pack8(b"ttings", 0) { on_kind(Http2Settings) }
                    else { on_kind(Other) }
                } else { on_kind(Other) });
        }
        if nl == 17 {
            let (w0, w1, last) = (m!(le u64, b, no), m!(le u64, b, no + 8), b[no + 16]);
            if (_swar::word_has_mask(w0, b'_') | _swar::word_has_mask(w1, b'_')) != 0 || last == b'_' { return None; }
            return Some(if (w0 | _swar::LOWER) == _swar::pack8(b"transfer", 0) && (w1 | 0x2020_2020_2020_2000) == _swar::pack8(b"-encodin", 0) && (last | 0x20) == b'g' { on_kind(TransferEncoding) } else { on_kind(Other) });
        }
        if nl <= 32 {
            let us = m!(nz m!(m16 i => u8::from(m!(c16 b, no)[i] == b'_') | u8::from(m!(c16 b, no + nl - 16)[i] == b'_')));
            return (!us).then(|| on_kind(Other));
        }
        None
    }
    #[inline(always)] fn classify_name_trusted(b: &[u8], no: usize, nl: usize) -> (bool, NameKind) {
        if let Some(k) = classify_name_trusted_with(b, no, nl, |k| k) { return (false, k); }
        let n = &b[no..no + nl];
        let us = n.contains(&b'_');
        (us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) })
    }
    #[inline(always)] fn classify_name_core<const T: bool>(b: &[u8], no: usize, nl: usize) -> Result<(bool, NameKind), SecureError> {
        if nl == 0 { m!(ok !T, SecureError::MalformedHeaderName); return Ok((false, NameKind::Other)); }
        if !T { return Ok(classify_name_trusted(b, no, nl)); }
        let n = &b[no..no + nl];
        let us = if nl <= 16 && no + 16 <= b.len() { m!(mnz bad_alnum(m!(c16 b, no)), nl) && validate_tchar_slow(n)? }
            else if (17..=32).contains(&nl) { m!(nz m!(or16 bad_alnum(m!(c16 n, 0)), bad_alnum(m!(c16 n, nl - 16)))) && validate_tchar_slow(n)? }
            else { validate_tchar_slow(n)? };
        Ok((us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) }))
    }
    #[inline(always)] fn span_bytes(buf: &[u8], s: Span) -> Result<&[u8], SecureError> { s.get(buf).ok_or(SecureError::Parse(ParseError::Invalid)) }
    #[inline(always)] fn parse_cl_le19(v: &[u8]) -> Option<u64> { v.iter().try_fold(0u64, |n, &b| { let d = b.wrapping_sub(b'0'); (d <= 9).then_some(n * 10 + d as u64) }) }
    fn parse_port(p: &[u8]) -> bool { p.len() <= 5 && parse_cl_le19(p).is_some_and(|n| n <= 65_535) }
    /// Parses a Content-Length value (digits only, checked arithmetic; leading zeros accepted).
    #[inline] pub fn parse_content_length(v: &[u8]) -> Option<u64> {
        match v.len() {
            0 => None,
            1..=19 => parse_cl_le19(v),
            _ => v.iter().try_fold(0u64, |n, &b| { let d = b.wrapping_sub(b'0'); (d <= 9).then(|| n.checked_mul(10)?.checked_add(d as u64)).flatten() }),
        }
    }
    /// Trims SP/TAB from both ends of a span; returns `(offset, length)`.
    #[inline(always)] pub fn trim_span(buf: &[u8], off: usize, len: usize) -> (usize, usize) { let (t, s) = trim_slice(&buf[off..off + len], off); (s, t.len()) }
    #[cold] #[inline(never)] fn trim_slice_slow(sl: &[u8], off: usize) -> (&[u8], usize) {
        let ows = |b: &u8| !matches!(b, b' ' | b'\t');
        let s = sl.iter().position(ows).unwrap_or(sl.len());
        let e = sl[s..].iter().rposition(ows).map_or(s, |i| s + i + 1);
        (&sl[s..e], off + s)
    }
    #[inline(always)] fn trim_slice(mut sl: &[u8], mut off: usize) -> (&[u8], usize) {
        if let Some((&b' ', r)) = sl.split_first() { (sl, off) = (r, off + 1); }
        if sl.is_empty() { return (sl, off); }
        let (a, b) = (sl[0], sl[sl.len() - 1]);
        if (a == b' ') | (a == b'\t') | (b == b' ') | (b == b'\t') { return trim_slice_slow(sl, off); }
        (sl, off)
    }
    fn hex2_ok(s: &[u8], i: usize) -> bool { s.get(i + 1..i + 3).is_some_and(|x| x[0].is_ascii_hexdigit() && x[1].is_ascii_hexdigit()) }
);

fn ipv4_embedded(s: &[u8]) -> bool {
    let mut n = 0;
    let ok = s.split(|&b| b == b'.').all(|p| {
        n += 1;
        (1..=3).contains(&p.len()) && parse_cl_le19(p).is_some_and(|v| v <= 255)
    });
    (7..=15).contains(&s.len()) && ok && n == 4
}
fn ipv6_valid(s: &[u8]) -> bool {
    if s.is_empty() || s.contains(&b'%') {
        return false;
    }
    let (l, r) = s.windows(2).position(|w| w == b"::").map_or((s, None), |p| (&s[..p], Some(&s[p + 2..])));
    if r.is_some_and(|x| x.windows(2).any(|w| w == b"::")) {
        return false;
    }
    let mut g = 0usize;
    for (i, h) in [Some(l), r].into_iter().enumerate() {
        let Some(h) = h.filter(|x| !x.is_empty()) else { continue };
        let (lh, mut it) = (i == 1 || r.is_none(), h.split(|&b| b == b':').peekable());
        while let Some(seg) = it.next() {
            let v4 = lh && it.peek().is_none() && seg.contains(&b'.');
            let d = if v4 && ipv4_embedded(seg) {
                2
            } else if !v4 && (1..=4).contains(&seg.len()) && seg.iter().all(u8::is_ascii_hexdigit) {
                1
            } else {
                return false;
            };
            g += d;
        }
    }
    if r.is_some() {
        g < 8
    } else {
        g == 8
    }
}
#[inline(always)]
fn parse_v4_oct(s: &[u8], i: &mut usize) -> bool {
    let l = s.len();
    if *i >= l {
        return false;
    }
    let d0 = s[*i].wrapping_sub(b'0');
    if d0 > 9 {
        return false;
    }
    *i += 1;
    if d0 == 0 || *i >= l || s[*i] == b'.' {
        return true;
    }
    let d1 = s[*i].wrapping_sub(b'0');
    if d1 > 9 {
        return false;
    }
    let v = d0 as u32 * 10 + d1 as u32;
    *i += 1;
    if *i >= l || s[*i] == b'.' {
        return true;
    }
    let d2 = s[*i].wrapping_sub(b'0');
    if d2 > 9 || v * 10 + d2 as u32 > 255 {
        return false;
    }
    *i += 1;
    true
}
fn fast_canonical_ipv4(s: &[u8]) -> bool {
    let (l, mut i) = (s.len(), 0);
    (7..=15).contains(&l)
        && (0..3).all(|_| {
            parse_v4_oct(s, &mut i) && i < l && s[i] == b'.' && {
                i += 1;
                true
            }
        })
        && parse_v4_oct(s, &mut i)
        && i == l
}
#[inline(always)]
fn host_fast_ok(v: &[u8]) -> bool {
    let s = v.strip_suffix(b".").unwrap_or(v);
    let sl = s.len();
    if sl == 0 || v.len() > 63 || s[0] == b'.' || s[sl - 1] == b'.' {
        return false;
    }
    let ls = if sl < 8 {
        let (mut pd, mut ls) = (false, 0);
        for (i, &b) in s.iter().enumerate() {
            let k = HOST_FAST[b as usize];
            if k == 0 || (k == 2 && pd) {
                return false;
            }
            (pd, ls) = (k == 2, if k == 2 { i + 1 } else { ls });
        }
        ls
    } else if sl < 16 {
        let (a, b): (&[u8; 8], &[u8; 8]) = (s[..8].try_into().unwrap(), s[sl - 8..].try_into().unwrap());
        let mut p = [0u8; 16];
        p[..8].copy_from_slice(a);
        p[8..].copy_from_slice(b);
        let (da, db) = (_swar::word_has_mask(u64::from_le_bytes(*a), b'.'), _swar::word_has_mask(u64::from_le_bytes(*b), b'.'));
        if m!(nz bad_host(&p)) || ((da & (da >> 8)) | (db & (db >> 8))) != 0 {
            return false;
        }
        let (d, e) = if db != 0 { (db, sl) } else { (da, 8) };
        if d != 0 {
            e - (d.leading_zeros() as usize >> 3)
        } else {
            0
        }
    } else {
        let (mut i, mut ph, mut ld, mut le) = (0usize, 0u16, 0u16, 0usize);
        loop {
            let c = m!(c16 s, i);
            let dots = dot_mask_16(c);
            if m!(nz bad_host(c)) || ((dots & (dots >> 1)) | (ph & (dots & 1))) != 0 {
                return false;
            }
            if dots != 0 {
                (ld, le) = (dots, i + 16);
            }
            if i + 16 == sl {
                break;
            }
            (ph, i) = if i + 32 <= sl { (dots >> 15, i + 16) } else { (0, sl - 16) };
        }
        if ld != 0 {
            le - ld.leading_zeros() as usize
        } else {
            0
        }
    };
    !s[ls].is_ascii_digit()
}
#[inline(never)]
fn host_fast_ok_outline(v: &[u8]) -> bool {
    host_fast_ok(v)
}
#[inline(never)]
fn host_valid_digit_end(v: &[u8]) -> bool {
    if v[0] == b'[' {
        return host_valid_slow(v);
    }
    let (l, mut i, mut port, mut mul, mut col) = (v.len(), v.len(), 0u32, 1u32, None);
    let b = l.saturating_sub(6);
    while i > b {
        i -= 1;
        let c = v[i];
        if c == b':' {
            col = Some(i);
            break;
        }
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            break;
        }
        port += (d as u32) * mul;
        mul *= 10;
    }
    let h = match col {
        Some(c) if c == 0 || port > 65_535 => return host_valid_slow(v),
        Some(c) => &v[..c],
        None => v,
    };
    let hd = h.strip_suffix(b".").filter(|_| h.len() > 1).unwrap_or(h);
    (h[h.len() - 1].is_ascii_digit() && fast_canonical_ipv4(hd)) || host_fast_ok_outline(h) || host_valid_slow(v)
}
/// Validates a Host value (`host[:port]` or `[IPv6][:port]`) per RFC 3986.
#[inline]
pub fn host_valid(v: &[u8]) -> bool {
    let l = v.len();
    l > 0 && l <= 255 && if v[l - 1].is_ascii_digit() { host_valid_digit_end(v) } else { host_fast_ok(v) || host_valid_slow(v) }
}
#[cold]
#[inline(never)]
fn host_valid_slow(v: &[u8]) -> bool {
    if v[0] == b'[' {
        let Some(c) = v.iter().position(|&b| b == b']').filter(|&c| c > 1) else { return false };
        let ok_p = c + 1 == v.len() || (v[c + 1] == b':' && parse_port(&v[c + 2..]));
        return v.iter().all(|&b| is_unres(b) || matches!(b, b'%' | b':' | b'[' | b']')) && ipv6_valid(&v[1..c]) && ok_p;
    }
    let (hp, pp) = v.iter().position(|&b| b == b':').map_or((v, None), |c| (&v[..c], Some(&v[c + 1..])));
    if pp.is_some_and(|p| !parse_port(p)) || hp.is_empty() {
        return false;
    }
    let hp = hp.strip_suffix(b".").filter(|_| hp.len() > 1).unwrap_or(hp);
    let (mut vals, mut n, mut num, mut dec, mut lnum) = ([0u64; 4], 0usize, true, true, false);
    for l in hp.split(|&b| b == b'.') {
        if !(1..=63).contains(&l.len()) {
            return false;
        }
        let mut i = 0;
        while i < l.len() {
            let b = l[i];
            i += if b == b'%' && hex2_ok(l, i) {
                3
            } else if is_unres(b) {
                1
            } else {
                return false;
            };
        }
        let hex = l.len() >= 2 && l[0] == b'0' && (l[1] | 0x20) == b'x';
        let (r, d, id) = if hex {
            (16u32, &l[2..], false)
        } else if l.len() > 1 && l[0] == b'0' {
            (8, l, false)
        } else {
            (10, l, true)
        };
        let p = (!d.is_empty()).then(|| d.iter().try_fold(0u64, |a, &b| a.checked_mul(r as u64)?.checked_add((b as char).to_digit(r)? as u64))).flatten();
        lnum = p.is_some() || l.iter().all(u8::is_ascii_digit) || hex;
        if let Some(x) = p {
            if n < 4 {
                vals[n] = x;
            }
            dec &= id;
        } else {
            (num, dec) = (false, false);
        }
        n += 1;
    }
    let aton = num && n <= 4 && vals[..n - 1].iter().all(|&x| x <= 255) && vals[n - 1] < 256u64.pow((5 - n) as u32);
    let ok4 = n == 4 && num && dec && vals.iter().all(|&x| x <= 255);
    !(aton && !(n == 4 && dec)) && !(lnum && !ok4)
}

/// True when `value` is `chunked`, or (with `allow_list`) a tchar token list ending in a single `chunked`.
#[inline]
pub fn te_chunked(v: &[u8], allow_list: bool) -> bool {
    if !allow_list {
        return eq_ignore_case(v, b"chunked");
    }
    let (mut last, mut cnt) = (b"".as_slice(), 0usize);
    let ok = v.split(|&b| b == b',').all(|p| {
        let t = trim_slice_slow(p, 0).0;
        cnt += usize::from(eq_ignore_case(t, b"chunked"));
        last = t;
        !t.is_empty() && t.iter().all(|&b| TE_TOKEN_CHARS[b as usize])
    });
    !v.is_empty() && ok && cnt <= 1 && eq_ignore_case(last, b"chunked")
}
/// Compares `name` against `target` after replacing `_` with `-` and ASCII lower-casing.
pub fn normalized_eq_security(n: &[u8], t: &[u8]) -> bool {
    let norm = |a: u8| if a == b'_' { b'-' } else { a.to_ascii_lowercase() };
    n.len() == t.len() && n.iter().zip(t).all(|(&a, &b)| norm(a) == b.to_ascii_lowercase())
}
/// Compares `name` against `target` after stripping all `_` and ASCII lower-casing.
pub fn stripped_eq_security(n: &[u8], t: &[u8]) -> bool {
    let mut ti = 0;
    let ok = n.iter().all(|&b| {
        b == b'_'
            || (ti < t.len() && b.eq_ignore_ascii_case(&t[ti]) && {
                ti += 1;
                true
            })
    });
    ok && ti == t.len()
}

#[cold]
#[inline(never)]
fn pchar_scalar(pq: &[u8], br: bool) -> bool {
    let mut i = 0;
    while i < pq.len() {
        let b = pq[i];
        let ok = is_unres(b) || matches!(b, b':' | b'@' | b'/' | b'?') || (br && b"\"<>\\^`{|}[]".contains(&b));
        i += if b == b'%' && hex2_ok(pq, i) {
            3
        } else if ok {
            1
        } else {
            return false;
        };
    }
    true
}
#[cold]
#[inline(never)]
fn pchar_hybrid(pq: &[u8], br: bool) -> bool {
    let (mut i, len) = (0usize, pq.len());
    while len - i >= 16 {
        let bits = u128::from_le_bytes(bad_pchar(m!(c16 pq, i)));
        if bits == 0 {
            i += 16;
            continue;
        }
        i += (bits.trailing_zeros() >> 3) as usize;
        let b = pq[i];
        let ok = is_unres(b) || matches!(b, b':' | b'@' | b'/' | b'?') || (br && b"\"<>\\^`{|}[]".contains(&b));
        i += if b == b'%' && hex2_ok(pq, i) {
            3
        } else if ok {
            1
        } else {
            return false;
        };
    }
    i >= len || pchar_scalar(&pq[i..], br)
}
#[inline(always)]
fn pchar_in_buf(buf: &[u8], off: usize, len: usize, br: bool) -> bool {
    let pq = &buf[off..off + len];
    if len < 16 {
        (buf.len() - off >= 16 && !m!(mnz bad_pchar(m!(c16 buf, off)), len)) || pchar_scalar(pq, br)
    } else {
        scan_ge16(pq, bad_pchar) || pchar_hybrid(pq, br)
    }
}
fn strip_def_port<'a>(h: &'a [u8], sch: &[u8]) -> &'a [u8] {
    let h = h.strip_suffix(b":").filter(|_| h.len() > 1).unwrap_or(h);
    let p: &[u8] = if eq_ignore_case(sch, b"http") {
        b":80"
    } else if eq_ignore_case(sch, b"https") {
        b":443"
    } else {
        return h;
    };
    h.strip_suffix(p).filter(|r| !r.is_empty()).unwrap_or(h)
}
#[inline(always)]
fn validate_target(buf: &[u8], m: &[u8], p: Span, hs: Option<Span>, max_t: usize, br: bool) -> Result<(), SecureError> {
    let ps = span_bytes(buf, p)?;
    m!(ok !ps.is_empty(), SecureError::MalformedRequestTarget);
    m!(ok ps.len() <= max_t, SecureError::TargetTooLarge);
    if ps[0] != b'/' {
        return validate_target_non_origin(buf, m, ps, hs, br);
    }
    let ok = !m!(eq7 m, b"conn", b"nect") && (ps.len() == 1 || (ps[1] != b'/' && pchar_in_buf(buf, p.off as usize, ps.len(), br)));
    m!(ok ok, SecureError::MalformedRequestTarget);
    Ok(())
}
#[cold]
fn validate_target_non_origin(buf: &[u8], m: &[u8], ps: &[u8], hs: Option<Span>, br: bool) -> Result<(), SecureError> {
    let bad = SecureError::MalformedRequestTarget;
    if ps == b"*" {
        m!(ok eq_ignore_case(m, b"OPTIONS"), bad);
        return Ok(());
    }
    if let Some(ss) = ps.windows(3).position(|w| w == b"://") {
        let sch = &ps[..ss];
        let sok = sch.first().is_some_and(u8::is_ascii_alphabetic) && sch.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'-' | b'.'));
        m!(ok sok && !eq_ignore_case(m, b"CONNECT"), bad);
        let ae = ps[ss + 3..].iter().position(|&b| b == b'/' || b == b'?').map_or(ps.len(), |d| ss + 3 + d);
        let auth = &ps[ss + 3..ae];
        m!(ok !auth.is_empty() && host_valid(auth), bad);
        if let Some(h) = hs {
            m!(ok eq_ignore_case(strip_def_port(auth, sch), strip_def_port(span_bytes(buf, h)?, sch)), SecureError::HostAuthorityMismatch);
        }
        m!(ok pchar_in_buf(&ps[ae..], 0, ps.len() - ae, br), bad);
        return Ok(());
    }
    m!(ok !ps.contains(&b'/') && !ps.contains(&b'?') && eq_ignore_case(m, b"CONNECT") && host_valid(ps), bad);
    let ci = if ps[0] == b'[' { ps.iter().position(|&b| b == b']').map(|c| c + 1) } else { ps.iter().position(|&b| b == b':') };
    m!(ok ci.is_some_and(|c| ps.get(c) == Some(&b':') && c + 1 < ps.len()), bad);
    if let Some(h) = hs {
        m!(ok eq_ignore_case(ps, span_bytes(buf, h)?), SecureError::HostAuthorityMismatch);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn value_control_free_scalar(s: &[u8]) -> bool {
    s.iter().all(|&b| (b == 9 || b > 31) && b != 127)
}
/// True when `value` contains no control bytes except TAB and no `0x7F`.
#[inline]
pub fn value_control_free(v: &[u8]) -> bool {
    let l = v.len();
    if l >= 16 {
        return scan_ge16(v, bad_val) || value_control_free_scalar(v);
    }
    if l >= 8 {
        let (f, t, mut a): (&[u8; 8], &[u8; 8], _) = (v[..8].try_into().unwrap(), v[l - 8..].try_into().unwrap(), [0u8; 8]);
        for i in 0..8 {
            a[i] = f[i].wrapping_sub(0x20).saturating_sub(0x5e) | t[i].wrapping_sub(0x20).saturating_sub(0x5e);
        }
        return u64::from_ne_bytes(a) == 0 || value_control_free_scalar(v);
    }
    v.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e)) == 0 || value_control_free_scalar(v)
}
/// Pure header-name classifier: returns `(has_underscore, NameKind)`.
#[inline]
pub fn classify_name(buf: &[u8], name: Span) -> (bool, NameKind) {
    let (o, l) = (name.off as usize, name.len as usize);
    if (o as u64 + l as u64) > buf.len() as u64 {
        return (false, NameKind::Other);
    }
    classify_name_core::<false>(buf, o, l).unwrap_or((false, NameKind::Other))
}
/// 16B auto-vectorized RFC 9110 tchar name validator with `TE_TOKEN_CHARS` fallback.
#[doc(hidden)]
#[inline]
pub fn tchar_name_valid(n: &[u8]) -> bool {
    (n.len() >= 16 && scan_ge16(n, bad_alnum)) || n.iter().all(|&b| TE_TOKEN_CHARS[b as usize])
}

m!(bits FS_RESP=0, FS_NO_US=1, FS_TE_LIST=2, FS_BR=3, FS_CRLF=4, FS_CL=5, FS_TE=6, FS_HOST=7, FS_CHUNK=8, FS_H2=9, FS_H2C=10, FS_UPG=11, FS_HOST_U=12, FS_KA=13, FS_CLOSE=14, FS_CUPG=15);

m!(items
    /// Incremental framing validator shared by post-parse validators and fused SIMD parsers.
    #[derive(Clone, Debug)] pub struct FramingState { crlf_ok: bool, error: Option<SecureError>, flags: u16, max_name: u32, max_value: u32, max_cl: u64, max_target: usize, cl_value: u64, host_span: Span, upgrade_span: Span }
    #[inline(always)] fn match_conn_fast(v: &[u8]) -> u16 {
        const L4: u32 = 0x2020_2020;
        match v.len() {
            10 if v[4] == b'-' && (m!(le u32, v, 0) | L4) == u32::from_le_bytes(*b"keep") && (m!(le u32, v, 5) | L4) == u32::from_le_bytes(*b"aliv") && (v[9] | 0x20) == b'e' => FS_KA,
            5 if (m!(le u32, v, 0) | L4) == u32::from_le_bytes(*b"clos") && (v[4] | 0x20) == b'e' => FS_CLOSE,
            _ => 0,
        }
    }
);
impl FramingState {
    const SEC_LEN_MASK: u32 = (1 << 4) | (1 << 7) | (1 << 10) | (1 << 14) | (1 << 17);
    m!(items
        /// Creates a request framing validator from `cfg`.
        #[inline] pub fn new(cfg: &SecureConfig) -> Self { Self::init(false, cfg) }
        /// Creates a response framing validator from `cfg`.
        #[inline] pub fn new_response(cfg: &SecureConfig) -> Self { Self::init(true, cfg) }
        /// Returns the first framing error recorded so far, if any.
        #[inline] pub fn error(&self) -> Option<SecureError> { self.error }
        /// Returns `true` if all observed line endings were strict CRLF.
        #[inline] pub fn crlf_ok(&self) -> bool { self.crlf_ok }
        /// Records whether a line ending was strict CRLF.
        #[inline(always)] pub fn record_crlf(&mut self, crlf: bool) { self.crlf_ok &= crlf; }
        #[inline(always)] fn init(resp: bool, c: &SecureConfig) -> Self {
            let f = |b, m| u16::from(b) * m;
            let flags = f(resp, FS_RESP) | f(c.strict_no_underscores, FS_NO_US) | f(c.allow_te_list, FS_TE_LIST) | f(c.allow_browser_target, FS_BR) | f(c.strict_crlf, FS_CRLF);
            Self { crlf_ok: true, error: None, flags, max_name: c.max_name.min(u32::MAX as usize) as u32, max_value: c.max_value.min(u32::MAX as usize) as u32, max_cl: c.max_content_length, max_target: c.max_target, cl_value: 0, host_span: Span::default(), upgrade_span: Span::default() }
        }
        #[inline(always)] fn try_fast_slice(&mut self, vs: Span, vb: &[u8], ver: u8, kind: NameKind) -> bool {
            use NameKind::*;
            match kind {
                Other => true,
                Host if (self.flags & (FS_RESP | FS_HOST)) == 0 => { (self.flags, self.host_span) = (self.flags | FS_HOST | FS_HOST_U, vs); true }
                Host => (self.flags & FS_RESP) != 0,
                Connection => { let b = match_conn_fast(vb); self.flags |= b; b != 0 }
                ContentLength => (self.flags & FS_CL) == 0 && (1..=19).contains(&vb.len()) && parse_cl_le19(vb).is_some_and(|cl| cl <= self.max_cl && { (self.flags, self.cl_value) = (self.flags | FS_CL, cl); true }),
                TransferEncoding => ver == 1 && (self.flags & FS_TE) == 0 && m!(eq7 vb, b"chun", b"nked") && { self.flags |= FS_TE | FS_CHUNK; true },
                Upgrade | Http2Settings => false,
            }
        }
        /// Feeds one parsed header (value OWS-trimmed) and records the first framing error.
        #[inline(always)] pub fn header(&mut self, buf: &[u8], name: Span, value: Span, ver: u8, crlf: bool) {
            self.crlf_ok &= crlf;
            if self.error.is_some() { return; }
            if name.len > self.max_name || value.len > self.max_value { self.header_slow(buf, name, value, ver); return; }
            let (no, nl) = (name.off as usize, name.len as usize);
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = Some(SecureError::Parse(ParseError::Invalid)); return; }
            if nl == 0 { return; }
            let ok = classify_name_trusted_with(buf, no, nl, |k| {
                let vb = if matches!(k, NameKind::Connection | NameKind::ContentLength | NameKind::TransferEncoding) { value.get(buf) } else { Some(&[][..]) };
                vb.is_some_and(|s| self.try_fast_slice(value, s, ver, k))
            });
            if ok != Some(true) { self.header_slow(buf, name, value, ver); }
        }
        #[inline(always)] fn no_us_one(&mut self, buf: &[u8], h: Header, ver: u8, mn: u32, mv: u32) -> bool {
            if h.name.len > mn || h.value.len > mv { self.header_slow(buf, h.name, h.value, ver); return false; }
            let nl = h.name.len as usize;
            if nl > 17 || ((Self::SEC_LEN_MASK >> nl) & 1) == 0 { return true; }
            let no = h.name.off as usize;
            if (no as u64 + nl as u64) > buf.len() as u64 { self.error = Some(SecureError::Parse(ParseError::Invalid)); return false; }
            let k = classify_name_kind(&buf[no..no + nl]);
            let vb = if matches!(k, NameKind::Connection | NameKind::ContentLength | NameKind::TransferEncoding) { h.value.get(buf) } else { Some(&[][..]) };
            if vb.is_some_and(|s| self.try_fast_slice(h.value, s, ver, k)) { return true; }
            self.header_slow(buf, h.name, h.value, ver);
            self.error.is_none()
        }
        /// Feeds one header whose name is already proven free of `'_'`.
        #[inline(always)] pub fn header_no_underscores(&mut self, buf: &[u8], name: Span, value: Span, ver: u8) { if self.error.is_none() { let _ = self.no_us_one(buf, Header { name, value }, ver, self.max_name, self.max_value); } }
        /// Feeds a batch of headers whose names are already proven free of `'_'`.
        #[inline(never)] pub fn headers_no_underscores(&mut self, buf: &[u8], headers: &[Header], ver: u8) {
            if self.error.is_some() { return; }
            let (mn, mv) = (self.max_name, self.max_value);
            for &h in headers { if !self.no_us_one(buf, h, ver, mn, mv) { return; } }
        }
        #[cold] fn fail<T>(&mut self, buf: &[u8], fallback: SecureError) -> Result<T, SecureError> {
            if (self.flags & FS_HOST_U) != 0 {
                self.flags &= !FS_HOST_U;
                let err = match span_bytes(buf, self.host_span) { Ok(hb) if host_valid(hb) => None, Ok(_) => Some(SecureError::MalformedHost), Err(e) => Some(e) };
                if let Some(e) = err { self.error = Some(e); return Err(e); }
            }
            Err(fallback)
        }
        #[cold] #[inline(never)] fn header_slow(&mut self, buf: &[u8], name: Span, val: Span, ver: u8) {
            if name.len > self.max_name || val.len > self.max_value { self.error = self.fail::<()>(buf, SecureError::TooLarge).err(); return; }
            let (no, nl) = (name.off as usize, name.len as usize);
            let (us, k) = classify_name_core::<false>(buf, no, nl).unwrap_or((false, NameKind::Other));
            if k == NameKind::Other && !us { return; }
            let skip = matches!(k, NameKind::Other | NameKind::Http2Settings) || (k == NameKind::Host && (self.flags & FS_RESP) != 0);
            let vb = if skip { Ok(&[][..]) } else { span_bytes(buf, val) };
            if let Err(e) = vb.and_then(|v| self.apply_cold(&buf[no..no + nl], v, val, ver, (us, k))) { self.error = self.fail::<()>(buf, e).err(); }
        }
        #[cold] #[inline(never)] fn apply_cold(&mut self, nb: &[u8], vb: &[u8], vs: Span, ver: u8, (us, kind): (bool, NameKind)) -> Result<(), SecureError> {
            use {NameKind::*, SecureError::*};
            const SEC: [&[u8]; 6] = [b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade"];
            let sm = |&t: &&[u8]| (normalized_eq_security(nb, t) || stripped_eq_security(nb, t)) && !eq_ignore_case(nb, t);
            m!(ok!(us && ((self.flags & FS_NO_US) != 0 || SEC.iter().any(sm))), UnderscoreInHeaderName);
            match kind {
                Host if (self.flags & FS_RESP) == 0 => { m!(ok(self.flags & FS_HOST) == 0, DuplicateHost); self.flags |= FS_HOST; m!(ok host_valid(vb), MalformedHost); self.host_span = vs; }
                Connection => for p in vb.split(|&c| c == b',') {
                    let t = trim_slice_slow(p, 0).0;
                    m!(ok !(eq_ignore_case(t, b"host") || eq_ignore_case(t, b"content-length") || eq_ignore_case(t, b"transfer-encoding")), ConnectionListsFramingHeader);
                    self.flags |= match_conn_fast(t) | (u16::from(eq_ignore_case(t, b"upgrade")) * FS_CUPG);
                },
                Upgrade => {
                    if (self.flags & FS_UPG) == 0 { (self.flags, self.upgrade_span) = (self.flags | FS_UPG, vs); }
                    if vb.split(|&b| b == b',').any(|p| eq_ignore_case(trim_slice_slow(p, 0).0, b"h2c")) { self.flags |= FS_H2C; }
                }
                Http2Settings => self.flags |= FS_H2,
                ContentLength => { m!(ok(self.flags & FS_CL) == 0, DuplicateContentLength); self.flags |= FS_CL; let cl = parse_content_length(vb).ok_or(MalformedContentLength)?; m!(ok cl <= self.max_cl, ContentLengthTooLarge); self.cl_value = cl; }
                TransferEncoding => { m!(ok(self.flags & FS_TE) == 0, DuplicateTransferEncoding); self.flags |= FS_TE; m!(ok ver != 0 && te_chunked(vb, (self.flags & FS_TE_LIST) != 0), MalformedTransferEncoding); self.flags |= FS_CHUNK; }
                Host | Other => {}
            }
            Ok(())
        }
        /// Finalizes framing rules and returns `SecureMetadata`.
        #[inline(always)] pub fn finish(&self, buf: &[u8], method: Option<Span>, path: Option<Span>, ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
            use SecureError::*;
            let (f, has) = (self.flags, |b| (self.flags & b) != 0);
            m!(ok !has(FS_CRLF) || self.crlf_ok, BareLineEnding);
            if let Some(e) = self.error { return Err(e); }
            m!(ok !has(FS_HOST_U) || host_valid(span_bytes(buf, self.host_span)?), MalformedHost);
            let (cl, te, host, req) = (has(FS_CL), has(FS_TE), has(FS_HOST), !has(FS_RESP));
            m!(ok!(cl && te), ContentLengthAndTransferEncoding);
            m!(ok!(req && ver == 1 && !host), MissingHost);
            let host_opt = host.then_some(self.host_span);
            if req {
                if let Some(ms) = method {
                    let m = span_bytes(buf, ms)?;
                    m!(ok!((cl || te) && m!(eq7 m, b"conn", b"nect")), UnexpectedBody);
                    if let Some(p) = path { validate_target(buf, m, p, host_opt, self.max_target, has(FS_BR))?; }
                }
            } else { m!(ok!matches!(status, Some(s) if ((s < 200 || s == 204) && (cl || te)) || (s == 304 && te)), UnexpectedBody); }
            Ok(SecureMetadata { content_length: cl.then_some(self.cl_value), is_chunked: has(FS_CHUNK), host: host_opt, upgrade: has(FS_UPG).then_some(self.upgrade_span), h2c_upgrade: (f & (FS_H2 | FS_H2C)) == (FS_H2 | FS_H2C), connection: ConnectionSignals(((f >> 13) & 0x7) as u8) })
        }
    );
}

m!(items
    #[cold] fn check_eol_slow(buf: &[u8], mut j: usize, blank: bool) -> Result<(), SecureError> {
        while matches!(buf.get(j), Some(b' ' | b'\t')) { j += 1; }
        if buf.get(j..j + 2) == Some(b"\r\n") {
            let a = j + 2;
            m!(ok !(blank && (buf.get(a) == Some(&b'\n') || (buf.get(a) == Some(&b'\r') && buf.get(a + 1) != Some(&b'\n')))), SecureError::BareLineEnding);
            return Ok(());
        }
        m!(ok blank || !matches!(buf.get(j), Some(b'\n' | b'\r')), SecureError::BareLineEnding);
        Ok(())
    }
    #[cold] fn check_head_crlf(buf: &[u8], hs: &[Header], method: Option<Span>, path: Option<Span>) -> Result<(), SecureError> {
        use SecureError::*;
        let lead = |p: &[u8]| !p.iter().enumerate().any(|(i, &b)| (b == b'\n' && p.get(i.wrapping_sub(1)) != Some(&b'\r')) || (b == b'\r' && p.get(i + 1) != Some(&b'\n')));
        if let Some(ms) = method { let mo = ms.off as usize; m!(ok mo <= buf.len(), Parse(ParseError::Invalid)); m!(ok mo == 0 || lead(&buf[..mo]), BareLineEnding); }
        if let Some(first) = hs.first() {
            let no = first.name.off as usize;
            m!(ok no <= buf.len(), Parse(ParseError::Invalid));
            let bare = no > 0 && buf.get(no.wrapping_sub(2)..no) != Some(b"\r\n") && matches!(buf[no - 1], b'\n' | b'\r');
            m!(ok !bare && (method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r')) || lead(&buf[..no])), BareLineEnding);
        } else {
            let st = path.map_or(0, |p| p.off as usize + p.len as usize);
            m!(ok st <= buf.len(), Parse(ParseError::Invalid));
            if let Some(d) = buf[st..].iter().position(|&b| b == b'\r' || b == b'\n') { m!(ok buf.get(st + d..st + d + 2) == Some(b"\r\n"), BareLineEnding); return check_eol_slow(buf, st + d, true); }
        }
        Ok(())
    }
    #[cold] #[inline(never)] fn known_method_other(m: &[u8]) -> bool { matches!(m, b"PATCH" | b"TRACE" | b"DELETE" | b"OPTIONS" | b"CONNECT") }
    #[cold] #[inline(never)] fn validate_any_method(m: &[u8]) -> Result<(), SecureError> { m!(ok !m.is_empty() && tchar_name_valid(m), SecureError::MalformedMethod); Ok(()) }
    /// Validates a request method against the 9-method whitelist (or tchar token syntax if `allow_any_method`).
    #[inline] pub fn validate_method(buf: &[u8], method: Span, cfg: &SecureConfig) -> Result<(), SecureError> {
        let m = span_bytes(buf, method)?;
        if cfg.allow_any_method { return validate_any_method(m); }
        let ok = match m.len() { 3 => m == b"GET" || m == b"PUT", 4 => { let w = m!(le u32, m, 0); w == u32::from_le_bytes(*b"POST") || w == u32::from_le_bytes(*b"HEAD") } _ => known_method_other(m) };
        m!(ok ok, SecureError::UnknownMethod);
        Ok(())
    }
    #[inline] fn validate_headers_loop<const T: bool>(buf: &[u8], hs: &[Header], cfg: &SecureConfig, ver: u8, mode: Result<(Option<Span>, Option<Span>), Option<u16>>) -> Result<SecureMetadata, SecureError> {
        let (resp, method, path, status) = match mode { Ok((m, p)) => (false, m, p, None), Err(s) => (true, None, None, s) };
        if let Some(ms) = method { validate_method(buf, ms, cfg)?; }
        m!(ok ver <= 1, SecureError::Parse(ParseError::Invalid));
        m!(ok hs.len() <= cfg.max_headers, SecureError::TooLarge);
        let mut fr = FramingState::init(resp, cfg);
        let (blen, mn, mv, crlf) = (buf.len() as u64, cfg.max_name, cfg.max_value, cfg.strict_crlf);
        if crlf && !(method.is_none_or(|m| m.off == 0) && hs.first().is_some_and(|h| { let o = h.name.off as usize; o >= 2 && buf.get(o - 2..o) == Some(b"\r\n") && (method.is_some() || !matches!(buf.first(), Some(b'\n' | b'\r'))) })) {
            check_head_crlf(buf, hs, method, path)?;
        }
        macro_rules! chk { ($c:expr, $e:expr) => { if !$c { return fr.fail(buf, $e); } }; }
        for &h in hs {
            let (no, nl, vo, vl) = (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
            chk!((no as u64 + nl as u64) <= blen && (vo as u64 + vl as u64) <= blen, SecureError::Parse(ParseError::Invalid));
            chk!(nl <= mn && vl <= mv, SecureError::TooLarge);
            chk!(nl != 0, SecureError::MalformedHeaderName);
            if crlf && buf.get(vo + vl..vo + vl + 2) != Some(b"\r\n") { if let Err(e) = check_eol_slow(buf, vo + vl, false) { return fr.fail(buf, e); } }
            if T {
                if classify_name_trusted_with(buf, no, nl, |nk| fr.try_fast_slice(h.value, &buf[vo..vo + vl], ver, nk)) != Some(true) {
                    fr.header_slow(buf, h.name, h.value, ver);
                    if let Some(e) = fr.error { return Err(e); }
                }
                continue;
            }
            let (vb, s) = trim_slice(&buf[vo..vo + vl], vo);
            let ok = if resp && cfg.allow_relaxed_response_header_values { !vb.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n')) }
                else if vb.len() <= 16 { (s + 16 <= buf.len() && !m!(mnz bad_val(m!(c16 buf, s)), vb.len())) || value_control_free_scalar(vb) }
                else { scan_ge16(vb, bad_val) || value_control_free_scalar(vb) };
            chk!(ok, SecureError::MalformedHeaderValue);
            let (us, nk) = match classify_name_core::<true>(buf, no, nl) { Ok(p) => p, Err(e) => return fr.fail(buf, e) };
            let vs = Span { off: s as u32, len: vb.len() as u32 };
            if (nk != NameKind::Other || us) && (us || !fr.try_fast_slice(vs, vb, ver, nk)) { if let Err(e) = fr.apply_cold(&buf[no..no + nl], vb, vs, ver, (us, nk)) { return fr.fail(buf, e); } }
        }
        if let Some(last) = crlf.then(|| hs.last()).flatten() {
            let j = last.value.off as usize + last.value.len as usize;
            if buf.get(j..j + 4) != Some(b"\r\n\r\n") { if let Err(e) = check_eol_slow(buf, j, true) { return fr.fail(buf, e); } }
        }
        fr.finish(buf, method, path, ver, status)
    }
);

macro_rules! pub_validators {
    ($($(#[$a:meta])* fn $n:ident($($p:ident: $t:ty),*) => $e:expr;)*) => {
        $($(#[$a])* #[inline] pub fn $n($($p: $t),*) -> Result<SecureMetadata, SecureError> { $e })*
    };
}
pub_validators! {
    /// Fail-closed response header validator over already-parsed spans.
    fn validate_response_headers(b: &[u8], h: &[Header], c: &SecureConfig, v: u8, s: Option<u16>) => validate_headers_loop::<false>(b, h, c, v, Err(s));
    /// Response framing validator over spans already syntax-validated by `marbhttp-header`.
    fn validate_preparsed_response_headers(b: &[u8], h: &[Header], c: &SecureConfig, v: u8, s: Option<u16>) => validate_headers_loop::<true>(b, h, c, v, Err(s));
    /// Deprecated request validator shim; use `validate_request_headers_strict` or `validate_preparsed_request_headers`.
    #[deprecated(since = "0.1.1", note = "use validate_request_headers_strict or validate_preparsed_request_headers")]
    fn validate_request_headers(b: &[u8], h: &[Header], c: &SecureConfig, p: Option<Span>, v: u8, m: Option<Span>, t: bool) => if t { validate_headers_loop::<true>(b, h, c, v, Ok((m, p))) } else { validate_headers_loop::<false>(b, h, c, v, Ok((m, p))) };
    /// Fail-closed request header validator over already-parsed spans.
    fn validate_request_headers_strict(b: &[u8], h: &[Header], c: &SecureConfig, p: Option<Span>, v: u8, m: Option<Span>) => validate_headers_loop::<false>(b, h, c, v, Ok((m, p)));
    /// Request framing validator over spans already syntax-validated by `marbhttp-header`.
    fn validate_preparsed_request_headers(b: &[u8], h: &[Header], c: &SecureConfig, p: Option<Span>, v: u8, m: Option<Span>) => validate_headers_loop::<true>(b, h, c, v, Ok((m, p)));
}

#[cfg(all(test, not(feature = "std")))]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use std::{format, vec, vec::Vec};
    use SecureError::*;
    type Res = Result<SecureMetadata, SecureError>;

    macro_rules! th {
        (helpers) => {
            const fn sp(off: u32, len: u32) -> Span { Span { off, len } }
            const fn hdr(a: u32, b: u32, c: u32, d: u32) -> Header { Header { name: sp(a, b), value: sp(c, d) } }
            fn toks(s: &[u8]) -> impl Iterator<Item = &[u8]> { s.split(|&b| b == b' ').filter(|x| !x.is_empty()) }
            fn pipes(s: &[u8]) -> impl Iterator<Item = &[u8]> { s.split(|&b| b == b'|') }
            fn qhdr(h: &[u8]) -> Vec<u8> { [b"GET /x HTTP/1.1\r\nHost: a.com\r\n".as_slice(), h, b"\r\n"].concat() }
            fn rline(b: &[u8]) -> (Span, Span) { let s1 = b.iter().position(|&x| x == b' ').unwrap(); let s2 = b[s1 + 1..].iter().position(|&x| x == b' ').unwrap() + s1 + 1; (sp(0, s1 as u32), sp((s1 + 1) as u32, (s2 - s1 - 1) as u32)) }
            fn split(buf: &[u8], trim: bool) -> Vec<Header> { let (mut out, mut pos) = (Vec::new(), 0); while pos < buf.len() { let lf = buf[pos..].iter().position(|&b| b == b'\n').map_or(buf.len(), |i| pos + i); let line = &buf[pos..if lf > pos && buf[lf - 1] == b'\r' { lf - 1 } else { lf }]; if line.is_empty() { break; } if pos > 0 { if let Some(c) = line.iter().position(|&b| b == b':') { let (mut vo, mut vl) = (pos + c + 1, line.len() - c - 1); if trim { (vo, vl) = trim_span(buf, vo, vl); } out.push(hdr(pos as u32, c as u32, vo as u32, vl as u32)); } } pos = (lf + 1).min(buf.len()); } out }
            fn req(b: &[u8], c: &SecureConfig, v: u8, pre: bool) -> Res { let ((m, p), hs) = (rline(b), split(b, pre)); if pre { validate_preparsed_request_headers(b, &hs, c, Some(p), v, Some(m)) } else { validate_request_headers_strict(b, &hs, c, Some(p), v, Some(m)) } }
            fn resp(b: &[u8], c: &SecureConfig, v: u8, s: Option<u16>, pre: bool) -> Res { let hs = split(b, pre); if pre { validate_preparsed_response_headers(b, &hs, c, v, s) } else { validate_response_headers(b, &hs, c, v, s) } }
            fn feed(b: &[u8], c: &SecureConfig, v: u8, st: Option<Option<u16>>) -> Res { let mut f = if st.is_some() { FramingState::new_response(c) } else { FramingState::new(c) }; for h in split(b, true) { f.header(b, h.name, h.value, v, true); } match st { Some(s) => f.finish(b, None, None, v, s), None => { let (m, p) = rline(b); f.finish(b, Some(m), Some(p), v, None) } } }
            fn parity(r: &[u8], ver: u8, cf: &SecureConfig) { let (hs, mut f, mut o, mut b, m0, p0) = (split(r, true), FramingState::new(cf), FramingState::new(cf), FramingState::new(cf), Some(sp(0, 3)), Some(sp(4, 1))); o.record_crlf(true); b.record_crlf(true); for &h in &hs { f.header(r, h.name, h.value, ver, true); o.header_no_underscores(r, h.name, h.value, ver); } b.headers_no_underscores(r, &hs, ver); let exp = f.finish(r, m0, p0, ver, None); assert_eq!((o.error(), b.error(), o.finish(r, m0, p0, ver, None), b.finish(r, m0, p0, ver, None)), (f.error(), f.error(), exp, exp)); }
            fn ref_ip_part(p: &[u8]) -> Option<(u64, bool)> {
                let (r, d, dec) = if p.len() >= 2 && p[0] == b'0' && (p[1] | 0x20) == b'x' { (16u32, &p[2..], false) } else if p.len() > 1 && p[0] == b'0' { (8, p, false) } else { (10, p, true) };
                (!d.is_empty()).then(|| d.iter().try_fold(0u64, |v, &b| v.checked_mul(r as u64)?.checked_add((b as char).to_digit(r)? as u64)).map(|v| (v, dec))).flatten()
            }
            fn ref_host_valid(v: &[u8]) -> bool {
                if v.is_empty() || v.len() > 255 || !v.iter().all(|&b| is_unres(b) || matches!(b, b'%' | b':' | b'[' | b']')) { return false; }
                if v[0] == b'[' { let Some(c) = v.iter().position(|&b| b == b']').filter(|&c| c > 1) else { return false }; return ipv6_valid(&v[1..c]) && (c + 1 == v.len() || (v[c + 1] == b':' && parse_port(&v[c + 2..]))); }
                if v.iter().any(|&b| b == b'[' || b == b']') { return false; }
                let (h, p) = v.iter().position(|&b| b == b':').map_or((v, None), |c| (&v[..c], Some(&v[c + 1..])));
                if p.is_some_and(|x| x.contains(&b':') || !parse_port(x)) || h.is_empty() { return false; }
                let h = if h.len() > 1 && h[h.len() - 1] == b'.' { &h[..h.len() - 1] } else { h };
                let parts: Vec<&[u8]> = h.split(|&b| b == b'.').collect();
                if parts.len() <= 4 && !parts.iter().any(|x| x.is_empty()) {
                    if let Some(ps) = parts.iter().map(|x| ref_ip_part(x)).collect::<Option<Vec<_>>>() {
                        let (n, all_dec) = (ps.len(), ps.iter().all(|x| x.1));
                        if ps[..n - 1].iter().all(|x| x.0 <= 255) && ps[n - 1].0 < 256u64.pow((5 - n) as u32) && !(n == 4 && all_dec) { return false; }
                    }
                }
                let last = *parts.last().unwrap();
                if ref_ip_part(last).is_some() || (!last.is_empty() && last.iter().all(u8::is_ascii_digit)) || (last.len() >= 2 && last[0] == b'0' && (last[1] | 0x20) == b'x') {
                    if !(parts.len() == 4 && parts.iter().all(|x| (1..=3).contains(&x.len()) && x.iter().all(u8::is_ascii_digit) && (x.len() == 1 || x[0] != b'0') && x.iter().fold(0u32, |a, &b| a * 10 + (b - b'0') as u32) <= 255)) { return false; }
                }
                parts.iter().all(|l| (1..=63).contains(&l.len()) && { let mut i = 0; while i < l.len() { if l[i] == b'%' { if !hex2_ok(l, i) { return false; } i += 3; } else { i += 1; } } true })
            }
        };
        (err $f:expr; $($s:expr => $e:expr),* $(,)?) => { $(for x in pipes($s) { assert_eq!($f(x), Err($e)); })* };
        (ok $f:expr; $($s:expr),* $(,)?) => { $(for x in pipes($s) { assert!($f(x).is_ok()); })* };
        (disp $($v:ident),*) => { $(let s = format!("{}", $v); assert!(!s.is_empty() && s != format!("{:?}", $v) && core::error::Error::source(&$v).is_none());)* };
        (eq $($a:expr => $b:expr;)*) => { $(assert_eq!($a, $b);)* };
        (all $($e:expr;)*) => { $(assert!($e);)* };
        (run $($s:stmt;)*) => { $($s)* };
        (qsig $c:expr; $($raw:expr, $v:expr, $ka:expr, $upg:expr;)*) => { $(let (m, mp, mf) = (req($raw, &$c, $v, false).unwrap(), req($raw, &$c, $v, true).unwrap(), feed($raw, &$c, $v, None).unwrap()); let ro = SecureOutcome { consumed: $raw.len(), method: sp(0, 3), path: sp(4, 1), version: $v, header_count: 0, content_length: m.content_length, is_chunked: m.is_chunked, host: m.host, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection }; assert_eq!((m, mp, m.should_keep_alive_request($v), m.is_protocol_upgrade(), ro.should_keep_alive(), ro.is_protocol_upgrade()), (mf, mf, $ka, $upg, $ka, $upg)); assert_ne!(SecureStatus::Complete(ro), SecureStatus::Partial);)* };
        (rsig $c:expr; $($raw:expr, $v:expr, $cd:expr, $ka:expr, $nb:expr, $upg:expr;)*) => { $(let (m, mp, mf) = (resp($raw, &$c, $v, Some($cd), false).unwrap(), resp($raw, &$c, $v, Some($cd), true).unwrap(), feed($raw, &$c, $v, Some(Some($cd))).unwrap()); let ro = SecureResponseOutcome { consumed: $raw.len(), version: $v, code: $cd, reason: sp(13, 2), header_count: 0, content_length: m.content_length, is_chunked: m.is_chunked, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection }; assert_eq!((m, mp, m.should_keep_alive_response($v, Some($cd)), ro.should_keep_alive(), ro.should_keep_alive_without_body(), ro.is_protocol_upgrade()), (mf, mf, $ka, $ka, $nb, $upg)); assert_ne!(SecureResponseStatus::Complete(ro), SecureResponseStatus::Partial);)* };
        (cfg $c:expr => $($m:ident($v:expr)),*) => {{ let mut x = $c; $(x = x.$m($v);)* x }};
    }
    th!(helpers);

    #[test]
    fn host_target_and_method_matrix() {
        let (c, br, am) = (SecureConfig::default(), SecureConfig::default().with_allow_browser_target(true), SecureConfig::default().with_allow_any_method(true));
        let r1 = |x: &[u8]| req(x, &c, 1, false);
        th!(run
            let ok_h = b"a a.b api.io localhost example.com dead.beef sub-1.Example.COM api-v2.internal.service.example.com 123.example.com example.123.com 3com.example example.3com a1.example a.b-c.d1 a. example.com. example.com.:80 example.com.: a.com: example.com:80 example.com:0 example.com:65535 example.com:8080 a:80 www.kittyhell.com www.kittyhell.com:8080 a2345678901234567 a2345678.b12345678 sub.domain.example.com sub12.domain.example.com:443 0.0.0.0 0.0.0.0:0 1.2.3.4 1.2.3.4. 1.2.3.4.: 1.2.3.4:8080 10.0.0.1:00080 127.0.0.1 127.0.0.1. 127.0.0.1: 127.0.0.1:80 127.0.0.1.:8090 127.0.0.1:65535 255.255.255.255:65535 [::] [::1] [::1]: [::1]:443 [::1]:65535 [2001:db8::1] [2001:db8:85a3:0:0:8a2e:370:7334]:8080 [1:2:3:4:5:6:7:8] [1:2:3:4:5:6::7] [fe80::1]:8080 [::ffff:01.2.3.4] [::ffff:192.0.2.1]:443 foo_bar.example.com foo~bar.example.com foo%20bar.example.com foo%2Fbar.com:8080";
            let bad_h = b". .. .example.com example..com example.com.. .:80 ..:80 example..com:80 : :80 example.com:65536 example.com:99999 example.com:000080 example.com:abc example.com:80a a:b:80 example.com::80 0 01 0177.0.0.1 0177.0.0.1. 0177.0.0.1:80 127.0.0.01 127.00.0.1:80 018.0.0.1 0x7f.0.0.1 0x7f000001 0x7f.1 2130706433 127.1 127.0.1 1.2.3:80 127.0.0.256 1.2.3.256:80 256.1.1.1 1a.2.3.4 1.2.3.4.5:80 example.123 example.123. example.123:80 foo.999 123.example.456 a.0x7f example.0x10 a2345678.012345678 a23456789012345..a a234567890123456..cdefgh a23456789012345/example 127.0.0.1:65536 127.0.0.1:000080 127.0.0.1:80:90 127.0.0.1..:80 999999999999999999999 1.2.3.99999999999999:80 [::ffff:1.2.3.99999999999999] [ ] [] [::1 ::1] [::1]x [::1]:65536 [::1]:abc [::1%eth0] [::1%25eth0] [:::1] [::1:] [:1::] [1::2::3] [2001:db8::gggg] [2001:db8::12345] [1:2:3:4:5:6:7] [1:2:3:4:5:6:7::8] [1:2:3:4:5:6:7:8::] [::1:2:3:4:5:6:7:8] [1:2:3:4:5:6:7:8:9] [::ffff:192.0.2.256] [::ffff:192.0.2.1:80] example.com/path example.com?q=1 example.com#frag user@example.com example.com\\foo foo[bar].com foo]bar.com foo%2.com foo%zz.com foo%.com";
            for h in toks(ok_h) { assert!(host_valid(h) && ref_host_valid(h) && r1(&[b"GET /x HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\n\r\n"].concat()).is_ok()); };
            for h in toks(bad_h).chain(pipes(b"|exam ple.com|example\x00.com|example\x7f.com|ex\x80ample.com")) { assert!(!host_valid(h) && !ref_host_valid(h)); if value_control_free(h) { assert_eq!(r1(&[b"GET /x HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\n\r\n"].concat()), Err(MalformedHost)); } };
            let mk = |n, l| (0..n).map(|_| vec![b'a'; l]).collect::<Vec<_>>().join(&b'.');
            let (h255, h255p) = (mk(4, 63), [mk(3, 63).as_slice(), b".", &[b'b'; 58], b":8080"].concat());
            th!(all host_valid(&[b'a'; 63]); !host_valid(&[b'a'; 64]); host_valid(&h255); !host_valid(&[h255.as_slice(), b"."].concat()); host_valid(&h255p); !host_valid(&[b"z".as_slice(), &h255p].concat()););
            for len in 1..=65usize { let mut h = vec![b'a'; len]; assert_eq!(host_valid(&h), ref_host_valid(&h)); h[len - 1] = b'.'; assert_eq!(host_valid(&h), ref_host_valid(&h)); };
            for bd in [7usize, 15, 16, 23, 31, 32, 47, 59] { let mut h = vec![b'a'; bd + 4]; (h[bd], h[bd + 1]) = (b'.', b'.'); assert!(!host_valid(&h) && !ref_host_valid(&h)); h[bd + 1..bd + 4].copy_from_slice(b"123"); assert!(!host_valid(&h) && !ref_host_valid(&h)); h.extend_from_slice(b":443"); assert!(!host_valid(&h) && !ref_host_valid(&h)); };
            for b in [0x80u8, 0xae, 0xaf, 0xb0, 0xfe, 0xff] { for lane in 0..16 { let mut w = *b"abcdefghijklmnop"; w[lane] = b; assert_ne!(bad_host(&w), [0u8; 16]); } };
            let (chars, mut st) = (b"0123456789abcdefxX.:[]%-_aAzZ", 0x243F6A8885A308D3u64);
            let mut next = || { st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (st >> 33) as usize };
            for _ in 0..80_000 { let h: Vec<u8> = (0..next() % 40).map(|_| chars[next() % chars.len()]).collect(); assert_eq!(host_valid(&h), ref_host_valid(&h)); };
            for (s, es, eb) in [(b"/caf%C3%A9 /a%20b /%D8%A7 /a:b@c~d /a/b?x=1&y=2 /a?b?c".as_slice(), true, true), (b"/search?q=a[0] /a|b /x{y} /a^b /a`b /a\"b /a<b> /a<b /a{b /a\\b http://a.com/s?q=[1] http://a.com/a\\b", false, true), (b"/a#b /a\tb //evil.com/x /caf\xc3 /caf\xc3\xa9 /a%zz /a% /a%2 /a%2G http://a.com/a%zz", false, false)] { for t in toks(s) { let b = [b"GET ".as_slice(), t, b" HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat(); assert_eq!((r1(&b).is_ok(), req(&b, &br, 1, false).is_ok()), (es, eb)); } };
            for len in [1, 7, 8, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65] { for pos in [0, len / 2, len - 1] { for b in 0u8..=255 { let mut v = vec![b'a'; len]; v[pos] = b; assert_eq!((pchar_in_buf(&v, 0, len, false), pchar_in_buf(&v, 0, len, true)), (pchar_scalar(&v, false), pchar_scalar(&v, true))); } } };
            for (p, es, eb) in [(b"/0123456789abcdef%20ghijklmnop0123456789abcdef%C3%A9xyz".as_slice(), true, true), (b"/0123456789abcdef[0]ghijklmnop0123456789abcdef{1}".as_slice(), false, true), (b"/0123456789abcdef%20ghijklmnop0123456789abcdef%zz".as_slice(), false, false), (b"/0123456789abcdef%20ghijklmnop\r\nX: 1".as_slice(), false, false)] { assert_eq!((pchar_in_buf(p, 0, p.len(), false), pchar_in_buf(p, 0, p.len(), true)), (es, eb)); };
            for m in toks(b"PROPFIND QUERY FOO") { assert!(req(&[m, b" /x HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat(), &am, 1, false).is_ok()); };
        );
        th!(ok r1; b"OPTIONS * HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://a.com:/x HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET HTTP://EXAMPLE.COM:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n|DELETE /x HTTP/1.1\r\nHost: a.com\r\n\r\n");
        th!(err r1; b"GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n|GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET http://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n|GET https://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT internal.corp:443 HTTP/1.1\r\nHost: public.com:443\r\n\r\n" => HostAuthorityMismatch, b"GET http://0177.0.0.1/ HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT 0177.0.0.1:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|CONNECT a.com: HTTP/1.1\r\nHost: a.com:\r\n\r\n|CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT /path HTTP/1.1\r\nHost: example.com\r\n\r\n|CONNECT http://example.com:443/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n|GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n|GET * HTTP/1.1\r\nHost: a.com\r\n\r\n|POST * HTTP/1.1\r\nHost: a.com\r\n\r\n" => MalformedRequestTarget, b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n|CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n" => UnexpectedBody, b"GET /x HTTP/1.1\r\n\r\n" => MissingHost, b"GET /x HTTP/1.1\r\nHost: \r\n\r\n|GET /x HTTP/1.1\r\nHost:\r\n\r\n" => MalformedHost, b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n|get /x HTTP/1.1\r\nHost: a.com\r\n\r\n|PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n" => UnknownMethod);
        let bm = b"GE\x01T /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        th!(eq req(b"GET /x HTTP/1.0\r\n\r\n", &c, 0, false).is_ok() => true; req(bm, &am, 1, false) => Err(MalformedMethod); r1(bm) => Err(UnknownMethod); validate_method(b"GET BAD;M", sp(0, 3), &c) => Ok(()); validate_method(b"GET BAD;M", sp(4, 5), &am) => Err(MalformedMethod); validate_method(b"GET BAD;M", sp(0, 0), &am) => Err(MalformedMethod); validate_method(b"GET", sp(99, 3), &c) => Err(Parse(ParseError::Invalid)););
    }

    #[test]
    fn name_value_trim_and_swar_matrix() {
        let (c, lus, rel, p0, m0) = (SecureConfig::default(), SecureConfig::default().with_strict_no_underscores(false), SecureConfig::default().with_strict_crlf(false), Some(sp(4, 1)), Some(sp(0, 3)));
        use NameKind::*;
        let cn = |n: &[u8]| classify_name(&[n, b": v\r\n\r\n"].concat(), sp(0, n.len() as u32));
        th!(eq classify_name_core::<true>(b"", 0, 0) => Err(MalformedHeaderName); classify_name_core::<false>(b"", 0, 0) => Ok((false, Other)); cn(b"Host") => (false, Host); cn(b"hOsT") => (false, Host); cn(b"Upgrade") => (false, Upgrade); cn(b"Connection") => (false, Connection); cn(b"Content-Length") => (false, ContentLength); cn(b"HTTP2-Settings") => (false, Http2Settings); cn(b"Transfer-Encoding") => (false, TransferEncoding); req(&qhdr(b"X_Custom_Id: 123\r\n"), &lus, 1, false).is_ok() => true; req(&qhdr(b"X_Custom_Id: 123\r\n"), &c, 1, false) => Err(UnderscoreInHeaderName););
        th!(all toks(b"content-length Content-Length CONTENT-LENGTH").all(_swar::is_content_length_14); pipes(b"content\rlength|content_length|content-lengt|content-lengthx").all(|x| !_swar::is_content_length_14(x)); toks(b"transfer-encoding Transfer-Encoding TRANSFER-ENCODING").all(_swar::is_transfer_encoding_17); pipes(b"transfer\rencoding|transfer_encoding|transfer-encodin|transfer-encodingx").all(|x| !_swar::is_transfer_encoding_17(x)); normalized_eq_security(b"Content_Length", b"content-length"); !normalized_eq_security(b"H_ost", b"host"); stripped_eq_security(b"_Host_", b"host"); !stripped_eq_security(b"Content_Length", b"content-length"););
        th!(run
            for len in [1, 4, 7, 8, 9, 10, 14, 15, 16, 17, 18, 24, 31, 32, 33] { for pos in [0, len / 2, len - 1] { for b in 0u8..=255 { let mut ex = vec![b'X'; len]; ex[pos] = b; let pad = [ex.as_slice(), b": v\r\n\r\n0123456789abcdef"].concat(); let (tc, us) = (TE_TOKEN_CHARS[b as usize], b == b'_'); let es = if tc { Ok((us, Other)) } else { Err(MalformedHeaderName) }; assert_eq!((tchar_name_valid(&ex), classify_name_core::<false>(&pad, 0, len), classify_name_core::<true>(&pad, 0, len), classify_name_core::<true>(&ex, 0, len)), (tc, Ok((us, Other)), es, es)); } } };
            for f in pipes(b"Content\rLength|content\rlength|HTTP2\rSettings|HTTP\x12-Settings|Transfer\rEncoding") { let p = [f, b": v\r\n\r\n0123456789abcdef"].concat(); assert_eq!((classify_name_core::<false>(&p, 0, f.len()), classify_name_core::<true>(&p, 0, f.len())), (Ok((false, Other)), Err(MalformedHeaderName))); };
            for n in toks(b"Con_nection _Connection HTTP2_Settings Up_grade Content_Length Transfer_Encoding H_ost") { let b = qhdr(&[n, b": val\r\n"].concat()); assert_eq!((req(&b, &lus, 1, false), feed(&b, &lus, 1, None)), (Err(UnderscoreInHeaderName), Err(UnderscoreInHeaderName))); };
            for len in (0..=16usize).chain([17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 96, 217]) { let base = vec![b'a'; len]; assert!(value_control_free(&base)); for pos in (len > 0).then(|| [0, len / 2, len - 1]).into_iter().flatten() { for b in 0u8..=255 { let mut v = base.clone(); v[pos] = b; assert_eq!(value_control_free(&v), value_control_free_scalar(&v)); } } };
            for len in [0, 1, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65] { for tr in [b"\x00\x7f\x01\r\n\r\n                ".as_slice(), b""] { let (rb, qb) = ([b"X-Val: ".as_slice(), &vec![b'a'; len], tr].concat(), [b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Val: ".as_slice(), &vec![b'a'; len], tr].concat()); let (rhs, qhs) = ([hdr(0, 5, 7, len as u32)], [hdr(16, 4, 22, 5), hdr(29, 5, 36, len as u32)]); assert!(validate_response_headers(&rb, &rhs, &rel, 1, Some(200)).is_ok() && validate_request_headers_strict(&qb, &qhs, &rel, p0, 1, m0).is_ok()); if len > 0 { for b in [0u8, 9, 10, 13, 31, 32, 126, 127, 128, 255] { let (exp, mut r2, mut q2) = ((b == 9 || b > 31) && b != 127, rb.clone(), qb.clone()); (r2[7 + len - 1], q2[36 + len - 1]) = (b, b); assert_eq!((validate_response_headers(&r2, &rhs, &rel, 1, Some(200)).is_ok(), validate_request_headers_strict(&q2, &qhs, &rel, p0, 1, m0).is_ok()), (exp, exp)); } } } };
            for inj in pipes(b"a\r\nX-Inj: 1|a\nX-Inj: 1|a\rX-Inj: 1|a\x00b") { let (qb, rb) = ([b"GET / HTTP/1.1\r\nHost: a.com\r\nX-V: ".as_slice(), inj, b"\r\n\r\n"].concat(), [b"HTTP/1.1 200 OK\r\nX-V: ".as_slice(), inj, b"\r\n\r\n"].concat()); let (qhs, rhs) = ([hdr(16, 4, 22, 5), hdr(29, 3, 34, inj.len() as u32)], [hdr(17, 3, 22, inj.len() as u32)]); assert_eq!(validate_request_headers_strict(&qb, &qhs, &c, p0, 1, m0), Err(MalformedHeaderValue)); assert_eq!(validate_response_headers(&rb, &rhs, &c, 1, Some(200)), Err(MalformedHeaderValue)); assert_eq!(validate_response_headers(&rb, &rhs, &c.with_allow_relaxed_response_header_values(true), 1, Some(200)), Err(MalformedHeaderValue)); };
            let alpha = [b' ', b'\t', b'a', b'\r', b'\n', 0x0b];
            for len in 0..=4usize { for mut idx in 0..alpha.len().pow(len as u32) { let mut buf = vec![b'Z'; len + 2]; for i in 0..len { buf[i + 1] = alpha[idx % alpha.len()]; idx /= alpha.len(); } let ((es, eo), (tr, off)) = (trim_slice_slow(&buf[1..1 + len], 1), trim_slice(&buf[1..1 + len], 1)); assert_eq!((trim_span(&buf, 1, len), (off, tr.len())), ((eo, es.len()), (eo, es.len()))); } };
        );
    }

    #[test]
    #[allow(deprecated)]
    fn framing_crlf_limits_signals_and_config() {
        th!(run
            let c = SecureConfig::default();
            let (ate, lcrlf, rr, lim, clim) = (c.with_allow_te_list(true), c.with_strict_crlf(false), c.with_allow_relaxed_response_header_values(true), c.with_max_headers(2), c.with_max_name(8).with_max_value(10).with_max_target(6));
            let (r1, rcl, base, inv, p2, m2) = (|x: &[u8]| req(x, &c, 1, false), |x: &[u8]| req(x, &clim, 1, false), b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", Err(Parse(ParseError::Invalid)), sp(4, 2), sp(0, 3));
            let (qchk, rc) = (|h: &[u8]| { let r = qhdr(h); let a = r1(&r); assert_eq!(a, feed(&r, &c, 1, None)); a }, |b, hs: &[Header], p, m| validate_request_headers_strict(b, hs, &c, Some(p), 1, Some(m)));
            for n in [1, 4, 7, 10, 14, 16, 17, 24, 32, 48] { parity(&[b"GET / HTTP/1.1\r\nHost: ex.com\r\n".as_slice(), &vec![b'a'; n], b": v\r\n\r\n"].concat(), 1, &c); };
            for r in pipes(b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nConnection: host\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nContent-Length: 00000000000000000005\r\n\r\n|GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n|GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n|GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n") { parity(r, 1, &c); };
            parity(b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 1, &ate);
            parity(b"GET / HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", 0, &c);
            parity(b"GET / HTTP/1.1\r\nHost: bad..host\r\nUpgrade: websocket\r\nX-Too-Long-Name: v\r\n\r\n", 1, &c.with_max_name(12));
            for t in pipes(b"Host: ok.com\r\n|Content-Length: 128\r\n|Content-Length: 1\r\nContent-Length: 2\r\n|Content-Length: 9999999999999999999\r\n|Content-Length: \r\n|Content-Length: abc\r\n|Transfer-Encoding: chunked\r\n|Transfer-Encoding: gzip\r\n|Content-Length: 5\r\nTransfer-Encoding: chunked\r\n|Upgrade: websocket\r\n|Connection: host\r\n|Bad;Name: ok\r\n|X-Ctrl: \x01\r\n|X-Bare: ok\n") { assert_eq!(r1(&[b"GET /x HTTP/1.1\r\nHost: bad..host\r\n".as_slice(), t, b"\r\n"].concat()), Err(MalformedHost)); };
            for (s, so, lo) in [(b"chunked|CHUNKED".as_slice(), true, true), (b"gzip, chunked|deflate, gzip, chunked|  gzip , \t chunked  |br,chunked", false, true), (b"|gzip|chunked, gzip|chunked, chunked|gzip, chunked, chunked|, chunked|gzip, , chunked|gzip, chunked,|gz;ip, chunked|gz ip, chunked", false, false)] { for v in pipes(s) { let (qb, rb) = ([b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ".as_slice(), v, b"\r\n\r\n"].concat(), [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ".as_slice(), v, b"\r\n\r\n"].concat()); assert_eq!((te_chunked(v, false), te_chunked(v, true), req(&qb, &ate, 1, false).is_ok(), resp(&rb, &ate, 1, Some(200), false).is_ok()), (so, lo, lo, lo)); } };
            for (b, v) in [(b"GET /x HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(), 1u8), (b"GET /x HTTP/1.0\n\r\n", 0), (b"GET /x HTTP/1.1\r\nHost: a.com\nX: y\r\n\r\n", 1), (b"GET /x HTTP/1.1\r\nHost: a.com  \n\r\n", 1), (b"GET /x HTTP/1.1\r\nHost: a.com\r\n\n", 1), (b"GET /x HTTP/1.0\r\n\n", 0)] {
                let ((m, p), hs) = (rline(b), split(b, true));
                assert_eq!((req(b, &c, v, false), req(b, &c, v, true), validate_request_headers(b, &hs, &c, Some(p), v, Some(m), true)), (Err(BareLineEnding), Err(BareLineEnding), Err(BareLineEnding)));
                assert!(req(b, &lcrlf, v, false).is_ok() && req(b, &lcrlf, v, true).is_ok() && validate_request_headers(b, &hs, &lcrlf, Some(p), v, Some(m), true).is_ok());
            };
            for b in pipes(b"HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5  \n\r\n|HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n|HTTP/1.1 204 No Content\n\r\n|HTTP/1.1 204 No Content\n\n|HTTP/1.1 204 No Content\r\n\n") {
                assert_eq!((resp(b, &c, 1, Some(200), false), resp(b, &c, 1, Some(200), true)), (Err(BareLineEnding), Err(BareLineEnding)));
                assert!(resp(b, &lcrlf, 1, Some(200), false).is_ok() && resp(b, &lcrlf, 1, Some(200), true).is_ok());
            };
            for (s, cl_ok, te_ok) in [(None, true, true), (Some(100), false, false), (Some(101), false, false), (Some(200), true, true), (Some(204), false, false), (Some(304), true, false)] { assert_eq!((resp(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", &c, 1, s, false).is_ok(), resp(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", &c, 1, s, false).is_ok()), (cl_ok, te_ok)); };
            assert_eq!(resp(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &c, 1, Some(304), false), Err(ContentLengthAndTransferEncoding));
            assert_eq!(resp(b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", &c, 1, Some(304), false), Err(UnexpectedBody));
            for pe in [ParseError::Incomplete, ParseError::Invalid, ParseError::TooManyHeaders] { let (msg, w) = (format!("{pe}"), Parse(pe)); assert!(!msg.is_empty() && msg != format!("{pe:?}") && core::error::Error::source(&pe).is_none()); assert_eq!((format!("{w}"), format!("{}", core::error::Error::source(&w).unwrap())), (msg.clone(), msg)); };
            let (bm, bp, hs) = (rline(base).0, rline(base).1, split(base, false));
        );
        th!(err qchk; b"Content-Length: 10\r\nContent-Length: 10\r\n|Content-Length: 5\r\nContent-Length: 10\r\n" => DuplicateContentLength, b"Content-Length: \r\n|Content-Length: 12a\r\n|Content-Length: +5\r\n|Content-Length: 5, 5\r\n|Content-Length: -5\r\n|Content-Length: 999999999999999999999999\r\n" => MalformedContentLength, b"Content-Length: 9223372036854775808\r\n|Content-Length: 18446744073709551615\r\n" => ContentLengthTooLarge, b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n" => DuplicateTransferEncoding, b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n" => ContentLengthAndTransferEncoding, b"Connection: Content-Length\r\n|Connection: Transfer-Encoding\r\n|Connection: keep-alive, Content-Length\r\n|Connection: Host\r\n|Connection: keep-alive, host\r\n" => ConnectionListsFramingHeader);
        th!(err rcl; b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1234567:v\r\n\r\n|GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1:0123456789a\r\n\r\n" => TooLarge, b"GET /123456 HTTP/1.1\r\nHost: a.com\r\n\r\n" => TargetTooLarge);
        th!(all toks(b"keep-alive Keep-Alive KEEP-ALIVE close Close CLOSE").all(|x| match_conn_fast(x) != 0); pipes(b"keep\ralive|KEEP\rALIVE|keep_alive|keep\x00alive|clos\x05|\x0blose|keep-alive | close").all(|x| match_conn_fast(x) == 0); !format!("{:?}", FramingState::new(&c).clone()).is_empty(););
        th!(all toks(b"chunked CHUNKED ChUnKeD").all(|x| m!(eq7 x, b"chun", b"nked")); toks(b"connect CONNECT CoNnEcT").all(|x| m!(eq7 x, b"conn", b"nect")); pipes(b"|chunke|chunkedx|connec|connectx|#hunked|c\x28unked|\x03onnect|connec\x34").all(|x| !m!(eq7 x, b"chun", b"nked") && !m!(eq7 x, b"conn", b"nect")););
        th!(run
            for (t, a, b) in [(b"chunked", b"chun", b"nked"), (b"connect", b"conn", b"nect")] { for i in 0..7 { for ch in 0u8..=255 { let mut v = *t; v[i] = ch; assert_eq!(m!(eq7 &v, a, b), eq_ignore_case(&v, t)); } } };
            let am = c.with_allow_any_method(true);
            parity(b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ChUnKeD\r\n\r\n", 1, &c);
            for raw in [b"CoNnEcT /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), b"CoNnEcT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", b"CONNEC /x HTTP/1.1\r\nHost: a.com\r\n\r\n", b"CONNECTX /x HTTP/1.1\r\nHost: a.com\r\n\r\n"] {
                assert_eq!(req(raw, &am, 1, false), feed(raw, &am, 1, None));
            };
            assert_eq!(req(b"CoNnEcT /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &am, 1, false), Err(MalformedRequestTarget));
            assert_eq!(req(b"CoNnEcT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", &am, 1, false), Err(UnexpectedBody));
            assert!(req(b"CONNEC /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &am, 1, false).is_ok() && req(b"CONNECTX /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &am, 1, false).is_ok());
            assert_eq!(req(b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunke\r\n\r\n", &c, 1, false), Err(MalformedTransferEncoding));
            assert_eq!(req(b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunkedx\r\n\r\n", &c, 1, false), Err(MalformedTransferEncoding));
        );
        th!(eq parse_content_length(b"") => None; parse_content_length(b"0") => Some(0); parse_content_length(b"18446744073709551615") => Some(u64::MAX); parse_content_length(b"18446744073709551616") => None; parse_content_length(b"0000000000000000000042") => Some(42); req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nA: 1\r\nB: 2\r\n\r\n", &lim, 1, false) => Err(TooLarge); rcl(b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-123456:0123456789\r\n\r\n").is_ok() => true; validate_request_headers_strict(base, &[hdr(999, 4, 23, 5)], &c, Some(bp), 1, Some(bm)) => inv; validate_response_headers(base, &[hdr(17, 4, 23, 999)], &c, 1, Some(200)) => inv; rc(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Fold: a\r\n b\r\n\r\n", &[hdr(17, 4, 22, 6), hdr(30, 6, 37, 6)], p2, m2) => Err(MalformedHeaderValue); rc(b"GET /x HTTP/1.1\rHost: a.com\r\n\r\n", &[hdr(16, 4, 21, 6)], p2, m2) => Err(BareLineEnding); rc(b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r", &[hdr(17, 4, 22, 6)], p2, m2) => Err(BareLineEnding); rc(b"\r\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &[hdr(19, 4, 24, 6)], sp(6, 2), sp(2, 3)).is_ok() => true; rc(b"\rGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &[hdr(18, 4, 23, 6)], sp(5, 2), sp(1, 3)) => Err(BareLineEnding); validate_response_headers(b"HTTP/1.1 204 No Content\r\r\n", &[], &c, 1, Some(204)) => Err(BareLineEnding); (rr.has_response_leniency(), c.has_response_leniency()) => (true, false); resp(b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x01\x7fb\r\n\r\n", &rr, 1, Some(200), false).is_ok() => true; resp(b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x00b\r\n\r\n", &rr, 1, Some(200), false) => Err(MalformedHeaderValue); resp(b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x01b\r\n\r\n", &c, 1, Some(200), false) => Err(MalformedHeaderValue); validate_request_headers(base, &hs, &c, Some(p2), 1, Some(m2), false) => validate_request_headers_strict(base, &hs, &c, Some(p2), 1, Some(m2)); validate_request_headers(base, &hs, &c, Some(p2), 1, Some(m2), true) => validate_preparsed_request_headers(base, &hs, &c, Some(p2), 1, Some(m2)); (sp(4, 6).is_empty(), sp(4, 6).as_range()) => (false, 4..10); (sp(4, 6).as_slice(base), sp(u32::MAX, 1).get(base)) => (b"/x HTT".as_slice(), None););
        th!(qsig c; b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n", 1, true, false; b"GET / HTTP/1.0\r\n\r\n", 0, false, false; b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 0, true, false; b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, close\r\n\r\n", 1, false, false; b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n", 1, true, true;);
        th!(rsig c; b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 1, 200, true, true, false; b"HTTP/1.1 200 OK\r\n\r\n", 1, 200, false, true, false; b"HTTP/1.1 204 No Content\r\n\r\n", 1, 204, true, true, false; b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", 1, 304, true, true, false; b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n", 1, 304, false, false, false; b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n", 0, 200, true, true, false; b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n", 1, 101, true, true, true;);
        let cu = th!(cfg c => with_max_head(16_384), with_max_headers(32), with_max_name(128), with_max_value(8_192), with_strict_no_underscores(false), with_allow_te_list(true), with_strict_crlf(false), with_max_leading_empty_lines(3), with_max_content_length(1 << 20), with_allow_any_method(true), with_max_target(4_096), with_allow_browser_target(true), with_allow_spaces_after_response_header_name(true), with_allow_multiple_spaces_in_response_status(true), with_allow_relaxed_response_header_values(true));
        assert!(cu.has_response_leniency() && cu.max_head == 16_384 && cu.max_target == 4_096);
        th!(disp TooLarge, DuplicateContentLength, DuplicateTransferEncoding, ContentLengthAndTransferEncoding, DuplicateHost, MissingHost, MissingBodyLength, UnknownMethod, MalformedMethod, HostAuthorityMismatch, UnderscoreInHeaderName, MalformedContentLength, ContentLengthTooLarge, MalformedTransferEncoding, MalformedHost, MalformedRequestTarget, MalformedHeaderName, MalformedHeaderValue, BareLineEnding, UnexpectedBody, TooManyLeadingEmptyLines, ConnectionListsFramingHeader, TargetTooLarge);
    }
}
