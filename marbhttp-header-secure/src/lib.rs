//! Standalone, zero-dependency, `no_std`-capable HTTP/1.x head security validator.
//! Owns the single source of truth for framing validation (Content-Length,
//! Transfer-Encoding, Host, request-target, tchar/underscore names, value controls,
//! CRLF, and limits) over caller-supplied buffers and parsed `Span`s.
//!
//! # Request validation, `SecureConfig`, and `ConnectionSignals`
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_request_headers_strict};
//!
//! let raw = b"GET /ws HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
//! let hs = [
//!     Header { name: Span { off: 18, len: 4 }, value: Span { off: 24, len: 6 } },
//!     Header { name: Span { off: 32, len: 10 }, value: Span { off: 44, len: 19 } },
//!     Header { name: Span { off: 65, len: 7 }, value: Span { off: 74, len: 9 } },
//! ];
//! let cfg = SecureConfig::new().with_max_headers(32).with_max_content_length(1 << 20);
//! let meta = validate_request_headers_strict(raw, &hs, &cfg, Some(Span { off: 4, len: 3 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
//! assert!(meta.should_keep_alive_request(1) && meta.is_protocol_upgrade());
//! ```
//!
//! # Response validation
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_response_headers};
//!
//! let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
//! let hs = [Header { name: Span { off: 17, len: 14 }, value: Span { off: 33, len: 1 } }];
//! let meta = validate_response_headers(raw, &hs, &SecureConfig::new(), 1, Some(200)).unwrap();
//! assert_eq!((meta.content_length, meta.should_keep_alive_response(1, Some(200))), (Some(4), true));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

/// Byte span (`off`, `len`) into the caller's buffer (8 bytes, same layout as `marbhttp-header::Span`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub off: u32,
    pub len: u32,
}
impl Span {
    /// Returns the byte slice covered by this span in `buf`. Panics on overflow or OOB.
    #[inline]
    pub fn as_slice(self, buf: &[u8]) -> &[u8] {
        &buf[self.as_range()]
    }
    /// Returns the byte slice covered by this span in `buf`, or `None` on overflow or OOB.
    #[inline]
    pub fn get(self, buf: &[u8]) -> Option<&[u8]> {
        let s = self.off as usize;
        buf.get(s..s.checked_add(self.len as usize)?)
    }
    /// Returns `true` if the span has zero length.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
    /// Returns the `start..end` byte index range of this span. Panics on overflow.
    #[inline]
    pub fn as_range(self) -> core::ops::Range<usize> {
        let s = self.off as usize;
        s..s.checked_add(self.len as usize).expect("span range overflow")
    }
}

/// One parsed header as name/value spans.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub name: Span,
    pub value: Span,
}

/// Syntax-parse failure, mirroring `marbhttp-header::Error`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    Incomplete,
    Invalid,
    TooManyHeaders,
}
impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            ParseError::Incomplete => "incomplete HTTP message",
            ParseError::Invalid => "invalid HTTP syntax",
            ParseError::TooManyHeaders => "too many HTTP headers",
        })
    }
}
impl core::error::Error for ParseError {}

const DEFAULT_MAX_HEADERS: usize = 48;

/// Tunable fail-closed configuration for secure HTTP/1.x head validation.
/// Prefer [`SecureConfig::new()`] + `with_*` builders (or `..Default::default()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureConfig {
    /// Maximum consumed header length in bytes (default 65,536).
    pub max_head: usize,
    /// Maximum header count (default 48; capped by request capacity `N`).
    pub max_headers: usize,
    /// Maximum header-name length in bytes (default 256).
    pub max_name: usize,
    /// Maximum header-value length in bytes (default 65,536).
    pub max_value: usize,
    /// Reject any header name containing `_` (default true).
    pub strict_no_underscores: bool,
    /// Accept a Transfer-Encoding list ending in a single `chunked` (default false).
    pub allow_te_list: bool,
    /// Reject bare LF/CR line endings (default true).
    pub strict_crlf: bool,
    /// Maximum leading empty lines before the request line (default 1).
    pub max_leading_empty_lines: usize,
    /// Maximum Content-Length value (default 2^63 - 1).
    pub max_content_length: u64,
    /// Accept any token method instead of the nine known methods (default false).
    pub allow_any_method: bool,
    /// Maximum request-target length in bytes (default 65,536).
    pub max_target: usize,
    /// Accept extra unencoded printable browser target chars (`"<>\\^`{|}[]`) in path/query (default false).
    pub allow_browser_target: bool,
    /// Accept spaces/tabs between header name and `:` in responses (default false, opt-in).
    pub allow_spaces_after_response_header_name: bool,
    /// Accept multiple SP delimiters in response status lines (default false, opt-in).
    pub allow_multiple_spaces_in_response_status: bool,
    /// Accept non-dangerous control bytes (excluding NUL, CR, LF) in response header values (default false, opt-in).
    pub allow_relaxed_response_header_values: bool,
}
macro_rules! config_setters {
    ($($fn_name:ident($field:ident: $ty:ty) => $doc:literal),* $(,)?) => {
        $(#[doc = $doc] #[inline] pub const fn $fn_name(mut self, $field: $ty) -> Self { self.$field = $field; self })*
    };
}
impl SecureConfig {
    /// Creates a new `SecureConfig` with fail-closed defaults (identical to `Default::default()`).
    #[inline]
    pub const fn new() -> Self {
        SecureConfig {
            max_head: 65_536,
            max_headers: DEFAULT_MAX_HEADERS,
            max_name: 256,
            max_value: 65_536,
            strict_no_underscores: true,
            allow_te_list: false,
            strict_crlf: true,
            max_leading_empty_lines: 1,
            max_content_length: i64::MAX as u64,
            allow_any_method: false,
            max_target: 65_536,
            allow_browser_target: false,
            allow_spaces_after_response_header_name: false,
            allow_multiple_spaces_in_response_status: false,
            allow_relaxed_response_header_values: false,
        }
    }
    /// Returns `true` if any opt-in response syntax leniency flag is enabled.
    #[inline(always)]
    pub const fn has_response_leniency(&self) -> bool {
        self.allow_spaces_after_response_header_name
            || self.allow_multiple_spaces_in_response_status
            || self.allow_relaxed_response_header_values
    }
    config_setters!(
        with_max_head(max_head: usize) => "Sets `max_head` (maximum consumed header length in bytes).",
        with_max_headers(max_headers: usize) => "Sets `max_headers` (maximum header count).",
        with_max_name(max_name: usize) => "Sets `max_name` (maximum header-name length in bytes).",
        with_max_value(max_value: usize) => "Sets `max_value` (maximum header-value length in bytes).",
        with_strict_no_underscores(strict_no_underscores: bool) => "Sets `strict_no_underscores` (reject any header name containing `_`).",
        with_allow_te_list(allow_te_list: bool) => "Sets `allow_te_list` (accept a Transfer-Encoding list ending in a single `chunked`).",
        with_strict_crlf(strict_crlf: bool) => "Sets `strict_crlf` (reject bare LF/CR line endings).",
        with_max_leading_empty_lines(max_leading_empty_lines: usize) => "Sets `max_leading_empty_lines` (maximum leading empty lines before the request line).",
        with_max_content_length(max_content_length: u64) => "Sets `max_content_length` (maximum accepted Content-Length value).",
        with_allow_any_method(allow_any_method: bool) => "Sets `allow_any_method` (accept any token method instead of the nine known methods).",
        with_max_target(max_target: usize) => "Sets `max_target` (maximum request-target length in bytes).",
        with_allow_browser_target(allow_browser_target: bool) => "Sets `allow_browser_target` (accept extra unencoded printable characters in path and query).",
        with_allow_spaces_after_response_header_name(allow_spaces_after_response_header_name: bool) => "Sets `allow_spaces_after_response_header_name` (opt-in response compatibility).",
        with_allow_multiple_spaces_in_response_status(allow_multiple_spaces_in_response_status: bool) => "Sets `allow_multiple_spaces_in_response_status` (opt-in response compatibility).",
        with_allow_relaxed_response_header_values(allow_relaxed_response_header_values: bool) => "Sets `allow_relaxed_response_header_values` (opt-in response compatibility).",
    );
}
impl Default for SecureConfig {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Granular rejection error from secure HTTP/1.x head validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureError {
    Parse(ParseError),
    TooLarge,
    DuplicateContentLength,
    DuplicateTransferEncoding,
    ContentLengthAndTransferEncoding,
    DuplicateHost,
    MissingHost,
    /// Unused legacy variant: no parser or validator in the workspace constructs it.
    #[deprecated(since = "0.1.1", note = "unused variant; no parser or validator constructs it")]
    MissingBodyLength,
    UnknownMethod,
    MalformedMethod,
    HostAuthorityMismatch,
    UnderscoreInHeaderName,
    MalformedContentLength,
    ContentLengthTooLarge,
    MalformedTransferEncoding,
    MalformedHost,
    MalformedRequestTarget,
    MalformedHeaderName,
    MalformedHeaderValue,
    BareLineEnding,
    UnexpectedBody,
    TooManyLeadingEmptyLines,
    ConnectionListsFramingHeader,
    TargetTooLarge,
}
impl core::fmt::Display for SecureError {
    #[allow(deprecated)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use SecureError::*;
        match self {
            Parse(err) => core::fmt::Display::fmt(err, f),
            TooLarge => f.write_str("HTTP header section exceeds configured limit"),
            DuplicateContentLength => f.write_str("duplicate Content-Length header"),
            DuplicateTransferEncoding => f.write_str("duplicate Transfer-Encoding header"),
            ContentLengthAndTransferEncoding => {
                f.write_str("conflicting Content-Length and Transfer-Encoding headers")
            }
            DuplicateHost => f.write_str("duplicate Host header"),
            MissingHost => f.write_str("missing Host header"),
            MissingBodyLength => f.write_str("missing body length header"),
            UnknownMethod => f.write_str("unknown HTTP method"),
            MalformedMethod => f.write_str("malformed HTTP method"),
            HostAuthorityMismatch => {
                f.write_str("Host header does not match request-target authority")
            }
            UnderscoreInHeaderName => f.write_str("underscore not allowed in header name"),
            MalformedContentLength => f.write_str("malformed Content-Length header"),
            ContentLengthTooLarge => f.write_str("Content-Length exceeds configured maximum"),
            MalformedTransferEncoding => f.write_str("malformed Transfer-Encoding header"),
            MalformedHost => f.write_str("malformed Host header"),
            MalformedRequestTarget => f.write_str("malformed request-target"),
            MalformedHeaderName => f.write_str("malformed header name"),
            MalformedHeaderValue => f.write_str("malformed header value"),
            BareLineEnding => f.write_str("bare line ending not allowed"),
            UnexpectedBody => f.write_str("unexpected body framing header for method or status"),
            TooManyLeadingEmptyLines => f.write_str("too many leading empty lines"),
            ConnectionListsFramingHeader => {
                f.write_str("Connection header lists forbidden framing header")
            }
            TargetTooLarge => f.write_str("request-target exceeds configured maximum length"),
        }
    }
}
impl core::error::Error for SecureError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            SecureError::Parse(err) => Some(err),
            _ => None,
        }
    }
}

/// Compact 1-byte bitfield of `Connection` header tokens observed during single-pass validation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectionSignals(u8);
impl ConnectionSignals {
    const KEEP_ALIVE: u8 = 1 << 0;
    const CLOSE: u8 = 1 << 1;
    const UPGRADE: u8 = 1 << 2;
    /// Returns `true` if `Connection` included the `keep-alive` token.
    #[inline(always)]
    pub const fn has_keep_alive(self) -> bool {
        (self.0 & Self::KEEP_ALIVE) != 0
    }
    /// Returns `true` if `Connection` included the `close` token.
    #[inline(always)]
    pub const fn has_close(self) -> bool {
        (self.0 & Self::CLOSE) != 0
    }
    /// Returns `true` if `Connection` included the `upgrade` token.
    #[inline(always)]
    pub const fn has_upgrade(self) -> bool {
        (self.0 & Self::UPGRADE) != 0
    }
    #[inline(always)]
    const fn persists(self, version: u8) -> bool {
        !self.has_close() && (version >= 1 || self.has_keep_alive())
    }
}

/// Framing metadata returned by secure head validators (`upgrade` and `h2c_upgrade` are signals only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureMetadata {
    pub content_length: Option<u64>,
    pub is_chunked: bool,
    pub host: Option<Span>,
    pub upgrade: Option<Span>,
    pub h2c_upgrade: bool,
    pub connection: ConnectionSignals,
}
impl SecureMetadata {
    /// RFC 9112 §9.3 request connection persistence (`close` overrides `keep-alive`).
    #[inline(always)]
    pub const fn should_keep_alive_request(&self, version: u8) -> bool {
        self.connection.persists(version)
    }
    /// RFC 9112 §9.3 response connection persistence (`false` for close-delimited responses).
    #[inline(always)]
    pub const fn should_keep_alive_response(&self, version: u8, status: Option<u16>) -> bool {
        self.connection.persists(version)
            && (self.content_length.is_some()
                || self.is_chunked
                || matches!(status, Some(s) if s < 200 || s == 204 || s == 304))
    }
    /// Returns `true` when both `Upgrade` and `Connection: upgrade` appeared.
    #[inline(always)]
    pub const fn is_protocol_upgrade(&self) -> bool {
        self.upgrade.is_some() && self.connection.has_upgrade()
    }
}
/// `Complete` payload of `parse_request_secure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureOutcome {
    pub consumed: usize,
    pub method: Span,
    pub path: Span,
    pub version: u8,
    pub header_count: usize,
    pub content_length: Option<u64>,
    pub is_chunked: bool,
    pub host: Option<Span>,
    pub upgrade: Option<Span>,
    pub h2c_upgrade: bool,
    pub connection: ConnectionSignals,
}
impl SecureOutcome {
    /// RFC 9112 §9.3 request connection persistence (`close` overrides `keep-alive`).
    #[inline(always)]
    pub const fn should_keep_alive(&self) -> bool {
        self.connection.persists(self.version)
    }
    /// Returns `true` when both `Upgrade` and `Connection: upgrade` appeared.
    #[inline(always)]
    pub const fn is_protocol_upgrade(&self) -> bool {
        self.upgrade.is_some() && self.connection.has_upgrade()
    }
}
/// Result of `parse_request_secure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureStatus {
    Complete(SecureOutcome),
    Partial,
}
/// `Complete` payload of `parse_response_secure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureResponseOutcome {
    pub consumed: usize,
    pub version: u8,
    pub code: u16,
    pub reason: Span,
    pub header_count: usize,
    pub content_length: Option<u64>,
    pub is_chunked: bool,
    pub upgrade: Option<Span>,
    pub h2c_upgrade: bool,
    pub connection: ConnectionSignals,
}
impl SecureResponseOutcome {
    /// RFC 9112 §9.3 response persistence assuming no response body (e.g. `HEAD` or `2xx` `CONNECT`).
    #[inline(always)]
    pub const fn should_keep_alive_without_body(&self) -> bool {
        self.connection.persists(self.version)
    }
    /// RFC 9112 §9.3 response persistence (`false` for close-delimited responses).
    #[inline(always)]
    pub const fn should_keep_alive(&self) -> bool {
        self.should_keep_alive_without_body()
            && (self.content_length.is_some()
                || self.is_chunked
                || self.code < 200
                || self.code == 204
                || self.code == 304)
    }
    /// Returns `true` for a `101 Switching Protocols` response carrying both `Upgrade` and `Connection: upgrade`.
    #[inline(always)]
    pub const fn is_protocol_upgrade(&self) -> bool {
        self.code == 101 && self.upgrade.is_some() && self.connection.has_upgrade()
    }
}
/// Result of `parse_response_secure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureResponseStatus {
    Complete(SecureResponseOutcome),
    Partial,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecureKind {
    Request { method: Option<Span>, path: Option<Span> },
    Response { status: Option<u16> },
}

/// Case-insensitive ASCII byte equality.
#[inline]
pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    /// Packs up to 8 bytes from `s[at..]` into a little-endian `u64`, zero-padded.
    pub const fn pack8(s: &[u8], at: usize) -> u64 {
        let (mut w, mut i) = (0u64, 0);
        while i < 8 {
            if at + i < s.len() {
                w |= (s[at + i] as u64) << (8 * i);
            }
            i += 1;
        }
        w
    }

    pub const NAME_HOST: u64 = pack8(b"host", 0);
    pub const NAME_CONTENT_LENGTH: (u64, u64) =
        (pack8(b"content-length", 0), pack8(b"content-length", 8));
    const CL_W0: u64 = pack8(b"content-length", 0);
    const CL_W1: u64 = pack8(b"content-length", 6);
    // Letter-only fold masks keep '-' exact so '\r' (0x0D | 0x20 == '-') cannot alias.
    const CL_FOLD0: u64 = 0x0020_2020_2020_2020;
    const CL_FOLD1: u64 = 0x2020_2020_2020_0020;
    const TE_W0: u64 = pack8(b"transfer-encoding", 0);
    const TE_W1: u64 = pack8(b"transfer-encoding", 9);
    const ASCII_LOWER_MASK: u64 = 0x2020_2020_2020_2020;

    /// Non-zero when any byte of `w` equals `c`.
    #[inline(always)]
    pub fn word_has_mask(w: u64, c: u8) -> u64 {
        let z = w ^ (c as u64 * 0x0101_0101_0101_0101);
        z.wrapping_sub(0x0101_0101_0101_0101) & !z & 0x8080_8080_8080_8080
    }

    /// True when every byte in `w` marked by `mask` (0x80 bits) is in `[A-Za-z0-9-]` (valid tchar, no `'_'`).
    #[inline(always)]
    pub fn swar_alnum_hyphen_masked(w: u64, mask: u64) -> bool {
        if (w & super::SWAR_H8) != 0 {
            return false;
        }
        let f = w | 0x2020_2020_2020_2020;
        let alpha = (f.wrapping_add(0x1f1f_1f1f_1f1f_1f1f)
            & !f.wrapping_add(0x0505_0505_0505_0505))
            & super::SWAR_H8;
        let digit = (w.wrapping_add(0x5050_5050_5050_5050)
            & !w.wrapping_add(0x4646_4646_4646_4646))
            & super::SWAR_H8;
        let hyphen = super::swar_zero_mask(w, b'-');
        ((alpha | digit | hyphen) & mask) == mask
    }

    /// Case-insensitive ASCII check for `"content-length"` (14B), rejecting non-hyphen bytes in `-`.
    #[inline(always)]
    pub fn is_content_length_14(name: &[u8]) -> bool {
        if name.len() != 14 {
            return false;
        }
        let w0 = u64::from_le_bytes(name[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(name[6..14].try_into().unwrap());
        (w0 | CL_FOLD0) == CL_W0 && (w1 | CL_FOLD1) == CL_W1
    }

    /// Case-insensitive ASCII check for `"transfer-encoding"` (17B), rejecting non-hyphen bytes in `-`.
    #[inline(always)]
    pub fn is_transfer_encoding_17(name: &[u8]) -> bool {
        if name.len() != 17 || name[8] != b'-' {
            return false;
        }
        let w0 = u64::from_le_bytes(name[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(name[9..17].try_into().unwrap());
        (w0 | ASCII_LOWER_MASK) == TE_W0 && (w1 | ASCII_LOWER_MASK) == TE_W1
    }
}

use _swar::{pack8, word_has_mask, NAME_CONTENT_LENGTH, NAME_HOST};
const NAME_UPGRADE: u64 = pack8(b"upgrade", 0);
const NAME_CONNECTION: (u64, u64) = (pack8(b"connection", 0), pack8(b"connection", 8));
const NAME_HTTP2_SETTINGS: (u64, u64) = (pack8(b"http2-settings", 0), pack8(b"http2-settings", 8));
const H2_W0: u64 = pack8(b"http2-settings", 0);
const H2_W1: u64 = pack8(b"http2-settings", 6);
const H2_FOLD0: u64 = 0x2020_0000_2020_2020; // Keeps '2' and '-' exact.
const NAME_TRANSFER_ENCODING: (u64, u64) =
    (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 8));
const CONN_KEEP_ALIVE_0: u64 = pack8(b"keep-ali", 0);
const CONN_KEEP_ALIVE_1: u16 = u16::from_le_bytes(*b"ve");
const CONN_CLOSE_0: u32 = u32::from_le_bytes(*b"clos");
const TE_CHUNKED_0: u32 = u32::from_le_bytes(*b"chun");
const TE_CHUNKED_1: u16 = u16::from_le_bytes(*b"ke");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameKind {
    Other,
    Host,
    Connection,
    Upgrade,
    ContentLength,
    Http2Settings,
    TransferEncoding,
}

#[inline(always)]
fn word_has(w: u64, c: u8) -> bool {
    word_has_mask(w, c) != 0
}
#[inline(always)]
fn load_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}
const fn make_len_mask_16() -> [[u8; 16]; 17] {
    let (mut m, mut len) = ([[0u8; 16]; 17], 0);
    while len <= 16 {
        let mut i = 0;
        while i < len {
            m[len][i] = 0xff;
            i += 1;
        }
        len += 1;
    }
    m
}
const LEN_MASK_16: [[u8; 16]; 17] = make_len_mask_16();

/// Branchless 16B check for `[A-Za-z0-9-]`: 0 per valid lane, non-zero otherwise (SSE2/NEON `pminub`).
#[inline(always)]
fn alnum_hyphen_bad_16(chunk: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        let b = chunk[i];
        let alpha = (b | 0x20).wrapping_sub(b'a').saturating_sub(25);
        let digit = b.wrapping_sub(b'0').saturating_sub(9);
        out[i] = alpha.min(digit).min(b ^ b'-');
    }
    out
}
/// Masked 16B check for `'_'` (auto-vectorizes to SSE2/NEON byte equality).
#[inline(always)]
fn has_us_16(chunk: &[u8; 16], mask: &[u8; 16]) -> bool {
    let mut hit = [0u8; 16];
    for i in 0..16 {
        hit[i] = u8::from(chunk[i] == b'_') & mask[i];
    }
    u128::from_ne_bytes(hit) != 0
}
/// Unmasked 32B (two overlapping 16B chunks) check for `'_'`.
#[inline(always)]
fn has_us_16_pair(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut hit = [0u8; 16];
    for i in 0..16 {
        hit[i] = u8::from(a[i] == b'_') | u8::from(b[i] == b'_');
    }
    u128::from_ne_bytes(hit) != 0
}

/// Length-gated security header name classifier with letter-only fold masks.
#[inline(always)]
fn classify_name_kind(name: &[u8]) -> NameKind {
    match name.len() {
        4 => {
            let w0 = u32::from_le_bytes(name.try_into().unwrap());
            if (w0 | 0x2020_2020) == (NAME_HOST as u32) {
                NameKind::Host
            } else {
                NameKind::Other
            }
        }
        7 => {
            let w0 = u32::from_le_bytes(name[0..4].try_into().unwrap()) | 0x2020_2020;
            let w1 = u16::from_le_bytes(name[4..6].try_into().unwrap()) | 0x2020;
            if w0 == (NAME_UPGRADE as u32)
                && w1 == ((NAME_UPGRADE >> 32) as u16)
                && (name[6] | 0x20) == b'e'
            {
                NameKind::Upgrade
            } else {
                NameKind::Other
            }
        }
        10 => {
            let w0 = u64::from_le_bytes(name[0..8].try_into().unwrap()) | 0x2020_2020_2020_2020;
            let w1 = u16::from_le_bytes(name[8..10].try_into().unwrap()) | 0x2020;
            if w0 == NAME_CONNECTION.0 && w1 == (NAME_CONNECTION.1 as u16) {
                NameKind::Connection
            } else {
                NameKind::Other
            }
        }
        14 => {
            if _swar::is_content_length_14(name) {
                NameKind::ContentLength
            } else {
                let w0 = u64::from_le_bytes(name[0..8].try_into().unwrap()) | H2_FOLD0;
                let w1 =
                    u64::from_le_bytes(name[6..14].try_into().unwrap()) | 0x2020_2020_2020_2020;
                if w0 == H2_W0 && w1 == H2_W1 {
                    NameKind::Http2Settings
                } else {
                    NameKind::Other
                }
            }
        }
        17 => {
            if _swar::is_transfer_encoding_17(name) {
                NameKind::TransferEncoding
            } else {
                NameKind::Other
            }
        }
        _ => NameKind::Other,
    }
}

#[cold]
#[inline(never)]
fn validate_tchar_slow(name: &[u8]) -> Result<bool, SecureError> {
    let mut has_us = false;
    for &b in name {
        if !TE_TOKEN_CHARS[b as usize] {
            return Err(SecureError::MalformedHeaderName);
        }
        has_us |= b == b'_';
    }
    Ok(has_us)
}
#[cold]
#[inline(never)]
fn slice_has_us_slow(name: &[u8]) -> bool {
    name.contains(&b'_')
}

/// Fast-path SWAR classifier for 1..=32B non-underscore names; invokes `on_kind` to constant-fold dispatch.
#[inline(always)]
fn classify_name_fast_no_us_with<R>(
    buf: &[u8],
    noff: usize,
    nlen: usize,
    mut on_kind: impl FnMut(NameKind) -> R,
) -> Option<R> {
    if nlen == 0 {
        return None;
    }
    if nlen <= 8 {
        if noff + 8 > buf.len() {
            return None;
        }
        let w0 = load_u64_le(buf, noff) & (u64::MAX >> (64 - 8 * nlen));
        if word_has(w0, b'_') {
            return None;
        }
        return Some(match nlen {
            4 if (w0 | 0x2020_2020) == NAME_HOST => on_kind(NameKind::Host),
            7 if (w0 | 0x0020_2020_2020_2020) == NAME_UPGRADE => on_kind(NameKind::Upgrade),
            _ => on_kind(NameKind::Other),
        });
    }
    if nlen <= 16 {
        if noff + 16 > buf.len() {
            return None;
        }
        let w0 = load_u64_le(buf, noff);
        let w1 = load_u64_le(buf, noff + 8) & (u64::MAX >> (64 - 8 * (nlen - 8)));
        if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0 {
            return None;
        }
        return Some(match nlen {
            10 if (w0 | 0x2020_2020_2020_2020) == NAME_CONNECTION.0
                && (w1 | 0x2020) == NAME_CONNECTION.1 =>
            {
                on_kind(NameKind::Connection)
            }
            14 => {
                let (f0, f1) = (w0 | 0x2020_2020_2020_2020, w1 | 0x0000_2020_2020_2020);
                if f0 == NAME_CONTENT_LENGTH.0 && f1 == NAME_CONTENT_LENGTH.1 {
                    on_kind(NameKind::ContentLength)
                } else if f0 == NAME_HTTP2_SETTINGS.0 && f1 == NAME_HTTP2_SETTINGS.1 {
                    on_kind(NameKind::Http2Settings)
                } else {
                    on_kind(NameKind::Other)
                }
            }
            _ => on_kind(NameKind::Other),
        });
    }
    if nlen == 17 {
        let (w0, w1, last) = (load_u64_le(buf, noff), load_u64_le(buf, noff + 8), buf[noff + 16]);
        if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0 || last == b'_' {
            return None;
        }
        return Some(
            if (w0 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.0
                && (w1 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.1
                && (last | 0x20) == b'g'
            {
                on_kind(NameKind::TransferEncoding)
            } else {
                on_kind(NameKind::Other)
            },
        );
    }
    if nlen <= 24 {
        if noff + 24 > buf.len() {
            return None;
        }
        let (w0, w1) = (load_u64_le(buf, noff), load_u64_le(buf, noff + 8));
        let w2 = load_u64_le(buf, noff + 16) & (u64::MAX >> (64 - 8 * (nlen - 16)));
        if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_') | word_has_mask(w2, b'_')) != 0 {
            return None;
        }
        return Some(on_kind(NameKind::Other));
    }
    if nlen <= 32 {
        if noff + 32 > buf.len() {
            return None;
        }
        let (w0, w1, w2) =
            (load_u64_le(buf, noff), load_u64_le(buf, noff + 8), load_u64_le(buf, noff + 16));
        let w3 = load_u64_le(buf, noff + 24) & (u64::MAX >> (64 - 8 * (nlen - 24)));
        if (word_has_mask(w0, b'_')
            | word_has_mask(w1, b'_')
            | word_has_mask(w2, b'_')
            | word_has_mask(w3, b'_'))
            != 0
        {
            return None;
        }
        return Some(on_kind(NameKind::Other));
    }
    None
}

/// Unified header-name classification + optional tchar validation (proven `noff + nlen <= buf.len()`).
#[inline(always)]
fn classify_name_core<const VALIDATE_TCHAR: bool>(
    buf: &[u8],
    noff: usize,
    nlen: usize,
) -> Result<(bool, NameKind), SecureError> {
    if nlen == 0 {
        return if VALIDATE_TCHAR {
            Err(SecureError::MalformedHeaderName)
        } else {
            Ok((false, NameKind::Other))
        };
    }
    let name = &buf[noff..noff + nlen];
    let has_us = if nlen <= 16 {
        if noff + 16 <= buf.len() {
            let (chunk, mask): (&[u8; 16], &[u8; 16]) =
                (buf[noff..noff + 16].try_into().unwrap(), &LEN_MASK_16[nlen]);
            if VALIDATE_TCHAR {
                let bad = alnum_hyphen_bad_16(chunk);
                let mut masked = [0u8; 16];
                for i in 0..16 {
                    masked[i] = bad[i] & mask[i];
                }
                if u128::from_ne_bytes(masked) == 0 {
                    false
                } else {
                    validate_tchar_slow(name)?
                }
            } else {
                has_us_16(chunk, mask)
            }
        } else if VALIDATE_TCHAR {
            validate_tchar_slow(name)?
        } else {
            slice_has_us_slow(name)
        }
    } else if nlen <= 32 {
        let (a, b): (&[u8; 16], &[u8; 16]) =
            (name[..16].try_into().unwrap(), name[nlen - 16..].try_into().unwrap());
        if VALIDATE_TCHAR {
            let (ba, bb) = (alnum_hyphen_bad_16(a), alnum_hyphen_bad_16(b));
            let mut bad = [0u8; 16];
            for i in 0..16 {
                bad[i] = ba[i] | bb[i];
            }
            if u128::from_ne_bytes(bad) == 0 {
                false
            } else {
                validate_tchar_slow(name)?
            }
        } else {
            has_us_16_pair(a, b)
        }
    } else if VALIDATE_TCHAR {
        validate_tchar_slow(name)?
    } else {
        slice_has_us_slow(name)
    };
    Ok((has_us, classify_name_kind(name)))
}
#[cold]
#[inline(never)]
fn is_known_method_other(m: &[u8]) -> bool {
    matches!(m, b"PATCH" | b"TRACE" | b"DELETE" | b"OPTIONS" | b"CONNECT")
}
#[inline(always)]
fn is_known_method(m: &[u8]) -> bool {
    if m.len() == 3 {
        return m == b"GET" || m == b"PUT";
    }
    if m.len() == 4 {
        let w = u32::from_ne_bytes(m.try_into().unwrap());
        return w == u32::from_ne_bytes(*b"POST") || w == u32::from_ne_bytes(*b"HEAD");
    }
    is_known_method_other(m)
}
#[inline(always)]
fn span_bytes(buf: &[u8], span: Span) -> Result<&[u8], SecureError> {
    span.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))
}

// RFC 3986 port is *DIGIT: empty is valid ("host:"); otherwise 1..=5 digits, <= 65535.
#[inline]
fn parse_port(port: &[u8]) -> bool {
    if port.len() > 5 {
        return false;
    }
    let mut n = 0u32;
    for &b in port {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return false;
        }
        n = n * 10 + d as u32;
    }
    n <= 65_535
}
#[cold]
#[inline(never)]
fn parse_content_length_long(value: &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for &b in value {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(d as u64)?;
    }
    Some(n)
}
/// Parses 1..=19 ASCII decimal digits (max < u64::MAX, no overflow check needed).
#[inline(always)]
fn parse_cl_le19(value: &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for &b in value {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        n = n * 10 + d as u64;
    }
    Some(n)
}
/// Case-insensitive 7-byte ASCII check for `"chunked"`.
#[inline(always)]
fn is_te_chunked_7(val: &[u8]) -> bool {
    if val.len() != 7 {
        return false;
    }
    let v0 = u32::from_le_bytes(val[0..4].try_into().unwrap()) | 0x2020_2020;
    let v1 = u16::from_le_bytes(val[4..6].try_into().unwrap()) | 0x2020;
    v0 == TE_CHUNKED_0 && v1 == TE_CHUNKED_1 && (val[6] | 0x20) == b'd'
}
/// Parses a Content-Length value (digits only, checked arithmetic; leading zeros accepted).
#[inline]
pub fn parse_content_length(value: &[u8]) -> Option<u64> {
    match value.len() {
        0 => None,
        1..=19 => parse_cl_le19(value),
        _ => parse_content_length_long(value),
    }
}
/// Trims SP/TAB from both ends of a span; returns `(offset, length)`.
#[inline(always)]
pub fn trim_span(buf: &[u8], off: usize, len: usize) -> (usize, usize) {
    let (trimmed, s) = trim_slice(&buf[off..off + len], off);
    (s, trimmed.len())
}
#[cold]
#[inline(never)]
fn trim_slice_slow(slice: &[u8], off: usize) -> (&[u8], usize) {
    let (mut s, mut e) = (0usize, slice.len());
    while s < e && (slice[s] == b' ' || slice[s] == b'\t') {
        s += 1;
    }
    while e > s && (slice[e - 1] == b' ' || slice[e - 1] == b'\t') {
        e -= 1;
    }
    (&slice[s..e], off + s)
}
/// Trims SP/TAB from both ends of `slice` starting at `off`; returns `(trimmed, new_off)`.
#[inline(always)]
fn trim_slice(mut slice: &[u8], mut off: usize) -> (&[u8], usize) {
    if let Some((&b' ', rest)) = slice.split_first() {
        slice = rest;
        off += 1;
    }
    let l = slice.len();
    if l == 0 {
        return (slice, off);
    }
    let (first, last) = (slice[0], slice[l - 1]);
    if (first == b' ') | (first == b'\t') | (last == b' ') | (last == b'\t') {
        return trim_slice_slow(slice, off);
    }
    (slice, off)
}
#[inline(always)]
fn trim_ows(s: &[u8]) -> &[u8] {
    let (mut a, mut b) = (0usize, s.len());
    while a < b && (s[a] == b' ' || s[a] == b'\t') {
        a += 1;
    }
    while b > a && (s[b - 1] == b' ' || s[b - 1] == b'\t') {
        b -= 1;
    }
    &s[a..b]
}

// Const ASCII lookup tables for Host (RFC 3986), tchar (RFC 9110), PCHAR, and browser extras.
const fn make_host_char_table() -> [bool; 256] {
    let (mut t, mut i) = ([false; 256], 0);
    while i < 256 {
        t[i] = matches!(i as u8, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'%' | b':' | b'[' | b']');
        i += 1;
    }
    t
}
const HOST_CHARS: [bool; 256] = make_host_char_table();
const fn make_te_token_table() -> [bool; 256] {
    let (mut t, mut i) = ([false; 256], 0);
    while i < 256 {
        t[i] = matches!(i as u8, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
        i += 1;
    }
    t
}
/// The RFC 9110 tchar table, used for header-name validation.
pub const TE_TOKEN_CHARS: [bool; 256] = make_te_token_table();

fn ipv4_valid(s: &[u8]) -> bool {
    let (mut parts, mut cur_len, mut cur_val) = (0usize, 0usize, 0u32);
    for &b in s.iter().chain(core::iter::once(&b'.')) {
        if b == b'.' {
            if cur_len == 0 || cur_val > 255 {
                return false;
            }
            parts += 1;
            cur_len = 0;
            cur_val = 0;
        } else if b.is_ascii_digit() {
            cur_len += 1;
            if cur_len > 3 {
                return false;
            }
            cur_val = cur_val * 10 + (b - b'0') as u32;
        } else {
            return false;
        }
    }
    parts == 4
}

// Strict IPv6 tokenizer: 1-4 hex groups, single ':' or one '::', optional trailing IPv4 (2 groups), no zone IDs ('%').
fn ipv6_valid(s: &[u8]) -> bool {
    if s.is_empty() || s.contains(&b'%') || (s[0] == b':' && !s.starts_with(b"::")) {
        return false;
    }
    let (mut i, mut groups, mut compressed, mut after_group) = (0usize, 0usize, false, false);
    while i < s.len() {
        if s[i..].starts_with(b"::") {
            if compressed {
                return false;
            }
            compressed = true;
            i += 2;
            after_group = false;
            continue;
        }
        if s[i] == b':' {
            if !after_group {
                return false;
            }
            i += 1;
            after_group = false;
            if i >= s.len() {
                return false;
            }
            continue;
        }
        let mut j = i;
        while j < s.len() && s[j] != b':' {
            j += 1;
        }
        let seg = &s[i..j];
        if seg.contains(&b'.') {
            if !ipv4_valid(seg) || j != s.len() {
                return false;
            }
            groups += 2;
            break;
        }
        if seg.is_empty() || seg.len() > 4 || !seg.iter().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        groups += 1;
        i = j;
        after_group = true;
    }
    if compressed {
        groups < 8
    } else {
        groups == 8
    }
}

const HOST_FAST_DOT: u8 = 1;
const HOST_FAST_LABEL: u8 = 2;
const fn make_host_fast_table() -> [u8; 256] {
    let (mut t, mut i) = ([0u8; 256], 0);
    while i < 256 {
        t[i] = match i as u8 {
            b'.' => HOST_FAST_DOT,
            b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' => HOST_FAST_LABEL,
            _ => 0,
        };
        i += 1;
    }
    t
}
const HOST_FAST: [u8; 256] = make_host_fast_table();
const SWAR_H8: u64 = 0x8080_8080_8080_8080;
const SWAR_M7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
#[inline(always)]
fn swar_zero_mask(x: u64, c: u8) -> u64 {
    let z = x ^ (c as u64 * 0x0101_0101_0101_0101);
    !(((z & SWAR_M7) + SWAR_M7) | z) & SWAR_H8
}

/// Branchless 16B check for `[A-Za-z0-9.-]`: 0 per valid lane, non-zero otherwise (SSE2/NEON `psubusb`/`pminub`).
#[inline(always)]
fn host_bad_16(chunk: &[u8; 16]) -> [u8; 16] {
    let mut bad = [0u8; 16];
    for i in 0..16 {
        let b = chunk[i];
        bad[i] = (b | 0x20)
            .wrapping_sub(b'a')
            .saturating_sub(25)
            .min(b.wrapping_sub(b'0').saturating_sub(9))
            .min(b.wrapping_sub(b'-').saturating_sub(1));
    }
    bad
}
/// 16-bit mask of `'.'` lanes in `chunk` (auto-vectorizes to SSE2 `pcmpeqb` + `pmovmskb`).
#[inline(always)]
fn dot_mask_16(chunk: &[u8; 16]) -> u16 {
    let (mut is_dot, mut mask) = ([0u8; 16], 0u16);
    for i in 0..16 {
        is_dot[i] = u8::from(chunk[i] == b'.');
    }
    for (i, &d) in is_dot.iter().enumerate() {
        mask |= (d as u16) << i;
    }
    mask
}
/// Fast byte-lane accept for plain DNS hostnames `<= 63B` (defers to `host_valid_slow` on `false`).
#[inline(always)]
fn host_fast_ok(value: &[u8]) -> bool {
    let len = value.len();
    if len == 0 || len > 63 || value[0] == b'.' {
        return false;
    }
    let end = if value[len - 1] == b'.' {
        if len < 2 || value[len - 2] == b'.' {
            return false;
        }
        len - 1
    } else {
        len
    };
    let s = &value[..end];
    let slen = s.len();
    let last_start = if slen < 8 {
        let (mut prev_dot, mut ls) = (false, 0usize);
        for (i, &b) in s.iter().enumerate() {
            let c = HOST_FAST[b as usize];
            if c == 0 || (c == HOST_FAST_DOT && prev_dot) {
                return false;
            }
            prev_dot = c == HOST_FAST_DOT;
            if prev_dot {
                ls = i + 1;
            }
        }
        ls
    } else if slen < 16 {
        let (a, b): (&[u8; 8], &[u8; 8]) =
            (s[..8].try_into().unwrap(), s[slen - 8..].try_into().unwrap());
        let mut pair = [0u8; 16];
        pair[..8].copy_from_slice(a);
        pair[8..].copy_from_slice(b);
        let (bad, da, db) = (
            u128::from_ne_bytes(host_bad_16(&pair)),
            word_has_mask(u64::from_le_bytes(*a), b'.'),
            word_has_mask(u64::from_le_bytes(*b), b'.'),
        );
        if bad != 0 || ((da & (da >> 8)) | (db & (db >> 8))) != 0 {
            return false;
        }
        let (d, end) = if db != 0 { (db, slen) } else { (da, 8) };
        if d != 0 {
            end - (d.leading_zeros() as usize >> 3)
        } else {
            0
        }
    } else {
        let (mut i, mut prev_hi_dot, mut last_dots, mut last_end) = (0usize, 0u16, 0u16, 0usize);
        loop {
            let Some(chunk) = s.get(i..i + 16).and_then(|c| <&[u8; 16]>::try_from(c).ok()) else {
                return false;
            };
            let dots = dot_mask_16(chunk);
            if u128::from_ne_bytes(host_bad_16(chunk)) != 0
                || ((dots & (dots >> 1)) | (prev_hi_dot & (dots & 1))) != 0
            {
                return false;
            }
            if dots != 0 {
                last_dots = dots;
                last_end = i + 16;
            }
            if i + 16 == slen {
                break;
            }
            if i + 32 <= slen {
                prev_hi_dot = dots >> 15;
                i += 16;
            } else {
                prev_hi_dot = 0;
                i = slen - 16;
            }
        }
        if last_dots != 0 {
            last_end - last_dots.leading_zeros() as usize
        } else {
            0
        }
    };
    s.get(last_start).is_some_and(|b| !b.is_ascii_digit())
}

#[inline(always)]
fn parse_ipv4_octet(s: &[u8], i: &mut usize) -> bool {
    let len = s.len();
    if *i >= len {
        return false;
    }
    let d0 = s[*i].wrapping_sub(b'0');
    if d0 > 9 {
        return false;
    }
    *i += 1;
    if d0 == 0 {
        return true;
    }
    let mut val = d0 as u32;
    if *i < len && s[*i] != b'.' {
        let d1 = s[*i].wrapping_sub(b'0');
        if d1 > 9 {
            return false;
        }
        val = val * 10 + d1 as u32;
        *i += 1;
        if *i < len && s[*i] != b'.' {
            let d2 = s[*i].wrapping_sub(b'0');
            if d2 > 9 || val * 10 + d2 as u32 > 255 {
                return false;
            }
            *i += 1;
        }
    }
    true
}

#[inline(never)]
fn fast_canonical_ipv4(s: &[u8]) -> bool {
    let s = if s.len() > 1 && s[s.len() - 1] == b'.' { &s[..s.len() - 1] } else { s };
    let len = s.len();
    if !(7..=15).contains(&len) {
        return false;
    }
    let mut i = 0usize;
    for _ in 0..3 {
        if !parse_ipv4_octet(s, &mut i) || i >= len || s[i] != b'.' {
            return false;
        }
        i += 1;
    }
    parse_ipv4_octet(s, &mut i) && i == len
}

#[inline(never)]
fn host_valid_digit_end(value: &[u8]) -> bool {
    if value[0] == b'[' {
        return host_valid_slow(value);
    }
    let (len, mut i, mut port, mut mul, mut colon_opt) =
        (value.len(), value.len(), 0u32, 1u32, None);
    let search_start = len.saturating_sub(6);
    while i > search_start {
        i -= 1;
        let b = value[i];
        if b == b':' {
            colon_opt = Some(i);
            break;
        }
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            break;
        }
        port += (d as u32) * mul;
        mul *= 10;
    }
    let h = match colon_opt {
        Some(c) if c == 0 || port > 65_535 => return host_valid_slow(value),
        Some(c) => &value[..c],
        None => value,
    };
    (h[h.len() - 1].is_ascii_digit() && fast_canonical_ipv4(h))
        || host_fast_ok(h)
        || host_valid_slow(value)
}

/// Validates a Host value (`host[:port]` or `[IPv6][:port]`) per RFC 3986, rejecting ambiguous non-canonical IPs.
#[inline]
pub fn host_valid(value: &[u8]) -> bool {
    let len = value.len();
    if len == 0 || len > 255 {
        return false;
    }
    if value[len - 1].is_ascii_digit() {
        return host_valid_digit_end(value);
    }
    host_fast_ok(value) || host_valid_slow(value)
}

fn parse_inet_aton_label(label: &[u8]) -> Option<(u64, bool)> {
    let (radix, digits, plain_dec) =
        if label.len() >= 2 && label[0] == b'0' && (label[1] | 0x20) == b'x' {
            if label.len() == 2 {
                return None;
            }
            (16u64, &label[2..], false)
        } else if label.len() > 1 && label[0] == b'0' {
            (8u64, label, false)
        } else {
            (10u64, label, true)
        };
    let mut v = 0u64;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a') as u64 + 10,
            b'A'..=b'F' => (b - b'A') as u64 + 10,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        v = v.checked_mul(radix)?.checked_add(d)?;
    }
    Some((v, plain_dec))
}

#[cold]
#[inline(never)]
fn host_valid_slow(value: &[u8]) -> bool {
    if value[0] == b'[' {
        if !value.iter().all(|&b| HOST_CHARS[b as usize]) {
            return false;
        }
        let close = match value.iter().position(|&b| b == b']') {
            Some(c) if c > 1 => c,
            _ => return false,
        };
        if !ipv6_valid(&value[1..close]) {
            return false;
        }
        return close + 1 == value.len()
            || (value[close + 1] == b':' && parse_port(&value[close + 2..]));
    }
    let (host_part, port_part) = match value.iter().position(|&b| b == b':') {
        Some(c) => (&value[..c], Some(&value[c + 1..])),
        None => (value, None),
    };
    if let Some(port) = port_part {
        if !parse_port(port) {
            return false;
        }
    }
    if host_part.is_empty() {
        return false;
    }
    let host_part = if host_part.len() > 1 && host_part[host_part.len() - 1] == b'.' {
        &host_part[..host_part.len() - 1]
    } else {
        host_part
    };
    let (mut parts_val, mut nparts, mut all_numeric, mut all_decimal, mut last_seg_numericish) =
        ([0u64; 4], 0usize, true, true, false);
    for label in host_part.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let mut i = 0usize;
        while i < label.len() {
            let b = label[i];
            if !HOST_CHARS[b as usize] || b == b'[' || b == b']' {
                return false;
            }
            if b == b'%' {
                if i + 2 >= label.len()
                    || !label[i + 1].is_ascii_hexdigit()
                    || !label[i + 2].is_ascii_hexdigit()
                {
                    return false;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        let parsed = parse_inet_aton_label(label);
        last_seg_numericish = parsed.is_some()
            || label.iter().all(|b| b.is_ascii_digit())
            || (label.len() >= 2 && label[0] == b'0' && (label[1] | 0x20) == b'x');
        match parsed {
            Some((v, dec)) => {
                if nparts < 4 {
                    parts_val[nparts] = v;
                }
                all_decimal &= dec;
            }
            None => {
                all_numeric = false;
                all_decimal = false;
            }
        }
        nparts += 1;
    }
    // RFC 3986 §7.4 & WHATWG: reject ambiguous inet_aton IPs and numeric-looking non-IPv4 final labels.
    if all_numeric && nparts <= 4 {
        let in_range = parts_val[..nparts - 1].iter().all(|&v| v <= 255)
            && parts_val[nparts - 1] < 256u64.pow((5 - nparts) as u32);
        if in_range && !(nparts == 4 && all_decimal) {
            return false;
        }
    }
    let canonical_ipv4 =
        nparts == 4 && all_numeric && all_decimal && parts_val.iter().all(|&v| v <= 255);
    !(last_seg_numericish && !canonical_ipv4)
}

/// True when `value` is `chunked`, or (with `allow_list`) a tchar token list ending in a single `chunked`.
#[inline]
pub fn te_chunked(value: &[u8], allow_list: bool) -> bool {
    if !allow_list {
        return eq_ignore_case(value, b"chunked");
    }
    te_chunked_list(value)
}
#[cold]
#[inline(never)]
fn te_chunked_list(value: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    let (mut last, mut chunked_count) = (b"".as_slice(), 0usize);
    for part in value.split(|&b| b == b',') {
        let tok = trim_ows(part);
        if tok.is_empty() || tok.iter().any(|&b| !TE_TOKEN_CHARS[b as usize]) {
            return false;
        }
        if eq_ignore_case(tok, b"chunked") {
            chunked_count += 1;
        }
        last = tok;
    }
    chunked_count <= 1 && eq_ignore_case(last, b"chunked")
}

/// Compares `name` against `target` after replacing `_` with `-` and ASCII lower-casing.
pub fn normalized_eq_security(name: &[u8], target: &[u8]) -> bool {
    name.len() == target.len()
        && name.iter().zip(target.iter()).all(|(&a, &b)| {
            (if a == b'_' { b'-' } else { a.to_ascii_lowercase() }) == b.to_ascii_lowercase()
        })
}
/// Compares `name` against `target` after stripping all `_` and ASCII lower-casing.
pub fn stripped_eq_security(name: &[u8], target: &[u8]) -> bool {
    let mut ti = 0usize;
    for &b in name {
        if b == b'_' {
            continue;
        }
        if ti >= target.len() || !b.eq_ignore_ascii_case(&target[ti]) {
            return false;
        }
        ti += 1;
    }
    ti == target.len()
}

fn strip_default_port<'a>(host: &'a [u8], scheme: &[u8]) -> &'a [u8] {
    let host =
        if host.len() > 1 && host[host.len() - 1] == b':' { &host[..host.len() - 1] } else { host };
    let port: &[u8] = if eq_ignore_case(scheme, b"http") {
        b":80"
    } else if eq_ignore_case(scheme, b"https") {
        b":443"
    } else {
        return host;
    };
    if host.len() > port.len() && host.ends_with(port) {
        &host[..host.len() - port.len()]
    } else {
        host
    }
}

const fn make_pchar_table() -> [bool; 256] {
    let (mut t, mut i) = ([false; 256], 0);
    while i < 256 {
        t[i] = matches!(i as u8, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?');
        i += 1;
    }
    t
}
const PCHAR: [bool; 256] = make_pchar_table();
const fn make_browser_target_table() -> [bool; 256] {
    let (mut t, mut i) = ([false; 256], 0);
    while i < 256 {
        t[i] = matches!(
            i as u8,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']'
        );
        i += 1;
    }
    t
}
const BROWSER_TARGET_EXTRA: [bool; 256] = make_browser_target_table();

/// Branchless 16B lane check for common RFC 3986 pchar/path/query bytes (auto-vectorizes to SSE2/NEON).
#[inline(always)]
fn common_pchar_bad_16(chunk: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        let b = chunk[i];
        let alpha = (b | 0x20).wrapping_sub(b'a').saturating_sub(25);
        let r = b.wrapping_sub(0x26).saturating_sub(25) | u8::from((b | 2) == b'>');
        out[i] = alpha.min(r).min(b ^ b'_');
    }
    out
}
#[cold]
#[inline(never)]
fn pchar_path_query_scalar(pq: &[u8], browser: bool) -> bool {
    let mut i = 0usize;
    while i < pq.len() {
        let b = pq[i];
        if b == b'%' {
            if i + 2 >= pq.len() || !pq[i + 1].is_ascii_hexdigit() || !pq[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        if !PCHAR[b as usize] && !(browser && BROWSER_TARGET_EXTRA[b as usize]) {
            return false;
        }
        i += 1;
    }
    true
}
#[cold]
#[inline(never)]
fn pchar_path_query_hybrid_slow(pq: &[u8], browser: bool) -> bool {
    let (mut i, len) = (0usize, pq.len());
    while len - i >= 16 {
        let bits = u128::from_le_bytes(common_pchar_bad_16(pq[i..i + 16].try_into().unwrap()));
        if bits == 0 {
            i += 16;
            continue;
        }
        i += (bits.trailing_zeros() >> 3) as usize;
        let b = pq[i];
        if b == b'%' {
            if i + 2 >= len || !pq[i + 1].is_ascii_hexdigit() || !pq[i + 2].is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else if PCHAR[b as usize] || (browser && BROWSER_TARGET_EXTRA[b as usize]) {
            i += 1;
        } else {
            return false;
        }
    }
    i >= len || pchar_path_query_scalar(&pq[i..], browser)
}
#[inline(always)]
fn pchar_path_query_ge16(pq: &[u8], browser: bool) -> bool {
    let (len, mut bad, mut s) = (pq.len(), [0u8; 16], pq);
    while s.len() >= 32 {
        let (a, b) = (
            common_pchar_bad_16(s[..16].try_into().unwrap()),
            common_pchar_bad_16(s[16..32].try_into().unwrap()),
        );
        for i in 0..16 {
            bad[i] |= a[i] | b[i];
        }
        s = &s[32..];
    }
    if s.len() >= 16 {
        let a = common_pchar_bad_16(s[..16].try_into().unwrap());
        for i in 0..16 {
            bad[i] |= a[i];
        }
        s = &s[16..];
    }
    if !s.is_empty() {
        let tail = common_pchar_bad_16(pq[len - 16..].try_into().unwrap());
        for i in 0..16 {
            bad[i] |= tail[i];
        }
    }
    u128::from_ne_bytes(bad) == 0 || pchar_path_query_hybrid_slow(pq, browser)
}
#[inline(always)]
fn pchar_path_query(pq: &[u8], browser: bool) -> bool {
    if pq.len() < 16 {
        for &b in pq {
            if !PCHAR[b as usize] {
                return pchar_path_query_scalar(pq, browser);
            }
        }
        return true;
    }
    pchar_path_query_ge16(pq, browser)
}
#[inline(always)]
fn pchar_path_query_in_buf(buf: &[u8], off: usize, len: usize, browser: bool) -> bool {
    let pq = &buf[off..off + len];
    if len < 16 {
        if buf.len() - off >= 16 {
            let bad = common_pchar_bad_16(buf[off..off + 16].try_into().unwrap());
            let mask = &LEN_MASK_16[len];
            let mut masked = [0u8; 16];
            for i in 0..16 {
                masked[i] = bad[i] & mask[i];
            }
            if u128::from_ne_bytes(masked) == 0 {
                return true;
            }
        }
        return pchar_path_query_scalar(pq, browser);
    }
    pchar_path_query_ge16(pq, browser)
}
#[inline]
fn is_connect_method(m: &[u8]) -> bool {
    m.len() == 7 && m.eq_ignore_ascii_case(b"CONNECT")
}

// RFC 9112 §3.2 request-target forms: origin ('/'), absolute (scheme://auth), asterisk ('*'), authority (CONNECT).
#[inline(always)]
fn validate_request_target_slices(
    buf: &[u8],
    m: &[u8],
    p: Span,
    ps: &[u8],
    host_span: Option<Span>,
    max_target: usize,
    allow_browser_target: bool,
) -> Result<(), SecureError> {
    if ps.is_empty() {
        return Err(SecureError::MalformedRequestTarget);
    }
    if ps.len() > max_target {
        return Err(SecureError::TargetTooLarge);
    }
    if ps[0] == b'/' {
        if is_connect_method(m) {
            return Err(SecureError::MalformedRequestTarget);
        }
        if ps.len() == 1 {
            return Ok(());
        }
        if ps[1] == b'/'
            || !pchar_path_query_in_buf(buf, p.off as usize, ps.len(), allow_browser_target)
        {
            return Err(SecureError::MalformedRequestTarget);
        }
        return Ok(());
    }
    validate_request_target_non_origin(buf, m, ps, host_span, allow_browser_target)
}
#[cold]
fn validate_request_target_non_origin(
    buf: &[u8],
    m: &[u8],
    ps: &[u8],
    host_span: Option<Span>,
    allow_browser_target: bool,
) -> Result<(), SecureError> {
    if ps == b"*" {
        return if eq_ignore_case(m, b"OPTIONS") {
            Ok(())
        } else {
            Err(SecureError::MalformedRequestTarget)
        };
    }
    if let Some(slashslash) = ps.windows(3).position(|w| w == b"://") {
        let scheme = &ps[..slashslash];
        if scheme.is_empty()
            || !scheme[0].is_ascii_alphabetic()
            || !scheme.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'-' | b'.'))
            || is_connect_method(m)
        {
            return Err(SecureError::MalformedRequestTarget);
        }
        let auth_start = slashslash + 3;
        let mut auth_end = auth_start;
        while auth_end < ps.len() && ps[auth_end] != b'/' && ps[auth_end] != b'?' {
            auth_end += 1;
        }
        let auth = &ps[auth_start..auth_end];
        if auth.is_empty() || !host_valid(auth) {
            return Err(SecureError::MalformedRequestTarget);
        }
        if let Some(hs) = host_span {
            let host_val = span_bytes(buf, hs)?;
            if !eq_ignore_case(
                strip_default_port(auth, scheme),
                strip_default_port(host_val, scheme),
            ) {
                return Err(SecureError::HostAuthorityMismatch);
            }
        }
        return if pchar_path_query(&ps[auth_end..], allow_browser_target) {
            Ok(())
        } else {
            Err(SecureError::MalformedRequestTarget)
        };
    }
    // Authority-form (CONNECT host:port): no '/' or '?', non-empty port required, exact Host match.
    if ps.contains(&b'/') || ps.contains(&b'?') || !is_connect_method(m) || !host_valid(ps) {
        return Err(SecureError::MalformedRequestTarget);
    }
    let port_part: &[u8] = if ps[0] == b'[' {
        match ps.iter().position(|&b| b == b']') {
            Some(c) if c + 1 < ps.len() && ps[c + 1] == b':' => &ps[c + 2..],
            _ => &[],
        }
    } else {
        match ps.iter().position(|&b| b == b':') {
            Some(c) => &ps[c + 1..],
            None => &[],
        }
    };
    if port_part.is_empty() {
        return Err(SecureError::MalformedRequestTarget);
    }
    if let Some(hs) = host_span {
        if !eq_ignore_case(ps, span_bytes(buf, hs)?) {
            return Err(SecureError::HostAuthorityMismatch);
        }
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn value_control_free_scalar(s: &[u8]) -> bool {
    for &b in s {
        if !(b == 9 || b > 31) || b == 127 {
            return false;
        }
    }
    true
}

/// Branchless 16B printable-ASCII check (`0x20..=0x7E`): 0 per printable lane, non-zero otherwise.
#[inline(always)]
fn value_bad_16(chunk: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = chunk[i].wrapping_sub(0x20).saturating_sub(0x5e);
    }
    out
}
#[inline(always)]
fn value_bad_pair_ok(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let (ba, bb, mut out) = (value_bad_16(a), value_bad_16(b), [0u8; 16]);
    for i in 0..16 {
        out[i] = ba[i] | bb[i];
    }
    u128::from_ne_bytes(out) == 0
}
#[inline(always)]
fn value_control_free_ge16(value: &[u8]) -> bool {
    let len = value.len();
    if len <= 32 {
        return value_bad_pair_ok(
            value[..16].try_into().unwrap(),
            value[len - 16..].try_into().unwrap(),
        ) || value_control_free_scalar(value);
    }
    let mut s = value;
    while s.len() >= 64 {
        let (a, b, c, d) = (
            value_bad_16(s[..16].try_into().unwrap()),
            value_bad_16(s[16..32].try_into().unwrap()),
            value_bad_16(s[32..48].try_into().unwrap()),
            value_bad_16(s[48..64].try_into().unwrap()),
        );
        let mut bad = [0u8; 16];
        for i in 0..16 {
            bad[i] = a[i] | b[i] | c[i] | d[i];
        }
        if u128::from_ne_bytes(bad) != 0 {
            return value_control_free_scalar(value);
        }
        s = &s[64..];
    }
    if s.len() >= 32 {
        if !value_bad_pair_ok(s[..16].try_into().unwrap(), s[16..32].try_into().unwrap()) {
            return value_control_free_scalar(value);
        }
        s = &s[32..];
    }
    if s.len() >= 16 {
        if u128::from_ne_bytes(value_bad_16(s[..16].try_into().unwrap())) != 0 {
            return value_control_free_scalar(value);
        }
        s = &s[16..];
    }
    s.is_empty()
        || u128::from_ne_bytes(value_bad_16(value[len - 16..].try_into().unwrap())) == 0
        || value_control_free_scalar(value)
}
#[inline(always)]
fn value_control_free_in_buf(buf: &[u8], s: usize, vb: &[u8]) -> bool {
    if vb.len() <= 16 {
        if s + 16 <= buf.len() {
            let (bad, mask, mut masked) = (
                value_bad_16(buf[s..s + 16].try_into().unwrap()),
                &LEN_MASK_16[vb.len()],
                [0u8; 16],
            );
            for i in 0..16 {
                masked[i] = bad[i] & mask[i];
            }
            return u128::from_ne_bytes(masked) == 0 || value_control_free_scalar(vb);
        }
        return value_control_free_scalar(vb);
    }
    value_control_free_ge16(vb)
}

/// True when `value` contains no control bytes except TAB and no `0x7F` (16B SIMD fast path + scalar authority).
#[inline]
pub fn value_control_free(value: &[u8]) -> bool {
    let len = value.len();
    if len < 16 {
        if len >= 8 {
            let (mut acc, first, last): ([u8; 8], &[u8; 8], &[u8; 8]) =
                ([0u8; 8], value[..8].try_into().unwrap(), value[len - 8..].try_into().unwrap());
            for i in 0..8 {
                acc[i] = first[i].wrapping_sub(0x20).saturating_sub(0x5e)
                    | last[i].wrapping_sub(0x20).saturating_sub(0x5e);
            }
            return u64::from_ne_bytes(acc) == 0 || value_control_free_scalar(value);
        }
        let mut bad = 0u8;
        for &b in value {
            bad |= b.wrapping_sub(0x20).saturating_sub(0x5e);
        }
        return bad == 0 || value_control_free_scalar(value);
    }
    value_control_free_ge16(value)
}

/// Pure header-name classifier: returns `(has_underscore, NameKind)`.
#[inline]
pub fn classify_name(buf: &[u8], name: Span) -> (bool, NameKind) {
    let (noff, nlen) = (name.off as usize, name.len as usize);
    if (noff as u64 + nlen as u64) > buf.len() as u64 {
        return (false, NameKind::Other);
    }
    classify_name_core::<false>(buf, noff, nlen).unwrap_or((false, NameKind::Other))
}

const FS_RESPONSE: u16 = 1 << 0;
const FS_STRICT_NO_US: u16 = 1 << 1;
const FS_ALLOW_TE_LIST: u16 = 1 << 2;
const FS_ALLOW_BROWSER: u16 = 1 << 3;
const FS_STRICT_CRLF: u16 = 1 << 4;
const FS_SEEN_CL: u16 = 1 << 5;
const FS_SEEN_TE: u16 = 1 << 6;
const FS_SEEN_HOST: u16 = 1 << 7;
const FS_IS_CHUNKED: u16 = 1 << 8;
const FS_SEEN_H2_SETTINGS: u16 = 1 << 9;
const FS_SEEN_UPGRADE_H2C: u16 = 1 << 10;
const FS_SEEN_UPGRADE: u16 = 1 << 11;
const FS_HOST_UNCHECKED: u16 = 1 << 12;
const FS_CONN_KEEP_ALIVE: u16 = 1 << 13;
const FS_CONN_CLOSE: u16 = 1 << 14;
const FS_CONN_UPGRADE: u16 = 1 << 15;

/// Incremental framing validator shared by post-parse validators and fused SIMD parsers.
#[derive(Clone, Debug)]
pub struct FramingState {
    crlf_ok: bool,
    error: Option<SecureError>,
    flags: u16,
    max_name: u32,
    max_value: u32,
    max_content_length: u64,
    max_target: usize,
    cl_value: u64,
    host_span: Span,
    upgrade_span: Span,
}

#[cold]
#[inline(never)]
fn scan_connection_header_slow(val: &[u8]) -> Result<u16, ()> {
    let mut bits = 0u16;
    for part in val.split(|&b| b == b',') {
        let tok = trim_ows(part);
        match tok.len() {
            4 if tok.eq_ignore_ascii_case(b"host") => return Err(()),
            5 if tok.eq_ignore_ascii_case(b"close") => bits |= FS_CONN_CLOSE,
            7 if tok.eq_ignore_ascii_case(b"upgrade") => bits |= FS_CONN_UPGRADE,
            10 if tok.eq_ignore_ascii_case(b"keep-alive") => bits |= FS_CONN_KEEP_ALIVE,
            14 if tok.eq_ignore_ascii_case(b"content-length") => return Err(()),
            17 if tok.eq_ignore_ascii_case(b"transfer-encoding") => return Err(()),
            _ => {}
        }
    }
    Ok(bits)
}

/// Packed word check for `"keep-alive"` (10B, exact `'-'`) and `"close"` (5B), returning the `FS_CONN_*` bit or `0`.
#[inline(always)]
fn match_common_connection_value(val: &[u8]) -> u16 {
    if val.len() == 10 {
        let v0 = u64::from_le_bytes(val[0..8].try_into().unwrap()) | 0x2020_2000_2020_2020;
        let v1 = u16::from_le_bytes(val[8..10].try_into().unwrap()) | 0x2020;
        if v0 == CONN_KEEP_ALIVE_0 && v1 == CONN_KEEP_ALIVE_1 {
            FS_CONN_KEEP_ALIVE
        } else {
            0
        }
    } else if val.len() == 5 {
        let v0 = u32::from_le_bytes(val[0..4].try_into().unwrap()) | 0x2020_2020;
        if v0 == CONN_CLOSE_0 && (val[4] | 0x20) == b'e' {
            FS_CONN_CLOSE
        } else {
            0
        }
    } else {
        0
    }
}

/// 16B auto-vectorized RFC 9110 tchar name validator with `TE_TOKEN_CHARS` fallback.
#[doc(hidden)]
#[inline]
pub fn tchar_name_valid(name: &[u8]) -> bool {
    let len = name.len();
    if len >= 16 {
        let (mut bad, mut s) = ([0u8; 16], name);
        while s.len() >= 16 {
            let b = alnum_hyphen_bad_16(s[..16].try_into().unwrap());
            for i in 0..16 {
                bad[i] |= b[i];
            }
            s = &s[16..];
        }
        if !s.is_empty() {
            let tail = alnum_hyphen_bad_16(name[len - 16..].try_into().unwrap());
            for i in 0..16 {
                bad[i] |= tail[i];
            }
        }
        if u128::from_ne_bytes(bad) == 0 {
            return true;
        }
    }
    name.iter().all(|&b| TE_TOKEN_CHARS[b as usize])
}

impl FramingState {
    const SEC_LEN_MASK: u32 = (1 << 4) | (1 << 7) | (1 << 10) | (1 << 14) | (1 << 17);

    /// Creates a request framing state for the fused request parser.
    #[inline]
    pub fn new(config: &SecureConfig) -> FramingState {
        FramingState::with_kind(SecureKind::Request { method: None, path: None }, config)
    }
    /// Creates a response framing state for the fused response parser.
    #[inline]
    pub fn new_response(config: &SecureConfig) -> FramingState {
        FramingState::with_kind(SecureKind::Response { status: None }, config)
    }

    #[inline(always)]
    fn with_kind(kind: SecureKind, config: &SecureConfig) -> FramingState {
        let mut flags = 0u16;
        if matches!(kind, SecureKind::Response { .. }) {
            flags |= FS_RESPONSE;
        }
        if config.strict_no_underscores {
            flags |= FS_STRICT_NO_US;
        }
        if config.allow_te_list {
            flags |= FS_ALLOW_TE_LIST;
        }
        if config.allow_browser_target {
            flags |= FS_ALLOW_BROWSER;
        }
        if config.strict_crlf {
            flags |= FS_STRICT_CRLF;
        }
        FramingState {
            crlf_ok: true,
            error: None,
            flags,
            max_name: config.max_name.min(u32::MAX as usize) as u32,
            max_value: config.max_value.min(u32::MAX as usize) as u32,
            max_content_length: config.max_content_length,
            max_target: config.max_target,
            cl_value: 0,
            host_span: Span { off: 0, len: 0 },
            upgrade_span: Span { off: 0, len: 0 },
        }
    }

    #[inline(always)]
    fn try_fast_cl(&mut self, val: &[u8]) -> bool {
        if (self.flags & FS_SEEN_CL) == 0 && !val.is_empty() && val.len() <= 19 {
            if let Some(cl) = parse_cl_le19(val) {
                if cl <= self.max_content_length {
                    self.flags |= FS_SEEN_CL;
                    self.cl_value = cl;
                    return true;
                }
            }
        }
        false
    }

    #[inline(always)]
    fn try_fast_te(&mut self, val: &[u8], version: u8) -> bool {
        if version == 1 && (self.flags & FS_SEEN_TE) == 0 && is_te_chunked_7(val) {
            self.flags |= FS_SEEN_TE | FS_IS_CHUNKED;
            return true;
        }
        false
    }

    /// Inline fast path for non-underscore classified headers; returns `false` to defer to cold handling.
    #[inline(always)]
    fn try_handle_fast_name_slice(
        &mut self,
        val_span: Span,
        val_bytes: &[u8],
        version: u8,
        kind: NameKind,
    ) -> bool {
        match kind {
            NameKind::Other => true,
            NameKind::Host => {
                if (self.flags & (FS_RESPONSE | FS_SEEN_HOST)) == 0 {
                    self.flags |= FS_SEEN_HOST | FS_HOST_UNCHECKED;
                    self.host_span = val_span;
                    return true;
                }
                (self.flags & FS_RESPONSE) != 0
            }
            NameKind::Connection => {
                let bit = match_common_connection_value(val_bytes);
                if bit != 0 {
                    self.flags |= bit;
                    return true;
                }
                false
            }
            NameKind::ContentLength => self.try_fast_cl(val_bytes),
            NameKind::TransferEncoding => self.try_fast_te(val_bytes, version),
            NameKind::Upgrade | NameKind::Http2Settings => false,
        }
    }

    #[inline(always)]
    fn try_handle_fast_name(
        &mut self,
        buf: &[u8],
        value: Span,
        version: u8,
        kind: NameKind,
    ) -> bool {
        let val_bytes = match kind {
            NameKind::Connection | NameKind::ContentLength | NameKind::TransferEncoding => {
                let (voff, vlen) = (value.off as usize, value.len as usize);
                if (voff as u64 + vlen as u64) > buf.len() as u64 {
                    return false;
                }
                &buf[voff..voff + vlen]
            }
            _ => &[],
        };
        self.try_handle_fast_name_slice(value, val_bytes, version, kind)
    }

    /// Feeds one parsed header (value OWS-trimmed) and records the first framing error.
    #[inline(always)]
    pub fn header(&mut self, buf: &[u8], name: Span, value: Span, version: u8, crlf: bool) {
        self.crlf_ok &= crlf;
        if self.error.is_some() {
            return;
        }
        let (noff, nlen) = (name.off as usize, name.len as usize);
        if (noff as u64 + nlen as u64) > buf.len() as u64 {
            self.error = Some(SecureError::Parse(ParseError::Invalid));
            return;
        }
        if nlen > 0
            && nlen <= 32
            && name.len <= self.max_name
            && value.len <= self.max_value
            && matches!(
                classify_name_fast_no_us_with(buf, noff, nlen, |k| self
                    .try_handle_fast_name(buf, value, version, k)),
                Some(true)
            )
        {
            return;
        }
        self.header_slow(buf, name, value, version);
    }

    /// Records whether header line(s) ended in full CRLF (for `header_no_underscores` callers).
    #[inline(always)]
    pub fn record_crlf(&mut self, crlf: bool) {
        self.crlf_ok &= crlf;
    }

    #[inline(always)]
    fn header_no_underscores_inner(
        &mut self,
        buf: &[u8],
        header: Header,
        version: u8,
        max_name: u32,
        max_value: u32,
    ) -> bool {
        if header.name.len > max_name || header.value.len > max_value {
            self.header_slow(buf, header.name, header.value, version);
            return false;
        }
        let nlen = header.name.len as usize;
        if nlen > 17 || ((Self::SEC_LEN_MASK >> nlen) & 1) == 0 {
            return true;
        }
        let noff = header.name.off as usize;
        if (noff as u64 + nlen as u64) > buf.len() as u64 {
            self.error = Some(SecureError::Parse(ParseError::Invalid));
            return false;
        }
        let kind = classify_name_kind(&buf[noff..noff + nlen]);
        if !self.try_handle_fast_name(buf, header.value, version, kind) {
            self.header_slow(buf, header.name, header.value, version);
            return self.error.is_none();
        }
        true
    }

    /// Feeds one header whose name is already proven free of `'_'`.
    #[inline(always)]
    pub fn header_no_underscores(&mut self, buf: &[u8], name: Span, value: Span, version: u8) {
        if self.error.is_some() {
            return;
        }
        let _ = self.header_no_underscores_inner(
            buf,
            Header { name, value },
            version,
            self.max_name,
            self.max_value,
        );
    }

    /// Feeds a batch of headers whose names are already proven free of `'_'`.
    #[inline(never)]
    pub fn headers_no_underscores(&mut self, buf: &[u8], headers: &[Header], version: u8) {
        if self.error.is_some() {
            return;
        }
        let (max_name, max_value) = (self.max_name, self.max_value);
        for &h in headers {
            if !self.header_no_underscores_inner(buf, h, version, max_name, max_value) {
                return;
            }
        }
    }

    #[inline]
    fn flush_deferred_host(&mut self, buf: &[u8]) -> bool {
        if (self.flags & FS_HOST_UNCHECKED) != 0 {
            self.flags &= !FS_HOST_UNCHECKED;
            match span_bytes(buf, self.host_span) {
                Ok(hb) if host_valid(hb) => {}
                Ok(_) => {
                    self.error = Some(SecureError::MalformedHost);
                    return false;
                }
                Err(e) => {
                    self.error = Some(e);
                    return false;
                }
            }
        }
        true
    }

    #[cold]
    #[inline(never)]
    fn header_slow(&mut self, buf: &[u8], name: Span, value: Span, version: u8) {
        if name.len > self.max_name || value.len > self.max_value {
            if !self.flush_deferred_host(buf) {
                return;
            }
            self.error = Some(SecureError::TooLarge);
            return;
        }
        let (has_us, name_kind) =
            classify_name_core::<false>(buf, name.off as usize, name.len as usize)
                .unwrap_or((false, NameKind::Other));
        if name_kind == NameKind::Other && !has_us {
            return;
        }
        if let Err(e) = self.apply_framing(buf, name, value, version, has_us, name_kind) {
            self.error = Some(self.deferred_host_or(buf, e));
        }
    }

    /// First framing error recorded so far, if any.
    #[inline]
    pub fn error(&self) -> Option<SecureError> {
        self.error
    }
    /// Whether every header line fed so far ended in CRLF.
    #[inline]
    pub fn crlf_ok(&self) -> bool {
        self.crlf_ok
    }

    #[cold]
    #[inline(never)]
    fn deferred_host_or(&mut self, buf: &[u8], fallback: SecureError) -> SecureError {
        if !self.flush_deferred_host(buf) {
            return self.error.unwrap_or(SecureError::MalformedHost);
        }
        fallback
    }

    #[cold]
    #[inline(never)]
    fn apply_framing_cold(
        &mut self,
        buf: &[u8],
        name_bytes: &[u8],
        val_bytes: &[u8],
        val_span: Span,
        version: u8,
        (has_us, name_kind): (bool, NameKind),
    ) -> Result<(), SecureError> {
        self.apply_framing_slices(name_bytes, val_bytes, val_span, version, has_us, name_kind)
            .map_err(|e| self.deferred_host_or(buf, e))
    }

    #[inline(always)]
    fn apply_framing_slices(
        &mut self,
        name_bytes: &[u8],
        val_bytes: &[u8],
        value_span: Span,
        version: u8,
        has_us: bool,
        name_kind: NameKind,
    ) -> Result<(), SecureError> {
        if has_us {
            check_underscore_name((self.flags & FS_STRICT_NO_US) != 0, name_bytes)?;
        }
        match name_kind {
            NameKind::Host => {
                if (self.flags & FS_RESPONSE) == 0 {
                    if (self.flags & FS_SEEN_HOST) != 0 {
                        return Err(SecureError::DuplicateHost);
                    }
                    self.flags |= FS_SEEN_HOST;
                    if !host_valid(val_bytes) {
                        return Err(SecureError::MalformedHost);
                    }
                    self.host_span = value_span;
                }
            }
            NameKind::Connection => {
                let bit = match_common_connection_value(val_bytes);
                if bit != 0 {
                    self.flags |= bit;
                } else if let Ok(bits) = scan_connection_header_slow(val_bytes) {
                    self.flags |= bits;
                } else {
                    return Err(SecureError::ConnectionListsFramingHeader);
                }
            }
            NameKind::Upgrade => {
                if (self.flags & FS_SEEN_UPGRADE) == 0 {
                    self.flags |= FS_SEEN_UPGRADE;
                    self.upgrade_span = value_span;
                }
                if (self.flags & FS_SEEN_UPGRADE_H2C) == 0 && upgrade_value_has_h2c(val_bytes) {
                    self.flags |= FS_SEEN_UPGRADE_H2C;
                }
            }
            NameKind::Http2Settings => {
                self.flags |= FS_SEEN_H2_SETTINGS;
            }
            NameKind::ContentLength => {
                if (self.flags & FS_SEEN_CL) != 0 {
                    return Err(SecureError::DuplicateContentLength);
                }
                self.flags |= FS_SEEN_CL;
                let cl =
                    parse_content_length(val_bytes).ok_or(SecureError::MalformedContentLength)?;
                if cl > self.max_content_length {
                    return Err(SecureError::ContentLengthTooLarge);
                }
                self.cl_value = cl;
            }
            NameKind::TransferEncoding => {
                if (self.flags & FS_SEEN_TE) != 0 {
                    return Err(SecureError::DuplicateTransferEncoding);
                }
                self.flags |= FS_SEEN_TE;
                if version == 0 || !te_chunked(val_bytes, (self.flags & FS_ALLOW_TE_LIST) != 0) {
                    return Err(SecureError::MalformedTransferEncoding);
                }
                self.flags |= FS_IS_CHUNKED;
            }
            NameKind::Other => {}
        }
        Ok(())
    }

    #[inline(always)]
    fn apply_framing(
        &mut self,
        buf: &[u8],
        name_span: Span,
        value_span: Span,
        version: u8,
        has_us: bool,
        name_kind: NameKind,
    ) -> Result<(), SecureError> {
        let name_bytes = &buf[name_span.off as usize..(name_span.off + name_span.len) as usize];
        if has_us {
            check_underscore_name((self.flags & FS_STRICT_NO_US) != 0, name_bytes)?;
        }
        if name_kind == NameKind::Other {
            return Ok(());
        }
        let val_bytes = if name_kind == NameKind::Http2Settings
            || (name_kind == NameKind::Host && (self.flags & FS_RESPONSE) != 0)
        {
            &[]
        } else {
            span_bytes(buf, value_span)?
        };
        self.apply_framing_slices(name_bytes, val_bytes, value_span, version, false, name_kind)
    }

    /// Finalizes framing rules (CL+TE, MissingHost, unexpected body, request-target) and returns `SecureMetadata`.
    #[inline]
    pub fn finish(
        &self,
        buf: &[u8],
        method: Option<Span>,
        path: Option<Span>,
        version: u8,
        status: Option<u16>,
    ) -> Result<SecureMetadata, SecureError> {
        let method_bytes = match method {
            Some(ms) => Some(span_bytes(buf, ms)?),
            None => None,
        };
        self.finish_with_method_bytes(buf, method_bytes, path, version, status)
    }

    #[inline(always)]
    fn finish_with_method_bytes(
        &self,
        buf: &[u8],
        method_bytes: Option<&[u8]>,
        path: Option<Span>,
        version: u8,
        status: Option<u16>,
    ) -> Result<SecureMetadata, SecureError> {
        let f = self.flags;
        if (f & FS_STRICT_CRLF) != 0 && !self.crlf_ok {
            return Err(SecureError::BareLineEnding);
        }
        if let Some(e) = self.error {
            return Err(e);
        }
        if (f & FS_HOST_UNCHECKED) != 0 {
            let hb = span_bytes(buf, self.host_span)?;
            let len = hb.len();
            let ok = len > 0
                && len <= 255
                && if hb[len - 1].is_ascii_digit() {
                    host_valid_digit_end(hb)
                } else {
                    host_fast_ok(hb) || host_valid_slow(hb)
                };
            if !ok {
                return Err(SecureError::MalformedHost);
            }
        }
        let (seen_cl, seen_te, seen_host, is_request) = (
            (f & FS_SEEN_CL) != 0,
            (f & FS_SEEN_TE) != 0,
            (f & FS_SEEN_HOST) != 0,
            (f & FS_RESPONSE) == 0,
        );
        if seen_cl && seen_te {
            return Err(SecureError::ContentLengthAndTransferEncoding);
        }
        if is_request && version == 1 && !seen_host {
            return Err(SecureError::MissingHost);
        }
        let host_opt = if seen_host { Some(self.host_span) } else { None };
        if is_request {
            if let Some(m) = method_bytes {
                if (seen_cl || seen_te) && is_connect_method(m) {
                    return Err(SecureError::UnexpectedBody);
                }
                if let Some(p) = path {
                    validate_request_target_slices(
                        buf,
                        m,
                        p,
                        span_bytes(buf, p)?,
                        host_opt,
                        self.max_target,
                        (f & FS_ALLOW_BROWSER) != 0,
                    )?;
                }
            }
        } else if let Some(s) = status {
            if (s < 200 || s == 204 || s == 304) && (seen_cl || seen_te) {
                return Err(SecureError::UnexpectedBody);
            }
        }
        Ok(SecureMetadata {
            content_length: if seen_cl { Some(self.cl_value) } else { None },
            is_chunked: (f & FS_IS_CHUNKED) != 0,
            host: host_opt,
            upgrade: if (f & FS_SEEN_UPGRADE) != 0 { Some(self.upgrade_span) } else { None },
            h2c_upgrade: (f & (FS_SEEN_H2_SETTINGS | FS_SEEN_UPGRADE_H2C))
                == (FS_SEEN_H2_SETTINGS | FS_SEEN_UPGRADE_H2C),
            connection: ConnectionSignals(((f >> 13) & 0x7) as u8),
        })
    }
}

#[cold]
#[inline(never)]
fn check_underscore_name(strict_no_underscores: bool, name: &[u8]) -> Result<(), SecureError> {
    if strict_no_underscores {
        return Err(SecureError::UnderscoreInHeaderName);
    }
    const SECURITY_NAMES: [&[u8]; 6] = [
        b"content-length",
        b"transfer-encoding",
        b"host",
        b"connection",
        b"http2-settings",
        b"upgrade",
    ];
    if SECURITY_NAMES.iter().any(|&t| {
        (normalized_eq_security(name, t) || stripped_eq_security(name, t))
            && !eq_ignore_case(name, t)
    }) {
        return Err(SecureError::UnderscoreInHeaderName);
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn upgrade_value_has_h2c(v: &[u8]) -> bool {
    v.split(|&b| b == b',').any(|p| eq_ignore_case(trim_ows(p), b"h2c"))
}

#[cold]
#[inline(never)]
fn check_leading_crlf(prefix: &[u8]) -> Result<(), SecureError> {
    for i in 0..prefix.len() {
        if (prefix[i] == b'\n' && (i == 0 || prefix[i - 1] != b'\r'))
            || (prefix[i] == b'\r' && (i + 1 >= prefix.len() || prefix[i + 1] != b'\n'))
        {
            return Err(SecureError::BareLineEnding);
        }
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn check_header_eol_strict_slow(buf: &[u8], mut j: usize) -> Result<(), SecureError> {
    while j < buf.len() && (buf[j] == b' ' || buf[j] == b'\t') {
        j += 1;
    }
    if j >= buf.len() || (buf[j] == b'\r' && j + 1 < buf.len() && buf[j + 1] == b'\n') {
        return Ok(());
    }
    if buf[j] == b'\n' || buf[j] == b'\r' {
        return Err(SecureError::BareLineEnding);
    }
    Ok(())
}
#[inline(always)]
fn check_next_line_crlf(buf: &[u8], after: usize) -> Result<(), SecureError> {
    if after < buf.len()
        && (buf[after] == b'\n'
            || (buf[after] == b'\r' && (after + 1 >= buf.len() || buf[after + 1] != b'\n')))
    {
        return Err(SecureError::BareLineEnding);
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn check_blank_line_strict_slow(buf: &[u8], mut j: usize) -> Result<(), SecureError> {
    while j < buf.len() && (buf[j] == b' ' || buf[j] == b'\t') {
        j += 1;
    }
    if j + 1 < buf.len() && buf[j] == b'\r' && buf[j + 1] == b'\n' {
        return check_next_line_crlf(buf, j + 2);
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn check_empty_headers_crlf(
    buf: &[u8],
    method: Option<Span>,
    path: Option<Span>,
) -> Result<(), SecureError> {
    if let Some(ms) = method {
        let moff = ms.off as usize;
        if moff > buf.len() {
            return Err(SecureError::Parse(ParseError::Invalid));
        }
        check_leading_crlf(&buf[..moff])?;
    }
    let mut i = match path {
        Some(p) => {
            let end = p.off as usize + p.len as usize;
            if end > buf.len() {
                return Err(SecureError::Parse(ParseError::Invalid));
            }
            end
        }
        None => 0,
    };
    while i < buf.len() {
        if buf[i] == b'\n' {
            return Err(SecureError::BareLineEnding);
        }
        if buf[i] == b'\r' {
            if i + 1 >= buf.len() || buf[i + 1] != b'\n' {
                return Err(SecureError::BareLineEnding);
            }
            return check_next_line_crlf(buf, i + 2);
        }
        i += 1;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn validate_any_method(m: &[u8]) -> Result<(), SecureError> {
    if m.is_empty() || !tchar_name_valid(m) {
        Err(SecureError::MalformedMethod)
    } else {
        Ok(())
    }
}
/// Validates a request method against the 9-method whitelist (or tchar token syntax if `allow_any_method`).
#[inline]
pub fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> {
    validate_method_slice(span_bytes(buf, method)?, config)
}
#[inline(always)]
fn validate_method_slice(m: &[u8], config: &SecureConfig) -> Result<(), SecureError> {
    if !config.allow_any_method {
        if is_known_method(m) {
            Ok(())
        } else {
            Err(SecureError::UnknownMethod)
        }
    } else {
        validate_any_method(m)
    }
}

#[inline]
fn validate_headers_loop<const TRUST_SYNTAX: bool>(
    buf: &[u8],
    headers: &[Header],
    config: &SecureConfig,
    kind: SecureKind,
    version: u8,
) -> Result<SecureMetadata, SecureError> {
    let (method, path, status) = match kind {
        SecureKind::Request { method, path } => (method, path, None),
        SecureKind::Response { status } => (None, None, status),
    };
    let method_bytes = match method {
        Some(ms) => {
            let m = span_bytes(buf, ms)?;
            validate_method_slice(m, config)?;
            Some(m)
        }
        None => None,
    };
    if version > 1 {
        return Err(SecureError::Parse(ParseError::Invalid));
    }
    if headers.len() > config.max_headers {
        return Err(SecureError::TooLarge);
    }
    let mut framing = FramingState::with_kind(kind, config);
    let (buf_len, max_name, max_value, check_crlf) =
        (buf.len() as u64, config.max_name, config.max_value, !TRUST_SYNTAX && config.strict_crlf);
    if check_crlf {
        if let Some(first) = headers.first() {
            let noff = first.name.off as usize;
            if noff > buf.len() {
                return Err(SecureError::Parse(ParseError::Invalid));
            }
            if noff > 0
                && !(noff >= 2 && buf[noff - 2] == b'\r' && buf[noff - 1] == b'\n')
                && (buf[noff - 1] == b'\n' || buf[noff - 1] == b'\r')
            {
                return Err(SecureError::BareLineEnding);
            }
            if let Some(ms) = method {
                let moff = ms.off as usize;
                if moff > 0 {
                    if moff > buf.len() {
                        return Err(SecureError::Parse(ParseError::Invalid));
                    }
                    check_leading_crlf(&buf[..moff])?;
                }
            } else if !buf.is_empty() && (buf[0] == b'\n' || buf[0] == b'\r') {
                check_leading_crlf(&buf[..noff])?;
            }
        } else {
            check_empty_headers_crlf(buf, method, path)?;
        }
    }
    for &h in headers {
        let (noff, nlen, voff, vlen) =
            (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
        if (noff as u64 + nlen as u64) > buf_len || (voff as u64 + vlen as u64) > buf_len {
            return Err(framing.deferred_host_or(buf, SecureError::Parse(ParseError::Invalid)));
        }
        if nlen > max_name || vlen > max_value {
            return Err(framing.deferred_host_or(buf, SecureError::TooLarge));
        }
        if nlen == 0 {
            return Err(framing.deferred_host_or(buf, SecureError::MalformedHeaderName));
        }
        if check_crlf {
            let vend = voff + vlen;
            if !(vend + 1 < buf.len() && buf[vend] == b'\r' && buf[vend + 1] == b'\n') {
                if let Err(e) = check_header_eol_strict_slow(buf, vend) {
                    return Err(framing.deferred_host_or(buf, e));
                }
            }
        }
        let (val_span, val_bytes, has_us, name_kind) = if TRUST_SYNTAX {
            let (has_us, name_kind) =
                classify_name_core::<false>(buf, noff, nlen).unwrap_or((false, NameKind::Other));
            (h.value, &buf[voff..voff + vlen], has_us, name_kind)
        } else {
            let (vb, s) = trim_slice(&buf[voff..voff + vlen], voff);
            let val_ok = if matches!(kind, SecureKind::Response { .. })
                && config.allow_relaxed_response_header_values
            {
                !vb.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n')
            } else {
                value_control_free_in_buf(buf, s, vb)
            };
            if !val_ok {
                return Err(framing.deferred_host_or(buf, SecureError::MalformedHeaderValue));
            }
            let (has_us, name_kind) = match classify_name_core::<true>(buf, noff, nlen) {
                Ok(pair) => pair,
                Err(e) => return Err(framing.deferred_host_or(buf, e)),
            };
            (Span { off: s as u32, len: vb.len() as u32 }, vb, has_us, name_kind)
        };
        if name_kind != NameKind::Other || has_us {
            if !has_us
                && framing.try_handle_fast_name_slice(val_span, val_bytes, version, name_kind)
            {
                continue;
            }
            framing.apply_framing_cold(
                buf,
                &buf[noff..noff + nlen],
                val_bytes,
                val_span,
                version,
                (has_us, name_kind),
            )?;
        }
    }
    if check_crlf {
        if let Some(last) = headers.last() {
            let j = last.value.off as usize + last.value.len as usize;
            if !(j + 3 < buf.len()
                && buf[j] == b'\r'
                && buf[j + 1] == b'\n'
                && buf[j + 2] == b'\r'
                && buf[j + 3] == b'\n')
            {
                if let Err(e) = check_blank_line_strict_slow(buf, j) {
                    return Err(framing.deferred_host_or(buf, e));
                }
            }
        }
    }
    framing.finish_with_method_bytes(buf, method_bytes, path, version, status)
}

/// Fail-closed response header validator over already-parsed spans (full OWS, control, tchar, CRLF, and framing checks).
#[inline]
pub fn validate_response_headers(
    buf: &[u8],
    headers: &[Header],
    config: &SecureConfig,
    version: u8,
    status: Option<u16>,
) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<false>(buf, headers, config, SecureKind::Response { status }, version)
}
/// Response framing validator over spans already syntax-validated by `marbhttp-header`.
#[inline]
pub fn validate_preparsed_response_headers(
    buf: &[u8],
    headers: &[Header],
    config: &SecureConfig,
    version: u8,
    status: Option<u16>,
) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<true>(buf, headers, config, SecureKind::Response { status }, version)
}
/// Deprecated request validator shim; use `validate_request_headers_strict` or `validate_preparsed_request_headers`.
#[deprecated(
    since = "0.1.1",
    note = "use validate_request_headers_strict or validate_preparsed_request_headers"
)]
#[inline]
pub fn validate_request_headers(
    buf: &[u8],
    headers: &[Header],
    config: &SecureConfig,
    path: Option<Span>,
    version: u8,
    method: Option<Span>,
    trusted: bool,
) -> Result<SecureMetadata, SecureError> {
    let kind = SecureKind::Request { method, path };
    if trusted {
        validate_headers_loop::<true>(buf, headers, config, kind, version)
    } else {
        validate_headers_loop::<false>(buf, headers, config, kind, version)
    }
}
/// Fail-closed request header validator over already-parsed spans (full OWS, control, tchar, CRLF, and framing checks).
#[inline]
pub fn validate_request_headers_strict(
    buf: &[u8],
    headers: &[Header],
    config: &SecureConfig,
    path: Option<Span>,
    version: u8,
    method: Option<Span>,
) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<false>(
        buf,
        headers,
        config,
        SecureKind::Request { method, path },
        version,
    )
}
/// Request framing validator over spans already syntax-validated by `marbhttp-header`.
#[inline]
pub fn validate_preparsed_request_headers(
    buf: &[u8],
    headers: &[Header],
    config: &SecureConfig,
    path: Option<Span>,
    version: u8,
    method: Option<Span>,
) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<true>(
        buf,
        headers,
        config,
        SecureKind::Request { method, path },
        version,
    )
}
#[cfg(all(test, not(feature = "std")))]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use std::{format, println, string::String, vec, vec::Vec};

    const fn sp(off: u32, len: u32) -> Span {
        Span { off, len }
    }
    const fn hdr(no: u32, nl: u32, vo: u32, vl: u32) -> Header {
        Header { name: sp(no, nl), value: sp(vo, vl) }
    }
    fn cfg() -> SecureConfig {
        SecureConfig::default()
    }
    fn split(buf: &[u8]) -> Vec<Header> {
        let (mut out, mut pos) = (Vec::new(), 0usize);
        while pos < buf.len() {
            let lf = buf[pos..].iter().position(|&b| b == b'\n').map_or(buf.len(), |i| pos + i);
            let end = if lf > pos && buf[lf - 1] == b'\r' { lf - 1 } else { lf };
            let line = &buf[pos..end];
            if line.is_empty() {
                break;
            }
            if pos > 0 {
                if let Some(c) = line.iter().position(|&b| b == b':') {
                    out.push(hdr(
                        pos as u32,
                        c as u32,
                        (pos + c + 1) as u32,
                        (line.len() - c - 1) as u32,
                    ));
                }
            }
            pos = if lf < buf.len() { lf + 1 } else { buf.len() };
        }
        out
    }
    fn split_trimmed(buf: &[u8]) -> Vec<Header> {
        split(buf)
            .into_iter()
            .map(|h| {
                let (off, len) = trim_span(buf, h.value.off as usize, h.value.len as usize);
                Header { name: h.name, value: sp(off as u32, len as u32) }
            })
            .collect()
    }
    fn req_line_spans(buf: &[u8]) -> (Span, Span) {
        let sp1 = buf.iter().position(|&b| b == b' ').unwrap();
        let sp2 = buf[sp1 + 1..].iter().position(|&b| b == b' ').unwrap() + sp1 + 1;
        (sp(0, sp1 as u32), sp((sp1 + 1) as u32, (sp2 - sp1 - 1) as u32))
    }
    fn req_with(
        buf: &[u8],
        config: &SecureConfig,
        version: u8,
    ) -> Result<SecureMetadata, SecureError> {
        let (m, p) = req_line_spans(buf);
        validate_request_headers_strict(buf, &split(buf), config, Some(p), version, Some(m))
    }
    fn req(buf: &[u8]) -> Result<SecureMetadata, SecureError> {
        req_with(buf, &cfg(), 1)
    }
    fn req_preparsed(buf: &[u8], config: &SecureConfig) -> Result<SecureMetadata, SecureError> {
        let (m, p) = req_line_spans(buf);
        validate_preparsed_request_headers(buf, &split_trimmed(buf), config, Some(p), 1, Some(m))
    }
    fn feed_req(buf: &[u8], config: &SecureConfig) -> Result<SecureMetadata, SecureError> {
        let (m, p) = req_line_spans(buf);
        let mut st = FramingState::new(config);
        for h in split_trimmed(buf) {
            st.header(buf, h.name, h.value, 1, true);
        }
        st.finish(buf, Some(m), Some(p), 1, None)
    }
    fn feed_response(
        buf: &[u8],
        config: &SecureConfig,
        ver: u8,
        status: Option<u16>,
    ) -> Result<SecureMetadata, SecureError> {
        let mut st = FramingState::new_response(config);
        for h in split_trimmed(buf) {
            st.header(buf, h.name, h.value, ver, true);
        }
        st.finish(buf, None, None, ver, status)
    }
    fn resp_with(
        buf: &[u8],
        c: &SecureConfig,
        ver: u8,
        status: Option<u16>,
    ) -> Result<SecureMetadata, SecureError> {
        validate_response_headers(buf, &split(buf), c, ver, status)
    }
    fn resp_pre(
        buf: &[u8],
        c: &SecureConfig,
        ver: u8,
        status: Option<u16>,
    ) -> Result<SecureMetadata, SecureError> {
        validate_preparsed_response_headers(buf, &split_trimmed(buf), c, ver, status)
    }
    fn resp(buf: &[u8], ver: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        resp_with(buf, &cfg(), ver, status)
    }
    fn host_req(h: &[u8]) -> Vec<u8> {
        [b"GET /x HTTP/1.1\r\nHost: ".as_slice(), h, b"\r\n\r\n"].concat()
    }
    fn hdr_req(hdrs: &[u8]) -> Vec<u8> {
        [b"GET /x HTTP/1.1\r\nHost: a.com\r\n".as_slice(), hdrs, b"\r\n"].concat()
    }

    // Independent multi-pass reference oracle for `host_valid` differential testing.
    fn ref_parse_ip_part(part: &[u8]) -> Option<(u64, bool)> {
        let (radix, digits, plain_dec) =
            if part.len() >= 2 && part[0] == b'0' && (part[1] | 0x20) == b'x' {
                if part.len() == 2 {
                    return None;
                }
                (16, &part[2..], false)
            } else if part.len() > 1 && part[0] == b'0' {
                (8, part, false)
            } else {
                (10, part, true)
            };
        let mut v = 0u64;
        for &b in digits {
            v = v.checked_mul(radix as u64)?.checked_add((b as char).to_digit(radix)? as u64)?;
        }
        Some((v, plain_dec))
    }
    fn ref_host_is_ambiguous_ip(host: &[u8]) -> bool {
        let parts: Vec<&[u8]> = host.split(|&b| b == b'.').collect();
        if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
            return false;
        }
        let (mut vals, mut all_dec) = ([0u64; 4], true);
        for (i, p) in parts.iter().enumerate() {
            let Some((v, dec)) = ref_parse_ip_part(p) else { return false };
            vals[i] = v;
            all_dec &= dec;
        }
        let n = parts.len();
        vals[..n - 1].iter().all(|&v| v <= 255)
            && vals[n - 1] < 256u64.pow((5 - n) as u32)
            && !(n == 4 && all_dec)
    }
    fn ref_host_valid(value: &[u8]) -> bool {
        if value.is_empty() || value.len() > 255 || !value.iter().all(|&b| HOST_CHARS[b as usize]) {
            return false;
        }
        if value[0] == b'[' {
            let Some(close) = value.iter().position(|&b| b == b']').filter(|&c| c > 1) else {
                return false;
            };
            return ipv6_valid(&value[1..close])
                && (close + 1 == value.len()
                    || (value[close + 1] == b':' && parse_port(&value[close + 2..])));
        }
        if value.iter().any(|&b| b == b'[' || b == b']') {
            return false;
        }
        let (host, port) = value
            .iter()
            .position(|&b| b == b':')
            .map_or((value, None), |c| (&value[..c], Some(&value[c + 1..])));
        if port.is_some_and(|p| p.contains(&b':') || !parse_port(p)) || host.is_empty() {
            return false;
        }
        let host = if host.len() > 1 && host[host.len() - 1] == b'.' {
            &host[..host.len() - 1]
        } else {
            host
        };
        if ref_host_is_ambiguous_ip(host) {
            return false;
        }
        let last = host.iter().rposition(|&b| b == b'.').map_or(host, |d| &host[d + 1..]);
        let last_num = ref_parse_ip_part(last).is_some()
            || (!last.is_empty() && last.iter().all(|b| b.is_ascii_digit()))
            || (last.len() >= 2 && last[0] == b'0' && (last[1] | 0x20) == b'x');
        if last_num {
            let parts: Vec<&[u8]> = host.split(|&b| b == b'.').collect();
            let canonical = parts.len() == 4
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.len() <= 3
                        && p.iter().all(|b| b.is_ascii_digit())
                        && (p.len() == 1 || p[0] != b'0')
                        && p.iter().fold(0u32, |a, b| a * 10 + (b - b'0') as u32) <= 255
                });
            if !canonical {
                return false;
            }
        }
        for label in host.split(|&b| b == b'.') {
            if label.is_empty() || label.len() > 63 {
                return false;
            }
            let mut i = 0;
            while i < label.len() {
                if label[i] == b'%' {
                    if i + 2 >= label.len()
                        || !label[i + 1].is_ascii_hexdigit()
                        || !label[i + 2].is_ascii_hexdigit()
                    {
                        return false;
                    }
                    i += 3;
                } else {
                    i += 1;
                }
            }
        }
        true
    }

    #[test]
    fn host_ipv4_ipv6_port_and_swar_matrix() {
        let valid_hosts: &[&[u8]] = &[
            b"a",
            b"a.b",
            b"api.io",
            b"localhost",
            b"example.com",
            b"dead.beef",
            b"sub-1.Example.COM",
            b"api-v2.internal.service.example.com",
            b"123.example.com",
            b"example.123.com",
            b"3com.example",
            b"example.3com",
            b"a1.example",
            b"a.b-c.d1",
            b"a.",
            b"example.com.",
            b"example.com.:80",
            b"example.com.:",
            b"a.com:",
            b"example.com:80",
            b"example.com:0",
            b"example.com:65535",
            b"example.com:",
            b"example.com:8080",
            b"a:80",
            b"www.kittyhell.com",
            b"www.kittyhell.com:8080",
            b"a2345678901234567",
            b"a2345678.b12345678",
            b"sub.domain.example.com",
            b"sub1.domain.example.com",
            b"sub12.domain.example.com",
            b"sub12.domain.example.com.",
            b"sub12.domain.example.com:443",
            b"0.0.0.0",
            b"0.0.0.0:0",
            b"1.2.3.4",
            b"1.2.3.4.",
            b"1.2.3.4.:",
            b"1.2.3.4:8080",
            b"10.0.0.1:00080",
            b"127.0.0.1",
            b"127.0.0.1.",
            b"127.0.0.1:",
            b"127.0.0.1:0",
            b"127.0.0.1:80",
            b"127.0.0.1:8090",
            b"127.0.0.1.:80",
            b"127.0.0.1.:8080",
            b"127.0.0.1.:8090",
            b"127.0.0.1:65535",
            b"255.255.255.255",
            b"255.255.255.255:65535",
            b"[::]",
            b"[::1]",
            b"[::1]:",
            b"[::1]:443",
            b"[::1]:65535",
            b"[2001:db8::1]",
            b"[2001:db8:85a3:0:0:8a2e:370:7334]:8080",
            b"[1:2:3:4:5:6:7:8]",
            b"[1:2:3:4:5:6::7]",
            b"[fe80::1]:8080",
            b"[::ffff:01.2.3.4]",
            b"[::ffff:192.0.2.1]",
            b"[::ffff:192.0.2.1]:443",
            b"foo_bar.example.com",
            b"foo~bar.example.com",
            b"foo%20bar.example.com",
            b"foo%2Fbar.com:8080",
        ];
        for &h in valid_hosts {
            assert!(
                host_valid(h) && ref_host_valid(h) && req(&host_req(h)).is_ok(),
                "valid: {:?}",
                String::from_utf8_lossy(h)
            );
        }

        let invalid_hosts: &[&[u8]] = &[
            b"",
            b".",
            b"..",
            b".example.com",
            b"example..com",
            b"example.com..",
            b".:80",
            b"..:80",
            b"example..com:80",
            b":",
            b":80",
            b"example.com:65536",
            b"example.com:99999",
            b"example.com:000080",
            b"example.com:abc",
            b"example.com:80a",
            b"a:b:80",
            b"example.com::80",
            b"0",
            b"01",
            b"0177.0.0.1",
            b"0177.0.0.1.",
            b"0177.0.0.1:80",
            b"127.0.0.01",
            b"127.00.0.1:80",
            b"018.0.0.1",
            b"018.0.0.1:80",
            b"0x7f.0.0.1",
            b"0x7f000001",
            b"0x7f.1",
            b"2130706433",
            b"127.1",
            b"127.0.1",
            b"1.2.3:80",
            b"127.0.0.256",
            b"1.2.3.256",
            b"1.2.3.256:80",
            b"256.1.1.1",
            b"999.1.1.1",
            b"1a.2.3.4",
            b"1.2.3.4.5",
            b"1.2.3.4.5:80",
            b"example.123",
            b"example.123.",
            b"example.123:80",
            b"foo.999",
            b"123.example.456",
            b"a.0x7f",
            b"a.0x10",
            b"example.0x10",
            b"a2345678.012345678",
            b"a23456789012345..a",
            b"a23456789012345..bcdefgh",
            b"a234567890123456..cdefgh",
            b"a234567..012345678901234",
            b"a234567890123456.1234567",
            b"a23456789012345/example",
            b"127.0.0.1:65536",
            b"127.0.0.1:99999",
            b"127.0.0.1:000080",
            b"127.0.0.1:80:90",
            b"127.0.0.1..:80",
            b"999999999999999999999",
            b"1.2.3.99999999999999",
            b"99999999999999.2.3.4",
            b"1.99999999999999.3.4",
            b"1.2.99999999999999.4",
            b"1.2.3.99999999999999:80",
            b"[::ffff:1.2.3.99999999999999]",
            b"[::ffff:99999999999999.2.3.4]",
            b"[::ffff:999999999999999999999.1.1.1]",
            b"[",
            b"]",
            b"[]",
            b"[::1",
            b"::1]",
            b"[::1]x",
            b"[::1]:65536",
            b"[::1]:abc",
            b"[::1%eth0]",
            b"[::1%25eth0]",
            b"[:::1]",
            b"[::1:]",
            b"[:1::]",
            b"[1::2::3]",
            b"[2001:db8::gggg]",
            b"[2001:db8::12345]",
            b"[1:2:3:4:5:6:7]",
            b"[1:2:3:4:5:6:7::8]",
            b"[1:2:3:4:5:6:7:8::]",
            b"[::1:2:3:4:5:6:7:8]",
            b"[1:2:3:4:5:6:7:8:9]",
            b"[::ffff:192.0.2.256]",
            b"[::ffff:192.0.2.1:80]",
            b"exam ple.com",
            b"example.com/path",
            b"example.com?q=1",
            b"example.com#frag",
            b"user@example.com",
            b"example.com\\foo",
            b"example\x00.com",
            b"example\x7f.com",
            b"ex\x80ample.com",
            b"foo[bar].com",
            b"foo]bar.com",
            b"foo%2.com",
            b"foo%zz.com",
            b"foo%.com",
        ];
        for &h in invalid_hosts {
            assert!(
                !host_valid(h) && !ref_host_valid(h),
                "invalid: {:?}",
                String::from_utf8_lossy(h)
            );
            if value_control_free(h) {
                assert_eq!(req(&host_req(h)).unwrap_err(), SecureError::MalformedHost);
            }
        }
        assert!(
            !super::ipv4_valid(b"1.2.3.99999999999999")
                && !super::ipv4_valid(b"999999999999999999999.2.3.4")
        );

        // Exact label/host length boundaries: 63/64 labels, 64/65 multi-label, 255/256 total.
        let mk_multi = |n: usize, len: usize| -> Vec<u8> {
            (0..n).map(|_| vec![b'a'; len]).collect::<Vec<_>>().join(&b'.')
        };
        let h64 = [vec![b'a'; 32], vec![b'.'], vec![b'b'; 31]].concat();
        let h255 = mk_multi(4, 63);
        let h255_port = [mk_multi(3, 63).as_slice(), b".", &[b'b'; 58], b":8080"].concat();
        for (h, expect) in [
            (vec![b'a'; 63], true),
            ([vec![b'a'; 63].as_slice(), b":8080"].concat(), true),
            (vec![b'a'; 64], false),
            ([vec![b'a'; 64].as_slice(), b":80"].concat(), false),
            (h64.clone(), true),
            ([h64.as_slice(), b":443"].concat(), true),
            (h255.clone(), true),
            ([h255.as_slice(), b"."].concat(), false),
            (h255_port.clone(), true),
            ([b"z".as_slice(), &h255_port].concat(), false),
        ] {
            assert_eq!((host_valid(&h), ref_host_valid(&h)), (expect, expect), "len={}", h.len());
        }

        // SWAR chunk boundaries, trailing dots, slash injection, double dots, numeric final labels, non-ASCII.
        for len in 1..=65 {
            let mut h = vec![b'a'; len];
            assert_eq!(host_valid(&h), ref_host_valid(&h));
            h[len - 1] = b'.';
            assert_eq!(host_valid(&h), ref_host_valid(&h));
            for pos in 0..len {
                let mut hs = vec![b'a'; len];
                hs[pos] = b'/';
                assert!(!host_valid(&hs) && !ref_host_valid(&hs));
            }
        }
        for boundary in [7usize, 15, 23, 31, 47, 59] {
            let mut h = vec![b'a'; boundary + 4];
            h[boundary] = b'.';
            h[boundary + 1] = b'.';
            assert!(!host_valid(&h) && !ref_host_valid(&h));
            if boundary <= 23 {
                let hp = [h.as_slice(), b":8080"].concat();
                assert!(!host_valid(&hp) && !ref_host_valid(&hp));
            }
            h[boundary + 1..boundary + 4].copy_from_slice(b"123");
            assert!(!host_valid(&h) && !ref_host_valid(&h));
            h.extend_from_slice(b":443");
            assert!(!host_valid(&h) && !ref_host_valid(&h));
        }
        for len in [7usize, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 47, 48, 63, 64] {
            let hp = [vec![b'a'; len].as_slice(), b":443"].concat();
            assert_eq!(host_valid(&hp), ref_host_valid(&hp));
            if matches!(len, 8 | 16 | 24 | 32 | 63) {
                for pos in 0..len {
                    let mut hs = hp.clone();
                    hs[pos] = b'/';
                    assert!(!host_valid(&hs) && !ref_host_valid(&hs));
                }
            }
        }
        for b in [0x80u8, 0xae, 0xaf, 0xb0, 0xfe, 0xff] {
            for lane in 0..16 {
                let mut w = *b"abcdefghijklmnop";
                w[lane] = b;
                assert_ne!(host_bad_16(&w), [0u8; 16]);
            }
        }
    }

    #[test]
    fn host_valid_matches_reference_on_random_hosts() {
        let chars: &[u8] = b"0123456789abcdefxX.:[]%-_aAzZ";
        let (mut st, mut diffs) = (0x243F6A8885A308D3u64, 0u32);
        for _ in 0..200_000 {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let len = ((st >> 33) % 40) as usize;
            let mut h = Vec::with_capacity(len);
            for _ in 0..len {
                st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                h.push(chars[((st >> 33) as usize) % chars.len()]);
            }
            if host_valid(&h) != ref_host_valid(&h) {
                diffs += 1;
                if diffs <= 5 {
                    println!(
                        "DIFF host={:?} new={} ref={}",
                        String::from_utf8_lossy(&h),
                        host_valid(&h),
                        ref_host_valid(&h)
                    );
                }
            }
        }
        assert_eq!(diffs, 0);
    }

    #[test]
    fn pchar_and_browser_target_matrix() {
        let browser_on = cfg().with_allow_browser_target(true);
        let req_targets: &[(&[u8], bool, bool)] = &[
            (b"/caf%C3%A9", true, true),
            (b"/a%20b", true, true),
            (b"/%D8%A7", true, true),
            (b"/a:b@c~d", true, true),
            (b"/a/b?x=1&y=2", true, true),
            (b"/a?b?c", true, true),
            (b"/search?q=a[0]", false, true),
            (b"/a|b", false, true),
            (b"/x{y}", false, true),
            (b"/a^b", false, true),
            (b"/a`b", false, true),
            (b"/a\"b", false, true),
            (b"/a<b>", false, true),
            (b"/a<b", false, true),
            (b"/a{b", false, true),
            (b"/a\\b", false, true),
            (b"http://a.com/s?q=[1]", false, true),
            (b"http://a.com/a\\b", false, true),
            (b"/a#b", false, false),
            (b"/a\tb", false, false),
            (b"//evil.com/x", false, false),
            (b"/caf\xc3", false, false),
            (b"/caf\xc3\xa9", false, false),
            (b"/a%zz", false, false),
            (b"/a%", false, false),
            (b"/a%2", false, false),
            (b"/a%2G", false, false),
            (b"http://a.com/a%zz", false, false),
        ];
        for &(target, exp_s, exp_b) in req_targets {
            let b = [b"GET ".as_slice(), target, b" HTTP/1.1\r\nHost: a.com\r\n\r\n"].concat();
            assert_eq!((req(&b).is_ok(), req_with(&b, &browser_on, 1).is_ok()), (exp_s, exp_b));
            if !exp_s {
                assert_eq!(req(&b).unwrap_err(), SecureError::MalformedRequestTarget);
            }
            if !exp_b {
                assert_eq!(
                    req_with(&b, &browser_on, 1).unwrap_err(),
                    SecureError::MalformedRequestTarget
                );
            }
        }

        let pchar_cases: &[(&[u8], bool, bool)] = &[
            (b"", true, true),
            (b"/", true, true),
            (b"/a", true, true),
            (b"/a_b=1", true, true),
            (b"/a?b=c&", true, true),
            (b"/%20", true, true),
            (b"/a%2Fb", true, true),
            (b"/%7e", true, true),
            (b"/search?q=hello+world&lang=en&sort=date", true, true),
            (b"/________/========?_=1", true, true),
            (b"/api/v1/user_profile/get_by_id?user_id=42&sort_order=asc_nulls_last", true, true),
            (b"/a_b_c_d_e_f_g_h?k_1=v_1&k_2=v_2", true, true),
            (
                b"/api/v1/users/john%20doe/profile?redirect=https%3A%2F%2Fexample.com%2Fa%2Fb&k=v",
                true,
                true,
            ),
            (b"/utf8/%E4%B8%AD%E6%96%87/0123456789abcdef/more%2Fsegments%3Fx%3D1", true, true),
            (b"/rare/!item/@user/$price/~home/0123456789abcdef/!@~", true, true),
            (b"/a<b", false, true),
            (b"/a>b", false, true),
            (b"/a[0]", false, true),
            (b"/a^b", false, true),
            (b"/a`b", false, true),
            (b"/a\\b", false, true),
            (b"/search?q=hello<world&lang=en", false, true),
            (b"/search?q=hello>world&lang=en", false, true),
            (b"/api/v1/user^profile?user_id=42", false, true),
            (b"/api/v1/user`profile?user_id=42", false, true),
            (b"/api/v1/user\\profile?user_id=42", false, true),
            (b"/browser/0123456789abcdef/[a]\\b/0123456789abcdef/%20", false, true),
            (b"/%", false, false),
            (b"/%2", false, false),
            (b"/%2G", false, false),
            (b"/a#b", false, false),
            (b"/a b", false, false),
            (b"/a\x00b", false, false),
            (b"/a\x7fb", false, false),
            (b"/a\x80b", false, false),
            (b"/badhex/0123456789abcdef/%2G/0123456789abcdef", false, false),
            (b"/badhex/0123456789abcdef/%G2/0123456789abcdef", false, false),
            (b"/trunc/0123456789abcdef/0123456789abcde%", false, false),
            (b"/trunc/0123456789abcdef/0123456789abcd%2", false, false),
            (b"/ctrl/0123456789abcdef/%20/0123456789abcdef\x00", false, false),
            (b"/hash/0123456789abcdef/%20/0123456789abcdef#frag", false, false),
            (b"/space/0123456789abcdef/%20/0123456789abcdef x", false, false),
            (b"/hi/0123456789abcdef/%20/0123456789abcdef\x80", false, false),
        ];
        for &(p, es, eb) in pchar_cases {
            assert_eq!((pchar_path_query(p, false), pchar_path_query(p, true)), (es, eb));
            assert_eq!(
                (pchar_path_query_scalar(p, false), pchar_path_query_scalar(p, true)),
                (es, eb)
            );
            assert_eq!(
                (
                    pchar_path_query_in_buf(p, 0, p.len(), false),
                    pchar_path_query_in_buf(p, 0, p.len(), true)
                ),
                (es, eb)
            );
        }

        // Exhaustive 0..=255 common_pchar_bad_16 lane sweep.
        assert_eq!(
            (common_pchar_bad_16(b"/api_v1=user_id_"), common_pchar_bad_16(b"user_id_/api_v1=")),
            ([0u8; 16], [0u8; 16])
        );
        for b in 0u8..=255 {
            for pos in 0..16 {
                let mut w = *b"________________";
                w[pos] = b;
                let bad = common_pchar_bad_16(&w);
                if bad == [0u8; 16] {
                    assert!(PCHAR[b as usize]);
                }
                if matches!(b, b'<' | b'>' | b'\\' | b'^' | b'`' | b'[' | b']')
                    || !(0x20..0x7f).contains(&b)
                {
                    assert_ne!(bad, [0u8; 16]);
                }
            }
        }
        // SWAR 1..=64 boundaries + exhaustive 0..=255 scalar parity across 1..=65 + %XX triplets.
        for len in 1..=64 {
            let mut p = vec![b'a'; len];
            p[0] = b'/';
            assert!(pchar_path_query(&p, false));
            for pos in 1..len {
                for bad in [b'#', b' ', b'\t', 0x1f, 0x7f, 0x80, 0xff] {
                    let mut pb = p.clone();
                    pb[pos] = bad;
                    assert!(!pchar_path_query(&pb, false) && !pchar_path_query(&pb, true));
                }
                for rare in *b"!$@~" {
                    let mut pr = p.clone();
                    pr[pos] = rare;
                    assert!(pchar_path_query(&pr, false));
                }
                let mut pe = p.clone();
                pe[pos] = b'[';
                assert!(!pchar_path_query(&pe, false) && pchar_path_query(&pe, true));
            }
        }
        for len in 1..=65usize {
            let all_pos: Vec<usize> = if matches!(len, 1 | 15 | 16 | 17 | 31 | 32 | 33) {
                (0..len).collect()
            } else {
                vec![0, len / 2, len - 1]
            };
            for pos in all_pos {
                for b in 0u8..=255 {
                    let mut v = vec![b'a'; len];
                    v[pos] = b;
                    assert_eq!(
                        (pchar_path_query(&v, false), pchar_path_query(&v, true)),
                        (pchar_path_query_scalar(&v, false), pchar_path_query_scalar(&v, true))
                    );
                }
            }
        }
        for len in [15usize, 16, 17, 31, 32, 33, 60] {
            for pos in 1..len.saturating_sub(2) {
                let mut ok = vec![b'a'; len];
                ok[0] = b'/';
                ok[pos..pos + 3].copy_from_slice(b"%2F");
                assert!(pchar_path_query(&ok, false));
                ok[pos + 2] = b'G';
                assert!(!pchar_path_query(&ok, false));
            }
            let mut tr = vec![b'a'; len];
            tr[0] = b'/';
            tr[len - 1] = b'%';
            assert!(!pchar_path_query(&tr, false));
            tr[len - 2..].copy_from_slice(b"%2");
            assert!(!pchar_path_query(&tr, false));
        }
        for len in 0..=17usize {
            for &(pl, suf) in &[
                (4usize, &b"\x00\x7f #\x0a\xff                "[..]),
                (0, &b""[..]),
                (3, &b"\x00"[..]),
            ] {
                let mut buf = [vec![b'X'; pl], vec![b'a'; len], suf.to_vec()].concat();
                if len > 0 {
                    buf[pl] = b'/';
                }
                for br in [false, true] {
                    assert_eq!(
                        pchar_path_query_in_buf(&buf, pl, len, br),
                        pchar_path_query_scalar(&buf[pl..pl + len], br)
                    );
                }
                if len > 0 {
                    for &b in &[b'%', b'!', b'@', b'~', b'[', b'\\', b'#', b' ', 0x00, 0x7f, 0x80] {
                        for pos in [0, len / 2, len - 1] {
                            let mut b2 = buf.clone();
                            b2[pl + pos] = b;
                            for br in [false, true] {
                                assert_eq!(
                                    pchar_path_query_in_buf(&b2, pl, len, br),
                                    pchar_path_query_scalar(&b2[pl..pl + len], br)
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn request_target_authority_and_method_matrix() {
        for b in [
            b"OPTIONS * HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(),
            b"GET http://a.com:/x HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"GET http://a.com/x HTTP/1.1\r\nHost: a.com:\r\n\r\n",
            b"GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
            b"GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET https://example.com/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            b"GET HTTP://EXAMPLE.COM:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
            b"DELETE /x HTTP/1.1\r\nHost: a.com\r\n\r\n",
        ] {
            assert!(req(b).is_ok());
        }
        assert!(req_with(b"GET /x HTTP/1.0\r\n\r\n", &cfg(), 0).is_ok());

        for &(b, expected) in &[
            (b"GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), SecureError::HostAuthorityMismatch),
            (b"GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"GET http://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"GET https://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"GET http://0177.0.0.1/ HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT 0177.0.0.1:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT a.com: HTTP/1.1\r\nHost: a.com:\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT internal.corp:443 HTTP/1.1\r\nHost: public.com:443\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n", SecureError::UnexpectedBody),
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::UnexpectedBody),
            (b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT /path HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT http://example.com:443/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET * HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"POST * HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"HEAD * HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"DELETE * HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET /x HTTP/1.1\r\n\r\n", SecureError::MissingHost),
            (b"GET /x HTTP/1.1\r\nHost: \r\n\r\n", SecureError::MalformedHost),
            (b"GET /x HTTP/1.1\r\nHost:\r\n\r\n", SecureError::MalformedHost),
            (b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::UnknownMethod),
            (b"get /x HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::UnknownMethod),
            (b"DELEXY /x HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::UnknownMethod),
            (b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::UnknownMethod),
        ] { assert_eq!(req(b), Err(expected)); }

        let any_m = cfg().with_allow_any_method(true);
        for buf in [
            b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(),
            b"QUERY /x HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n",
        ] {
            assert!(req_with(buf, &any_m, 1).is_ok());
        }
        let bad_m = b"GE\x01T /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        assert_eq!(
            (req_with(bad_m, &any_m, 1), req(bad_m)),
            (Err(SecureError::MalformedMethod), Err(SecureError::UnknownMethod))
        );
        for m in [
            b"GET".as_slice(),
            b"POST",
            b"HEAD",
            b"PUT",
            b"DELETE",
            b"CONNECT",
            b"OPTIONS",
            b"TRACE",
            b"PATCH",
        ] {
            assert!(is_known_method(m));
        }
        for m in [b"".as_slice(), b"get", b"Post", b"G", b"GE", b"GETS", b"PROPFIND", b"CONNECTS"] {
            assert!(!is_known_method(m));
        }
        let mbuf = b"GET PROPFIND BAD;M";
        for &(s, c, exp) in &[
            (sp(0, 3), cfg(), Ok(())),
            (sp(4, 8), cfg(), Err(SecureError::UnknownMethod)),
            (sp(4, 8), any_m, Ok(())),
            (sp(13, 5), any_m, Err(SecureError::MalformedMethod)),
            (sp(0, 0), any_m, Err(SecureError::MalformedMethod)),
            (sp(99, 3), cfg(), Err(SecureError::Parse(ParseError::Invalid))),
        ] {
            assert_eq!(validate_method(mbuf, s, &c), exp);
        }
    }

    #[test]
    fn header_name_classification_and_tchar_matrix() {
        let c = cfg();
        assert_eq!(
            (classify_name_core::<true>(b"", 0, 0), classify_name_core::<false>(b"", 0, 0)),
            (Err(SecureError::MalformedHeaderName), Ok((false, NameKind::Other)))
        );
        assert!(
            tchar_name_valid(b"")
                && tchar_name_valid(b"X-Custom-Header-0123456789")
                && tchar_name_valid(b"X_Custom!#$%&'*+-.^`|~")
        );
        assert!(
            !tchar_name_valid(b"Bad Header")
                && !tchar_name_valid(b"Very-Long-Header-Name-With-Bad;Semicolon")
        );

        // Exhaustive 0..=255 parity across lengths 1..=65, padded and exact near-EOF.
        for len in 1..=65usize {
            let positions: &[usize] = if len <= 17 || matches!(len, 31 | 32 | 33 | 48 | 64 | 65) {
                &[0, len / 2, len - 1]
            } else {
                &[0, len - 1]
            };
            for &pos in positions {
                for b in 0u8..=255 {
                    let mut exact = vec![b'X'; len];
                    exact[pos] = b;
                    let padded = [exact.as_slice(), b": value\r\n\r\n1234567890123456"].concat();
                    let (exp_tc, exp_us) = (TE_TOKEN_CHARS[b as usize], b == b'_');
                    let exp_strict = if exp_tc {
                        Ok((exp_us, NameKind::Other))
                    } else {
                        Err(SecureError::MalformedHeaderName)
                    };
                    assert_eq!(tchar_name_valid(&exact), exp_tc);
                    assert_eq!(
                        (
                            classify_name_core::<false>(&padded, 0, len),
                            classify_name_core::<false>(&exact, 0, len)
                        ),
                        (Ok((exp_us, NameKind::Other)), Ok((exp_us, NameKind::Other)))
                    );
                    assert_eq!(
                        (
                            classify_name_core::<true>(&padded, 0, len),
                            classify_name_core::<true>(&exact, 0, len)
                        ),
                        (exp_strict, exp_strict)
                    );
                }
            }
        }
        for forged in [
            b"Content\rLength".as_slice(),
            b"content\rlength",
            b"HTTP2\rSettings",
            b"HTTP\x12-Settings",
            b"Transfer\rEncoding",
        ] {
            let padded = [forged, b": v\r\n\r\n0123456789abcdef"].concat();
            assert_eq!(
                (
                    classify_name_core::<false>(&padded, 0, forged.len()),
                    classify_name_core::<false>(forged, 0, forged.len())
                ),
                (Ok((false, NameKind::Other)), Ok((false, NameKind::Other)))
            );
            assert_eq!(
                classify_name_core::<true>(&padded, 0, forged.len()),
                Err(SecureError::MalformedHeaderName)
            );
        }
        for &(name, kind) in &[
            (b"Host".as_slice(), NameKind::Host),
            (b"hOsT", NameKind::Host),
            (b"Upgrade", NameKind::Upgrade),
            (b"uPgRaDe", NameKind::Upgrade),
            (b"Connection", NameKind::Connection),
            (b"cOnNeCtIoN", NameKind::Connection),
            (b"Content-Length", NameKind::ContentLength),
            (b"cOnTeNt-LeNgTh", NameKind::ContentLength),
            (b"HTTP2-Settings", NameKind::Http2Settings),
            (b"hTtP2-sEtTiNgS", NameKind::Http2Settings),
            (b"Transfer-Encoding", NameKind::TransferEncoding),
            (b"tRaNsFeR-eNcOdInG", NameKind::TransferEncoding),
        ] {
            let padded = [name, b": val\r\n\r\n"].concat();
            assert_eq!(
                (
                    classify_name_core::<false>(name, 0, name.len()),
                    classify_name_core::<true>(name, 0, name.len()),
                    classify_name(&padded, sp(0, name.len() as u32))
                ),
                (Ok((false, kind)), Ok((false, kind)), (false, kind))
            );
        }
        for name in [
            b"Help".as_slice(),
            b"Date",
            b"Up-Test",
            b"Expires",
            b"User-Agent",
            b"Keep-Alive",
            b"Cache-Ctrl",
            b"Accept-Charset",
            b"Content-Digest",
            b"Host-Forwarded",
        ] {
            let buf = hdr_req(&[name, b": value\r\n"].concat());
            assert_eq!(classify_name(&buf, sp(30, name.len() as u32)), (false, NameKind::Other));
            assert!(feed_req(&buf, &c).is_ok());
        }
        for ok in
            [b"content-length".as_slice(), b"Content-Length", b"CONTENT-LENGTH", b"cOnTeNt-LeNgTh"]
        {
            assert!(_swar::is_content_length_14(ok));
        }
        for bad in [
            b"content\rlength".as_slice(),
            b"Content\rLength",
            b"content_length",
            b"content-lengt",
            b"content-lengthx",
        ] {
            assert!(!_swar::is_content_length_14(bad));
        }
        for ok in [
            b"transfer-encoding".as_slice(),
            b"Transfer-Encoding",
            b"TRANSFER-ENCODING",
            b"tRaNsFeR-eNcOdInG",
        ] {
            assert!(_swar::is_transfer_encoding_17(ok));
        }
        for bad in [
            b"transfer\rencoding".as_slice(),
            b"Transfer\rEncoding",
            b"transfer_encoding",
            b"transfer-encodin",
            b"transfer-encodingx",
        ] {
            assert!(!_swar::is_transfer_encoding_17(bad));
        }

        for len in 1..=40 {
            let mut name = vec![b'X'; len];
            if len >= 2 {
                name[1] = b'-';
            }
            let buf = hdr_req(&[name.as_slice(), b": v\r\n"].concat());
            assert_eq!(classify_name(&buf, sp(30, len as u32)), (false, NameKind::Other));
            assert!(req(&buf).is_ok() && feed_req(&buf, &c).is_ok());
            if len <= 32 {
                for pos in 0..len {
                    let mut b2 = buf.clone();
                    b2[30 + pos] = b'_';
                    assert_eq!(classify_name(&b2, sp(30, len as u32)), (true, NameKind::Other));
                    assert_eq!(feed_req(&b2, &c).unwrap_err(), SecureError::UnderscoreInHeaderName);
                    if len <= 25 {
                        assert_eq!(req(&b2).unwrap_err(), SecureError::UnderscoreInHeaderName);
                        let mut b3 = buf.clone();
                        b3[30 + pos] = b';';
                        assert_eq!(req(&b3).unwrap_err(), SecureError::MalformedHeaderName);
                    }
                }
            }
        }
        assert!(req(&hdr_req(b"X-Custom!~.$: v\r\n")).is_ok());
        for te in [
            b"Transfer-Encoding".as_slice(),
            b"transfer-encoding",
            b"TRANSFER-ENCODING",
            b"TrAnSfEr-EnCoDiNg",
        ] {
            assert!(feed_req(&hdr_req(&[te, b": chunked\r\n"].concat()), &c).unwrap().is_chunked);
        }
        for len in [17usize, 18, 23, 24, 25, 31, 32] {
            let mut raw = vec![b'A'; len];
            let (mut st, mut st2) =
                (FramingState::new_response(&c), FramingState::new_response(&c));
            st.header(&raw, sp(0, len as u32), sp(0, 0), 1, true);
            raw[len - 1] = b'_';
            st2.header(&raw, sp(0, len as u32), sp(0, 0), 1, true);
            assert_eq!(
                (st.error(), st2.error()),
                (None, Some(SecureError::UnderscoreInHeaderName))
            );
        }
        assert_eq!(
            feed_req(
                b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Custom-Long-Header_24: v\r\n\r\n",
                &c
            )
            .unwrap_err(),
            SecureError::MalformedHost
        );
        assert_eq!(
            feed_req(&hdr_req(b"X-Header-Name-Len-21x: v\r\n"), &c.with_max_name(20)).unwrap_err(),
            SecureError::TooLarge
        );

        let lenient_us = c.with_strict_no_underscores(false);
        for name in [
            b"Con_nection".as_slice(),
            b"_Connection",
            b"Connection_",
            b"HTTP2_Settings",
            b"HTTP2-_Settings",
            b"_HTTP2-Settings",
            b"HTTP2-Set_tings",
            b"Up_grade",
            b"_Upgrade",
            b"Upgrade_",
            b"Content_Length",
            b"Transfer_Encoding",
            b"H_ost",
        ] {
            let b = hdr_req(&[name, b": val\r\n"].concat());
            assert_eq!(
                (req_with(&b, &lenient_us, 1).unwrap_err(), feed_req(&b, &lenient_us).unwrap_err()),
                (SecureError::UnderscoreInHeaderName, SecureError::UnderscoreInHeaderName)
            );
        }
        assert!(req_with(&hdr_req(b"X_Custom_Id: 123\r\n"), &lenient_us, 1).is_ok());
        assert!(
            eq_ignore_case(b"Content-Length", b"content-length")
                && !eq_ignore_case(b"Content-Length", b"Content-Lengt")
                && !eq_ignore_case(b"Content\rLength", b"Content-Length")
        );
        assert!(
            normalized_eq_security(b"Content_Length", b"content-length")
                && normalized_eq_security(b"TRANSFER_ENCODING", b"transfer-encoding")
        );
        assert!(
            !normalized_eq_security(b"H_ost", b"host")
                && !normalized_eq_security(b"Content_Length", b"host")
        );
        assert!(
            stripped_eq_security(b"H_ost", b"host")
                && stripped_eq_security(b"_Host_", b"host")
                && stripped_eq_security(b"Content__-Length", b"content-length")
        );
        assert!(
            !stripped_eq_security(b"Content_Length", b"content-length")
                && !stripped_eq_security(b"HostX", b"host")
        );
    }

    #[test]
    fn value_control_free_and_short_value_matrix() {
        assert!(value_control_free(b"") && value_control_free(b"abcdefgh"));
        for len in 1..=65usize {
            let pos_list: Vec<usize> = if matches!(len, 1 | 8 | 16 | 32) {
                (0..len).collect()
            } else if len <= 17 || matches!(len, 31 | 33 | 47 | 48 | 64 | 65) {
                vec![0, len / 2, len - 1]
            } else {
                vec![0, len - 1]
            };
            for pos in pos_list {
                for b in 0u8..=255 {
                    let mut v = vec![b'x'; len];
                    v[pos] = b;
                    assert_eq!(value_control_free(&v), value_control_free_scalar(&v));
                }
            }
        }
        for len in (0..=96).chain([217, 231]) {
            let base = vec![b'a'; len];
            assert!(value_control_free(&base));
            if matches!(len, 1 | 8 | 16 | 32) {
                continue;
            }
            for pos in 0..len {
                for ok in [b'\t', 0x20, 0x7e, 0x80, 0xff] {
                    let mut v = base.clone();
                    v[pos] = ok;
                    assert!(value_control_free(&v));
                }
                for bad in [0x00, 0x01, 0x08, 0x0a, 0x0d, 0x1f, 0x7f] {
                    let mut v = base.clone();
                    v[pos] = bad;
                    assert!(!value_control_free(&v));
                }
            }
        }
        let relaxed = cfg().with_strict_crlf(false);
        for len in 0..=65usize {
            let pos_list: &[usize] = if len == 0 {
                &[]
            } else if len <= 17 || matches!(len, 31 | 32 | 33 | 48 | 64 | 65) {
                &[0, len / 2, len - 1]
            } else {
                &[0, len - 1]
            };
            for trailing in [b"\x00\x7f\x01\r\n\r\n                ".as_slice(), b""] {
                let resp_buf = [b"X-Val: ".as_slice(), &vec![b'a'; len], trailing].concat();
                let req_buf = [
                    b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Val: ".as_slice(),
                    &vec![b'a'; len],
                    trailing,
                ]
                .concat();
                let (resp_hs, req_hs) =
                    ([hdr(0, 5, 7, len as u32)], [hdr(16, 4, 22, 5), hdr(29, 5, 36, len as u32)]);
                assert!(
                    validate_response_headers(&resp_buf, &resp_hs, &relaxed, 1, Some(200)).is_ok()
                );
                assert!(validate_request_headers_strict(
                    &req_buf,
                    &req_hs,
                    &relaxed,
                    Some(sp(4, 1)),
                    1,
                    Some(sp(0, 3))
                )
                .is_ok());
                for &pos in pos_list {
                    for b in 0u8..=255 {
                        let exp_ok = (b == 9 || b > 31) && b != 127;
                        let (mut rb, mut qb) = (resp_buf.clone(), req_buf.clone());
                        rb[7 + pos] = b;
                        qb[36 + pos] = b;
                        let (rr, qr) = (
                            validate_response_headers(&rb, &resp_hs, &relaxed, 1, Some(200)),
                            validate_request_headers_strict(
                                &qb,
                                &req_hs,
                                &relaxed,
                                Some(sp(4, 1)),
                                1,
                                Some(sp(0, 3)),
                            ),
                        );
                        assert_eq!((rr.is_ok(), qr.is_ok()), (exp_ok, exp_ok));
                        if !exp_ok {
                            assert_eq!(
                                (rr.unwrap_err(), qr.unwrap_err()),
                                (
                                    SecureError::MalformedHeaderValue,
                                    SecureError::MalformedHeaderValue
                                )
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn framing_state_no_underscores_parity_and_crlf() {
        let (c, method, path) = (cfg(), Some(sp(0, 3)), Some(sp(4, 1)));
        let mut st_empty = FramingState::new_response(&c);
        st_empty.headers_no_underscores(b"", &[], 1);
        assert!(
            st_empty.error().is_none() && st_empty.finish(b"", None, None, 1, Some(200)).is_ok()
        );
        let check_parity = |r: &[u8], hs: &[Header], ver: u8, conf: &SecureConfig| {
            let (mut full, mut one, mut batch) =
                (FramingState::new(conf), FramingState::new(conf), FramingState::new(conf));
            one.record_crlf(true);
            batch.record_crlf(true);
            for &h in hs {
                full.header(r, h.name, h.value, ver, true);
                one.header_no_underscores(r, h.name, h.value, ver);
            }
            batch.headers_no_underscores(r, hs, ver);
            assert_eq!((one.error(), batch.error()), (full.error(), full.error()));
            let exp = full.finish(r, method, path, ver, None);
            assert_eq!(
                (one.finish(r, method, path, ver, None), batch.finish(r, method, path, ver, None)),
                (exp, exp)
            );
        };
        for nlen in 1..=64usize {
            let mut r = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
            let noff = r.len();
            for i in 0..nlen {
                r.push(b'a' + (i % 26) as u8);
            }
            r.extend_from_slice(b": val\r\n\r\n");
            check_parity(
                &r,
                &[hdr(16, 4, 22, 11), hdr(noff as u32, nlen as u32, (noff + nlen + 2) as u32, 3)],
                1,
                &c,
            );
        }
        for &(r, ver, conf) in &[
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n".as_slice(), 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: host\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nContent-Length: 00000000000000000005\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\nConnection: host\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 1, c.with_allow_te_list(true)),
            (b"GET / HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", 0, c),
            (b"GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: bad..host\r\nUpgrade: websocket\r\nX-Too-Long-Name: v\r\n\r\n", 1, c.with_max_name(12)),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Too-Long-Name: v\r\nConnection: host\r\n\r\n", 1, c.with_max_name(12)),
        ] { check_parity(r, &split_trimmed(r), ver, &conf); }

        let r = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let mut st = FramingState::new(&SecureConfig::new().with_strict_crlf(true));
        st.record_crlf(false);
        st.header_no_underscores(r, sp(16, 4), sp(22, 5), 1);
        assert!(
            !st.crlf_ok()
                && st.finish(r, method, path, 1, None) == Err(SecureError::BareLineEnding)
        );

        let mut st_tight =
            FramingState::new(&SecureConfig::new().with_max_name(8).with_max_value(8));
        st_tight.record_crlf(true);
        st_tight.header_no_underscores(
            b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Too-Long-Name: v\r\n\r\n",
            sp(16, 4),
            sp(22, 9),
            1,
        );
        assert_eq!(st_tight.error(), Some(SecureError::TooLarge));

        let mut st_oob = FramingState::new(&c);
        st_oob.headers_no_underscores(r, &[hdr(999, 4, 0, 1), hdr(16, 4, 22, 5)], 1);
        assert_eq!(st_oob.error(), Some(SecureError::Parse(ParseError::Invalid)));
        st_oob.headers_no_underscores(r, &[hdr(0, 300, 0, 1)], 1);
        assert_eq!(st_oob.error(), Some(SecureError::Parse(ParseError::Invalid)));
    }

    #[test]
    fn validate_headers_loop_deferred_host_first_error_precedence() {
        let c = cfg();
        for tail in [
            b"Host: ok.com\r\n".as_slice(),
            b"Content-Length: 128\r\n",
            b"Content-Length: 1\r\nContent-Length: 2\r\n",
            b"Content-Length: 9999999999999999999\r\n",
            b"Content-Length: \r\n",
            b"Content-Length: abc\r\n",
            b"Content-Length: 00000000000000000005\r\n",
            b"Transfer-Encoding: chunked\r\n",
            b"Transfer-Encoding: gzip\r\n",
            b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            b"Upgrade: websocket\r\n",
            b"Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n",
            b"Connection: keep-alive\r\n",
            b"Connection: host\r\n",
            b"Connection: keep-alive, content-length\r\n",
            b"Connection: transfer-encoding\r\n",
        ] {
            let r = [b"GET /x HTTP/1.1\r\nHost: bad..host\r\n".as_slice(), tail, b"\r\n"].concat();
            assert_eq!(
                (req_with(&r, &c, 1), req_preparsed(&r, &c), feed_req(&r, &c)),
                (
                    Err(SecureError::MalformedHost),
                    Err(SecureError::MalformedHost),
                    Err(SecureError::MalformedHost)
                )
            );
        }
        let r10 = b"GET /x HTTP/1.0\r\nHost: bad..host\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (m10, p10) = req_line_spans(r10);
        assert_eq!(
            (
                req_with(r10, &c, 0),
                validate_preparsed_request_headers(
                    r10,
                    &split_trimmed(r10),
                    &c,
                    Some(p10),
                    0,
                    Some(m10)
                )
            ),
            (Err(SecureError::MalformedHost), Err(SecureError::MalformedHost))
        );
        let small = c.with_max_value(10);
        let req_large = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Big: 0123456789abcdef\r\n\r\n";
        assert_eq!(
            (req_with(req_large, &small, 1), req_preparsed(req_large, &small)),
            (Err(SecureError::MalformedHost), Err(SecureError::MalformedHost))
        );
        for r in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nBad;Name: ok\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Ctrl: \x01\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Bare: ok\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\n\n",
        ] {
            assert_eq!(req(r).unwrap_err(), SecureError::MalformedHost);
        }
        let req_empty = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX: ok\r\n\r\n";
        let (method, path) = req_line_spans(req_empty);
        let mut hs_empty = split(req_empty);
        hs_empty[1].name.len = 0;
        assert_eq!(
            (
                validate_request_headers_strict(
                    req_empty,
                    &hs_empty,
                    &c,
                    Some(path),
                    1,
                    Some(method)
                ),
                validate_preparsed_request_headers(
                    req_empty,
                    &hs_empty,
                    &c,
                    Some(path),
                    1,
                    Some(method)
                )
            ),
            (Err(SecureError::MalformedHost), Err(SecureError::MalformedHost))
        );
        let req_oob = b"GET /x HTTP/1.1\r\nHost: bad..host\r\n\r\n";
        let hs_oob = [hdr(17, 4, 22, 10), hdr(999, 4, 999, 4)];
        assert_eq!(
            (
                validate_request_headers_strict(req_oob, &hs_oob, &c, Some(path), 1, Some(method)),
                validate_preparsed_request_headers(
                    req_oob,
                    &hs_oob,
                    &c,
                    Some(path),
                    1,
                    Some(method)
                )
            ),
            (Err(SecureError::MalformedHost), Err(SecureError::MalformedHost))
        );
    }

    #[test]
    fn content_length_transfer_encoding_and_connection_matrix() {
        let c = cfg();
        for &(raw, exp) in &[
            (b"".as_slice(), None),
            (b"0", Some(0)),
            (b"9", Some(9)),
            (b"1048576", Some(1_048_576)),
            (b"9999999999999999999", Some(9_999_999_999_999_999_999)),
            (b"18446744073709551615", Some(u64::MAX)),
            (b"18446744073709551616", None),
            (b"0000000000000000000042", Some(42)),
        ] {
            assert_eq!(parse_content_length(raw), exp);
        }
        for len in 1..=22 {
            for pos in 0..len {
                for bad in [b'/', b':', b' ', b'a', 0xff] {
                    let mut v = vec![b'0'; len];
                    v[pos] = bad;
                    assert_eq!(parse_content_length(&v), None);
                }
            }
        }
        for &(h, exp) in &[
            (b"Content-Length: 0\r\n".as_slice(), 0u64),
            (b"content-length: 128\r\n", 128),
            (b"CONTENT-LENGTH: 00128\r\n", 128),
            (b"Content-Length: 9223372036854775807\r\n", i64::MAX as u64),
            (b"Content-Length: 0000000000000000000128\r\n", 128),
        ] {
            let r = hdr_req(h);
            assert_eq!(
                (req(&r).unwrap().content_length, feed_req(&r, &c).unwrap().content_length),
                (Some(exp), Some(exp))
            );
        }
        for &(h, err) in &[
            (
                b"Content-Length: 10\r\nContent-Length: 10\r\n".as_slice(),
                SecureError::DuplicateContentLength,
            ),
            (b"Content-Length: 5\r\nContent-Length: 10\r\n", SecureError::DuplicateContentLength),
            (b"Content-Length: \r\n", SecureError::MalformedContentLength),
            (b"Content-Length: 12a\r\n", SecureError::MalformedContentLength),
            (b"Content-Length: +5\r\n", SecureError::MalformedContentLength),
            (b"Content-Length: 5, 5\r\n", SecureError::MalformedContentLength),
            (b"Content-Length: 5, 10\r\n", SecureError::MalformedContentLength),
            (b"Content-Length: -5\r\n", SecureError::MalformedContentLength),
            (b"Content-Length: 5 5\r\n", SecureError::MalformedContentLength),
            (b"Content-Length: 9223372036854775808\r\n", SecureError::ContentLengthTooLarge),
            (b"Content-Length: 9999999999999999999\r\n", SecureError::ContentLengthTooLarge),
            (b"Content-Length: 10000000000000000000\r\n", SecureError::ContentLengthTooLarge),
            (b"Content-Length: 18446744073709551615\r\n", SecureError::ContentLengthTooLarge),
            (b"Content-Length: 999999999999999999999999\r\n", SecureError::MalformedContentLength),
            (
                b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
                SecureError::DuplicateTransferEncoding,
            ),
            (
                b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
                SecureError::ContentLengthAndTransferEncoding,
            ),
        ] {
            let r = hdr_req(h);
            assert_eq!((req(&r), feed_req(&r, &c)), (Err(err), Err(err)));
        }
        let (small_cl, cl10, cl11) = (
            c.with_max_content_length(10),
            hdr_req(b"Content-Length: 10\r\n"),
            hdr_req(b"Content-Length: 11\r\n"),
        );
        assert_eq!(
            (
                req_with(&cl10, &small_cl, 1).unwrap().content_length,
                feed_req(&cl10, &small_cl).unwrap().content_length
            ),
            (Some(10), Some(10))
        );
        assert_eq!(
            (req_with(&cl11, &small_cl, 1), feed_req(&cl11, &small_cl)),
            (Err(SecureError::ContentLengthTooLarge), Err(SecureError::ContentLengthTooLarge))
        );

        for h in [
            b"Transfer-Encoding: chunked\r\n".as_slice(),
            b"transfer-encoding: Chunked\r\n",
            b"TRANSFER-ENCODING: CHUNKED\r\n",
            b"Transfer-Encoding: cHuNkEd\r\n",
        ] {
            assert!(feed_req(&hdr_req(h), &c).unwrap().is_chunked);
        }
        let mut st10 = FramingState::new(&c);
        st10.header(
            b"GET /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            sp(17, 17),
            sp(36, 7),
            0,
            true,
        );
        assert_eq!(st10.error(), Some(SecureError::MalformedTransferEncoding));

        let allow_te = c.with_allow_te_list(true);
        for &(val, strict_ok, list_ok) in &[
            (b"chunked".as_slice(), true, true),
            (b"CHUNKED", true, true),
            (b"gzip, chunked", false, true),
            (b"deflate, gzip, chunked", false, true),
            (b"  gzip , \t chunked  ", false, true),
            (b"br,chunked", false, true),
            (b"", false, false),
            (b"gzip", false, false),
            (b"chunked, gzip", false, false),
            (b"chunked, chunked", false, false),
            (b"gzip, chunked, chunked", false, false),
            (b", chunked", false, false),
            (b"gzip, , chunked", false, false),
            (b"gzip, chunked,", false, false),
            (b"gz;ip, chunked", false, false),
            (b"gz ip, chunked", false, false),
        ] {
            assert_eq!((te_chunked(val, false), te_chunked(val, true)), (strict_ok, list_ok));
            let (req_b, resp_b) = (
                [
                    b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ".as_slice(),
                    val,
                    b"\r\n\r\n",
                ]
                .concat(),
                [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ".as_slice(), val, b"\r\n\r\n"].concat(),
            );
            if list_ok {
                assert!(
                    req_with(&req_b, &allow_te, 1).unwrap().is_chunked
                        && feed_req(&req_b, &allow_te).unwrap().is_chunked
                );
                assert!(
                    resp_with(&resp_b, &allow_te, 1, Some(200)).unwrap().is_chunked
                        && feed_response(&resp_b, &allow_te, 1, Some(200)).unwrap().is_chunked
                );
            } else {
                assert_eq!(
                    (
                        req_with(&req_b, &allow_te, 1),
                        feed_req(&req_b, &allow_te),
                        resp_with(&resp_b, &allow_te, 1, Some(200)),
                        feed_response(&resp_b, &allow_te, 1, Some(200))
                    ),
                    (
                        Err(SecureError::MalformedTransferEncoding),
                        Err(SecureError::MalformedTransferEncoding),
                        Err(SecureError::MalformedTransferEncoding),
                        Err(SecureError::MalformedTransferEncoding)
                    )
                );
            }
        }
        let te_cl_req = b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 5\r\n\r\n";
        assert_eq!(
            (req_with(te_cl_req, &allow_te, 1), feed_req(te_cl_req, &allow_te)),
            (
                Err(SecureError::ContentLengthAndTransferEncoding),
                Err(SecureError::ContentLengthAndTransferEncoding)
            )
        );
        assert_eq!(
            resp_with(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 5\r\n\r\n",
                &allow_te,
                1,
                Some(200)
            ),
            Err(SecureError::ContentLengthAndTransferEncoding)
        );

        for ok in [
            b"keep-alive".as_slice(),
            b"Keep-Alive",
            b"KEEP-ALIVE",
            b"kEeP-aLiVe",
            b"close",
            b"Close",
            b"CLOSE",
            b"closE",
        ] {
            assert!(
                match_common_connection_value(ok) != 0 && scan_connection_header_slow(ok).is_ok()
            );
        }
        for nf in [
            b"keep\ralive".as_slice(),
            b"KEEP\rALIVE",
            b"keep_alive",
            b"keep\x00alive",
            b"clos\x05",
            b"\x0blose",
            b"keep-alive ",
            b" close",
        ] {
            assert_eq!(match_common_connection_value(nf), 0);
        }
        for bad in [
            b"host".as_slice(),
            b"Host",
            b"keep-alive, content-length",
            b"transfer-encoding",
            b"close, Host",
        ] {
            assert!(scan_connection_header_slow(bad).is_err());
        }
        for h in [
            b"Connection: Content-Length\r\n".as_slice(),
            b"Connection: Transfer-Encoding\r\n",
            b"Connection: keep-alive, Content-Length\r\n",
            b"Connection: CONTENT-LENGTH\r\n",
            b"Connection: keep-alive\r\nConnection: Content-Length\r\n",
            b"Connection: Host\r\n",
            b"Connection: keep-alive, host\r\n",
        ] {
            assert_eq!(req(&hdr_req(h)).unwrap_err(), SecureError::ConnectionListsFramingHeader);
        }
        for h in [
            b"Connection: close\r\n".as_slice(),
            b"Connection: keep-alive\r\n",
            b"Connection: XContent-Length\r\n",
        ] {
            assert!(req(&hdr_req(h)).is_ok());
        }
        for r in [
            b"HTTP/1.1 200 OK\r\nConnection: Host\r\nContent-Length: 5\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nConnection: Content-Length\r\nContent-Length: 5\r\n\r\n",
        ] {
            assert_eq!(
                resp(r, 1, Some(200)).unwrap_err(),
                SecureError::ConnectionListsFramingHeader
            );
        }
    }

    #[test]
    fn limits_and_oob_parse_error_matrix() {
        let (c, lim) = (cfg(), cfg().with_max_headers(4));
        let mk = |pfx: &[u8], start: usize, n: usize| -> Vec<u8> {
            let mut b = pfx.to_vec();
            for i in start..n {
                b.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
            }
            b.extend_from_slice(b"\r\n");
            b
        };
        let (req_at, req_over, resp_at, resp_over) = (
            mk(b"GET /x HTTP/1.1\r\nHost: a.com\r\n", 1, 4),
            mk(b"GET /x HTTP/1.1\r\nHost: a.com\r\n", 1, 5),
            mk(b"HTTP/1.1 200 OK\r\n", 0, 4),
            mk(b"HTTP/1.1 200 OK\r\n", 0, 5),
        );
        assert!(
            req_with(&req_at, &lim, 1).is_ok()
                && req_preparsed(&req_at, &lim).is_ok()
                && resp_with(&resp_at, &lim, 1, Some(200)).is_ok()
                && resp_pre(&resp_at, &lim, 1, Some(200)).is_ok()
        );
        assert_eq!(
            (
                req_with(&req_over, &lim, 1),
                req_preparsed(&req_over, &lim),
                resp_with(&resp_over, &lim, 1, Some(200)),
                resp_pre(&resp_over, &lim, 1, Some(200))
            ),
            (
                Err(SecureError::TooLarge),
                Err(SecureError::TooLarge),
                Err(SecureError::TooLarge),
                Err(SecureError::TooLarge)
            )
        );
        assert_eq!(
            req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &c.with_max_name(2), 1),
            Err(SecureError::TooLarge)
        );
        let tbuf = b"GET /index.html HTTP/1.1\r\nHost: a.com\r\n\r\n";
        assert_eq!(req_with(tbuf, &c.with_max_target(4), 1), Err(SecureError::TargetTooLarge));
        assert!(req(tbuf).is_ok());

        let c_lim = c.with_max_name(8).with_max_value(10).with_max_target(6);
        let ok_b = b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-123456:0123456789\r\n\r\n";
        assert!(
            req_with(ok_b, &c_lim, 1).is_ok()
                && req_preparsed(ok_b, &c_lim).is_ok()
                && feed_req(ok_b, &c_lim).is_ok()
        );
        for &(r, exp) in &[
            (
                b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1234567:v\r\n\r\n".as_slice(),
                SecureError::TooLarge,
            ),
            (
                b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1:0123456789a\r\n\r\n",
                SecureError::TooLarge,
            ),
            (b"GET /123456 HTTP/1.1\r\nHost: a.com\r\n\r\n", SecureError::TargetTooLarge),
        ] {
            assert_eq!((req_with(r, &c_lim, 1), feed_req(r, &c_lim)), (Err(exp), Err(exp)));
        }

        assert!(feed_req(&hdr_req(&[vec![b'A'; 256].as_slice(), b": v\r\n"].concat()), &c).is_ok());
        assert_eq!(
            feed_req(&hdr_req(&[vec![b'A'; 257].as_slice(), b": v\r\n"].concat()), &c).unwrap_err(),
            SecureError::TooLarge
        );
        let custom = SecureConfig::new().with_max_name(12).with_max_value(16);
        assert!(feed_req(&hdr_req(b"X-1234567890: 0123456789abcdef\r\n"), &custom).is_ok());
        assert_eq!(
            feed_req(
                &[
                    b"GET /x HTTP/1.1\r\nHost: bad..host\r\n".as_slice(),
                    &vec![b'A'; 300],
                    b": v\r\n\r\n"
                ]
                .concat(),
                &c
            )
            .unwrap_err(),
            SecureError::MalformedHost
        );
        for &(r, conf, exp) in &[
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-12345678901: v\r\n\r\n".as_slice(), custom, SecureError::TooLarge),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Big: 0123456789abcdefg\r\n\r\n", custom, SecureError::TooLarge),
            (b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Big: 0123456789abcdefg\r\n\r\n", custom, SecureError::MalformedHost),
            (b"GET /x HTTP/1.1\r\nHost: bad..host..0123456789\r\n\r\n", custom, SecureError::TooLarge),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: abc\r\nX-Big: 0123456789abcdefg\r\n\r\n", SecureConfig::new().with_max_value(16), SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_12345678901: v\r\n\r\n", custom, SecureError::TooLarge),
        ] { assert_eq!(feed_req(r, &conf).unwrap_err(), exp); }
        let (mut st_lf, b_lf) = (
            FramingState::new(&custom),
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Big: 0123456789abcdefg\r\nX-Next: 1\n\r\n",
        );
        st_lf.header(b_lf, sp(17, 4), sp(23, 5), 1, true);
        st_lf.header(b_lf, sp(30, 5), sp(37, 17), 1, true);
        st_lf.header(b_lf, sp(56, 6), sp(64, 1), 1, false);
        let (mlf, plf) = req_line_spans(b_lf);
        assert_eq!(
            st_lf.finish(b_lf, Some(mlf), Some(plf), 1, None).unwrap_err(),
            SecureError::BareLineEnding
        );

        let (base, inv) = (
            b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n",
            Err(SecureError::Parse(ParseError::Invalid)),
        );
        let (method, path) = req_line_spans(base);
        let (oob_n, oob_v) = ([hdr(999, 4, 23, 5)], [hdr(17, 4, 23, 999)]);
        assert_eq!(
            validate_request_headers_strict(base, &oob_n, &c, Some(path), 1, Some(method)),
            inv
        );
        assert_eq!(
            validate_preparsed_request_headers(base, &oob_n, &c, Some(path), 1, Some(method)),
            inv
        );
        assert_eq!(
            validate_request_headers_strict(base, &oob_v, &c, Some(path), 1, Some(method)),
            inv
        );
        assert_eq!(validate_response_headers(base, &oob_v, &c, 1, Some(200)), inv);
        assert_eq!(
            validate_request_headers_strict(
                base,
                &split(base),
                &c,
                Some(sp(999, 2)),
                1,
                Some(method)
            ),
            inv
        );
        assert_eq!(
            validate_request_headers_strict(
                base,
                &split(base),
                &c,
                Some(path),
                1,
                Some(sp(999, 3))
            ),
            inv
        );
        let (mut st, mut st2) = (FramingState::new(&c), FramingState::new(&c));
        st.header(base, sp(999, 4), sp(0, 1), 1, true);
        st2.header_no_underscores(base, sp(999, 4), sp(0, 1), 1);
        assert_eq!(
            (st.error(), st2.error()),
            (
                Some(SecureError::Parse(ParseError::Invalid)),
                Some(SecureError::Parse(ParseError::Invalid))
            )
        );

        let sbuf = b"GET /hello HTTP/1.1\r\n";
        for &(s, empty, rs, re, slice) in &[
            (sp(0, 0), true, 0usize, 0usize, b"".as_slice()),
            (sp(sbuf.len() as u32, 0), true, sbuf.len(), sbuf.len(), b""),
            (sp(4, 6), false, 4, 10, b"/hello"),
        ] {
            assert_eq!(
                (s.is_empty(), s.as_range(), s.as_slice(sbuf), s.get(sbuf)),
                (empty, rs..re, slice, Some(slice))
            );
        }
        for s in [
            sp(4, sbuf.len() as u32),
            sp((sbuf.len() + 1) as u32, 0),
            sp(u32::MAX, 1),
            sp(u32::MAX, u32::MAX),
        ] {
            assert_eq!(s.get(sbuf), None);
        }
        assert!(!sp(u32::MAX, 1).is_empty());
    }

    #[test]
    fn strict_crlf_and_bare_cr_matrix() {
        let (strict, lenient) = (cfg(), cfg().with_strict_crlf(false));
        for b in [
            b"GET /x HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: a.com\nX: y\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: a.com\r\n\n",
        ] {
            assert_eq!(req_with(b, &strict, 1).unwrap_err(), SecureError::BareLineEnding);
            assert!(req_with(b, &lenient, 1).is_ok());
        }
        for b in [
            b"HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n",
            b"HTTP/1.1 204 No Content\n\n",
            b"HTTP/1.1 204 No Content\r\n\n",
        ] {
            assert_eq!(
                resp_with(b, &strict, 1, Some(200)).unwrap_err(),
                SecureError::BareLineEnding
            );
            assert!(resp_with(b, &lenient, 1, Some(200)).is_ok());
        }
        assert!(req_with(
            b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\nab\ncd",
            &strict,
            1
        )
        .is_ok());
        let buf = b"GET /x HTTP/1.1\r\nHost: a.com\n\r\n";
        let (method, path) = req_line_spans(buf);
        let (mut st, mut st_l) = (FramingState::new(&strict), FramingState::new(&lenient));
        st.header(buf, sp(17, 4), sp(23, 5), 1, false);
        st_l.header(buf, sp(17, 4), sp(23, 5), 1, false);
        assert_eq!(
            st.finish(buf, Some(method), Some(path), 1, None).unwrap_err(),
            SecureError::BareLineEnding
        );
        assert!(st_l.finish(buf, Some(method), Some(path), 1, None).is_ok());

        let (mp, pp) = (Some(sp(0, 3)), Some(sp(4, 2)));
        assert_eq!(
            validate_request_headers_strict(
                b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Fold: a\r\n b\r\n\r\n",
                &[hdr(17, 4, 22, 6), hdr(30, 6, 37, 6)],
                &strict,
                pp,
                1,
                mp
            ),
            Err(SecureError::MalformedHeaderValue)
        );
        let (r_cr_s, hs_cr_s) = (b"GET /x HTTP/1.1\rHost: a.com\r\n\r\n", [hdr(16, 4, 21, 6)]);
        assert_eq!(
            validate_request_headers_strict(r_cr_s, &hs_cr_s, &strict, pp, 1, mp),
            Err(SecureError::BareLineEnding)
        );
        assert!(validate_request_headers_strict(r_cr_s, &hs_cr_s, &lenient, pp, 1, mp).is_ok());
        assert_eq!(
            validate_request_headers_strict(
                b"GET /x HTTP/1.1\r\nHost: a.com\rX: y\r\n\r\n",
                &[hdr(17, 4, 22, 6), hdr(29, 1, 31, 2)],
                &strict,
                pp,
                1,
                mp
            ),
            Err(SecureError::BareLineEnding)
        );
        assert_eq!(
            validate_request_headers_strict(
                b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r",
                &[hdr(17, 4, 22, 6)],
                &strict,
                pp,
                1,
                mp
            ),
            Err(SecureError::BareLineEnding)
        );
        assert!(validate_request_headers_strict(
            b"\r\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n",
            &[hdr(19, 4, 24, 6)],
            &strict,
            Some(sp(6, 2)),
            1,
            Some(sp(2, 3))
        )
        .is_ok());
        for (lead_bad, moff, noff, voff) in [
            (b"\rGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 1u32, 18u32, 23u32),
            (b"\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", 1, 18, 23),
            (b"\r\r\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", 3, 20, 25),
        ] {
            assert_eq!(
                validate_request_headers_strict(
                    lead_bad,
                    &[hdr(noff, 4, voff, 6)],
                    &strict,
                    Some(sp(moff + 4, 2)),
                    1,
                    Some(sp(moff, 3))
                ),
                Err(SecureError::BareLineEnding)
            );
        }
        assert_eq!(
            validate_response_headers(b"HTTP/1.1 204 No Content\r\r\n", &[], &strict, 1, Some(204)),
            Err(SecureError::BareLineEnding)
        );
    }

    #[test]
    fn request_response_framing_upgrade_and_status_matrix() {
        let c = cfg();
        for &(b, expected) in &[
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n".as_slice(), SecureError::DuplicateContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::DuplicateTransferEncoding),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::ContentLengthAndTransferEncoding),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"GET /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n", SecureError::MissingHost), (b"GET /x HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", SecureError::DuplicateHost),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_Custom: v\r\n\r\n", SecureError::UnderscoreInHeaderName), (b"GET /x HTTP/1.1\r\nHost: a.com\r\nBad;Name: v\r\n\r\n", SecureError::MalformedHeaderName),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\n: v\r\n\r\n", SecureError::MalformedHeaderName), (b"GET /x HTTP/1.1\r\nHost: a.com\r\nX: a\x01b\r\n\r\n", SecureError::MalformedHeaderValue),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 12x\r\n\r\n", SecureError::MalformedContentLength), (b"GET /x HTTP/1.1\r\nHost: a..b\r\n\r\n", SecureError::MalformedHost),
        ] { assert_eq!(req(b).unwrap_err(), expected); }
        assert_eq!(
            req_with(&hdr_req(b"Transfer-Encoding: chunked\r\n"), &c, 0).unwrap_err(),
            SecureError::MalformedTransferEncoding
        );
        assert_eq!(
            req_with(&hdr_req(b"Content_Length: 5\r\n"), &c.with_strict_no_underscores(false), 1)
                .unwrap_err(),
            SecureError::UnderscoreInHeaderName
        );

        let m = req(&hdr_req(b"Content-Length: 42\r\n")).unwrap();
        assert_eq!((m.content_length, m.is_chunked, m.host.is_some()), (Some(42), false, true));
        for b in [
            b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(),
            b"POST /x HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"PUT /x HTTP/1.1\r\nHost: a.com\r\n\r\n",
        ] {
            let m = req(b).unwrap();
            assert_eq!(
                (m.content_length, m.is_chunked, m.upgrade, m.h2c_upgrade),
                (None, false, None, false)
            );
        }
        assert_eq!(
            req(b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n")
                .unwrap()
                .content_length,
            Some(0)
        );
        assert!(
            req(b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap()
                .is_chunked
        );

        let ok =
            b"GET /user_profile?id=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
        let meta_strict = req_with(ok, &c, 1).unwrap();
        assert_eq!(
            (meta_strict.content_length, meta_strict.is_chunked, req_preparsed(ok, &c).unwrap()),
            (Some(5), false, meta_strict)
        );
        assert_eq!(
            req_preparsed(&hdr_req(b"Content-Length: 5\r\nContent-Length: 5\r\n"), &c).unwrap_err(),
            SecureError::DuplicateContentLength
        );
        for v in [2u8, 3, 255] {
            assert_eq!(
                (
                    req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &c, v),
                    resp(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", v, Some(200))
                ),
                (
                    Err(SecureError::Parse(ParseError::Invalid)),
                    Err(SecureError::Parse(ParseError::Invalid))
                )
            );
        }

        for &(h, exp_up, exp_h2c) in &[
            (b"Upgrade: websocket\r\n".as_slice(), Some(b"websocket".as_slice()), false),
            (b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n", Some(b"h2c"), true),
            (b"Upgrade: websocket, H2C\r\n", Some(b"websocket, H2C"), false),
            (b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n", Some(b"websocket"), true),
            (b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nUpgrade: websocket\r\nHTTP2-Settings: AAMAAABkAAQC\r\n", Some(b"h2c"), true),
            (b"HTTP2-Settings: AAMAAABkAAQC\r\nUpgrade: websocket\r\nUpgrade: tls/1.2, H2C\r\n", Some(b"websocket"), true),
            (b"HTTP2-Settings: AAMAAABkAAQC\r\nUpgrade: websocket\r\nUpgrade: tls/1.2\r\n", Some(b"websocket"), false),
            (b"Upgrade: websocket\r\nUpgrade: h2c\r\n", Some(b"websocket"), false),
        ] {
            let b = hdr_req(h); let mu = req(&b).unwrap();
            assert_eq!((mu.upgrade.map(|s| s.as_slice(&b)), mu.h2c_upgrade), (exp_up, exp_h2c));
        }

        let ok_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let (r_strict, r_pre) = (
            resp_with(ok_cl, &c, 1, Some(200)).unwrap(),
            resp_pre(ok_cl, &c, 1, Some(200)).unwrap(),
        );
        assert_eq!((r_strict, feed_response(ok_cl, &c, 1, Some(200)).unwrap()), (r_pre, r_pre));
        assert_eq!(
            (
                r_pre.content_length,
                r_pre.is_chunked,
                r_pre.host,
                r_pre.upgrade.is_some(),
                r_pre.h2c_upgrade
            ),
            (Some(42), false, None, true, true)
        );
        let dup_host =
            b"HTTP/1.1 200 OK\r\nHost: a.com\r\nHost: b.com\r\nContent-Length: 1\r\n\r\n";
        assert!(
            resp_pre(dup_host, &c, 1, Some(200)).is_ok()
                && feed_response(dup_host, &c, 1, Some(200)).unwrap().content_length == Some(1)
        );

        for (buf, ver, status, conf, exp) in [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n".as_slice(), 1u8, Some(200u16), c, SecureError::DuplicateContentLength),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", 1, Some(200), c, SecureError::DuplicateTransferEncoding),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", 1, Some(200), c, SecureError::ContentLengthAndTransferEncoding),
            (b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 0, Some(200), c, SecureError::MalformedTransferEncoding),
            (b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n", 1, Some(100), c, SecureError::UnexpectedBody),
            (b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", 1, Some(204), c, SecureError::UnexpectedBody),
            (b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", 1, Some(304), c, SecureError::UnexpectedBody),
            (b"HTTP/1.1 200 OK\r\nContent_Length: 5\r\n\r\n", 1, Some(200), c.with_strict_no_underscores(false), SecureError::UnderscoreInHeaderName),
            (b"HTTP/1.1 200 OK\r\nConnection: content-length\r\n\r\n", 1, Some(200), c, SecureError::ConnectionListsFramingHeader),
        ] {
            assert_eq!((resp_with(buf, &conf, ver, status), resp_pre(buf, &conf, ver, status), feed_response(buf, &conf, ver, status)), (Err(exp), Err(exp), Err(exp)));
        }

        let outcome = SecureResponseOutcome {
            consumed: ok_cl.len(),
            version: 1,
            code: 200,
            reason: sp(13, 2),
            header_count: 3,
            content_length: r_pre.content_length,
            is_chunked: r_pre.is_chunked,
            upgrade: r_pre.upgrade,
            h2c_upgrade: r_pre.h2c_upgrade,
            connection: r_pre.connection,
        };
        let exp_out = SecureResponseOutcome {
            consumed: ok_cl.len(),
            version: 1,
            code: 200,
            reason: sp(13, 2),
            header_count: 3,
            content_length: Some(42),
            is_chunked: false,
            upgrade: r_strict.upgrade,
            h2c_upgrade: true,
            connection: ConnectionSignals::default(),
        };
        assert_eq!(
            SecureResponseStatus::Complete(outcome),
            SecureResponseStatus::Complete(exp_out)
        );
        for other in [
            SecureResponseStatus::Partial,
            SecureResponseStatus::Complete(SecureResponseOutcome { code: 201, ..exp_out }),
            SecureResponseStatus::Complete(SecureResponseOutcome {
                content_length: Some(99),
                ..exp_out
            }),
            SecureResponseStatus::Complete(SecureResponseOutcome { is_chunked: true, ..exp_out }),
        ] {
            assert_ne!(SecureResponseStatus::Complete(outcome), other);
        }
        let (resp_cl, resp_te) = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        for &(status, ok) in &[
            (None, true),
            (Some(99), false),
            (Some(100), false),
            (Some(101), false),
            (Some(199), false),
            (Some(200), true),
            (Some(204), false),
            (Some(205), true),
            (Some(303), true),
            (Some(304), false),
            (Some(305), true),
            (Some(599), true),
            (Some(600), true),
        ] {
            if ok {
                assert!(resp(resp_cl, 1, status).is_ok() && resp(resp_te, 1, status).is_ok());
            } else {
                assert_eq!(
                    (resp(resp_cl, 1, status), resp(resp_te, 1, status)),
                    (Err(SecureError::UnexpectedBody), Err(SecureError::UnexpectedBody))
                );
            }
        }
        for &(raw, ver, ka, upg, flags) in &[
            (b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 1u8, true, false, (false, false, false)), (b"GET / HTTP/1.0\r\n\r\n", 0, false, false, (false, false, false)),
            (b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", 0, true, false, (true, false, false)), (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n", 1, false, false, (false, true, false)),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, close\r\n\r\n", 1, false, false, (true, true, false)), (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Keep-Alive\r\nConnection: Close\r\n\r\n", 1, false, false, (true, true, false)),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\n\r\n", 1, true, false, (false, false, false)), (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n", 1, true, true, (true, false, true)),
        ] {
            let (m, mp, mut st) = (req_with(raw, &c, ver).unwrap(), validate_preparsed_request_headers(raw, &split_trimmed(raw), &c, Some(req_line_spans(raw).1), ver, Some(req_line_spans(raw).0)).unwrap(), FramingState::new(&c));
            for h in split_trimmed(raw) { st.header(raw, h.name, h.value, ver, true); }
            let mf = st.finish(raw, Some(req_line_spans(raw).0), Some(req_line_spans(raw).1), ver, None).unwrap();
            let ro = SecureOutcome { consumed: raw.len(), method: sp(0, 3), path: sp(4, 1), version: ver, header_count: 0, content_length: m.content_length, is_chunked: m.is_chunked, host: m.host, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection };
            assert_eq!((m, mp, (m.connection.has_keep_alive(), m.connection.has_close(), m.connection.has_upgrade()), m.should_keep_alive_request(ver), m.is_protocol_upgrade(), ro.should_keep_alive(), ro.is_protocol_upgrade()), (mf, mf, flags, ka, upg, ka, upg));
        }
        for &(raw, ver, code, ka, ka_nb, upg) in &[
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".as_slice(), 1u8, 200u16, true, true, false), (b"HTTP/1.1 200 OK\r\n\r\n", 1, 200, false, true, false),
            (b"HTTP/1.1 204 No Content\r\n\r\n", 1, 204, true, true, false), (b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n", 1, 304, false, false, false),
            (b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\n", 0, 200, true, true, false), (b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n", 1, 101, true, true, true),
            (b"HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: 0\r\n\r\n", 1, 200, true, true, false), (b"HTTP/1.1 426 Upgrade Required\r\nConnection: upgrade\r\nUpgrade: TLS/1.2\r\nContent-Length: 0\r\n\r\n", 1, 426, true, true, false),
        ] {
            let m = resp(raw, ver, Some(code)).unwrap();
            let ro = SecureResponseOutcome { consumed: raw.len(), version: ver, code, reason: sp(13, 2), header_count: 0, content_length: m.content_length, is_chunked: m.is_chunked, upgrade: m.upgrade, h2c_upgrade: m.h2c_upgrade, connection: m.connection };
            assert_eq!((m, resp_pre(raw, &c, ver, Some(code)).unwrap(), m.should_keep_alive_response(ver, Some(code)), ro.should_keep_alive(), ro.should_keep_alive_without_body(), ro.is_protocol_upgrade()), (feed_response(raw, &c, ver, Some(code)).unwrap(), m, ka, ka, ka_nb, upg));
        }
        let relaxed_resp = c.with_allow_relaxed_response_header_values(true);
        assert!(
            relaxed_resp.has_response_leniency()
                && !c.has_response_leniency()
                && resp_with(
                    b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x01\x7fb\r\n\r\n",
                    &relaxed_resp,
                    1,
                    Some(200)
                )
                .is_ok()
        );
        assert_eq!(
            (
                resp_with(
                    b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x00b\r\n\r\n",
                    &relaxed_resp,
                    1,
                    Some(200)
                ),
                resp_with(b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x01b\r\n\r\n", &c, 1, Some(200))
            ),
            (Err(SecureError::MalformedHeaderValue), Err(SecureError::MalformedHeaderValue))
        );
    }

    #[test]
    fn trim_span_fast_and_slow_paths() {
        for &(buf, off, len, eo, el) in &[
            (b"abcdef".as_slice(), 0, 0, 0, 0),
            (b"abcdef", 3, 0, 3, 0),
            (b"abcdef", 6, 0, 6, 0),
            (b"", 0, 0, 0, 0),
            (b"prefix:hello \t world:suffix", 7, 13, 7, 13),
            (b"xx   \tvalue\t  yy", 2, 12, 6, 5),
            (b"   value", 0, 8, 3, 5),
            (b"\t\tvalue", 0, 7, 2, 5),
            (b"value   ", 0, 8, 0, 5),
            (b"value\t \t", 0, 8, 0, 5),
            (b" \t a b \t ", 0, 9, 3, 3),
            (b"x", 0, 1, 0, 1),
            (b" ", 0, 1, 1, 0),
            (b"\t", 0, 1, 1, 0),
            (b"a b", 1, 1, 2, 0),
            (b"    ", 0, 4, 4, 0),
            (b" \t \t", 0, 4, 4, 0),
            (b"xx \t yy", 2, 3, 5, 0),
            (b" value", 0, 6, 1, 5),
            (b" x", 0, 2, 1, 1),
            (b" value ", 0, 7, 1, 5),
            (b" \tvalue", 0, 7, 2, 5),
            (b" \r", 0, 2, 1, 1),
            (b" \x0b", 0, 2, 1, 1),
        ] {
            assert_eq!(trim_span(buf, off, len), (eo, el));
        }
        for ctrl in [b'\r', b'\n', 0x0b, 0x0c] {
            assert_eq!(
                (
                    trim_span(&[ctrl], 0, 1),
                    trim_span(&[ctrl, b'a', ctrl], 0, 3),
                    trim_span(&[b' ', b'\t', ctrl, b'a', ctrl, b'\t', b' '], 0, 7)
                ),
                ((0, 1), (0, 3), (2, 3))
            );
        }
        let alpha = [b' ', b'\t', b'a', b'\r', b'\n', 0x0b];
        for len in 0..=4usize {
            for mut idx in 0..alpha.len().pow(len as u32) {
                let mut buf = vec![b'Z'; len + 2];
                for i in 0..len {
                    buf[i + 1] = alpha[idx % alpha.len()];
                    idx /= alpha.len();
                }
                let (es, eo) = trim_slice_slow(&buf[1..1 + len], 1);
                let (tr, off) = trim_slice(&buf[1..1 + len], 1);
                assert_eq!(
                    (trim_span(&buf, 1, len), (off, tr.len()), tr),
                    ((eo, es.len()), (eo, es.len()), &buf[eo..eo + es.len()])
                );
            }
        }
        let slow_all = |buf: &[u8], hs: &[Header]| -> Vec<Header> {
            hs.iter()
                .map(|h| {
                    let (t, s) = trim_slice_slow(
                        &buf[h.value.off as usize..(h.value.off + h.value.len) as usize],
                        h.value.off as usize,
                    );
                    Header { name: h.name, value: sp(s as u32, t.len() as u32) }
                })
                .collect()
        };
        let (req_b, resp_b) = (b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n", b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n");
        let (raw_hs, raw_rhs) = (split(req_b), split(resp_b));
        assert_eq!(
            validate_request_headers_strict(
                req_b,
                &raw_hs,
                &cfg(),
                Some(sp(4, 2)),
                1,
                Some(sp(0, 3))
            ),
            validate_request_headers_strict(
                req_b,
                &slow_all(req_b, &raw_hs),
                &cfg(),
                Some(sp(4, 2)),
                1,
                Some(sp(0, 3))
            )
        );
        assert_eq!(
            validate_response_headers(resp_b, &raw_rhs, &cfg(), 1, Some(200)),
            validate_response_headers(resp_b, &slow_all(resp_b, &raw_rhs), &cfg(), 1, Some(200))
        );
    }

    #[test]
    fn secure_config_const_builders_and_defaults() {
        const DEFAULT_CONST: SecureConfig = SecureConfig::new();
        assert_eq!(DEFAULT_CONST, SecureConfig::default());
        const CUSTOM: SecureConfig = SecureConfig::new()
            .with_max_head(16_384)
            .with_max_headers(32)
            .with_max_name(128)
            .with_max_value(8_192)
            .with_strict_no_underscores(false)
            .with_allow_te_list(true)
            .with_strict_crlf(false)
            .with_max_leading_empty_lines(3)
            .with_max_content_length(1_048_576)
            .with_allow_any_method(true)
            .with_max_target(4_096)
            .with_allow_browser_target(true);
        assert_eq!(
            CUSTOM,
            SecureConfig {
                max_head: 16_384,
                max_headers: 32,
                max_name: 128,
                max_value: 8_192,
                strict_no_underscores: false,
                allow_te_list: true,
                strict_crlf: false,
                max_leading_empty_lines: 3,
                max_content_length: 1_048_576,
                allow_any_method: true,
                max_target: 4_096,
                allow_browser_target: true,
                allow_spaces_after_response_header_name: false,
                allow_multiple_spaces_in_response_status: false,
                allow_relaxed_response_header_values: false
            }
        );
        assert_eq!(
            SecureConfig { max_target: 1024, ..SecureConfig::default() },
            SecureConfig::new().with_max_target(1024)
        );
    }

    #[test]
    #[allow(deprecated)]
    fn secure_error_implements_display_and_core_error() {
        fn fmt_err<E: core::error::Error + core::fmt::Display>(e: &E) -> String {
            format!("{e}")
        }
        for pe in [ParseError::Incomplete, ParseError::Invalid, ParseError::TooManyHeaders] {
            let (msg, wrapped) = (fmt_err(&pe), SecureError::Parse(pe));
            assert!(
                !msg.is_empty()
                    && msg != format!("{pe:?}")
                    && core::error::Error::source(&pe).is_none()
            );
            assert_eq!(
                (fmt_err(&wrapped), format!("{}", core::error::Error::source(&wrapped).unwrap())),
                (msg.clone(), msg)
            );
        }
        let variants = [
            SecureError::Parse(ParseError::Invalid),
            SecureError::TooLarge,
            SecureError::DuplicateContentLength,
            SecureError::DuplicateTransferEncoding,
            SecureError::ContentLengthAndTransferEncoding,
            SecureError::DuplicateHost,
            SecureError::MissingHost,
            SecureError::MissingBodyLength,
            SecureError::UnknownMethod,
            SecureError::MalformedMethod,
            SecureError::HostAuthorityMismatch,
            SecureError::UnderscoreInHeaderName,
            SecureError::MalformedContentLength,
            SecureError::ContentLengthTooLarge,
            SecureError::MalformedTransferEncoding,
            SecureError::MalformedHost,
            SecureError::MalformedRequestTarget,
            SecureError::MalformedHeaderName,
            SecureError::MalformedHeaderValue,
            SecureError::BareLineEnding,
            SecureError::UnexpectedBody,
            SecureError::TooManyLeadingEmptyLines,
            SecureError::ConnectionListsFramingHeader,
            SecureError::TargetTooLarge,
        ];
        assert_eq!(variants.len(), 24);
        for err in variants {
            let msg = fmt_err(&err);
            assert!(
                !msg.is_empty()
                    && msg != format!("{err:?}")
                    && core::error::Error::source(&err).is_some()
                        == matches!(err, SecureError::Parse(_))
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_validate_request_headers_shim_matches_split_apis() {
        let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let (hs, path, method) = (split(b), Some(sp(4, 2)), Some(sp(0, 3)));
        assert_eq!(
            validate_request_headers(b, &hs, &cfg(), path, 1, method, false),
            validate_request_headers_strict(b, &hs, &cfg(), path, 1, method)
        );
        assert_eq!(
            validate_request_headers(b, &hs, &cfg(), path, 1, method, true),
            validate_preparsed_request_headers(b, &hs, &cfg(), path, 1, method)
        );
        assert!(!format!("{:?}", FramingState::new(&cfg()).clone()).is_empty());
    }
}
