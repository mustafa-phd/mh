//! marbhttp-header-secure: standalone secure HTTP/1.x head validation.
//! Zero runtime dependencies, no_std-capable (`core::error::Error` is
//! implemented unconditionally on MSRV 1.89). This crate owns ONE source
//! of truth for framing validation: duplicate/malformed
//! Content-Length, Transfer-Encoding, Host, request-target form,
//! underscore-obscured security names, tchar names, value
//! controls, bare line endings (via the caller's span checks),
//! and size limits. marbhttp-header (head parser) depends on this crate
//! and re-exports its API, so existing marbhttp-header callers keep
//! working; this crate does NOT depend on marbhttp-header (a mutual
//! dependency is rejected by Cargo), so its API is span-based:
//! the caller supplies the buffer plus already-parsed header
//! spans, and this crate validates them. `ParseError` mirrors
//! marbhttp-header's Error variant-for-variant (Incomplete,
//! Invalid, TooManyHeaders); marbhttp-header's facade maps between
//! them. marbhttp-header is a HEAD parser only: this crate validates
//! heads, never bodies; bodies live in marbhttp-body and
//! marbhttp-body-secure.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
/// A byte span into the caller's buffer: offset + length, both
/// u32, so a span is 8 bytes. Same shape as marbhttp-header's Span;
/// marbhttp-header's facade converts field-for-field (zero logic).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span { pub off: u32, pub len: u32 }
impl Span {
    /// Returns the byte slice covered by this span in `buf`.
    ///
    /// # Panics
    /// Panics if the span range overflows `usize` or is out of bounds for `buf`.
    #[inline]
    pub fn as_slice(self, buf: &[u8]) -> &[u8] {
        &buf[self.as_range()]
    }

    /// Returns the byte slice covered by this span in `buf`, or `None` if
    /// `off + len` overflows `usize` or exceeds `buf.len()`.
    #[inline]
    pub fn get(self, buf: &[u8]) -> Option<&[u8]> {
        let start = self.off as usize;
        let end = start.checked_add(self.len as usize)?;
        buf.get(start..end)
    }

    /// Returns `true` if the span has zero length.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Returns the `start..end` byte index range of this span.
    ///
    /// # Panics
    /// Panics if `off + len` overflows `usize`.
    #[inline]
    pub fn as_range(self) -> core::ops::Range<usize> {
        let start = self.off as usize;
        let end = start.checked_add(self.len as usize).expect("span range overflow");
        start..end
    }
}
/// One parsed header as name/value spans.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header { pub name: Span, pub value: Span }
/// Syntax-parse failure, mirroring marbhttp-header's Error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError { Incomplete, Invalid, TooManyHeaders }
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
/// Configuration for the secure entry point. Hardcoded
/// limits are a bug for a library used by both an edge CDN (small
/// headers, strict) and an internal RPC (larger headers, looser):
/// the caller tunes, the library enforces. Defaults are the
/// secure default, not the maximum: max_head 64 KiB (see
/// SECURITY.md for why 64 KiB, not 1 MiB and not 16 KiB), max
/// headers 48 (the span array size, one variable in the
/// header crate), max name 256, max value 64 KiB, no
/// Default header cap for the secure entry.
const DEFAULT_MAX_HEADERS: usize = 48;
/// Configuration for `parse_request_secure`. All limits are tunable;
/// the defaults are fail-closed. Prefer constructing via
/// [`SecureConfig::new()`] and `with_*` builder methods (or
/// `..Default::default()`) rather than exhaustive struct literals,
/// so future fields can be added cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureConfig {
    /// Maximum consumed header length, in bytes (default 65,536).
    pub max_head: usize,
    /// Maximum header count (default 48; capped by the request capacity `N`).
    pub max_headers: usize,
    /// Maximum header-name length, in bytes (default 256).
    pub max_name: usize,
    /// Maximum header-value length, in bytes (default 65,536).
    pub max_value: usize,
    /// Reject any header name containing `_` (default true).
    pub strict_no_underscores: bool,
    /// Accept a Transfer-Encoding list ending in a single `chunked` (default false).
    pub allow_te_list: bool,
    /// Reject bare LF/CR line endings (default true).
    pub strict_crlf: bool,
    /// Maximum leading empty lines before the request line (default 1).
    pub max_leading_empty_lines: usize,
    /// Maximum Content-Length value (default 2^63 - 1); larger values fail.
    pub max_content_length: u64,
    /// Accept any token method instead of the nine known methods (default false).
    pub allow_any_method: bool,
    /// Maximum request-target length, in bytes (default 65,536).
    pub max_target: usize,
    /// Accept the extra printable characters browsers and applications
    /// send unencoded in a target (`"`, `<`, `>`, `\`, `^`, `` ` ``, `{`,
    /// `|`, `}`, `[`, `]`) in the path and query (default false). Bytes
    /// that delimit or control — controls, DEL, `#`, non-ASCII — stay
    /// rejected either way, and an origin-form target still may not
    /// begin with `//`.
    pub allow_browser_target: bool,
}
macro_rules! config_setters {
    ($($(#[$doc:meta])* $fn_name:ident($field:ident: $ty:ty)),* $(,)?) => {
        $(
            $(#[$doc])*
            #[inline]
            pub const fn $fn_name(mut self, $field: $ty) -> Self {
                self.$field = $field;
                self
            }
        )*
    };
}
impl SecureConfig {
    /// Creates a new `SecureConfig` with fail-closed defaults
    /// (identical to `Default::default()`).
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
        }
    }

    config_setters!(
        /// Sets `max_head` (maximum consumed header length in bytes).
        with_max_head(max_head: usize),
        /// Sets `max_headers` (maximum header count).
        with_max_headers(max_headers: usize),
        /// Sets `max_name` (maximum header-name length in bytes).
        with_max_name(max_name: usize),
        /// Sets `max_value` (maximum header-value length in bytes).
        with_max_value(max_value: usize),
        /// Sets `strict_no_underscores` (reject any header name containing `_`).
        with_strict_no_underscores(strict_no_underscores: bool),
        /// Sets `allow_te_list` (accept a Transfer-Encoding list ending in a single `chunked`).
        with_allow_te_list(allow_te_list: bool),
        /// Sets `strict_crlf` (reject bare LF/CR line endings).
        with_strict_crlf(strict_crlf: bool),
        /// Sets `max_leading_empty_lines` (maximum leading empty lines before the request line).
        with_max_leading_empty_lines(max_leading_empty_lines: usize),
        /// Sets `max_content_length` (maximum accepted Content-Length value).
        with_max_content_length(max_content_length: u64),
        /// Sets `allow_any_method` (accept any token method instead of the nine known methods).
        with_allow_any_method(allow_any_method: bool),
        /// Sets `max_target` (maximum request-target length in bytes).
        with_max_target(max_target: usize),
        /// Sets `allow_browser_target` (accept extra unencoded printable characters in path and query).
        with_allow_browser_target(allow_browser_target: bool),
    );
}
impl Default for SecureConfig {
    #[inline]
    fn default() -> Self { Self::new() }
}
/// Errors from the secure entry point. Granular by design:
/// a caller can count rejections by variant (Prometheus /
/// OpenTelemetry) without parsing a string. `Parse` wraps the
/// span parser's own error; the rest are framing rejections.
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
        match self {
            SecureError::Parse(err) => core::fmt::Display::fmt(err, f),
            SecureError::TooLarge => f.write_str("HTTP header section exceeds configured limit"),
            SecureError::DuplicateContentLength => f.write_str("duplicate Content-Length header"),
            SecureError::DuplicateTransferEncoding => f.write_str("duplicate Transfer-Encoding header"),
            SecureError::ContentLengthAndTransferEncoding => f.write_str("conflicting Content-Length and Transfer-Encoding headers"),
            SecureError::DuplicateHost => f.write_str("duplicate Host header"),
            SecureError::MissingHost => f.write_str("missing Host header"),
            SecureError::MissingBodyLength => f.write_str("missing body length header"),
            SecureError::UnknownMethod => f.write_str("unknown HTTP method"),
            SecureError::MalformedMethod => f.write_str("malformed HTTP method"),
            SecureError::HostAuthorityMismatch => f.write_str("Host header does not match request-target authority"),
            SecureError::UnderscoreInHeaderName => f.write_str("underscore not allowed in header name"),
            SecureError::MalformedContentLength => f.write_str("malformed Content-Length header"),
            SecureError::ContentLengthTooLarge => f.write_str("Content-Length exceeds configured maximum"),
            SecureError::MalformedTransferEncoding => f.write_str("malformed Transfer-Encoding header"),
            SecureError::MalformedHost => f.write_str("malformed Host header"),
            SecureError::MalformedRequestTarget => f.write_str("malformed request-target"),
            SecureError::MalformedHeaderName => f.write_str("malformed header name"),
            SecureError::MalformedHeaderValue => f.write_str("malformed header value"),
            SecureError::BareLineEnding => f.write_str("bare line ending not allowed"),
            SecureError::UnexpectedBody => f.write_str("unexpected body framing header for method or status"),
            SecureError::TooManyLeadingEmptyLines => f.write_str("too many leading empty lines"),
            SecureError::ConnectionListsFramingHeader => f.write_str("Connection header lists forbidden framing header"),
            SecureError::TargetTooLarge => f.write_str("request-target exceeds configured maximum length"),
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
/// Framing metadata returned by `parse_request_secure`, so the caller
/// never re-parses Content-Length or re-searches for Host /
/// Transfer-Encoding. `content_length` is `None` and `is_chunked`
/// is false when the head carries neither header: the body is
/// then empty (RFC 9112 §6.3), for every method. `upgrade` carries
/// the first Upgrade header's value span when one is present, and
/// `h2c_upgrade` is true when any Upgrade header lists `h2c` and an
/// `HTTP2-Settings` header is present — the cleartext-upgrade shape
/// a caller in front of an h2c-capable backend must not forward
/// blindly. Both are signals only; neither changes acceptance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureMetadata { pub content_length: Option<u64>, pub is_chunked: bool, pub host: Option<Span>, pub upgrade: Option<Span>, pub h2c_upgrade: bool }
/// The `Complete` payload of `parse_request_secure`: consumed head
/// length, request-line spans, header count, and framing metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureOutcome { pub consumed: usize, pub method: Span, pub path: Span, pub version: u8, pub header_count: usize, pub content_length: Option<u64>, pub is_chunked: bool, pub host: Option<Span>, pub upgrade: Option<Span>, pub h2c_upgrade: bool }
/// The result of `parse_request_secure`: `Complete` when the head
/// parses and validates, `Partial` when more bytes are needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureStatus { Complete(SecureOutcome), Partial }
/// The `Complete` payload of `parse_response_secure`: consumed head
/// length, status-line metadata, header count, and framing metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureResponseOutcome { pub consumed: usize, pub version: u8, pub code: u16, pub reason: Span, pub header_count: usize, pub content_length: Option<u64>, pub is_chunked: bool, pub upgrade: Option<Span>, pub h2c_upgrade: bool }
/// The result of `parse_response_secure`: `Complete` when the head
/// parses and validates, `Partial` when more bytes are needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureResponseStatus { Complete(SecureResponseOutcome), Partial }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecureKind {
    Request { method: Option<Span>, path: Option<Span> },
    Response { status: Option<u16> },
}
/// Case-insensitive ASCII byte equality.
#[inline]
pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool { a.eq_ignore_ascii_case(b) }
// Recogniser for the security names, word-at-a-time: a header
// name is loaded as one or two little-endian words, folded
// with |0x20, and compared against packed targets. Folding
// with |0x20 equals ASCII lower-casing against these targets
// because they contain only letters, digits, and '-': no
// other tchar folds onto a folded target byte (the bit-0x20
// neighbours of the target bytes are the uppercase letters
// themselves, '`' for '@', and DEL, none of which is a target
// byte). The same loads answer the '_' scan, so a name is
// read once, not once per question asked about it.
/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    /// Packs up to 8 bytes from `s[at..]` into a little-endian `u64`, zero-padded.
    pub const fn pack8(s: &[u8], at: usize) -> u64 {
        let mut w = 0u64;
        let mut i = 0;
        while i < 8 {
            if at + i < s.len() {
                w |= (s[at + i] as u64) << (8 * i);
            }
            i += 1;
        }
        w
    }

    pub const NAME_HOST: u64 = pack8(b"host", 0);
    pub const NAME_CONTENT_LENGTH: (u64, u64) = (pack8(b"content-length", 0), pack8(b"content-length", 8));

    const CL_W0: u64 = pack8(b"content-length", 0); // "content-"
    const CL_W1: u64 = pack8(b"content-length", 6); // "t-length"
    // Fold masks set bit 0x20 only on ASCII letter lanes (not on '-' at byte 7 of W0 / byte 1 of W1),
    // preventing false positives against non-tchar bytes like '\r' (0x0D | 0x20 == 0x2D == '-').
    const CL_FOLD0: u64 = 0x0020_2020_2020_2020;
    const CL_FOLD1: u64 = 0x2020_2020_2020_0020;
    const TE_W0: u64 = pack8(b"transfer-encoding", 0); // "transfer"
    const TE_W1: u64 = pack8(b"transfer-encoding", 9); // "encoding"
    const ASCII_LOWER_MASK: u64 = 0x2020_2020_2020_2020;

    /// Loads `name[at..at + 8]`, zero-padded past the name's end.
    /// Cold fallback only hit near the very end of the buffer.
    #[cold]
    #[inline(never)]
    pub fn name_word(name: &[u8], at: usize) -> u64 {
        let mut w = 0u64;
        let avail = name.len() - at;
        let k = if avail < 8 { avail } else { 8 };
        for i in 0..k {
            w |= (name[at + i] as u64) << (8 * i);
        }
        w
    }

    /// Non-zero when any byte of `w` equals `c` (existence is exact:
    /// the has-zero trick never misses a matching byte, and the
    /// zero padding in `name_word` never equals a target byte).
    #[inline(always)]
    pub fn word_has_mask(w: u64, c: u8) -> u64 {
        let z = w ^ (c as u64 * 0x0101_0101_0101_0101);
        z.wrapping_sub(0x0101_0101_0101_0101) & !z & 0x8080_8080_8080_8080
    }

    /// Checks whether every byte in `w` marked by `mask` (0x80 bits) is in `[A-Za-z0-9-]`.
    /// If true, those bytes are guaranteed valid RFC 9110 tchars AND contain no `'_'`.
    #[inline(always)]
    pub fn swar_alnum_hyphen_masked(w: u64, mask: u64) -> bool {
        if (w & super::SWAR_H8) != 0 {
            return false;
        }
        let f = w | 0x2020_2020_2020_2020;
        let alpha = (f.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !f.wrapping_add(0x0505_0505_0505_0505)) & super::SWAR_H8;
        let digit = (w.wrapping_add(0x5050_5050_5050_5050) & !w.wrapping_add(0x4646_4646_4646_4646)) & super::SWAR_H8;
        let hyphen = super::swar_zero_mask(w, b'-');
        ((alpha | digit | hyphen) & mask) == mask
    }

    /// Case-insensitive ASCII check for `"content-length"` on a 14-byte header name.
    /// Rejects non-hyphen bytes in the `-` lane (including `\r`, since `0x0D | 0x20 == 0x2D == '-'`).
    #[inline(always)]
    pub fn is_content_length_14(name: &[u8]) -> bool {
        if name.len() != 14 {
            return false;
        }
        let w0 = u64::from_le_bytes(name[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(name[6..14].try_into().unwrap());
        (w0 | CL_FOLD0) == CL_W0 && (w1 | CL_FOLD1) == CL_W1
    }

    /// Case-insensitive ASCII check for `"transfer-encoding"` on a 17-byte header name.
    /// Rejects non-hyphen bytes in the `-` lane (including `\r`).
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

#[doc(hidden)]
pub use _swar::swar_alnum_hyphen_masked;
use _swar::{NAME_CONTENT_LENGTH, NAME_HOST, pack8, word_has_mask};
const NAME_UPGRADE: u64 = pack8(b"upgrade", 0);
const NAME_CONNECTION: (u64, u64) = (pack8(b"connection", 0), pack8(b"connection", 8));
const NAME_HTTP2_SETTINGS: (u64, u64) = (pack8(b"http2-settings", 0), pack8(b"http2-settings", 8));
const H2_W0: u64 = pack8(b"http2-settings", 0); // "http2-se"
const H2_W1: u64 = pack8(b"http2-settings", 6); // "settings"
// Letter-only fold mask for "http2-se": keeps '2' (byte 4) and '-' (byte 5) exact
// so control bytes like 0x12 or '\r' (0x0D) cannot alias into '2' or '-'.
const H2_FOLD0: u64 = 0x2020_0000_2020_2020;
const NAME_TRANSFER_ENCODING: (u64, u64) = (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 8));
const CONN_KEEP_ALIVE_0: u64 = pack8(b"keep-ali", 0);
const CONN_KEEP_ALIVE_1: u16 = u16::from_le_bytes(*b"ve");
const CONN_CLOSE_0: u32 = u32::from_le_bytes(*b"clos");
const TE_CHUNKED_0: u32 = u32::from_le_bytes(*b"chun");
const TE_CHUNKED_1: u16 = u16::from_le_bytes(*b"ke");
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameKind { Other, Host, Connection, Upgrade, ContentLength, Http2Settings, TransferEncoding }
#[inline(always)]
fn word_has(w: u64, c: u8) -> bool { word_has_mask(w, c) != 0 }
#[inline(always)]
fn load_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}
const fn make_len_mask_16() -> [[u8; 16]; 17] {
    let mut m = [[0u8; 16]; 17];
    let mut len = 0;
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
/// Branchless 16-byte lane check for `[A-Za-z0-9-]`: returns `0` in each lane
/// that is ASCII alphanumeric or `'-'`, and non-zero for every other byte
/// (including `'_'`, other tchars, controls, and non-ASCII). Auto-vectorizes
/// to SSE2/NEON `pminub`.
#[inline(always)]
fn alnum_hyphen_bad_16(chunk: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        let b = chunk[i];
        let alpha = (b | 0x20).wrapping_sub(b'a').saturating_sub(25);
        let digit = b.wrapping_sub(b'0').saturating_sub(9);
        let hyphen = b ^ b'-';
        out[i] = alpha.min(digit).min(hyphen);
    }
    out
}
/// Masked 16-byte check for `'_'` (auto-vectorizes to SSE2/NEON byte equality).
#[inline(always)]
fn has_us_16(chunk: &[u8; 16], mask: &[u8; 16]) -> bool {
    let mut hit = [0u8; 16];
    for i in 0..16 {
        hit[i] = u8::from(chunk[i] == b'_') & mask[i];
    }
    u128::from_ne_bytes(hit) != 0
}
/// Unmasked 32-byte (two overlapping 16-byte chunks) check for `'_'`.
#[inline(always)]
fn has_us_16_pair(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut hit = [0u8; 16];
    for i in 0..16 {
        hit[i] = u8::from(a[i] == b'_') | u8::from(b[i] == b'_');
    }
    u128::from_ne_bytes(hit) != 0
}
/// Length-gated security header name classifier: returns `NameKind::Other`
/// immediately without loading bytes for any length not in `{4, 7, 10, 14, 17}`.
/// Uses letter-only fold masks so control bytes like `\r` (`0x0D | 0x20 == '-'`)
/// cannot alias into `Content-Length`, `HTTP2-Settings`, or `Transfer-Encoding`.
#[inline(always)]
fn classify_name_kind(name: &[u8]) -> NameKind {
    match name.len() {
        4 => {
            let w0 = u32::from_le_bytes(name.try_into().unwrap());
            if (w0 | 0x2020_2020) == (NAME_HOST as u32) { NameKind::Host } else { NameKind::Other }
        }
        7 => {
            let w0 = u32::from_le_bytes(name[0..4].try_into().unwrap()) | 0x2020_2020;
            let w1 = u16::from_le_bytes(name[4..6].try_into().unwrap()) | 0x2020;
            if w0 == (NAME_UPGRADE as u32) && w1 == ((NAME_UPGRADE >> 32) as u16) && (name[6] | 0x20) == b'e' {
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
                let w1 = u64::from_le_bytes(name[6..14].try_into().unwrap()) | 0x2020_2020_2020_2020;
                if w0 == H2_W0 && w1 == H2_W1 { NameKind::Http2Settings } else { NameKind::Other }
            }
        }
        17 => {
            if _swar::is_transfer_encoding_17(name) { NameKind::TransferEncoding } else { NameKind::Other }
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
/// Fast-path SWAR header-name classification for 1..=32B names when the buffer
/// tail allows full-word loads and the name contains no `'_'`. Invokes `on_kind`
/// at each classification site so callers like `FramingState::header` can
/// constant-fold `NameKind` dispatch without a runtime jump table. Returns
/// `None` on buffer-tail boundary, `'_'`, `nlen == 0`, or `nlen > 32`.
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
        if noff + 8 > buf.len() { return None; }
        let w0 = load_u64_le(buf, noff) & (u64::MAX >> (64 - 8 * nlen));
        if word_has(w0, b'_') { return None; }
        return Some(match nlen {
            4 if (w0 | 0x2020_2020) == NAME_HOST => on_kind(NameKind::Host),
            7 if (w0 | 0x0020_2020_2020_2020) == NAME_UPGRADE => on_kind(NameKind::Upgrade),
            _ => on_kind(NameKind::Other),
        });
    }
    if nlen <= 16 {
        if noff + 16 > buf.len() { return None; }
        let w0 = load_u64_le(buf, noff);
        let w1 = load_u64_le(buf, noff + 8) & (u64::MAX >> (64 - 8 * (nlen - 8)));
        if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0 { return None; }
        return Some(match nlen {
            10 if (w0 | 0x2020_2020_2020_2020) == NAME_CONNECTION.0
                && (w1 | 0x2020) == NAME_CONNECTION.1 => on_kind(NameKind::Connection),
            14 => {
                let f0 = w0 | 0x2020_2020_2020_2020;
                let f1 = w1 | 0x0000_2020_2020_2020;
                if f0 == NAME_CONTENT_LENGTH.0 && f1 == NAME_CONTENT_LENGTH.1 { on_kind(NameKind::ContentLength) }
                else if f0 == NAME_HTTP2_SETTINGS.0 && f1 == NAME_HTTP2_SETTINGS.1 { on_kind(NameKind::Http2Settings) }
                else { on_kind(NameKind::Other) }
            }
            _ => on_kind(NameKind::Other),
        });
    }
    if nlen == 17 {
        let w0 = load_u64_le(buf, noff);
        let w1 = load_u64_le(buf, noff + 8);
        let last = buf[noff + 16];
        if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0 || last == b'_' { return None; }
        return Some(if (w0 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.0
            && (w1 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.1
            && (last | 0x20) == b'g'
        {
            on_kind(NameKind::TransferEncoding)
        } else {
            on_kind(NameKind::Other)
        });
    }
    if nlen <= 24 {
        if noff + 24 > buf.len() { return None; }
        let w0 = load_u64_le(buf, noff);
        let w1 = load_u64_le(buf, noff + 8);
        let w2 = load_u64_le(buf, noff + 16) & (u64::MAX >> (64 - 8 * (nlen - 16)));
        if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_') | word_has_mask(w2, b'_')) != 0 { return None; }
        return Some(on_kind(NameKind::Other));
    }
    if nlen <= 32 {
        if noff + 32 > buf.len() { return None; }
        let w0 = load_u64_le(buf, noff);
        let w1 = load_u64_le(buf, noff + 8);
        let w2 = load_u64_le(buf, noff + 16);
        let w3 = load_u64_le(buf, noff + 24) & (u64::MAX >> (64 - 8 * (nlen - 24)));
        if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_') | word_has_mask(w2, b'_') | word_has_mask(w3, b'_')) != 0 {
            return None;
        }
        return Some(on_kind(NameKind::Other));
    }
    None
}
/// Unified header-name classification (and optional tchar validation when
/// `VALIDATE_TCHAR == true`) when `noff + nlen <= buf.len()` is already proven.
/// Uses 16-byte auto-vectorized scans (`alnum_hyphen_bad_16` / `has_us_16`) with
/// `LEN_MASK_16` for `1..=16` bytes, overlapping 16-byte loads for `17..=32`
/// bytes, and length-gated `classify_name_kind`.
#[inline(always)]
fn classify_name_core<const VALIDATE_TCHAR: bool>(buf: &[u8], noff: usize, nlen: usize) -> Result<(bool, NameKind), SecureError> {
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
            let chunk: &[u8; 16] = buf[noff..noff + 16].try_into().unwrap();
            let mask = &LEN_MASK_16[nlen];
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
        let a: &[u8; 16] = name[..16].try_into().unwrap();
        let b: &[u8; 16] = name[nlen - 16..].try_into().unwrap();
        if VALIDATE_TCHAR {
            let ba = alnum_hyphen_bad_16(a);
            let bb = alnum_hyphen_bad_16(b);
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
// Known methods, exact case-sensitive match. Syntax accepts
// any token as a method; secure mode accepts only these nine,
// so a custom method that syntax passes is rejected here.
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
// span_bytes, not repeated checked_add: three places did
// the same off+len bounds check (target, CONNECT, Host). One
// helper, one proof, no copy-paste drift.
#[inline(always)]
fn span_bytes(buf: &[u8], span: Span) -> Result<&[u8], SecureError> {
    span.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))
}
// parse_port, not two copies: bracket and non-bracket Host
// branches both parse a port (empty allowed: RFC 3986 port
// is *DIGIT, so "host:" is "host" with no port; otherwise
// digits, len<=5, <=65535). One helper.
#[inline]
fn parse_port(port: &[u8]) -> bool {
    if port.len() > 5 { return false; }
    let mut n: u32 = 0;
    for &b in port {
        let d = b.wrapping_sub(b'0');
        if d > 9 { return false; }
        n = n * 10 + d as u32;
    }
    n <= 65_535
}
#[cold]
#[inline(never)]
fn parse_content_length_long(value: &[u8]) -> Option<u64> {
    let mut n: u64 = 0;
    for &b in value {
        let d = b.wrapping_sub(b'0');
        if d > 9 { return None; }
        n = n.checked_mul(10)?.checked_add(d as u64)?;
    }
    Some(n)
}
/// Parses 1..=19 ASCII decimal digits (max 9_999_999_999_999_999_999 < u64::MAX,
/// so no overflow check is needed).
#[inline(always)]
fn parse_cl_le19(value: &[u8]) -> Option<u64> {
    let mut n: u64 = 0;
    for &b in value {
        let d = b.wrapping_sub(b'0');
        if d > 9 { return None; }
        n = n * 10 + d as u64;
    }
    Some(n)
}
/// Case-insensitive 7-byte ASCII check for `"chunked"` (all target bytes are
/// ASCII letters so `| 0x20` cannot alias non-letters).
#[inline(always)]
fn is_te_chunked_7(val: &[u8]) -> bool {
    if val.len() != 7 {
        return false;
    }
    let v0 = u32::from_le_bytes(val[0..4].try_into().unwrap()) | 0x2020_2020;
    let v1 = u16::from_le_bytes(val[4..6].try_into().unwrap()) | 0x2020;
    v0 == TE_CHUNKED_0 && v1 == TE_CHUNKED_1 && (val[6] | 0x20) == b'd'
}
/// Parses a Content-Length value: digits only, with checked arithmetic.
/// Returns `None` on empty, non-digit, or overflowing input. Leading
/// zeros are accepted.
#[inline]
pub fn parse_content_length(value: &[u8]) -> Option<u64> {
    let len = value.len();
    if len == 0 { return None; }
    if len <= 19 { return parse_cl_le19(value); }
    parse_content_length_long(value)
}
#[cold]
#[inline(never)]
fn trim_span_slow(slice: &[u8], off: usize) -> (usize, usize) {
    let mut s = 0usize;
    let mut e = slice.len();
    while s < e && (slice[s] == b' ' || slice[s] == b'\t') { s += 1; }
    while e > s && (slice[e - 1] == b' ' || slice[e - 1] == b'\t') { e -= 1; }
    (off + s, e - s)
}
/// Trims SP/TAB from both ends of a span; returns (offset, length).
#[inline(always)]
pub fn trim_span(buf: &[u8], off: usize, len: usize) -> (usize, usize) {
    let mut slice = &buf[off..off + len];
    let mut s = off;
    if let Some((&b' ', rest)) = slice.split_first() {
        slice = rest;
        s += 1;
    }
    let l = slice.len();
    if l == 0 {
        return (s, 0);
    }
    if slice[0] != b' ' && slice[0] != b'\t' && slice[l - 1] != b' ' && slice[l - 1] != b'\t' {
        return (s, l);
    }
    trim_span_slow(slice, s)
}
#[cold]
#[inline(never)]
fn trim_slice_slow(slice: &[u8], off: usize) -> (&[u8], usize) {
    let mut s = 0usize;
    let mut e = slice.len();
    while s < e && (slice[s] == b' ' || slice[s] == b'\t') { s += 1; }
    while e > s && (slice[e - 1] == b' ' || slice[e - 1] == b'\t') { e -= 1; }
    (&slice[s..e], off + s)
}
/// Trims SP/TAB from both ends of `slice` starting at `off`; returns `(trimmed_slice, new_off)`.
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
    let first = slice[0];
    let last = slice[l - 1];
    if (first == b' ') | (first == b'\t') | (last == b' ') | (last == b'\t') {
        return trim_slice_slow(slice, off);
    }
    (slice, off)
}
// Same OWS trim, on a slice instead of a span: one helper
// for te_chunked and the Connection check, not two copies
// of the same four lines.
#[inline(always)]
fn trim_ows(s: &[u8]) -> &[u8] { let mut a = 0usize; let mut b = s.len(); while a < b && (s[a] == b' ' || s[a] == b'\t') { a += 1; } while b > a && (s[b - 1] == b' ' || s[b - 1] == b'\t') { b -= 1; } &s[a..b] }
// const tables, not chains of ||: one table lookup per byte,
// no branch chain, and the table is the spec, auditable in one
// place. Host table: RFC 3986 uri-host characters (unreserved +
// sub-delims + pct + ':' + '[' + ']'). '@', '/', '?', '#' are
// NOT in the table, so they are rejected by lookup, not by a
// special case the reader has to remember.
const fn make_host_char_table() -> [bool; 256] { let mut t = [false; 256]; let mut i = 0; while i < 256 { let b = i as u8; t[i] = matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'%' | b':' | b'[' | b']'); i += 1; } t }
const HOST_CHARS: [bool; 256] = make_host_char_table();
const fn make_te_token_table() -> [bool; 256] { let mut t = [false; 256]; let mut i = 0; while i < 256 { let b = i as u8; t[i] = matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'); i += 1; } t }
/// The RFC 9110 tchar table, used for header-name validation.
pub const TE_TOKEN_CHARS: [bool; 256] = make_te_token_table();
fn ipv4_valid(s: &[u8]) -> bool {
    let mut parts = 0usize; let mut cur_len = 0usize; let mut cur_val = 0u32;
    for &b in s.iter().chain(core::iter::once(&b'.')) {
        if b == b'.' { if cur_len == 0 || cur_val > 255 { return false; } parts += 1; cur_len = 0; cur_val = 0; }
        else if b.is_ascii_digit() {
            cur_len += 1;
            if cur_len > 3 { return false; }
            cur_val = cur_val * 10 + (b - b'0') as u32;
        }
        else { return false; }
    }
    parts == 4
}
fn ipv6_valid(s: &[u8]) -> bool {
    // a tokenizer, not split(':'): split cannot tell a
    // "::" compression from a stray single ':' beside it.
    // Skipping every empty part whenever a "::" exists
    // anywhere would let "[::1:]", "[1::2:]", "[:1::]",
    // and ":1::" pass. Tokenizer rules:
    // groups are 1-4 hex digits, separated by a single ':'
    // or by exactly one "::" compression; a bare ':' is
    // never allowed at the start or end; an embedded IPv4
    // segment counts as 2 groups and must be last; '%'
    // (zone ID) is rejected outright (RFC 9110 HTTP Host
    // does not allow zone IDs). Group total: exactly 8
    // without compression, fewer than 8 with it ("::"
    // alone is 0 groups, valid).
    if s.is_empty() || s.contains(&b'%') { return false; }
    if s[0] == b':' && !s.starts_with(b"::") { return false; }
    // track the previous token: a single ':' is a
    // separator ONLY after a group. After "::" (after_group
    // false) a ':' is a third colon and is rejected, so
    // "[:::1]", "[1:::2]", "[1:2:::3]" are invalid: "::"
    // is one compression, the third ':' has no group before it.
    let mut i = 0usize; let mut groups = 0usize; let mut compressed = false; let mut after_group = false;
    loop {
        if i >= s.len() { break; }
        if s[i..].starts_with(b"::") {
            if compressed { return false; }
            compressed = true; i += 2; after_group = false;
            if i >= s.len() { break; }
            continue;
        }
        if s[i] == b':' {
            // Single separator after a group: consume it and
            // parse the next group. After "::" (after_group
            // false) it is a third colon, not a separator.
            // At the end this is a trailing single ':'
            // ("1:"), which is invalid; at the start it was
            // rejected above.
            if !after_group { return false; }
            i += 1; after_group = false;
            if i >= s.len() { return false; }
            continue;
        }
        // One segment: up to the next ':' or the end. A '.'
        // means IPv4: it must validate and must be last.
        let mut j = i;
        while j < s.len() && s[j] != b':' { j += 1; }
        let seg = &s[i..j];
        if seg.contains(&b'.') {
            if !ipv4_valid(seg) || j != s.len() { return false; }
            groups += 2; break;
        }
        if seg.is_empty() || seg.len() > 4 || !seg.iter().all(|b| b.is_ascii_hexdigit()) { return false; }
        groups += 1; i = j; after_group = true;
    }
    if compressed { groups < 8 } else { groups == 8 }
}
/// Byte classes for the `< 8`-byte fast host check in `host_fast_ok_swar`:
/// one table lookup per byte instead of a range-match chain.
const HOST_FAST_DOT: u8 = 1;
const HOST_FAST_LABEL: u8 = 2;
const fn make_host_fast_table() -> [u8; 256] { let mut t = [0u8; 256]; let mut i = 0; while i < 256 { let b = i as u8; t[i] = match b { b'.' => HOST_FAST_DOT, b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' => HOST_FAST_LABEL, _ => 0 }; i += 1; } t }
const HOST_FAST: [u8; 256] = make_host_fast_table();
/// Word-at-a-time byte-class masks in 0x80-bit form (a set
/// high bit marks the byte). The range tests use 7-bit
/// additions whose sums stay inside the byte, so no carry
/// ever crosses a byte boundary and every mask bit is exact
/// for its own byte; the tests cross-check all three masks
/// against scalar classification on generated words.
const SWAR_H8: u64 = 0x8080_8080_8080_8080;
const SWAR_M7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
#[inline(always)]
fn swar_zero_mask(x: u64, c: u8) -> u64 { let z = x ^ (c as u64 * 0x0101_0101_0101_0101); !(((z & SWAR_M7) + SWAR_M7) | z) & SWAR_H8 }
/// Branchless SWAR classification of an 8-byte host word:
/// returns `(bad_mask, dots_mask)` where `bad_mask == 0` iff every byte is in
/// `[A-Za-z0-9.-]` and there are no adjacent `..` within the word.
#[inline(always)]
fn swar_plain_host_word_branchless(x: u64) -> (u64, u64) {
    let f = x | 0x2020_2020_2020_2020;
    let alpha = f.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !f.wrapping_add(0x0505_0505_0505_0505);
    // 0x2d..=0x39 covers '-', '.', '/', '0'..='9'. Within this range, bit 4 is 0
    // iff the byte is '-', '.', or '/'; bit 1 is 1 iff '.' or '/'; bit 0 is 1 iff '/'.
    let r = x.wrapping_add(0x5353_5353_5353_5353) & !x.wrapping_add(0x4646_4646_4646_4646);
    let dot_or_slash = r & !(x << 3) & (x << 6);
    let b0 = x << 7;
    let slash = dot_or_slash & b0;
    let dots = (dot_or_slash & !b0) & SWAR_H8;
    let bad = ((x | !(alpha | r) | slash) & SWAR_H8) | (dots & (dots >> 8));
    (bad, dots)
}
/// Compact 8-byte SWAR check for `8 <= s.len() <= 63` with no leading or trailing dot.
#[inline(always)]
fn host_fast_ok_swar_ge8(s: &[u8]) -> bool {
    let slen = s.len();
    let mut i = 0usize;
    let mut prev_hi_dot = 0u64;
    let mut any_bad = 0u64;
    let mut last_dots = 0u64;
    let mut last_dots_end = 0usize;
    while i + 8 <= slen {
        let (bad, dots) = swar_plain_host_word_branchless(u64::from_le_bytes(s[i..i + 8].try_into().unwrap()));
        any_bad |= bad | (prev_hi_dot & dots & 0x80);
        prev_hi_dot = dots >> 56;
        if dots != 0 {
            last_dots = dots;
            last_dots_end = i + 8;
        }
        i += 8;
    }
    if i < slen {
        let tail_start = slen - 8;
        let (bad, dots) = swar_plain_host_word_branchless(u64::from_le_bytes(s[tail_start..slen].try_into().unwrap()));
        any_bad |= bad;
        if dots != 0 {
            last_dots = dots;
            last_dots_end = slen;
        }
    }
    if any_bad != 0 { return false; }
    let last_start = if last_dots != 0 {
        last_dots_end - (last_dots.leading_zeros() as usize >> 3)
    } else {
        0
    };
    !s[last_start].is_ascii_digit()
}
/// Ultra-fast SWAR accept for plain DNS hostnames up to 63 bytes:
/// `[A-Za-z0-9.-]` only, no leading dot, no `..`, optional single
/// trailing dot, and final label not starting with an ASCII digit.
/// Since total length <= 63, no label can exceed 63 bytes, and a
/// non-digit-led final label cannot be an IPv4/ambiguous IP.
/// Returns `true` only for values the full check is certain to accept;
/// `false` defers to `host_valid_slow`.
#[inline]
fn host_fast_ok_swar(value: &[u8]) -> bool {
    let len = value.len();
    if len == 0 || len > 63 || value[0] == b'.' { return false; }
    let end = if value[len - 1] == b'.' {
        if len < 2 || value[len - 2] == b'.' { return false; }
        len - 1
    } else {
        len
    };
    let s = &value[..end];
    if s.len() < 8 {
        let mut prev_dot = false;
        let mut last_start = 0usize;
        for (i, &b) in s.iter().enumerate() {
            let class = HOST_FAST[b as usize];
            if class == 0 { return false; }
            if class == HOST_FAST_DOT {
                if prev_dot { return false; }
                prev_dot = true;
                last_start = i + 1;
            } else {
                prev_dot = false;
            }
        }
        return !s[last_start].is_ascii_digit();
    }
    host_fast_ok_swar_ge8(s)
}
/// Parses one canonical dotted-decimal IPv4 octet (1..=3 digits, no leading
/// zero when len > 1, <= 255) starting at `*i`, advancing `*i` past the octet.
#[inline(always)]
fn parse_ipv4_octet(s: &[u8], i: &mut usize) -> bool {
    let len = s.len();
    if *i >= len { return false; }
    let d0 = s[*i].wrapping_sub(b'0');
    if d0 > 9 { return false; }
    *i += 1;
    if d0 == 0 { return true; }
    let mut val = d0 as u32;
    if *i < len && s[*i] != b'.' {
        let d1 = s[*i].wrapping_sub(b'0');
        if d1 > 9 { return false; }
        val = val * 10 + d1 as u32;
        *i += 1;
        if *i < len && s[*i] != b'.' {
            let d2 = s[*i].wrapping_sub(b'0');
            if d2 > 9 { return false; }
            val = val * 10 + d2 as u32;
            if val > 255 { return false; }
            *i += 1;
        }
    }
    true
}
/// Fast accept for canonical dotted-decimal IPv4 (4 parts, each 1..=3 digits,
/// no leading zeros when len > 1, each <= 255), with optional single trailing dot.
#[inline(never)]
fn fast_canonical_ipv4(s: &[u8]) -> bool {
    let s = if s.len() > 1 && s[s.len() - 1] == b'.' { &s[..s.len() - 1] } else { s };
    let len = s.len();
    if !(7..=15).contains(&len) { return false; }
    let mut i = 0usize;
    for _ in 0..3 {
        if !parse_ipv4_octet(s, &mut i) || i >= len || s[i] != b'.' { return false; }
        i += 1;
    }
    parse_ipv4_octet(s, &mut i) && i == len
}
/// Validates a Host value (`host[:port]` or `[IPv6][:port]`) per RFC 3986:
/// real IPv6 validation, single port colon, no userinfo or delimiters.
/// A host a resolver would read as an IP but that is not canonical
/// dotted-decimal IPv4 (octal, hex, short, single-number forms) is
/// rejected per RFC 3986 §7.4.
#[inline]
pub fn host_valid(value: &[u8]) -> bool {
    let len = value.len();
    if len == 0 || len > 255 { return false; }
    let last = value[len - 1];
    let host = if !last.is_ascii_digit() {
        value
    } else if value[0] != b'[' {
        // Single-pass bounded backward scan for optional `:port` in the last 6 bytes (port is 1..=5 digits).
        let search_start = len.saturating_sub(6);
        let mut i = len;
        let mut port: u32 = 0;
        let mut mul: u32 = 1;
        let mut colon_opt = None;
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
        let h = if let Some(colon) = colon_opt {
            if colon == 0 || port > 65_535 {
                return host_valid_slow(value);
            }
            &value[..colon]
        } else {
            value
        };
        if h[h.len() - 1].is_ascii_digit() && fast_canonical_ipv4(h) {
            return true;
        }
        h
    } else {
        return host_valid_slow(value);
    };
    if host_fast_ok_swar(host) {
        return true;
    }
    host_valid_slow(value)
}
/// Parses a single `inet_aton` numeric label: hex (`0x...`), octal (leading `0`
/// with len > 1), or plain decimal. Returns `Some((value, is_plain_decimal))`.
fn parse_inet_aton_label(label: &[u8]) -> Option<(u64, bool)> {
    if label.len() >= 2 && label[0] == b'0' && (label[1] | 0x20) == b'x' {
        if label.len() == 2 { return None; }
        let mut v: u64 = 0;
        for &b in &label[2..] {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u64,
                b'a'..=b'f' => (b - b'a') as u64 + 10,
                b'A'..=b'F' => (b - b'A') as u64 + 10,
                _ => return None,
            };
            v = v.checked_mul(16)?.checked_add(d)?;
        }
        return Some((v, false));
    }
    if label.len() > 1 && label[0] == b'0' {
        let mut v: u64 = 0;
        for &b in label {
            if !matches!(b, b'0'..=b'7') { return None; }
            v = v.checked_mul(8)?.checked_add((b - b'0') as u64)?;
        }
        return Some((v, false));
    }
    let mut v: u64 = 0;
    for &b in label {
        if !b.is_ascii_digit() { return None; }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some((v, true))
}
#[cold]
#[inline(never)]
fn host_valid_slow(value: &[u8]) -> bool {
    if value[0] == b'[' {
        if !value.iter().all(|&b| HOST_CHARS[b as usize]) { return false; }
        let close = match value.iter().position(|&b| b == b']') { Some(c) if c > 1 => c, _ => return false };
        if !ipv6_valid(&value[1..close]) { return false; }
        if close + 1 == value.len() { return true; }
        return value[close + 1] == b':' && parse_port(&value[close + 2..]);
    }
    // Split optional `:port` once and reuse `parse_port` (which rejects non-digits
    // including any second `':'`).
    let (host_part, port_part) = match value.iter().position(|&b| b == b':') {
        Some(c) => (&value[..c], Some(&value[c + 1..])),
        None => (value, None),
    };
    if let Some(port) = port_part {
        if !parse_port(port) { return false; }
    }
    if host_part.is_empty() { return false; }
    // A single trailing dot is a valid FQDN root label ("example.com.").
    let host_part = if host_part.len() > 1 && host_part[host_part.len() - 1] == b'.' {
        &host_part[..host_part.len() - 1]
    } else {
        host_part
    };
    let mut parts_val = [0u64; 4];
    let mut nparts = 0usize;
    let mut all_numeric = true;
    let mut all_decimal = true;
    let mut last_seg_numericish = false;
    for label in host_part.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 { return false; }
        let mut i = 0usize;
        while i < label.len() {
            let b = label[i];
            if !HOST_CHARS[b as usize] || b == b'[' || b == b']' { return false; }
            if b == b'%' {
                if i + 2 >= label.len() || !label[i + 1].is_ascii_hexdigit() || !label[i + 2].is_ascii_hexdigit() {
                    return false;
                }
                i += 3;
            } else {
                i += 1;
            }
        }
        let parsed = parse_inet_aton_label(label);
        let is_hex_prefix = label.len() >= 2 && label[0] == b'0' && (label[1] | 0x20) == b'x';
        let all_digits = label.iter().all(|b| b.is_ascii_digit());
        last_seg_numericish = parsed.is_some() || all_digits || is_hex_prefix;
        match parsed {
            Some((v, dec)) => {
                if nparts < 4 { parts_val[nparts] = v; }
                all_decimal &= dec;
            }
            None => {
                all_numeric = false;
                all_decimal = false;
            }
        }
        nparts += 1;
    }
    // RFC 3986 §7.4: reject inet_aton numeric hosts that are not canonical dotted-decimal IPv4.
    if all_numeric && nparts <= 4 {
        let in_range = parts_val[..nparts - 1].iter().all(|&v| v <= 255)
            && parts_val[nparts - 1] < 256u64.pow((5 - nparts) as u32);
        if in_range && !(nparts == 4 && all_decimal) { return false; }
    }
    // WHATWG "ends in a number": numeric-looking final label requires canonical IPv4.
    let canonical_ipv4 = nparts == 4 && all_numeric && all_decimal && parts_val.iter().all(|&v| v <= 255);
    !(last_seg_numericish && !canonical_ipv4)
}
/// True when the Transfer-Encoding value is exactly `chunked`, or
/// (with `allow_list`) a comma-separated token list ending in a single
/// `chunked`.
#[inline]
pub fn te_chunked(value: &[u8], allow_list: bool) -> bool {
    if !allow_list { return eq_ignore_case(value, b"chunked"); }
    te_chunked_list(value)
}
#[cold]
#[inline(never)]
fn te_chunked_list(value: &[u8]) -> bool {
    // List form, only if explicitly allowed: tokens separated by
    // commas, each token in the tchar table, last token chunked.
    if value.is_empty() { return false; }
    let mut last: &[u8] = b"";
    let mut chunked_count = 0usize;
    for part in value.split(|&b| b == b',') {
        let tok = trim_ows(part);
        if tok.is_empty() { return false; }
        for &b in tok { if !TE_TOKEN_CHARS[b as usize] { return false; } }
        if eq_ignore_case(tok, b"chunked") { chunked_count += 1; }
        last = tok;
    }
    // count, not just last: "chunked, chunked" has last ==
    // chunked but applies chunked twice, which RFC 9112 forbids.
    if chunked_count > 1 { return false; }
    eq_ignore_case(last, b"chunked")
}
/// Compares a header name against a security-header target after
/// replacing `_` with `-` and lower-casing, without allocating.
pub fn normalized_eq_security(name: &[u8], target: &[u8]) -> bool {
    // Compare after '_' -> '-' and lower-casing, without allocating.
    // Used only when strict_no_underscores is false: a name that
    // normalises to a security header must still be rejected, even
    // though '_' itself is allowed as tchar in that mode.
    if name.len() != target.len() { return false; }
    name.iter().zip(target.iter()).all(|(&a, &b)| { let a2 = if a == b'_' { b'-' } else { a.to_ascii_lowercase() }; a2 == b.to_ascii_lowercase() })
}
/// Compares a header name against a security-header target after
/// removing all `_` and lower-casing, without allocating.
pub fn stripped_eq_security(name: &[u8], target: &[u8]) -> bool {
    // Compare after REMOVING all '_' (not replacing with '-'),
    // lower-cased, without allocating. A downstream that strips
    // '_' (not replaces it) sees 'H_ost' as 'Host', '_Host' as
    // 'Host', 'Ho_st' as 'Host', even though '_' -> '-' gives
    // 'H-ost' / '-Host' / 'Ho-st', none of which equal 'Host'.
    // The '_' -> '-' check alone therefore misses the strip
    // model, which is why both models are checked when
    // strict_no_underscores is false.
    let mut ti = 0usize;
    for &b in name {
        if b == b'_' { continue; }
        if ti >= target.len() { return false; }
        if !b.eq_ignore_ascii_case(&target[ti]) { return false; }
        ti += 1;
    }
    ti == target.len()
}
// Default-port strip for absolute-form authority comparison:
// "http://example.com:80/" and "http://example.com/" name the
// same authority, and so do "example.com" and
// "example.com:80" as Host. An empty port ("example.com:") is
// no port, and also strips. Only the scheme's own default
// (http 80, https 443), exact suffix match, so ":8080" and
// ":443" under http never strip.
fn strip_default_port<'a>(host: &'a [u8], scheme: &[u8]) -> &'a [u8] {
    let host = if host.len() > 1 && host[host.len() - 1] == b':' { &host[..host.len() - 1] } else { host };
    let port: &[u8] = if eq_ignore_case(scheme, b"http") { b":80" } else if eq_ignore_case(scheme, b"https") { b":443" } else { return host; };
    if host.len() > port.len() && host.ends_with(port) { &host[..host.len() - port.len()] } else { host }
}
// RFC 3986 pchar plus the path/query separators '/' and '?',
// as a table: one lookup per byte, and the table is the spec,
// auditable in one place (same construction as HOST_CHARS).
const fn make_pchar_table() -> [bool; 256] { let mut t = [false; 256]; let mut i = 0; while i < 256 { let b = i as u8; t[i] = matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?'); i += 1; } t }
const PCHAR: [bool; 256] = make_pchar_table();
const fn make_browser_target_table() -> [bool; 256] { let mut t = [false; 256]; let mut i = 0; while i < 256 { let b = i as u8; t[i] = matches!(b, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']'); i += 1; } t }
// Printable characters outside pchar that browsers and
// applications send unencoded in paths and queries.
const BROWSER_TARGET_EXTRA: [bool; 256] = make_browser_target_table();
/// Branchless 16-byte lane check for common RFC 3986 pchar/path/query bytes:
/// returns `[0; 16]` iff every byte in `chunk` is in `0x26..=0x3b` (`&'()*+,-./0-9:;`),
/// `0x3d` (`=`), `0x3f` (`?`), `0x41..=0x5a` (`A-Z`), `0x5f` (`_`), or
/// `0x61..=0x7a` (`a-z`), all of which are in `PCHAR`. Uses saturating byte
/// arithmetic so LLVM emits compact SSE2 `psubusb`/`pminub` lane operations.
#[inline(always)]
fn common_pchar_bad_16(chunk: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        let b = chunk[i];
        let alpha = (b | 0x20).wrapping_sub(b'a').saturating_sub(25);
        let r = b.wrapping_sub(0x26).saturating_sub(25) | u8::from((b | 2) == b'>');
        let us = b ^ b'_';
        out[i] = alpha.min(r).min(us);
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
            if i + 2 >= pq.len() || !pq[i + 1].is_ascii_hexdigit() || !pq[i + 2].is_ascii_hexdigit() { return false; }
            i += 3; continue;
        }
        if !PCHAR[b as usize] && !(browser && BROWSER_TARGET_EXTRA[b as usize]) { return false; }
        i += 1;
    }
    true
}
#[cold]
#[inline(never)]
fn pchar_path_query_hybrid_slow(pq: &[u8], browser: bool) -> bool {
    let mut i = 0usize;
    let len = pq.len();
    while len - i >= 16 {
        let bad = common_pchar_bad_16(pq[i..i + 16].try_into().unwrap());
        let bits = u128::from_le_bytes(bad);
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
    if i < len {
        pchar_path_query_scalar(&pq[i..], browser)
    } else {
        true
    }
}
#[inline(always)]
fn pchar_path_query_ge16(pq: &[u8], browser: bool) -> bool {
    let len = pq.len();
    let mut bad = [0u8; 16];
    let mut s = pq;
    while s.len() >= 32 {
        let a = common_pchar_bad_16(s[..16].try_into().unwrap());
        let b = common_pchar_bad_16(s[16..32].try_into().unwrap());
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
    if u128::from_ne_bytes(bad) == 0 {
        return true;
    }
    pchar_path_query_hybrid_slow(pq, browser)
}
// Secure only: Normal keeps its wider byte rule (33..=126).
// '%' must open a valid pct sequence (2 hex digits); every
// other byte must be pchar, '/' or '?'.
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
            let chunk: &[u8; 16] = buf[off..off + 16].try_into().unwrap();
            let bad = common_pchar_bad_16(chunk);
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
#[inline(always)]
fn validate_request_target_slices(buf: &[u8], m: &[u8], p: Span, ps: &[u8], host_span: Option<Span>, max_target: usize, allow_browser_target: bool) -> Result<(), SecureError> {
    // Form is a routing decision: a proxy that uses Host and
    // a backend that uses the path authority must agree, so
    // secure mode enforces RFC 9112 §3.2 forms, built from
    // RFC 3986 pchar, which is ASCII only. Every form is
    // covered: pchar_path_query accepts neither high bytes
    // nor '#' (both are outside the pchar set), every
    // authority passes host_valid (whose table accepts
    // neither), and the scheme check is ASCII-only.
    // Non-ASCII travels percent-encoded.
    // Path bytes are pchar-checked below (origin and absolute
    // path+query): bytes outside pchar, and malformed pct
    // sequences, are malformed. Normal keeps its wider rule.
    // Forms: origin (starts '/'), absolute (scheme://authority),
    // asterisk ('*' only for OPTIONS), authority (host[:port],
    // only for CONNECT). Anything else is malformed.
    if ps.is_empty() { return Err(SecureError::MalformedRequestTarget); }
    if ps.len() > max_target { return Err(SecureError::TargetTooLarge); }
    if ps[0] == b'/' {
        if is_connect_method(m) { return Err(SecureError::MalformedRequestTarget); }
        if ps.len() == 1 { return Ok(()); }
        // Protocol-relative: starts '//' but is not origin-form.
        if ps[1] == b'/' { return Err(SecureError::MalformedRequestTarget); }
        if !pchar_path_query_in_buf(buf, p.off as usize, ps.len(), allow_browser_target) { return Err(SecureError::MalformedRequestTarget); }
        return Ok(());
    }
    validate_request_target_non_origin(buf, m, ps, host_span, allow_browser_target)
}
#[cold]
fn validate_request_target_non_origin(buf: &[u8], m: &[u8], ps: &[u8], host_span: Option<Span>, allow_browser_target: bool) -> Result<(), SecureError> {
    if ps == b"*" {
        if !eq_ignore_case(m, b"OPTIONS") { return Err(SecureError::MalformedRequestTarget); }
        return Ok(());
    }
    // Absolute-form: explicit "://" check, NOT windows(3) alone.
    // windows(3) for "://" would miss "http:/evil.com" (single
    // slash) only if we relied on it as the sole test; here we
    // require the scheme + "://" sequence, and anything that
    // looks like a scheme but is not "://" falls through to the
    // authority/malformed checks below, which reject it.
    if let Some(slashslash) = ps.windows(3).position(|w| w == b"://") {
        let scheme = &ps[..slashslash];
        let scheme_ok = !scheme.is_empty() && scheme[0].is_ascii_alphabetic() && scheme.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'-' || *b == b'.');
        if !scheme_ok { return Err(SecureError::MalformedRequestTarget); }
        if is_connect_method(m) { return Err(SecureError::MalformedRequestTarget); }
        let auth_start = slashslash + 3;
        let mut auth_end = auth_start;
        while auth_end < ps.len() && ps[auth_end] != b'/' && ps[auth_end] != b'?' { auth_end += 1; }
        let auth = &ps[auth_start..auth_end];
        // Authority validation is independent of Host presence;
        // Host equality is additional, only when Host is present.
        if auth.is_empty() || !host_valid(auth) { return Err(SecureError::MalformedRequestTarget); }
        if let Some(hs) = host_span {
            let host_val = span_bytes(buf, hs)?;
            if !eq_ignore_case(strip_default_port(auth, scheme), strip_default_port(host_val, scheme)) { return Err(SecureError::HostAuthorityMismatch); }
        }
        if !pchar_path_query(&ps[auth_end..], allow_browser_target) { return Err(SecureError::MalformedRequestTarget); }
        return Ok(());
    }
    // No "://": authority-form candidate iff no '/' and no '?'.
    // A bare host, or host:port, with no path/query. Any '/' or
    // '?' here means it is neither origin (no leading '/'), nor
    // absolute (no "://"), nor authority (no slash/query), so
    // it is malformed: "http:/evil.com", "http:evil.com",
    // "evil.com/path" all land here and are rejected.
    if ps.contains(&b'/') || ps.contains(&b'?') { return Err(SecureError::MalformedRequestTarget); }
    if !is_connect_method(m) { return Err(SecureError::MalformedRequestTarget); }
    if !host_valid(ps) { return Err(SecureError::MalformedRequestTarget); }
    // port required, and Host equality, for CONNECT: RFC
    // 9112 §3.2.3 authority-form is uri-host ":" port, a bare
    // host without ':' is malformed, not a default-port host.
    // And a proxy that ACLs on Host while tunnelling to the
    // CONNECT authority desyncs if they differ: CONNECT
    // internal-vault.corp:443 with Host public-allowed.com:443
    // must fail. CONNECT keeps the literal policy (no
    // default-port stripping, no trailing-dot normalising);
    // absolute-form strips the scheme default port above.
    // An empty port ("a.com:") is no port at all, so it does
    // not satisfy the requirement either.
    let port_part: &[u8] = if ps[0] == b'[' {
        match ps.iter().position(|&b| b == b']') { Some(c) if c + 1 < ps.len() && ps[c + 1] == b':' => &ps[c + 2..], _ => &[] }
    } else { match ps.iter().position(|&b| b == b':') { Some(c) => &ps[c + 1..], None => &[] } };
    if port_part.is_empty() { return Err(SecureError::MalformedRequestTarget); }
    if let Some(hs) = host_span {
        let host_val = span_bytes(buf, hs)?;
        if !eq_ignore_case(ps, host_val) { return Err(SecureError::HostAuthorityMismatch); }
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn value_control_free_scalar(s: &[u8]) -> bool {
    for &b in s { if !(b == 9 || b > 31) || b == 127 { return false; } }
    true
}
// SWAR filter + scalar authority: the forged-value control
// check is O(value bytes). The SWAR filter below only
// decides whether a chunk NEEDS a scalar check: it flags any
// byte <32 (including TAB, which the scalar then allows) or
// >=127 (including obs-text >=128, which the scalar allows),
// and the scalar loop is the authority for flagged chunks.
// The filter itself never accepts an invalid value; it only
// skips chunks it proves are pure printable ASCII (0x20..=0x7e).
/// True when the value contains no control bytes except TAB and no 0x7F.
#[inline]
pub fn value_control_free(value: &[u8]) -> bool {
    let len = value.len();
    if len < 16 {
        if len >= 8 {
            let mut acc = [0u8; 8];
            let first: &[u8; 8] = value[..8].try_into().unwrap();
            let last: &[u8; 8] = value[len - 8..].try_into().unwrap();
            for i in 0..8 {
                acc[i] = first[i].wrapping_sub(0x20).saturating_sub(0x5e)
                    | last[i].wrapping_sub(0x20).saturating_sub(0x5e);
            }
            if u64::from_ne_bytes(acc) == 0 {
                return true;
            }
            return value_control_free_scalar(value);
        }
        let mut bad = 0u8;
        for &b in value {
            bad |= b.wrapping_sub(0x20).saturating_sub(0x5e);
        }
        if bad == 0 {
            return true;
        }
        return value_control_free_scalar(value);
    }
    let mut bad = [0u8; 16];
    let mut s = value;
    while s.len() >= 32 {
        let a: &[u8; 16] = s[..16].try_into().unwrap();
        let b: &[u8; 16] = s[16..32].try_into().unwrap();
        for i in 0..16 {
            bad[i] |= a[i].wrapping_sub(0x20).saturating_sub(0x5e)
                | b[i].wrapping_sub(0x20).saturating_sub(0x5e);
        }
        s = &s[32..];
    }
    if s.len() >= 16 {
        let a: &[u8; 16] = s[..16].try_into().unwrap();
        for i in 0..16 {
            bad[i] |= a[i].wrapping_sub(0x20).saturating_sub(0x5e);
        }
        s = &s[16..];
    }
    if !s.is_empty() {
        let tail: &[u8; 16] = value[len - 16..].try_into().unwrap();
        for i in 0..16 {
            bad[i] |= tail[i].wrapping_sub(0x20).saturating_sub(0x5e);
        }
    }
    if u128::from_ne_bytes(bad) == 0 {
        return true;
    }
    value_control_free_scalar(value)
}

/// Classifies a header name for the framing checks: whether
/// it contains '_', and whether it is one of the framing
/// headers. Pure (no state); it is the whole per-header work
/// `FramingState` does for an ordinary header.
#[inline]
pub fn classify_name(buf: &[u8], name: Span) -> (bool, NameKind) {
    let nlen = name.len as usize;
    let noff = name.off as usize;
    if (noff as u64 + nlen as u64) > buf.len() as u64 { return (false, NameKind::Other); }
    classify_name_core::<false>(buf, noff, nlen).unwrap_or((false, NameKind::Other))
}

/// Incremental framing validation over one head's headers, in
/// header order — the single implementation of the per-header
/// framing semantics. Two drivers share it: the validators in
/// this crate walk an already-parsed header list through
/// `check`, and marbhttp-header's secure parse feeds each
/// header through `header` as the parser produces it, so the
/// fused single-pass parse and the post-parse validation can
/// never disagree about a verdict. `check` returns a header's
/// error immediately; `header` records only the first one, for
/// drivers that must finish their own pass before any framing
/// verdict may surface — a syntax error later in the head
/// outranks an earlier framing error, exactly as when the
/// framing pass runs after the parse.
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
fn connection_lists_framing_header_slow(val: &[u8]) -> bool {
    for part in val.split(|&b| b == b',') {
        let tok = trim_ows(part);
        let forbidden = match tok.len() {
            4 => tok.eq_ignore_ascii_case(b"host"),
            14 => tok.eq_ignore_ascii_case(b"content-length"),
            17 => tok.eq_ignore_ascii_case(b"transfer-encoding"),
            _ => false,
        };
        if forbidden { return true; }
    }
    false
}

/// Packed word-at-a-time check for the two overwhelmingly common single-token
/// `Connection` values: `"keep-alive"` (10 bytes) and `"close"` (5 bytes).
/// Mask `0x2020_2000_2020_2020` keeps byte 4 (`'-'`) exact so `0x0d` (`'\r'`)
/// cannot fold into `0x2d` (`'-'`).
#[inline(always)]
fn is_common_connection_value(val: &[u8]) -> bool {
    if val.len() == 10 {
        let v0 = u64::from_le_bytes(val[0..8].try_into().unwrap()) | 0x2020_2000_2020_2020;
        let v1 = u16::from_le_bytes(val[8..10].try_into().unwrap()) | 0x2020;
        v0 == CONN_KEEP_ALIVE_0 && v1 == CONN_KEEP_ALIVE_1
    } else if val.len() == 5 {
        let v0 = u32::from_le_bytes(val[0..4].try_into().unwrap()) | 0x2020_2020;
        v0 == CONN_CLOSE_0 && (val[4] | 0x20) == b'e'
    } else {
        false
    }
}

/// Fast Connection header token check: rejects any token equal (case-insensitively)
/// to `content-length`, `transfer-encoding`, or `host`.
#[inline(always)]
fn connection_lists_framing_header(val: &[u8]) -> bool {
    if is_common_connection_value(val) {
        return false;
    }
    connection_lists_framing_header_slow(val)
}

/// 16-byte auto-vectorized check for common RFC 9110 tchar bytes (`A-Za-z0-9-`),
/// falling back to the full `TE_TOKEN_CHARS` table only on other bytes (like `_`, `!`, etc.)
/// or short slices (< 16 bytes).
#[doc(hidden)]
#[inline]
pub fn tchar_name_valid(name: &[u8]) -> bool {
    let len = name.len();
    if len >= 16 {
        let mut bad = [0u8; 16];
        let mut s = name;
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
    for &b in name {
        if !TE_TOKEN_CHARS[b as usize] {
            return false;
        }
    }
    true
}

impl FramingState {
    /// A state for a request head, used by the fused request parser.
    #[inline]
    pub fn new(config: &SecureConfig) -> FramingState {
        FramingState::with_kind(SecureKind::Request { method: None, path: None }, config)
    }

    /// A state for a response head, used by the fused response parser.
    #[inline]
    pub fn new_response(config: &SecureConfig) -> FramingState {
        FramingState::with_kind(SecureKind::Response { status: None }, config)
    }

    #[inline(always)]
    fn with_kind(kind: SecureKind, config: &SecureConfig) -> FramingState {
        let mut flags = 0u16;
        if matches!(kind, SecureKind::Response { .. }) { flags |= FS_RESPONSE; }
        if config.strict_no_underscores { flags |= FS_STRICT_NO_US; }
        if config.allow_te_list { flags |= FS_ALLOW_TE_LIST; }
        if config.allow_browser_target { flags |= FS_ALLOW_BROWSER; }
        if config.strict_crlf { flags |= FS_STRICT_CRLF; }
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

    /// Shared inline fast path for single 1..=19-digit `Content-Length` within `max_content_length`.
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

    /// Shared inline fast path for single HTTP/1.1 `Transfer-Encoding: chunked`.
    #[inline(always)]
    fn try_fast_te(&mut self, val: &[u8], version: u8) -> bool {
        if version == 1 && (self.flags & FS_SEEN_TE) == 0 && is_te_chunked_7(val) {
            self.flags |= FS_SEEN_TE | FS_IS_CHUNKED;
            return true;
        }
        false
    }

    /// Shared inline fast path for classified non-underscore headers: handles
    /// `Other`, first `Host` (deferred), `Connection: keep-alive|close`, valid
    /// 1..=19-digit `Content-Length`, and HTTP/1.1 `Transfer-Encoding: chunked`.
    /// Returns `true` when handled inline, `false` to fall back to `header_slow`.
    #[inline(always)]
    fn try_handle_fast_name(&mut self, buf: &[u8], value: Span, version: u8, kind: NameKind) -> bool {
        match kind {
            NameKind::Other => true,
            NameKind::Host => {
                if (self.flags & (FS_RESPONSE | FS_SEEN_HOST)) == 0 {
                    self.flags |= FS_SEEN_HOST | FS_HOST_UNCHECKED;
                    self.host_span = value;
                    return true;
                }
                (self.flags & FS_RESPONSE) != 0
            }
            NameKind::Connection => {
                let voff = value.off as usize;
                let vlen = value.len as usize;
                (voff as u64 + vlen as u64) <= buf.len() as u64
                    && is_common_connection_value(&buf[voff..voff + vlen])
            }
            NameKind::ContentLength => {
                let voff = value.off as usize;
                let vlen = value.len as usize;
                (voff as u64 + vlen as u64) <= buf.len() as u64
                    && self.try_fast_cl(&buf[voff..voff + vlen])
            }
            NameKind::TransferEncoding => {
                let voff = value.off as usize;
                let vlen = value.len as usize;
                (voff as u64 + vlen as u64) <= buf.len() as u64
                    && self.try_fast_te(&buf[voff..voff + vlen], version)
            }
            NameKind::Upgrade | NameKind::Http2Settings => false,
        }
    }

    /// Feeds one parsed header (value already OWS-trimmed by
    /// the parser) and records the first framing error, if
    /// any. `crlf` is whether the header's line ended in a
    /// full CRLF; it is tracked, not enforced here, so the
    /// driver keeps control of error precedence.
    #[inline(always)]
    pub fn header(&mut self, buf: &[u8], name: Span, value: Span, version: u8, crlf: bool) {
        self.crlf_ok &= crlf;
        if self.error.is_some() { return; }
        let nlen = name.len as usize;
        let noff = name.off as usize;
        if (noff as u64 + nlen as u64) > buf.len() as u64 {
            self.error = Some(SecureError::Parse(ParseError::Invalid));
            return;
        }
        // Inline fast path stays completely inline in the caller's SIMD loop
        // with a single cold `header_slow` fallback so AVX2/AVX-512 callers
        // keep zero GPR/YMM spills.
        if nlen > 0 && nlen <= 32 && name.len <= self.max_name && value.len <= self.max_value
            && matches!(
                classify_name_fast_no_us_with(buf, noff, nlen, |kind| {
                    self.try_handle_fast_name(buf, value, version, kind)
                }),
                Some(true)
            )
        {
            return;
        }
        self.header_slow(buf, name, value, version);
    }

    /// Records whether one or more header lines ended in full CRLF.
    /// Intended for callers that already tracked `all_crlf` across a
    /// batch of headers and feed them via [`Self::header_no_underscores`].
    #[inline(always)]
    pub fn record_crlf(&mut self, crlf: bool) {
        self.crlf_ok &= crlf;
    }

    /// Feeds one parsed header whose name has already been proven to contain no
    /// `'_'` bytes (e.g. by the AVX2/AVX-512 SIMD name scan). Callers must
    /// update CRLF tracking separately via [`Self::record_crlf`].
    #[inline(always)]
    pub fn header_no_underscores(&mut self, buf: &[u8], name: Span, value: Span, version: u8) {
        if self.error.is_some() { return; }
        if name.len > self.max_name || value.len > self.max_value {
            self.header_slow(buf, name, value, version);
            return;
        }
        let nlen = name.len as usize;
        // Security-relevant header names only have lengths 4 (Host), 7 (Upgrade),
        // 10 (Connection), 14 (Content-Length / HTTP2-Settings), and 17 (Transfer-Encoding).
        const SEC_LEN_MASK: u32 = (1 << 4) | (1 << 7) | (1 << 10) | (1 << 14) | (1 << 17);
        if nlen > 17 || ((SEC_LEN_MASK >> nlen) & 1) == 0 {
            return;
        }
        let noff = name.off as usize;
        if (noff as u64 + nlen as u64) > buf.len() as u64 {
            self.error = Some(SecureError::Parse(ParseError::Invalid));
            return;
        }
        let kind = classify_name_kind(&buf[noff..noff + nlen]);
        if !self.try_handle_fast_name(buf, value, version, kind) {
            self.header_slow(buf, name, value, version);
        }
    }

    /// Feeds a batch of parsed headers whose names have already been proven to
    /// contain no `'_'` bytes (e.g. by the AVX2/AVX-512 SIMD name scan).
    /// Equivalent to calling [`Self::header_no_underscores`] on each header in
    /// order, with loop-hoisted limits and immediate early exit on first error.
    /// Callers must update CRLF tracking separately via [`Self::record_crlf`].
    #[inline(never)]
    pub fn headers_no_underscores(&mut self, buf: &[u8], headers: &[Header], version: u8) {
        if self.error.is_some() {
            return;
        }
        const SEC_LEN_MASK: u32 = (1 << 4) | (1 << 7) | (1 << 10) | (1 << 14) | (1 << 17);
        let max_name = self.max_name;
        let max_value = self.max_value;
        let buf_len = buf.len() as u64;
        for &h in headers {
            if h.name.len > max_name || h.value.len > max_value {
                self.header_slow(buf, h.name, h.value, version);
                return;
            }
            let nlen = h.name.len as usize;
            if nlen > 17 || ((SEC_LEN_MASK >> nlen) & 1) == 0 {
                continue;
            }
            let noff = h.name.off as usize;
            if (noff as u64 + nlen as u64) > buf_len {
                self.error = Some(SecureError::Parse(ParseError::Invalid));
                return;
            }
            let kind = classify_name_kind(&buf[noff..noff + nlen]);
            if !self.try_handle_fast_name(buf, h.value, version, kind) {
                self.header_slow(buf, h.name, h.value, version);
                if self.error.is_some() {
                    return;
                }
            }
        }
    }

    #[inline]
    fn flush_deferred_host(&mut self, buf: &[u8]) -> bool {
        if (self.flags & FS_HOST_UNCHECKED) != 0 {
            self.flags &= !FS_HOST_UNCHECKED;
            match span_bytes(buf, self.host_span) {
                Ok(hb) if host_valid(hb) => {}
                Ok(_) => { self.error = Some(SecureError::MalformedHost); return false; }
                Err(e) => { self.error = Some(e); return false; }
            }
        }
        true
    }

    #[cold]
    #[inline(never)]
    fn header_slow(&mut self, buf: &[u8], name: Span, value: Span, version: u8) {
        if name.len > self.max_name || value.len > self.max_value {
            if !self.flush_deferred_host(buf) { return; }
            self.error = Some(SecureError::TooLarge);
            return;
        }
        let nlen = name.len as usize;
        let noff = name.off as usize;
        let (has_us, name_kind) = classify_name_core::<false>(buf, noff, nlen).unwrap_or((false, NameKind::Other));
        if name_kind == NameKind::Other && !has_us { return; }
        // Flush any deferred Host validation only when this framing header fails,
        // preserving exact first-error precedence without premature Host checks.
        if let Err(e) = self.apply_framing(buf, name, value, version, has_us, name_kind) {
            self.error = Some(self.deferred_host_or(buf, e));
        }
    }

    /// The first framing error recorded by `header`, if any.
    #[inline]
    pub fn error(&self) -> Option<SecureError> { self.error }

    /// Whether every header line fed so far ended in CRLF.
    #[inline]
    pub fn crlf_ok(&self) -> bool { self.crlf_ok }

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
        if let Err(e) = self.apply_framing_slices(name_bytes, val_bytes, val_span, version, has_us, name_kind) {
            return Err(self.deferred_host_or(buf, e));
        }
        Ok(())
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
                    if (self.flags & FS_SEEN_HOST) != 0 { return Err(SecureError::DuplicateHost); }
                    self.flags |= FS_SEEN_HOST;
                    if !host_valid(val_bytes) { return Err(SecureError::MalformedHost); }
                    self.host_span = value_span;
                }
            }
            NameKind::Connection => {
                // Connection listing a framing header: a proxy
                // that honors Connection tokens strips the
                // listed header when forwarding, while the
                // backend still frames on it, so the two sides
                // desync. Token equality only, never substring:
                // "XContent-Length" is a different token.
                if connection_lists_framing_header(val_bytes) {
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
            NameKind::Http2Settings => { self.flags |= FS_SEEN_H2_SETTINGS; }
            NameKind::ContentLength => {
                if (self.flags & FS_SEEN_CL) != 0 { return Err(SecureError::DuplicateContentLength); }
                self.flags |= FS_SEEN_CL;
                let cl = parse_content_length(val_bytes).ok_or(SecureError::MalformedContentLength)?;
                if cl > self.max_content_length { return Err(SecureError::ContentLengthTooLarge); }
                self.cl_value = cl;
            }
            NameKind::TransferEncoding => {
                if (self.flags & FS_SEEN_TE) != 0 { return Err(SecureError::DuplicateTransferEncoding); }
                self.flags |= FS_SEEN_TE;
                // TE in HTTP/1.0 has no chunked framing,
                // for requests and responses.
                if version == 0 { return Err(SecureError::MalformedTransferEncoding); }
                if !te_chunked(val_bytes, (self.flags & FS_ALLOW_TE_LIST) != 0) { return Err(SecureError::MalformedTransferEncoding); }
                self.flags |= FS_IS_CHUNKED;
            }
            NameKind::Other => {}
        }
        Ok(())
    }

    #[inline(always)]
    fn apply_framing(&mut self, buf: &[u8], name_span: Span, value_span: Span, version: u8, has_us: bool, name_kind: NameKind) -> Result<(), SecureError> {
        let noff = name_span.off as usize;
        let nlen = name_span.len as usize;
        let name_bytes = &buf[noff..noff + nlen];
        if has_us {
            check_underscore_name((self.flags & FS_STRICT_NO_US) != 0, name_bytes)?;
        }
        if name_kind == NameKind::Other {
            return Ok(());
        }
        let val_bytes = if matches!(name_kind, NameKind::Http2Settings)
            || (name_kind == NameKind::Host && (self.flags & FS_RESPONSE) != 0)
        {
            &[]
        } else {
            span_bytes(buf, value_span)?
        };
        self.apply_framing_slices(name_bytes, val_bytes, value_span, version, false, name_kind)
    }

    /// Post-header verdicts and the metadata: a recorded error
    /// first, then the combination rules (CL+TE together,
    /// MissingHost, body-where-none-is-allowed), then, for
    /// requests, the request-target form.
    #[inline]
    pub fn finish(&self, buf: &[u8], method: Option<Span>, path: Option<Span>, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        let method_bytes = match method {
            Some(ms) => Some(span_bytes(buf, ms)?),
            None => None,
        };
        self.finish_with_method_bytes(buf, method_bytes, path, version, status)
    }

    #[inline(always)]
    fn finish_with_method_bytes(&self, buf: &[u8], method_bytes: Option<&[u8]>, path: Option<Span>, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        let f = self.flags;
        if (f & FS_STRICT_CRLF) != 0 && !self.crlf_ok { return Err(SecureError::BareLineEnding); }
        if let Some(e) = self.error { return Err(e); }
        if (f & FS_HOST_UNCHECKED) != 0 && !host_valid(span_bytes(buf, self.host_span)?) {
            return Err(SecureError::MalformedHost);
        }
        let seen_cl = (f & FS_SEEN_CL) != 0;
        let seen_te = (f & FS_SEEN_TE) != 0;
        let seen_host = (f & FS_SEEN_HOST) != 0;
        let is_request = (f & FS_RESPONSE) == 0;
        if seen_cl && seen_te { return Err(SecureError::ContentLengthAndTransferEncoding); }
        if is_request && version == 1 && !seen_host { return Err(SecureError::MissingHost); }
        let host_opt = if seen_host { Some(self.host_span) } else { None };
        // body-not-allowed: CONNECT has no body in secure mode,
        // and 1xx / 204 / 304 responses have no body per RFC 9112
        // §6.3 (terminated by the first empty line regardless of
        // headers). HEAD responses and 2xx CONNECT-tunnel responses
        // cannot be checked here (validator takes no request
        // method); those remain documented caller responsibilities.
        // A CL/TE there is a smuggling vector, not a framing hint.
        if is_request {
            if let Some(m) = method_bytes {
                if (seen_cl || seen_te) && is_connect_method(m) { return Err(SecureError::UnexpectedBody); }
                if let Some(p) = path {
                    let ps = span_bytes(buf, p)?;
                    validate_request_target_slices(buf, m, p, ps, host_opt, self.max_target, (f & FS_ALLOW_BROWSER) != 0)?;
                }
            }
        } else if let Some(s) = status {
            if (s < 200 || s == 204 || s == 304) && (seen_cl || seen_te) { return Err(SecureError::UnexpectedBody); }
        }
        let h2c_upgrade = (f & (FS_SEEN_H2_SETTINGS | FS_SEEN_UPGRADE_H2C)) == (FS_SEEN_H2_SETTINGS | FS_SEEN_UPGRADE_H2C);
        Ok(SecureMetadata {
            content_length: if seen_cl { Some(self.cl_value) } else { None },
            is_chunked: (f & FS_IS_CHUNKED) != 0,
            host: host_opt,
            upgrade: if (f & FS_SEEN_UPGRADE) != 0 { Some(self.upgrade_span) } else { None },
            h2c_upgrade,
        })
    }
}

#[cold]
#[inline(never)]
fn check_underscore_name(strict_no_underscores: bool, name: &[u8]) -> Result<(), SecureError> {
    if strict_no_underscores { return Err(SecureError::UnderscoreInHeaderName); }
    // Strict=false: '_' as tchar is allowed for custom
    // headers, but a name that normalises (either model)
    // to a security header is still rejected.
    const SECURITY_NAMES: [&[u8]; 6] = [
        b"content-length",
        b"transfer-encoding",
        b"host",
        b"connection",
        b"http2-settings",
        b"upgrade",
    ];
    for target in SECURITY_NAMES {
        if (normalized_eq_security(name, target) || stripped_eq_security(name, target))
            && !eq_ignore_case(name, target)
        {
            return Err(SecureError::UnderscoreInHeaderName);
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn upgrade_value_has_h2c(v: &[u8]) -> bool {
    v.split(|&b| b == b',').any(|part| eq_ignore_case(trim_ows(part), b"h2c"))
}

#[cold]
#[inline(never)]
fn check_leading_crlf(prefix: &[u8]) -> Result<(), SecureError> {
    for i in 0..prefix.len() {
        if prefix[i] == b'\n' && (i == 0 || prefix[i - 1] != b'\r') { return Err(SecureError::BareLineEnding); }
        if prefix[i] == b'\r' && (i + 1 >= prefix.len() || prefix[i + 1] != b'\n') { return Err(SecureError::BareLineEnding); }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_header_eol_strict_slow(buf: &[u8], mut j: usize) -> Result<(), SecureError> {
    while j < buf.len() && (buf[j] == b' ' || buf[j] == b'\t') { j += 1; }
    if j >= buf.len() { return Ok(()); }
    if buf[j] == b'\r' && j + 1 < buf.len() && buf[j + 1] == b'\n' { return Ok(()); }
    if buf[j] == b'\n' || buf[j] == b'\r' { return Err(SecureError::BareLineEnding); }
    Ok(())
}

#[inline(always)]
fn check_next_line_crlf(buf: &[u8], after: usize) -> Result<(), SecureError> {
    if after < buf.len() {
        if buf[after] == b'\n' { return Err(SecureError::BareLineEnding); }
        if buf[after] == b'\r' && (after + 1 >= buf.len() || buf[after + 1] != b'\n') {
            return Err(SecureError::BareLineEnding);
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_blank_line_strict_slow(buf: &[u8], mut j: usize) -> Result<(), SecureError> {
    while j < buf.len() && (buf[j] == b' ' || buf[j] == b'\t') { j += 1; }
    if j + 1 < buf.len() && buf[j] == b'\r' && buf[j + 1] == b'\n' {
        return check_next_line_crlf(buf, j + 2);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_empty_headers_crlf(buf: &[u8], method: Option<Span>, path: Option<Span>) -> Result<(), SecureError> {
    if let Some(ms) = method {
        let moff = ms.off as usize;
        if moff > buf.len() { return Err(SecureError::Parse(ParseError::Invalid)); }
        check_leading_crlf(&buf[..moff])?;
    }
    let start = match path {
        Some(p) => {
            let end = p.off as usize + p.len as usize;
            if end > buf.len() { return Err(SecureError::Parse(ParseError::Invalid)); }
            end
        }
        None => 0,
    };
    let mut i = start;
    while i < buf.len() {
        let b = buf[i];
        if b == b'\n' { return Err(SecureError::BareLineEnding); }
        if b == b'\r' {
            if i + 1 >= buf.len() || buf[i + 1] != b'\n' { return Err(SecureError::BareLineEnding); }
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
        return Err(SecureError::MalformedMethod);
    }
    Ok(())
}

/// Method gate for a request head: the nine-method whitelist
/// (or, with `allow_any_method`, token syntax). Syntax accepts
/// any token, so a custom method reaches here and must fail
/// before any framing check, the same precedence as a parse
/// failure; a non-token method under `allow_any_method` is
/// malformed, not merely unknown.
#[inline]
pub fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> {
    let m = span_bytes(buf, method)?;
    validate_method_slice(m, config)
}

#[inline(always)]
fn validate_method_slice(m: &[u8], config: &SecureConfig) -> Result<(), SecureError> {
    if !config.allow_any_method {
        if !is_known_method(m) { return Err(SecureError::UnknownMethod); }
        Ok(())
    } else {
        validate_any_method(m)
    }
}

#[inline]
fn validate_headers_loop<const TRUST_SYNTAX: bool>(buf: &[u8], headers: &[Header], config: &SecureConfig, kind: SecureKind, version: u8) -> Result<SecureMetadata, SecureError> {
    let (method, path, status) = match kind {
        SecureKind::Request { method, path } => (method, path, None),
        SecureKind::Response { status } => (None, None, status),
    };
    // Method whitelist first (see validate_method).
    let method_bytes = if let Some(ms) = method {
        let m = span_bytes(buf, ms)?;
        validate_method_slice(m, config)?;
        Some(m)
    } else {
        None
    };
    // version range here, not just in the response entry:
    // the parser only produces 0 (HTTP/1.0) and 1 (HTTP/1.1).
    // A caller-forged version 2 with TE
    // (TE check is version==0 only, MissingHost is version==1
    // only), so version 2 fell through both. Reject it here,
    // for both request and response, as a forged version.
    if version > 1 { return Err(SecureError::Parse(ParseError::Invalid)); }
    if headers.len() > config.max_headers { return Err(SecureError::TooLarge); }
    let mut framing = FramingState::with_kind(kind, config);
    let buf_len = buf.len() as u64;
    let max_name = config.max_name;
    let max_value = config.max_value;
    let check_crlf = !TRUST_SYNTAX && config.strict_crlf;
    if check_crlf {
        if let Some(first) = headers.first() {
            let noff = first.name.off as usize;
            if noff > buf.len() { return Err(SecureError::Parse(ParseError::Invalid)); }
            if noff > 0
                && !(noff >= 2 && buf[noff - 2] == b'\r' && buf[noff - 1] == b'\n')
                && (buf[noff - 1] == b'\n' || buf[noff - 1] == b'\r')
            {
                return Err(SecureError::BareLineEnding);
            }
            if let Some(ms) = method {
                let moff = ms.off as usize;
                if moff > 0 {
                    if moff > buf.len() { return Err(SecureError::Parse(ParseError::Invalid)); }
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
        let noff = h.name.off as usize; let nlen = h.name.len as usize; let voff = h.value.off as usize; let vlen = h.value.len as usize;
        // a caller-constructed header list could carry forged
        // spans. Never index with them unchecked.
        if (noff as u64 + nlen as u64) > buf_len || (voff as u64 + vlen as u64) > buf_len {
            return Err(framing.deferred_host_or(buf, SecureError::Parse(ParseError::Invalid)));
        }
        if nlen > max_name || vlen > max_value {
            return Err(framing.deferred_host_or(buf, SecureError::TooLarge));
        }
        // empty name checked explicitly: tchar is 1*tchar, not
        // *tchar, so the tchar loop below is vacuous for
        // nlen==0. Parser-derived names are never empty.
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
            let (has_us, name_kind) = classify_name_core::<false>(buf, noff, nlen).unwrap_or((false, NameKind::Other));
            (h.value, &buf[voff..voff + vlen], has_us, name_kind)
        } else {
            let (vb, s) = trim_slice(&buf[voff..voff + vlen], voff);
            let value_ok = if vb.len() <= 16 && s + 16 <= buf.len() {
                let chunk: &[u8; 16] = buf[s..s + 16].try_into().unwrap();
                let mask = &LEN_MASK_16[vb.len()];
                let mut bad = [0u8; 16];
                for i in 0..16 {
                    bad[i] = chunk[i].wrapping_sub(0x20).saturating_sub(0x5e) & mask[i];
                }
                u128::from_ne_bytes(bad) == 0 || value_control_free_scalar(vb)
            } else {
                value_control_free(vb)
            };
            if !value_ok {
                return Err(framing.deferred_host_or(buf, SecureError::MalformedHeaderValue));
            }
            let (has_us, name_kind) = match classify_name_core::<true>(buf, noff, nlen) {
                Ok(pair) => pair,
                Err(e) => return Err(framing.deferred_host_or(buf, e)),
            };
            (Span { off: s as u32, len: vb.len() as u32 }, vb, has_us, name_kind)
        };
        // Framing: inline first-Host deferral, common Connection, single valid
        // 1..=19-digit Content-Length, and HTTP/1.1 Transfer-Encoding: chunked;
        // outline all remaining framing headers to a single cold helper.
        if name_kind != NameKind::Other || has_us {
            if !has_us {
                let handled = match name_kind {
                    NameKind::Host => {
                        if (framing.flags & (FS_RESPONSE | FS_SEEN_HOST)) == 0 {
                            framing.flags |= FS_SEEN_HOST | FS_HOST_UNCHECKED;
                            framing.host_span = val_span;
                            true
                        } else {
                            (framing.flags & FS_RESPONSE) != 0
                        }
                    }
                    NameKind::Connection => is_common_connection_value(val_bytes),
                    NameKind::ContentLength => framing.try_fast_cl(val_bytes),
                    NameKind::TransferEncoding => framing.try_fast_te(val_bytes, version),
                    NameKind::Other | NameKind::Upgrade | NameKind::Http2Settings => false,
                };
                if handled {
                    continue;
                }
            }
            framing.apply_framing_cold(buf, &buf[noff..noff + nlen], val_bytes, val_span, version, (has_us, name_kind))?;
        }
    }
    if check_crlf {
        if let Some(last) = headers.last() {
            let j = last.value.off as usize + last.value.len as usize;
            if !(j + 3 < buf.len() && buf[j] == b'\r' && buf[j + 1] == b'\n' && buf[j + 2] == b'\r' && buf[j + 3] == b'\n') {
                if let Err(e) = check_blank_line_strict_slow(buf, j) {
                    return Err(framing.deferred_host_or(buf, e));
                }
            }
        }
    }
    framing.finish_with_method_bytes(buf, method_bytes, path, version, status)
}
/// Fail-closed response header validator over already-parsed spans.
/// Always enforces full OWS trimming, value control-byte checks,
/// RFC 9110 tchar header-name validation, strict CRLF checks (per
/// `config.strict_crlf`), and all response framing rules. It does NOT
/// require Host and does no absolute-form matching, because Host is a
/// request header. Caller MUST pass the actual response `version` (0 for
/// HTTP/1.0, 1 for HTTP/1.1 — HTTP/1.0 with Transfer-Encoding is
/// rejected) and `status`: if `None`, the 1xx/204/304 body check is
/// skipped and remains caller responsibility.
#[inline]
pub fn validate_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<false>(buf, headers, config, SecureKind::Response { status }, version)
}
/// Response validation over header spans already syntax-validated by
/// `marbhttp-header`'s parser in the same call (skips redundant OWS
/// trimming, value control-byte, tchar, and CRLF re-checks while
/// enforcing all response framing rules). Prefer `validate_response_headers`
/// for any caller-supplied or untrusted spans.
#[inline]
pub fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<true>(buf, headers, config, SecureKind::Response { status }, version)
}
/// Request validation over already-parsed header spans. `trusted`
/// must be true ONLY when the headers come directly from
/// marbhttp-header's syntax parser in the same call (it already trimmed
/// OWS, rejected value controls, and validated names as tchar, so
/// re-checking them is a second pass over the same bytes); any other
/// caller passes false and gets the full checks. Framing checks are
/// never skipped; with trusted=true the caller asserts the spans are
/// syntax-validated, and a forged non-tchar name passed with
/// trusted=true is a caller contract violation, not a validator gap.
#[deprecated(since = "0.1.1", note = "use validate_request_headers_strict or validate_preparsed_request_headers")]
#[inline]
pub fn validate_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>, trusted: bool) -> Result<SecureMetadata, SecureError> {
    let kind = SecureKind::Request { method, path };
    if trusted {
        validate_headers_loop::<true>(buf, headers, config, kind, version)
    } else {
        validate_headers_loop::<false>(buf, headers, config, kind, version)
    }
}
/// Fail-closed request validation over already-parsed header spans.
/// Always enforces full OWS trimming, value control-byte checks,
/// RFC 9110 tchar header-name validation, strict CRLF checks (per
/// `config.strict_crlf`), and all framing rules.
#[inline]
pub fn validate_request_headers_strict(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<false>(buf, headers, config, SecureKind::Request { method, path }, version)
}
/// Request validation over header spans already syntax-validated by
/// `marbhttp-header`'s parser in the same call (skips redundant OWS
/// trimming, value control-byte, tchar, and CRLF re-checks while
/// enforcing all framing rules). Prefer `validate_request_headers_strict`
/// for any caller-supplied or untrusted spans.
#[inline]
pub fn validate_preparsed_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<true>(buf, headers, config, SecureKind::Request { method, path }, version)
}
#[cfg(all(test, not(feature = "std")))]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use std::{format, println, string::String, vec, vec::Vec};
    fn cfg() -> SecureConfig { SecureConfig::default() }
    // Build raw (untrimmed) header spans for a buffer with either CRLF or bare LF line endings.
    fn split(buf: &[u8]) -> Vec<Header> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() {
            let lf = buf[pos..].iter().position(|&b| b == b'\n').map(|i| pos + i).unwrap_or(buf.len());
            let end = if lf > pos && buf[lf - 1] == b'\r' { lf - 1 } else { lf };
            let line = &buf[pos..end];
            if line.is_empty() { break; }
            if pos > 0 {
                if let Some(c) = line.iter().position(|&b| b == b':') {
                    out.push(Header {
                        name: Span { off: pos as u32, len: c as u32 },
                        value: Span { off: (pos + c + 1) as u32, len: (line.len() - c - 1) as u32 },
                    });
                }
            }
            pos = if lf < buf.len() { lf + 1 } else { buf.len() };
        }
        out
    }
    fn split_trimmed(buf: &[u8]) -> Vec<Header> {
        split(buf).into_iter().map(|h| {
            let (off, len) = trim_span(buf, h.value.off as usize, h.value.len as usize);
            Header { name: h.name, value: Span { off: off as u32, len: len as u32 } }
        }).collect()
    }
    fn req_line_spans(buf: &[u8]) -> (Span, Span) {
        let sp1 = buf.iter().position(|&b| b == b' ').unwrap();
        let sp2 = buf[sp1 + 1..].iter().position(|&b| b == b' ').unwrap() + sp1 + 1;
        (Span { off: 0, len: sp1 as u32 }, Span { off: (sp1 + 1) as u32, len: (sp2 - sp1 - 1) as u32 })
    }
    fn req_with(buf: &[u8], config: &SecureConfig, version: u8) -> Result<SecureMetadata, SecureError> {
        let (method, path) = req_line_spans(buf);
        validate_request_headers_strict(buf, &split(buf), config, Some(path), version, Some(method))
    }
    fn req(buf: &[u8]) -> Result<SecureMetadata, SecureError> { req_with(buf, &cfg(), 1) }
    fn req_preparsed(buf: &[u8], config: &SecureConfig) -> Result<SecureMetadata, SecureError> {
        let (method, path) = req_line_spans(buf);
        validate_preparsed_request_headers(buf, &split_trimmed(buf), config, Some(path), 1, Some(method))
    }
    fn feed_req(buf: &[u8], config: &SecureConfig) -> Result<SecureMetadata, SecureError> {
        let (method, path) = req_line_spans(buf);
        let mut st = FramingState::new(config);
        for h in split_trimmed(buf) { st.header(buf, h.name, h.value, 1, true); }
        st.finish(buf, Some(method), Some(path), 1, None)
    }
    fn feed_response(buf: &[u8], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        let mut st = FramingState::new_response(config);
        for h in split_trimmed(buf) { st.header(buf, h.name, h.value, version, true); }
        st.finish(buf, None, None, version, status)
    }
    fn resp(buf: &[u8], version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        validate_response_headers(buf, &split(buf), &cfg(), version, status)
    }
    fn host_req(h: &[u8]) -> Vec<u8> {
        let mut b = b"GET /x HTTP/1.1\r\nHost: ".to_vec();
        b.extend_from_slice(h);
        b.extend_from_slice(b"\r\n\r\n");
        b
    }
    #[test]
    fn common_framing_rejections() {
        let cases: &[(&[u8], SecureError)] = &[
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", SecureError::DuplicateContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::DuplicateTransferEncoding),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::ContentLengthAndTransferEncoding),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\n\r\n", SecureError::MalformedTransferEncoding),
            (b"GET /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n", SecureError::MissingHost),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", SecureError::DuplicateHost),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_Custom: v\r\n\r\n", SecureError::UnderscoreInHeaderName),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nBad;Name: v\r\n\r\n", SecureError::MalformedHeaderName),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\n: v\r\n\r\n", SecureError::MalformedHeaderName),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nX: a\x01b\r\n\r\n", SecureError::MalformedHeaderValue),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 12x\r\n\r\n", SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a..b\r\n\r\n", SecureError::MalformedHost),
        ];
        for &(b, expected) in cases {
            assert_eq!(req(b).unwrap_err(), expected, "{:?}", String::from_utf8_lossy(b));
        }
        assert_eq!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", &cfg(), 0).unwrap_err(), SecureError::MalformedTransferEncoding);
        assert_eq!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent_Length: 5\r\n\r\n", &cfg().with_strict_no_underscores(false), 1).unwrap_err(), SecureError::UnderscoreInHeaderName);
    }
    #[test]
    fn valid_request_metadata() { let m = req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 42\r\n\r\n").unwrap(); assert_eq!(m.content_length, Some(42)); assert!(!m.is_chunked); assert!(m.host.is_some()); }
    #[test]
    fn request_target_mismatch_rejected() { assert_eq!(req(b"GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n").unwrap_err(), SecureError::HostAuthorityMismatch); }
    #[test]
    fn response_validator_no_host_and_status_body() { let b = b"GET /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n"; assert!(resp(b, 1, Some(200)).is_ok()); assert_eq!(resp(b, 1, Some(204)).unwrap_err(), SecureError::UnexpectedBody); }
    #[test]
    fn post_without_body_length_ok() { let m = req(b"POST /x HTTP/1.1\r\nHost: a.com\r\n\r\n").unwrap(); assert_eq!(m.content_length, None); assert!(!m.is_chunked); }
    #[test]
    fn put_without_body_length_ok() { let m = req(b"PUT /x HTTP/1.1\r\nHost: a.com\r\n\r\n").unwrap(); assert_eq!(m.content_length, None); assert!(!m.is_chunked); }
    #[test]
    fn empty_port_host_accepted() { assert!(req(b"GET /x HTTP/1.1\r\nHost: a.com:\r\n\r\n").is_ok()); assert!(req(b"GET /x HTTP/1.1\r\nHost: [::1]:\r\n\r\n").is_ok()); }
    #[test]
    fn connect_empty_port_rejected() { assert_eq!(req(b"CONNECT a.com: HTTP/1.1\r\nHost: a.com:\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget); }
    #[test]
    fn absolute_empty_port_matches_host() { assert!(req(b"GET http://a.com:/x HTTP/1.1\r\nHost: a.com\r\n\r\n").is_ok()); assert!(req(b"GET http://a.com/x HTTP/1.1\r\nHost: a.com:\r\n\r\n").is_ok()); }
    #[test]
    fn upgrade_metadata_and_h2c_signal() {
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\n\r\n";
        let m = req(b).unwrap();
        assert_eq!(m.upgrade.map(|sp| sp.as_slice(b)), Some(&b"websocket"[..]));
        assert!(!m.h2c_upgrade);
        assert!(req(b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n").unwrap().h2c_upgrade);
        assert!(!req(b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket, H2C\r\n\r\n").unwrap().h2c_upgrade);
        let m = req(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n").unwrap();
        assert_eq!(m.upgrade, None); assert!(!m.h2c_upgrade);
    }
    #[test]
    fn browser_target_chars_gated_by_config() {
        let on = cfg().with_allow_browser_target(true);
        for t in ["/search?q=a[0]", "/a|b", "/x{y}", "/a^b", "/a`b", "/a\"b", "/a<b>", "/a\\b"] {
            let b = format!("GET {t} HTTP/1.1\r\nHost: a.com\r\n\r\n").into_bytes();
            assert_eq!(req(&b).unwrap_err(), SecureError::MalformedRequestTarget, "default rejects {t}");
            assert!(req_with(&b, &on, 1).is_ok(), "knob accepts {t}");
        }
        assert!(req_with(b"GET http://a.com/s?q=[1] HTTP/1.1\r\nHost: a.com\r\n\r\n", &on, 1).is_ok());
        for t in ["/a#b", "/a\tb", "//evil.com/x"] {
            let b = format!("GET {t} HTTP/1.1\r\nHost: a.com\r\n\r\n").into_bytes();
            assert_eq!(req_with(&b, &on, 1).unwrap_err(), SecureError::MalformedRequestTarget, "knob still rejects {t:?}");
        }
    }
    #[test]
    fn target_too_large() { let b = b"GET /index.html HTTP/1.1\r\nHost: a.com\r\n\r\n"; assert_eq!(req_with(b, &cfg().with_max_target(4), 1).unwrap_err(), SecureError::TargetTooLarge); assert!(req(b).is_ok()); }
    #[test]
    fn post_with_content_length_zero_ok() { assert_eq!(req(b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n").unwrap().content_length, Some(0)); }
    #[test]
    fn post_with_chunked_ok() { assert!(req(b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap().is_chunked); }
    #[test]
    fn get_without_body_length_ok() { assert!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n").is_ok()); }
    #[test]
    fn forged_version_rejected() {
        for v in [2u8, 3, 255] {
            assert_eq!(
                req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &cfg(), v),
                Err(SecureError::Parse(ParseError::Invalid)),
                "request version={v}"
            );
            assert_eq!(
                resp(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", v, Some(200)),
                Err(SecureError::Parse(ParseError::Invalid)),
                "response version={v}"
            );
        }
    }
    #[test]
    fn limits_too_large() { assert_eq!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", &cfg().with_max_name(2), 1).unwrap_err(), SecureError::TooLarge); }
    #[test]
    fn value_control_free_all_bytes() { for b in 0u8..=255 { let v = [b]; let expect = b == 9 || (b > 31 && b != 127); assert_eq!(value_control_free(&v), expect, "byte {b}"); } assert!(value_control_free(b"abcdefgh")); }
    #[test]
    fn connect_with_body_rejected() { assert_eq!(req(b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n").unwrap_err(), SecureError::UnexpectedBody); }
    #[test]
    fn unknown_method_rejected() {
        for b in [b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), b"get /x HTTP/1.1\r\nHost: a.com\r\n\r\n", b"DELEXY /x HTTP/1.1\r\nHost: a.com\r\n\r\n"] {
            assert_eq!(req(b).unwrap_err(), SecureError::UnknownMethod, "{:?}", b);
        }
        for b in [b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), b"DELETE /x HTTP/1.1\r\nHost: a.com\r\n\r\n"] {
            assert!(req(b).is_ok(), "{:?}", b);
        }
    }
    #[test]
    fn non_ascii_target_rejected() {
        assert_eq!(req(b"GET /caf\xc3 HTTP/1.1\r\nHost: a.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(req(b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
        assert!(req(b"GET /caf%C3%A9 HTTP/1.1\r\nHost: a.com\r\n\r\n").is_ok());
    }
    #[test]
    fn pchar_target_rejected() {
        for b in [&b"GET /a\\b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a\"b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a<b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a{b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a|b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a^b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a`b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a%zz HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a% HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a%2 HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a%2G HTTP/1.1\r\nHost: a.com\r\n\r\n"[..]] { assert_eq!(req(b).unwrap_err(), SecureError::MalformedRequestTarget, "{:?}", b); }
        assert_eq!(req(b"GET http://example.com/a\\b HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(req(b"GET http://example.com/a%zz HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
    }
    #[test]
    fn pchar_target_accepted() {
        for b in [&b"GET /a%20b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /%D8%A7 HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a:b@c~d HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a/b?x=1&y=2 HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a?b?c HTTP/1.1\r\nHost: a.com\r\n\r\n"[..]] { assert!(req(b).is_ok(), "{:?}", b); }
    }
    #[test]
    fn ambiguous_ip_host_rejected() {
        for h in [&b"0177.0.0.1"[..], b"0x7f.0.0.1", b"2130706433", b"127.1", b"127.0.1", b"0x7f000001", b"0x7f.1", b"0177.0.0.1.", b"0177.0.0.1:80", b"0", b"01"] {
            assert_eq!(req(&host_req(h)).unwrap_err(), SecureError::MalformedHost, "{:?}", h);
        }
    }
    #[test]
    fn ambiguous_ip_host_accepted() {
        for h in [&b"127.0.0.1"[..], b"1.2.3.4", b"0.0.0.0", b"255.255.255.255", b"127.0.0.1:80", b"dead.beef", b"example.com", b"[::ffff:01.2.3.4]", b"example.com."] {
            assert!(req(&host_req(h)).is_ok(), "{:?}", h);
        }
    }
    #[test]
    fn ends_in_number_host_rejected() {
        for h in [&b"example.123"[..], b"example.123.", b"example.123:80", b"a.0x7f", b"foo.999", b"123.example.456", b"127.0.0.256", b"1.2.3.4.5", b"018.0.0.1"] {
            assert_eq!(req(&host_req(h)).unwrap_err(), SecureError::MalformedHost, "{:?}", h);
        }
        for h in [&b"123.example.com"[..], b"example.123.com", b"a1.example"] {
            assert!(req(&host_req(h)).is_ok(), "{:?}", h);
        }
    }
    #[test]
    fn ambiguous_ip_authority_rejected() {
        assert_eq!(req(b"GET http://0177.0.0.1/ HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(req(b"CONNECT 0177.0.0.1:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
        assert!(req(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").is_ok());
    }
    #[test]
    fn content_length_cap() {
        assert!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9223372036854775807\r\n\r\n").is_ok());
        assert_eq!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9223372036854775808\r\n\r\n").unwrap_err(), SecureError::ContentLengthTooLarge);
        assert_eq!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 18446744073709551615\r\n\r\n").unwrap_err(), SecureError::ContentLengthTooLarge);
        let c = cfg().with_max_content_length(10);
        assert_eq!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 11\r\n\r\n", &c, 1).unwrap_err(), SecureError::ContentLengthTooLarge);
        assert!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\n\r\n", &c, 1).is_ok());
    }
    #[test]
    fn allow_any_method() {
        let c = cfg().with_allow_any_method(true);
        for buf in [b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), b"QUERY /x HTTP/1.1\r\nHost: a.com\r\n\r\n", b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n"] {
            assert!(req_with(buf, &c, 1).is_ok(), "{:?}", buf);
        }
        assert_eq!(req(b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n").unwrap_err(), SecureError::UnknownMethod);
        let bad = b"GE\x01T /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        assert_eq!(req_with(bad, &c, 1).unwrap_err(), SecureError::MalformedMethod);
        assert_eq!(req(bad).unwrap_err(), SecureError::UnknownMethod);
    }
    #[test]
    fn default_port_equivalence() {
        for b in [
            b"GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
            b"GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET https://example.com/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            b"GET HTTP://EXAMPLE.COM:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ] { assert!(req(b).is_ok(), "{:?}", b); }
        for b in [
            b"GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
            b"GET http://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET https://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ] { assert_eq!(req(b).unwrap_err(), SecureError::HostAuthorityMismatch, "{:?}", b); }
    }
    #[test]
    fn connection_framing_rejected() {
        for b in [&b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: Content-Length\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: Transfer-Encoding\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, Content-Length\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: CONTENT-LENGTH\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nConnection: Content-Length\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: Host\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive, host\r\n\r\n"[..]] { assert_eq!(req(b).unwrap_err(), SecureError::ConnectionListsFramingHeader, "{:?}", b); }
        assert_eq!(resp(b"HTTP/1.1 200 OK\r\nConnection: Host\r\nContent-Length: 5\r\n\r\n", 1, Some(200)).unwrap_err(), SecureError::ConnectionListsFramingHeader);
        for b in [&b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\n\r\n"[..], &b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: XContent-Length\r\n\r\n"[..]] { assert!(req(b).is_ok(), "{:?}", b); }
        assert_eq!(resp(b"HTTP/1.1 200 OK\r\nConnection: Content-Length\r\nContent-Length: 5\r\n\r\n", 1, Some(200)).unwrap_err(), SecureError::ConnectionListsFramingHeader);
    }
    #[test]
    fn connection_header_is_legal_to_parse() {
        assert!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\n\r\n").is_ok());
    }

    // Independent multi-pass reference oracle for `host_valid` differential testing.
    fn ref_parse_ip_part(part: &[u8]) -> Option<(u64, bool)> {
        let (radix, digits, plain_dec) = if part.len() >= 2 && part[0] == b'0' && (part[1] | 0x20) == b'x' {
            if part.len() == 2 { return None; }
            (16, &part[2..], false)
        } else if part.len() > 1 && part[0] == b'0' {
            (8, part, false)
        } else {
            (10, part, true)
        };
        let mut v = 0u64;
        for &b in digits {
            let d = (b as char).to_digit(radix)? as u64;
            v = v.checked_mul(radix as u64)?.checked_add(d)?;
        }
        Some((v, plain_dec))
    }
    fn ref_host_is_ambiguous_ip(host: &[u8]) -> bool {
        let parts: Vec<&[u8]> = host.split(|&b| b == b'.').collect();
        if parts.len() > 4 || parts.iter().any(|p| p.is_empty()) { return false; }
        let mut vals = [0u64; 4];
        let mut all_dec = true;
        for (i, p) in parts.iter().enumerate() {
            let (v, dec) = match ref_parse_ip_part(p) { Some(x) => x, None => return false };
            vals[i] = v;
            all_dec &= dec;
        }
        let n = parts.len();
        vals[..n - 1].iter().all(|&v| v <= 255)
            && vals[n - 1] < 256u64.pow((5 - n) as u32)
            && !(n == 4 && all_dec)
    }
    fn ref_host_valid(value: &[u8]) -> bool {
        if value.is_empty() || value.len() > 255 || !value.iter().all(|&b| HOST_CHARS[b as usize]) { return false; }
        if value[0] == b'[' {
            let close = match value.iter().position(|&b| b == b']') { Some(c) if c > 1 => c, _ => return false };
            if !ipv6_valid(&value[1..close]) { return false; }
            return close + 1 == value.len() || (value[close + 1] == b':' && parse_port(&value[close + 2..]));
        }
        if value.iter().any(|&b| b == b'[' || b == b']') { return false; }
        let (host, port) = match value.iter().position(|&b| b == b':') {
            Some(c) => (&value[..c], Some(&value[c + 1..])),
            None => (value, None),
        };
        if let Some(p) = port { if p.contains(&b':') || !parse_port(p) { return false; } }
        if host.is_empty() { return false; }
        let host = if host.len() > 1 && host[host.len() - 1] == b'.' { &host[..host.len() - 1] } else { host };
        if ref_host_is_ambiguous_ip(host) { return false; }
        let last = match host.iter().rposition(|&b| b == b'.') { Some(d) => &host[d + 1..], None => host };
        let last_num = ref_parse_ip_part(last).is_some()
            || (!last.is_empty() && last.iter().all(|b| b.is_ascii_digit()))
            || (last.len() >= 2 && last[0] == b'0' && (last[1] | 0x20) == b'x');
        if last_num {
            let parts: Vec<&[u8]> = host.split(|&b| b == b'.').collect();
            let canonical = parts.len() == 4 && parts.iter().all(|p| {
                !p.is_empty() && p.len() <= 3 && p.iter().all(|b| b.is_ascii_digit())
                    && (p.len() == 1 || p[0] != b'0')
                    && p.iter().fold(0u32, |a, b| a * 10 + (b - b'0') as u32) <= 255
            });
            if !canonical { return false; }
        }
        for label in host.split(|&b| b == b'.') {
            if label.is_empty() || label.len() > 63 { return false; }
            let mut i = 0;
            while i < label.len() {
                if label[i] == b'%' {
                    if i + 2 >= label.len() || !label[i + 1].is_ascii_hexdigit() || !label[i + 2].is_ascii_hexdigit() { return false; }
                    i += 3;
                } else { i += 1; }
            }
        }
        true
    }

    #[test]
    #[allow(deprecated)]
    fn secure_error_implements_display_and_core_error() {
        fn assert_error<E: core::error::Error + core::fmt::Display>(e: &E) -> String { format!("{e}") }
        for pe in [ParseError::Incomplete, ParseError::Invalid, ParseError::TooManyHeaders] {
            let msg = assert_error(&pe);
            assert!(!msg.is_empty() && msg != format!("{pe:?}"));
            assert!(core::error::Error::source(&pe).is_none());
            let wrapped = SecureError::Parse(pe);
            assert_eq!(assert_error(&wrapped), msg);
            assert_eq!(format!("{}", core::error::Error::source(&wrapped).unwrap()), msg);
        }
        let variants = [
            SecureError::Parse(ParseError::Invalid), SecureError::TooLarge, SecureError::DuplicateContentLength,
            SecureError::DuplicateTransferEncoding, SecureError::ContentLengthAndTransferEncoding, SecureError::DuplicateHost,
            SecureError::MissingHost, SecureError::MissingBodyLength, SecureError::UnknownMethod, SecureError::MalformedMethod,
            SecureError::HostAuthorityMismatch, SecureError::UnderscoreInHeaderName, SecureError::MalformedContentLength,
            SecureError::ContentLengthTooLarge, SecureError::MalformedTransferEncoding, SecureError::MalformedHost,
            SecureError::MalformedRequestTarget, SecureError::MalformedHeaderName, SecureError::MalformedHeaderValue,
            SecureError::BareLineEnding, SecureError::UnexpectedBody, SecureError::TooManyLeadingEmptyLines,
            SecureError::ConnectionListsFramingHeader, SecureError::TargetTooLarge,
        ];
        assert_eq!(variants.len(), 24);
        for err in variants {
            let msg = assert_error(&err);
            assert!(!msg.is_empty() && msg != format!("{err:?}"));
            assert_eq!(core::error::Error::source(&err).is_some(), matches!(err, SecureError::Parse(_)));
        }
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_validate_request_headers_shim_matches_split_apis() {
        let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs = split(b);
        let path = Some(Span { off: 4, len: 2 });
        let method = Some(Span { off: 0, len: 3 });
        assert_eq!(
            validate_request_headers(b, &hs, &cfg(), path, 1, method, false),
            validate_request_headers_strict(b, &hs, &cfg(), path, 1, method)
        );
        assert_eq!(
            validate_request_headers(b, &hs, &cfg(), path, 1, method, true),
            validate_preparsed_request_headers(b, &hs, &cfg(), path, 1, method)
        );
        // Verify FramingState derives Clone and Debug.
        let fs = FramingState::new(&cfg());
        let fs_clone = fs.clone();
        assert!(!format!("{fs_clone:?}").is_empty());
    }

    #[test]
    fn host_numeric_final_label_must_be_canonical_ipv4() {
        // Ends-in-a-number hosts that are not canonical IPv4.
        for h in [&b"1.2.3.4.5"[..], b"1.2.3.256", b"256.1.1.1", b"1a.2.3.4", b"018.0.0.1", b"example.123", b"1.2.3.4.5:80", b"999.1.1.1", b"a.0x10"] { assert!(!host_valid(h), "{:?}", String::from_utf8_lossy(h)); assert!(!ref_host_valid(h), "ref {:?}", String::from_utf8_lossy(h)); }
        // Canonical IPv4 and ordinary names still pass.
        for h in [&b"1.2.3.4"[..], b"1.2.3.4:8080", b"1.2.3.4.", b"0.0.0.0", b"255.255.255.255", b"123.example.com", b"example.com", b"3com.example", b"a1.example"] { assert!(host_valid(h), "{:?}", String::from_utf8_lossy(h)); assert!(ref_host_valid(h), "ref {:?}", String::from_utf8_lossy(h)); }
    }

    #[test]
    fn host_valid_matches_reference_on_random_hosts() {
        let chars: &[u8] = b"0123456789abcdefxX.:[]%-_aAzZ";
        let mut st = 0x243F6A8885A308D3u64;
        let mut diffs = 0u32;
        for _ in 0..200_000 {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let len = ((st >> 33) % 40) as usize;
            let mut h = Vec::with_capacity(len);
            for _ in 0..len { st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); h.push(chars[((st >> 33) as usize) % chars.len()]); }
            if host_valid(&h) != ref_host_valid(&h) { diffs += 1; if diffs <= 5 { println!("DIFF host={:?} new={} ref={}", String::from_utf8_lossy(&h), host_valid(&h), ref_host_valid(&h)); } }
        }
        assert_eq!(diffs, 0);
    }

    #[test]
    fn value_control_free_swar_positions_and_lengths() {
        assert!(value_control_free(b""));
        for len in (0..=96).chain([217, 231]) {
            let base = vec![b'a'; len];
            assert!(value_control_free(&base), "printable len={len}");
            for pos in 0..len {
                // TAB and obs-text (>=0x80) must be accepted at every position.
                for ok_byte in [b'\t', 0x20, 0x7e, 0x80, 0xff] {
                    let mut v = base.clone();
                    v[pos] = ok_byte;
                    assert!(value_control_free(&v), "ok byte {ok_byte:#x} at {pos}/{len}");
                }
                // Controls (<0x20 except TAB) and 0x7f must be rejected at every position.
                for bad_byte in [0x00, 0x01, 0x08, 0x0a, 0x0d, 0x1f, 0x7f] {
                    let mut v = base.clone();
                    v[pos] = bad_byte;
                    assert!(!value_control_free(&v), "bad byte {bad_byte:#x} at {pos}/{len}");
                }
            }
        }
        // Exhaustive 0..=255 parity against value_control_free_scalar across lengths 0..=65
        // covering <8, 8..16, 16, 17, 31, 32, 33, 47, 48, 64, 65 boundaries.
        for len in 1..=65usize {
            let positions: &[usize] = if len <= 17 || matches!(len, 31 | 32 | 33 | 47 | 48 | 64 | 65) {
                &[0, len / 2, len - 1]
            } else {
                &[0, len - 1]
            };
            for &pos in positions {
                for b in 0u8..=255 {
                    let mut v = vec![b'x'; len];
                    v[pos] = b;
                    assert_eq!(
                        value_control_free(&v),
                        value_control_free_scalar(&v),
                        "parity mismatch for byte {b:#x} at {pos}/{len}"
                    );
                }
            }
        }
        // Exhaustive 0..=255 at every offset inside 8-byte, 16-byte, and 32-byte slices.
        for len in [8usize, 16, 32] {
            for pos in 0..len {
                for b in 0u8..=255 {
                    let mut v = vec![b'x'; len];
                    v[pos] = b;
                    assert_eq!(
                        value_control_free(&v),
                        value_control_free_scalar(&v),
                        "parity mismatch for byte {b:#x} at {pos}/{len}"
                    );
                }
            }
        }
    }

    #[test]
    fn strict_short_value_masked_and_near_eof() {
        let cfg_relaxed_crlf = cfg().with_strict_crlf(false);
        let cases: &[(u8, bool)] = &[
            (b'A', true),
            (b' ', true),
            (b'~', true),
            (b'\t', true),
            (0x80, true),
            (0xff, true),
            (0x00, false),
            (0x01, false),
            (0x0a, false),
            (0x0d, false),
            (0x1f, false),
            (0x7f, false),
        ];
        // Lengths covering empty, 1, 7, 8, 15, 16 (masked fast path), and 17 (fallback).
        for &len in &[0usize, 1, 7, 8, 15, 16, 17] {
            // Mid-buffer: trailing poison controls immediately after value must be masked out.
            for trailing in [&b"\x00\x7f\x01\r\n\r\n                "[..], &b""[..]] {
                let mut buf = b"X-Val: ".to_vec();
                let voff = buf.len();
                buf.extend(core::iter::repeat_n(b'a', len));
                buf.extend_from_slice(trailing);
                let hdrs = [Header {
                    name: Span { off: 0, len: 5 },
                    value: Span { off: voff as u32, len: len as u32 },
                }];
                assert!(
                    validate_response_headers(&buf, &hdrs, &cfg_relaxed_crlf, 1, Some(200)).is_ok(),
                    "valid len={len} trailing_len={}",
                    trailing.len()
                );
                if len == 0 {
                    continue;
                }
                for &(byte, expect_ok) in cases {
                    // Skip SP/TAB at endpoints when len==1 because trim_slice trims them.
                    let positions: &[usize] = if len == 1 { &[0] } else { &[0, len / 2, len - 1] };
                    for &pos in positions {
                        let mut b2 = buf.clone();
                        b2[voff + pos] = byte;
                        let res = validate_response_headers(&b2, &hdrs, &cfg_relaxed_crlf, 1, Some(200));
                        if expect_ok {
                            assert!(res.is_ok(), "ok byte {byte:#x} at {pos}/{len} trailing={}", trailing.len());
                        } else {
                            assert_eq!(
                                res.unwrap_err(),
                                SecureError::MalformedHeaderValue,
                                "bad byte {byte:#x} at {pos}/{len} trailing={}",
                                trailing.len()
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn parse_content_length_edge_cases() {
        assert_eq!(parse_content_length(b""), None);
        assert_eq!(parse_content_length(b"0"), Some(0));
        assert_eq!(parse_content_length(b"9"), Some(9));
        assert_eq!(parse_content_length(b"1048576"), Some(1_048_576));
        assert_eq!(parse_content_length(b"9999999999999999999"), Some(9_999_999_999_999_999_999));
        assert_eq!(parse_content_length(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_content_length(b"18446744073709551616"), None);
        assert_eq!(parse_content_length(b"0000000000000000000042"), Some(42));
        for len in 1..=22 {
            for pos in 0..len {
                for bad in [b'/', b':', b' ', b'a', 0xff] {
                    let mut v = vec![b'0'; len];
                    v[pos] = bad;
                    assert_eq!(parse_content_length(&v), None, "bad {bad:#x} at {pos}/{len}");
                }
            }
        }
    }

    #[test]
    fn host_valid_swar_chunk_boundaries() {
        // Test dots and double-dots at and across 8-byte SWAR boundaries (7/8, 15/16, 23/24, 31/32).
        for len in 1..=65 {
            let mut h = vec![b'a'; len];
            assert_eq!(host_valid(&h), ref_host_valid(&h), "plain len={len}");
            // Trailing dot at every length
            h[len - 1] = b'.';
            assert_eq!(host_valid(&h), ref_host_valid(&h), "trailing dot len={len}");
            // Slash inside 0x2d..=0x39 must always be rejected
            for pos in 0..len {
                let mut hs = vec![b'a'; len];
                hs[pos] = b'/';
                assert!(!host_valid(&hs), "slash at {pos}/{len}");
                assert!(!ref_host_valid(&hs), "ref slash at {pos}/{len}");
            }
        }
        // Adjacent dots across chunk boundaries
        for boundary in [7usize, 15, 23, 31] {
            let mut h = vec![b'a'; boundary + 4];
            h[boundary] = b'.';
            h[boundary + 1] = b'.';
            assert!(!host_valid(&h), "double dot at {boundary}");
            assert!(!ref_host_valid(&h), "ref double dot at {boundary}");
        }
        // Digit-led final label after boundary dot (plain and host:port)
        for boundary in [7usize, 15, 23, 31] {
            let mut h = vec![b'a'; boundary + 4];
            h[boundary] = b'.';
            h[boundary + 1] = b'1';
            h[boundary + 2] = b'2';
            h[boundary + 3] = b'3';
            assert!(!host_valid(&h), "numeric final label at {boundary}");
            assert!(!ref_host_valid(&h), "ref numeric final label at {boundary}");
            h.extend_from_slice(b":443");
            assert!(!host_valid(&h), "numeric final label host:port at {boundary}");
            assert!(!ref_host_valid(&h), "ref numeric final label host:port at {boundary}");
        }
        // host:port across 8/16/24/32/63/64B boundaries, slash injection, and double dots.
        for len in [7usize, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32, 63, 64] {
            let mut hp = vec![b'a'; len];
            hp.extend_from_slice(b":443");
            assert_eq!(host_valid(&hp), ref_host_valid(&hp), "host:port len={len}");
            if matches!(len, 8 | 16 | 24) {
                for pos in 0..len {
                    let mut hs = hp.clone();
                    hs[pos] = b'/';
                    assert!(!host_valid(&hs) && !ref_host_valid(&hs), "host:port slash at {pos}/{len}");
                }
            }
        }
        for boundary in [7usize, 15, 23] {
            let mut hp = vec![b'a'; boundary + 4];
            hp[boundary] = b'.';
            hp[boundary + 1] = b'.';
            hp.extend_from_slice(b":8080");
            assert!(!host_valid(&hp) && !ref_host_valid(&hp), "host:port double dot at {boundary}");
        }
        // Non-ASCII bytes in swar_plain_host_word_branchless must always force bad != 0.
        for b in [0x80u8, 0xae, 0xaf, 0xb0, 0xfe, 0xff] {
            for lane in 0..8 {
                let mut w = *b"abcdefgh";
                w[lane] = b;
                let (bad, _) = swar_plain_host_word_branchless(u64::from_le_bytes(w));
                assert_ne!(bad, 0, "non-ASCII {b:#x} at lane {lane}");
            }
        }
    }

    #[test]
    fn pchar_path_query_swar_boundaries() {
        for len in 1..=64 {
            let mut p = vec![b'a'; len];
            p[0] = b'/';
            assert!(pchar_path_query(&p, false), "plain path len={len}");
            for pos in 1..len {
                for bad in [b'#', b' ', b'\t', 0x1f, 0x7f, 0x80, 0xff] {
                    let mut pb = p.clone();
                    pb[pos] = bad;
                    assert!(!pchar_path_query(&pb, false), "bad {bad:#x} at {pos}/{len}");
                    assert!(!pchar_path_query(&pb, true), "browser bad {bad:#x} at {pos}/{len}");
                }
                // Rare PCHAR bytes outside the 16-byte fast-path set must still be accepted via scalar fallback.
                for rare in *b"!$@~" {
                    let mut pr = p.clone();
                    pr[pos] = rare;
                    assert!(pchar_path_query(&pr, false), "rare pchar {rare:#x} at {pos}/{len}");
                }
                // Browser-extra char rejected when browser=false, accepted when browser=true.
                let mut pe = p.clone();
                pe[pos] = b'[';
                assert!(!pchar_path_query(&pe, false), "extra '[' at {pos}/{len}");
                assert!(pchar_path_query(&pe, true), "browser extra '[' at {pos}/{len}");
            }
        }
        // Exhaustive 0..=255 parity against pchar_path_query_scalar for both browser=false and browser=true
        // across lengths 0..=65 (covering 16B, 32B, and overlapping tail boundaries).
        assert_eq!(pchar_path_query(b"", false), pchar_path_query_scalar(b"", false));
        assert_eq!(pchar_path_query(b"", true), pchar_path_query_scalar(b"", true));
        for len in 1..=65usize {
            let check_all_pos = matches!(len, 1 | 15 | 16 | 17 | 31 | 32 | 33);
            if check_all_pos {
                for pos in 0..len {
                    for b in 0u8..=255 {
                        let mut v = vec![b'a'; len];
                        v[pos] = b;
                        assert_eq!(pchar_path_query(&v, false), pchar_path_query_scalar(&v, false), "strict parity {b:#x} at {pos}/{len}");
                        assert_eq!(pchar_path_query(&v, true), pchar_path_query_scalar(&v, true), "browser parity {b:#x} at {pos}/{len}");
                    }
                }
            } else {
                for pos in [0, len / 2, len - 1] {
                    for b in 0u8..=255 {
                        let mut v = vec![b'a'; len];
                        v[pos] = b;
                        assert_eq!(pchar_path_query(&v, false), pchar_path_query_scalar(&v, false), "strict parity {b:#x} at {pos}/{len}");
                        assert_eq!(pchar_path_query(&v, true), pchar_path_query_scalar(&v, true), "browser parity {b:#x} at {pos}/{len}");
                    }
                }
            }
        }
        // Valid and malformed %XX triplets at 16-byte chunk and tail boundaries (15, 16, 17, 31, 32, 33, 60).
        for len in [15usize, 16, 17, 31, 32, 33, 60] {
            for pos in 1..len.saturating_sub(2) {
                let mut ok = vec![b'a'; len];
                ok[0] = b'/';
                ok[pos] = b'%';
                ok[pos + 1] = b'2';
                ok[pos + 2] = b'F';
                assert!(pchar_path_query(&ok, false), "valid %2F at {pos}/{len}");
                let mut bad = ok.clone();
                bad[pos + 2] = b'G';
                assert!(!pchar_path_query(&bad, false), "malformed %2G at {pos}/{len}");
            }
            let mut trunc = vec![b'a'; len];
            trunc[0] = b'/';
            trunc[len - 1] = b'%';
            assert!(!pchar_path_query(&trunc, false), "trailing % at len={len}");
            trunc[len - 2] = b'%';
            trunc[len - 1] = b'2';
            assert!(!pchar_path_query(&trunc, false), "trailing %2 at len={len}");
        }
        // pchar_path_query_in_buf: lengths 0..=17 with poison bytes past off+len and near-EOF slices.
        for len in 0..=17usize {
            for &(prefix_len, suffix) in &[
                (4usize, &b"\x00\x7f #\x0a\xff                "[..]),
                (0usize, &b""[..]),
                (3usize, &b"\x00"[..]),
            ] {
                let mut buf = vec![b'X'; prefix_len];
                let off = buf.len();
                buf.extend(core::iter::repeat_n(b'a', len));
                if len > 0 {
                    buf[off] = b'/';
                }
                buf.extend_from_slice(suffix);
                for browser in [false, true] {
                    assert_eq!(
                        pchar_path_query_in_buf(&buf, off, len, browser),
                        pchar_path_query_scalar(&buf[off..off + len], browser),
                        "in_buf plain len={len} suffix={} browser={browser}",
                        suffix.len()
                    );
                }
                if len > 0 {
                    for &b in &[b'%', b'!', b'@', b'~', b'[', b'\\', b'#', b' ', 0x00, 0x7f, 0x80] {
                        for pos in [0, len / 2, len - 1] {
                            let mut b2 = buf.clone();
                            b2[off + pos] = b;
                            for browser in [false, true] {
                                assert_eq!(
                                    pchar_path_query_in_buf(&b2, off, len, browser),
                                    pchar_path_query_scalar(&b2[off..off + len], browser),
                                    "in_buf byte={b:#x} at {pos}/{len} suffix={} browser={browser}",
                                    suffix.len()
                                );
                            }
                        }
                    }
                }
            }
        }
        // Hybrid SIMD slow-path table: multi-chunk %XX, consecutive %XX, rare pchars, browser extras, bad hex, truncations.
        let hybrid_cases: &[(&[u8], bool, bool)] = &[
            (b"/api/v1/users/john%20doe/profile?redirect=https%3A%2F%2Fexample.com%2Fa%2Fb&k=v", true, true),
            (b"/utf8/%E4%B8%AD%E6%96%87/0123456789abcdef/more%2Fsegments%3Fx%3D1", true, true),
            (b"/rare/!item/@user/$price/~home/0123456789abcdef/!@~", true, true),
            (b"/browser/0123456789abcdef/[a]\\b/0123456789abcdef/%20", false, true),
            (b"/badhex/0123456789abcdef/%2G/0123456789abcdef", false, false),
            (b"/badhex/0123456789abcdef/%G2/0123456789abcdef", false, false),
            (b"/trunc/0123456789abcdef/0123456789abcde%", false, false),
            (b"/trunc/0123456789abcdef/0123456789abcd%2", false, false),
            (b"/ctrl/0123456789abcdef/%20/0123456789abcdef\x00", false, false),
            (b"/hash/0123456789abcdef/%20/0123456789abcdef#frag", false, false),
            (b"/space/0123456789abcdef/%20/0123456789abcdef x", false, false),
            (b"/hi/0123456789abcdef/%20/0123456789abcdef\x80", false, false),
        ];
        for &(path, exp_strict, exp_browser) in hybrid_cases {
            assert_eq!(pchar_path_query(path, false), exp_strict, "strict {:?}", String::from_utf8_lossy(path));
            assert_eq!(pchar_path_query(path, true), exp_browser, "browser {:?}", String::from_utf8_lossy(path));
            assert_eq!(pchar_path_query(path, false), pchar_path_query_scalar(path, false));
            assert_eq!(pchar_path_query(path, true), pchar_path_query_scalar(path, true));
            assert_eq!(pchar_path_query_in_buf(path, 0, path.len(), false), exp_strict);
            assert_eq!(pchar_path_query_in_buf(path, 0, path.len(), true), exp_browser);
        }
    }

    #[test]
    fn classify_and_tchar_swar_positions() {
        for len in 1..=25 {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend(core::iter::repeat_n(b'X', len));
            buf.extend_from_slice(b": v\r\n\r\n");
            assert!(req(&buf).is_ok(), "valid name len={len}");
            for pos in 0..len {
                let mut b2 = buf.clone(); b2[noff + pos] = b'_';
                assert_eq!(req(&b2).unwrap_err(), SecureError::UnderscoreInHeaderName, "underscore at {pos}/{len}");
                let mut b3 = buf.clone(); b3[noff + pos] = b';';
                assert_eq!(req(&b3).unwrap_err(), SecureError::MalformedHeaderName, "non-tchar at {pos}/{len}");
            }
        }
        assert!(req(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Custom!~.$: v\r\n\r\n").is_ok());
    }

    #[test]
    fn known_methods_all_nine_and_case() {
        for m in [b"GET".as_slice(), b"POST", b"HEAD", b"PUT", b"DELETE", b"CONNECT", b"OPTIONS", b"TRACE", b"PATCH"] {
            assert!(is_known_method(m), "known {:?}", m);
        }
        for m in [b"".as_slice(), b"get", b"Post", b"G", b"GE", b"GETS", b"PROPFIND", b"CONNECTS"] {
            assert!(!is_known_method(m), "unknown {:?}", m);
        }
    }

    #[test]
    fn duplicate_upgrade_headers_detect_h2c_both_orders() {
        let b1 = b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let m1 = req(b1).unwrap();
        assert!(m1.h2c_upgrade);
        assert_eq!(m1.upgrade.map(|sp| sp.as_slice(b1)), Some(&b"websocket"[..]));

        let b2 = b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nUpgrade: websocket\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let m2 = req(b2).unwrap();
        assert!(m2.h2c_upgrade);
        assert_eq!(m2.upgrade.map(|sp| sp.as_slice(b2)), Some(&b"h2c"[..]));

        assert!(req(b"GET / HTTP/1.1\r\nHost: a.com\r\nHTTP2-Settings: AAMAAABkAAQC\r\nUpgrade: websocket\r\nUpgrade: tls/1.2, H2C\r\n\r\n").unwrap().h2c_upgrade);
        assert!(!req(b"GET / HTTP/1.1\r\nHost: a.com\r\nHTTP2-Settings: AAMAAABkAAQC\r\nUpgrade: websocket\r\nUpgrade: tls/1.2\r\n\r\n").unwrap().h2c_upgrade);
        assert!(!req(b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n\r\n").unwrap().h2c_upgrade);
    }

    #[test]
    fn lenient_underscore_rejects_obscured_connection_http2_settings_upgrade() {
        let c = cfg().with_strict_no_underscores(false);
        for name in [
            b"Con_nection".as_slice(), b"_Connection", b"Connection_",
            b"HTTP2_Settings", b"HTTP2-_Settings", b"_HTTP2-Settings", b"HTTP2-Set_tings",
            b"Up_grade", b"_Upgrade", b"Upgrade_", b"Content_Length", b"Transfer_Encoding", b"H_ost",
        ] {
            let mut b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            b.extend_from_slice(name);
            b.extend_from_slice(b": val\r\n\r\n");
            assert_eq!(req_with(&b, &c, 1).unwrap_err(), SecureError::UnderscoreInHeaderName, "{:?}", String::from_utf8_lossy(name));
        }
        assert!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_Custom_Id: 123\r\n\r\n", &c, 1).is_ok());
    }

    #[test]
    fn ipv4_overlong_numeric_labels_do_not_panic() {
        for h in [
            b"999999999999999999999".as_slice(), b"1.2.3.99999999999999", b"99999999999999.2.3.4",
            b"1.99999999999999.3.4", b"1.2.99999999999999.4", b"1.2.3.99999999999999:80",
            b"[::ffff:1.2.3.99999999999999]", b"[::ffff:99999999999999.2.3.4]", b"[::ffff:999999999999999999999.1.1.1]",
        ] {
            assert!(!host_valid(h), "host_valid must reject {:?}", String::from_utf8_lossy(h));
            assert!(!ref_host_valid(h), "ref_host_valid must reject {:?}", String::from_utf8_lossy(h));
        }
        assert!(!super::ipv4_valid(b"1.2.3.99999999999999"));
        assert!(!super::ipv4_valid(b"999999999999999999999.2.3.4"));
    }

    #[test]
    fn strict_crlf_enforced_in_direct_validators_and_framing_state() {
        let strict = cfg();
        let lenient = cfg().with_strict_crlf(false);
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
            let hs = split(b);
            assert_eq!(validate_response_headers(b, &hs, &strict, 1, Some(200)).unwrap_err(), SecureError::BareLineEnding, "{:?}", String::from_utf8_lossy(b));
            assert!(validate_response_headers(b, &hs, &lenient, 1, Some(200)).is_ok(), "{:?}", String::from_utf8_lossy(b));
        }
        assert!(req_with(b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\nab\ncd", &strict, 1).is_ok());

        let buf = b"GET /x HTTP/1.1\r\nHost: a.com\n\r\n";
        let (method, path) = req_line_spans(buf);
        let mut st = FramingState::new(&strict);
        st.header(buf, Span { off: 17, len: 4 }, Span { off: 23, len: 5 }, 1, false);
        assert_eq!(st.finish(buf, Some(method), Some(path), 1, None).unwrap_err(), SecureError::BareLineEnding);

        let mut st_lenient = FramingState::new(&lenient);
        st_lenient.header(buf, Span { off: 17, len: 4 }, Span { off: 23, len: 5 }, 1, false);
        assert!(st_lenient.finish(buf, Some(method), Some(path), 1, None).is_ok());
    }

    #[test]
    fn deferred_host_validation_preserves_first_error_precedence() {
        let c = cfg();
        let cases: &[(&[u8], SecureError)] = &[
            (b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n", SecureError::MalformedHost),
            (b"GET /x HTTP/1.1\r\nHost: bad..host\r\nHost: ok.com\r\n\r\n", SecureError::MalformedHost),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", SecureError::DuplicateHost),
            (b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: keep-alive\r\n\r\n", SecureError::MalformedHost),
        ];
        for &(b, expected) in cases { assert_eq!(feed_req(b, &c).unwrap_err(), expected); }
        for h in [
            b"127.0.0.1:8090".as_slice(), b"127.0.0.1", b"127.0.0.1.:80", b"example.com:8080",
            b"example.com:", b"0177.0.0.1:80", b"127.0.0.1:99999", b"a:b:80", b":80",
        ] {
            assert_eq!(host_valid(h), ref_host_valid(h), "host {:?}", String::from_utf8_lossy(h));
        }
        assert!(pchar_path_query(b"/search?q=hello+world&lang=en&sort=date", false));
        assert!(!pchar_path_query(b"/search?q=hello<world&lang=en", false));
        assert!(!pchar_path_query(b"/search?q=hello>world&lang=en", false));
    }

    #[test]
    fn inline_content_length_fast_path_and_fallbacks() {
        let c = cfg();
        for &(r, expected_cl) in &[
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n".as_slice(), 0u64),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\ncontent-length: 128\r\n\r\n", 128),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nCONTENT-LENGTH: 00128\r\n\r\n", 128),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9223372036854775807\r\n\r\n", i64::MAX as u64),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0000000000000000000128\r\n\r\n", 128),
        ] {
            assert_eq!(feed_req(r, &c).unwrap().content_length, Some(expected_cl));
        }
        assert_eq!(
            feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\nContent-Length: 10\r\n\r\n", &c).unwrap_err(),
            SecureError::DuplicateContentLength,
        );
        for &(r, expected_err) in &[
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: \r\n\r\n".as_slice(), SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 12a\r\n\r\n", SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: +5\r\n\r\n", SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9999999999999999999\r\n\r\n", SecureError::ContentLengthTooLarge),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10000000000000000000\r\n\r\n", SecureError::ContentLengthTooLarge),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 999999999999999999999999\r\n\r\n", SecureError::MalformedContentLength),
        ] {
            assert_eq!(feed_req(r, &c).unwrap_err(), expected_err);
        }
        let small_cl = cfg().with_max_content_length(100);
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 100\r\n\r\n", &small_cl).unwrap().content_length, Some(100));
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 101\r\n\r\n", &small_cl).unwrap_err(), SecureError::ContentLengthTooLarge);
        for r in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 128\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 128\r\nContent-Length: 128\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 9999999999999999999\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: \r\n\r\n",
        ] {
            assert_eq!(feed_req(r, &c).unwrap_err(), SecureError::MalformedHost);
        }
    }

    #[test]
    fn trim_span_fast_and_slow_paths() {
        // Empty, already-trimmed, leading/trailing/mixed OWS, single-byte, all-WS, and single-space fast path.
        let cases: &[(&[u8], usize, usize, usize, usize)] = &[
            (b"abcdef", 0, 0, 0, 0), (b"abcdef", 3, 0, 3, 0), (b"abcdef", 6, 0, 6, 0), (b"", 0, 0, 0, 0),
            (b"prefix:hello \t world:suffix", 7, 13, 7, 13),
            (b"xx   \tvalue\t  yy", 2, 12, 6, 5), (b"   value", 0, 8, 3, 5), (b"\t\tvalue", 0, 7, 2, 5),
            (b"value   ", 0, 8, 0, 5), (b"value\t \t", 0, 8, 0, 5), (b" \t a b \t ", 0, 9, 3, 3),
            (b"x", 0, 1, 0, 1), (b" ", 0, 1, 1, 0), (b"\t", 0, 1, 1, 0), (b"a b", 1, 1, 2, 0),
            (b"    ", 0, 4, 4, 0), (b" \t \t", 0, 4, 4, 0), (b"xx \t yy", 2, 3, 5, 0),
            (b" value", 0, 6, 1, 5), (b" x", 0, 2, 1, 1), (b" value ", 0, 7, 1, 5),
            (b" \tvalue", 0, 7, 2, 5), (b" \r", 0, 2, 1, 1), (b" \x0b", 0, 2, 1, 1),
        ];
        for &(buf, off, len, exp_off, exp_len) in cases {
            assert_eq!(trim_span(buf, off, len), (exp_off, exp_len), "trim_span({:?}, {off}, {len})", buf);
        }
        // Non-OWS control bytes (\r, \n, \x0b, \x0c) must never be trimmed.
        for ctrl in [b'\r', b'\n', 0x0b, 0x0c] {
            assert_eq!(trim_span(&[ctrl], 0, 1), (0, 1), "ctrl {ctrl:#x} alone");
            assert_eq!(trim_span(&[ctrl, b'a', ctrl], 0, 3), (0, 3), "ctrl {ctrl:#x} at ends");
            assert_eq!(trim_span(&[b' ', b'\t', ctrl, b'a', ctrl, b'\t', b' '], 0, 7), (2, 3), "ctrl {ctrl:#x} inside OWS");
        }
        // Exhaustive parity of trim_span and trim_slice with trim_span_slow across OWS and control bytes up to length 4.
        let alphabet = [b' ', b'\t', b'a', b'\r', b'\n', 0x0b];
        for len in 0..=4usize {
            let total = alphabet.len().pow(len as u32);
            for mut idx in 0..total {
                let mut buf = vec![b'Z'; len + 2];
                for i in 0..len {
                    buf[i + 1] = alphabet[idx % alphabet.len()];
                    idx /= alphabet.len();
                }
                let expected = trim_span_slow(&buf[1..1 + len], 1);
                assert_eq!(trim_span(&buf, 1, len), expected, "trim_span {:?}", &buf[1..1 + len]);
                let (trimmed, off) = trim_slice(&buf[1..1 + len], 1);
                assert_eq!((off, trimmed.len()), expected, "trim_slice {:?}", &buf[1..1 + len]);
                assert_eq!(trimmed, &buf[expected.0..expected.0 + expected.1]);
            }
        }
        // Raw post-colon spans vs pre-trimmed spans produce identical results in untrusted validators.
        let slow_trim_all = |buf: &[u8], hs: &[Header]| -> Vec<Header> {
            hs.iter().map(|h| {
                let (s, l) = trim_span_slow(&buf[h.value.off as usize..(h.value.off + h.value.len) as usize], h.value.off as usize);
                Header { name: h.name, value: Span { off: s as u32, len: l as u32 } }
            }).collect()
        };
        let req = b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n";
        let raw_hs = split(req);
        assert_eq!(
            validate_request_headers_strict(req, &raw_hs, &cfg(), Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })),
            validate_request_headers_strict(req, &slow_trim_all(req, &raw_hs), &cfg(), Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })),
        );
        let resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n";
        let raw_rhs = split(resp);
        assert_eq!(
            validate_response_headers(resp, &raw_rhs, &cfg(), 1, Some(200)),
            validate_response_headers(resp, &slow_trim_all(resp, &raw_rhs), &cfg(), 1, Some(200)),
        );
    }

    #[test]
    fn swar_common_pchar_underscore_and_rfc3986_parity() {
        // Every byte accepted by common_pchar_bad_16 must be in PCHAR.
        for b in 0u8..=255 {
            if common_pchar_bad_16(&[b; 16]) == [0u8; 16] {
                assert!(PCHAR[b as usize], "common_pchar_bad_16 accepted non-PCHAR byte {b:#x}");
            }
        }
        // '_' (0x5f) and '=' (0x3d) must stay on the 16-byte fast path (return all zeros).
        assert_eq!(common_pchar_bad_16(b"/api_v1=user_id_"), [0u8; 16]);
        assert_eq!(common_pchar_bad_16(b"user_id_/api_v1="), [0u8; 16]);

        // Adjacent bytes around '_' (0x5f): '\\' (0x5c), '^' (0x5e), '`' (0x60) must be flagged.
        for bad in *b"\\^`[]<>" {
            let mut w = *b"user_id_user_id_";
            for pos in 0..16 {
                w[pos] = bad;
                assert_ne!(common_pchar_bad_16(&w), [0u8; 16], "16B classifier must flag {bad:#x} at {pos}");
                w[pos] = b'_';
            }
        }

        // End-to-end pchar_path_query tests for snake_case paths, query strings, '=' and '_' segments.
        for ok in [
            b"/api/v1/user_profile/get_by_id?user_id=42&sort_order=asc_nulls_last".as_slice(),
            b"/a_b_c_d_e_f_g_h?k_1=v_1&k_2=v_2",
            b"/________/========?_=1",
        ] {
            assert!(pchar_path_query(ok, false), "expected accept for {:?}", String::from_utf8_lossy(ok));
        }

        // Invalid bytes adjacent to '_' rejected in strict mode, accepted when allow_browser_target=true.
        for bad in [
            b"/api/v1/user^profile?user_id=42".as_slice(),
            b"/api/v1/user`profile?user_id=42",
            b"/api/v1/user\\profile?user_id=42",
        ] {
            assert!(!pchar_path_query(bad, false), "strict must reject {:?}", String::from_utf8_lossy(bad));
            assert!(pchar_path_query(bad, true), "browser mode accepts {:?}", String::from_utf8_lossy(bad));
        }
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
            }
        );

        // Existing 0.1.x struct-literal construction remains compatible.
        let lit = SecureConfig { max_target: 1024, ..SecureConfig::default() };
        assert_eq!(lit, SecureConfig::new().with_max_target(1024));
    }

    #[test]
    fn request_header_validation_wrappers() {
        let c = SecureConfig::new();
        let ok = b"GET /user_profile?id=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
        let meta_strict = req_with(ok, &c, 1).unwrap();
        assert_eq!(meta_strict.content_length, Some(5));
        assert!(!meta_strict.is_chunked);
        assert_eq!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\nBad;Name: v\r\n\r\n", &c, 1).unwrap_err(), SecureError::MalformedHeaderName);
        assert_eq!(req_with(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Test: a\x01b\r\n\r\n", &c, 1).unwrap_err(), SecureError::MalformedHeaderValue);
        assert_eq!(req_preparsed(ok, &c).unwrap(), meta_strict);
        assert_eq!(req_preparsed(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", &c).unwrap_err(), SecureError::DuplicateContentLength);
    }

    #[test]
    fn framing_state_enforces_max_name_and_max_value_with_precedence() {
        let c = cfg();
        let mut ok_name = b"GET /x HTTP/1.1\r\nHost: a.com\r\n".to_vec();
        ok_name.extend(core::iter::repeat_n(b'A', 256));
        ok_name.extend_from_slice(b": v\r\n\r\n");
        assert!(feed_req(&ok_name, &c).is_ok());

        let mut bad_name = b"GET /x HTTP/1.1\r\nHost: a.com\r\n".to_vec();
        bad_name.extend(core::iter::repeat_n(b'A', 257));
        bad_name.extend_from_slice(b": v\r\n\r\n");
        assert_eq!(feed_req(&bad_name, &c).unwrap_err(), SecureError::TooLarge);

        let custom = SecureConfig::new().with_max_name(12).with_max_value(16);
        assert!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-1234567890: 0123456789abcdef\r\n\r\n", &custom).is_ok());
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-12345678901: v\r\n\r\n", &custom).unwrap_err(), SecureError::TooLarge);
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Big: 0123456789abcdefg\r\n\r\n", &custom).unwrap_err(), SecureError::TooLarge);

        let mut bad_host_then_big = b"GET /x HTTP/1.1\r\nHost: bad..host\r\n".to_vec();
        bad_host_then_big.extend(core::iter::repeat_n(b'A', 300));
        bad_host_then_big.extend_from_slice(b": v\r\n\r\n");
        assert_eq!(feed_req(&bad_host_then_big, &c).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Big: 0123456789abcdefg\r\n\r\n", &custom).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: bad..host..0123456789\r\n\r\n", &custom).unwrap_err(), SecureError::TooLarge);
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: abc\r\nX-Big: 0123456789abcdefg\r\n\r\n", &SecureConfig::new().with_max_value(16)).unwrap_err(), SecureError::MalformedContentLength);
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_12345678901: v\r\n\r\n", &custom).unwrap_err(), SecureError::TooLarge);

        let mut st = FramingState::new(&custom);
        let b_lf = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Big: 0123456789abcdefg\r\nX-Next: 1\n\r\n";
        st.header(b_lf, Span { off: 17, len: 4 }, Span { off: 23, len: 5 }, 1, true);
        st.header(b_lf, Span { off: 30, len: 5 }, Span { off: 37, len: 17 }, 1, true);
        st.header(b_lf, Span { off: 56, len: 6 }, Span { off: 64, len: 1 }, 1, false);
        let (method, path) = req_line_spans(b_lf);
        assert_eq!(st.finish(b_lf, Some(method), Some(path), 1, None).unwrap_err(), SecureError::BareLineEnding);
    }

    #[test]
    fn host_valid_comprehensive_parity() {
        let valid_cases: &[&[u8]] = &[
            // Plain DNS (<8, 8..=16, 17..=63), trailing dots, canonical IPv4, IPv6, host:port, RFC 3986 reg-name
            b"a", b"a.b", b"api.io", b"localhost", b"example.com", b"sub-1.Example.COM",
            b"api-v2.internal.service.example.com", b"123.example.com", b"3com.example", b"example.3com", b"a.b-c.d1",
            b"a.", b"example.com.", b"example.com.:80", b"example.com.:",
            b"0.0.0.0", b"127.0.0.1", b"255.255.255.255", b"127.0.0.1.", b"127.0.0.1:80",
            b"127.0.0.1:0", b"127.0.0.1:65535", b"127.0.0.1:", b"127.0.0.1.:8080",
            b"[::]", b"[::1]", b"[::1]:", b"[::1]:443", b"[::1]:65535", b"[2001:db8::1]",
            b"[2001:db8:85a3:0:0:8a2e:370:7334]:8080", b"[::ffff:192.0.2.1]", b"[::ffff:192.0.2.1]:443",
            b"example.com:80", b"example.com:0", b"example.com:65535", b"example.com:", b"a:80",
            b"foo_bar.example.com", b"foo~bar.example.com", b"foo%20bar.example.com", b"foo%2Fbar.com:8080",
        ];
        for &h in valid_cases {
            assert!(host_valid(h), "expected valid: {:?}", String::from_utf8_lossy(h));
            assert!(ref_host_valid(h), "ref expected valid: {:?}", String::from_utf8_lossy(h));
        }

        let invalid_cases: &[&[u8]] = &[
            // Empty labels, bad dots/colons, invalid ports, ambiguous IPv4, malformed IPv6, invalid chars/pct
            b"", b".", b"..", b".example.com", b"example..com", b"example.com..", b".:80", b"..:80", b"example..com:80", b":", b":80",
            b"example.com:65536", b"example.com:99999", b"example.com:000080", b"example.com:abc", b"example.com:80a", b"a:b:80", b"example.com::80",
            b"0177.0.0.1", b"127.0.0.01", b"0x7f.0.0.1", b"0x7f000001", b"2130706433", b"127.1", b"127.0.1",
            b"1.2.3.256", b"256.1.1.1", b"1.2.3.4.5", b"example.123", b"example.0x10", b"0177.0.0.1:80",
            b"[", b"]", b"[]", b"[::1", b"::1]", b"[::1]x", b"[::1]:65536", b"[::1]:abc", b"[::1%eth0]",
            b"[:::1]", b"[::1:]", b"[:1::]", b"[1::2::3]", b"[1:2:3:4:5:6:7:8:9]", b"[::ffff:192.0.2.256]", b"[::ffff:192.0.2.1:80]",
            b"exam ple.com", b"example.com/path", b"example.com?q=1", b"example.com#frag", b"user@example.com",
            b"example.com\\foo", b"example\x00.com", b"example\x7f.com", b"ex\x80ample.com",
            b"foo[bar].com", b"foo]bar.com", b"foo%2.com", b"foo%zz.com", b"foo%.com",
        ];
        for &h in invalid_cases {
            assert!(!host_valid(h), "expected invalid: {:?}", String::from_utf8_lossy(h));
            assert!(!ref_host_valid(h), "ref expected invalid: {:?}", String::from_utf8_lossy(h));
        }

        // Exact label/host length boundaries: 63/64 labels, 64/65 multi-label, 255/256 total (with/without port).
        let mk_multi = |n: usize, len: usize| -> Vec<u8> {
            (0..n).map(|_| vec![b'a'; len]).collect::<Vec<_>>().join(&b'.')
        };
        let mut h64 = vec![b'a'; 32]; h64.push(b'.'); h64.extend(core::iter::repeat_n(b'b', 31));
        let mut h65_port = h64.clone(); h65_port.extend_from_slice(b":443");
        let h255 = mk_multi(4, 63);
        let mut h256 = h255.clone(); h256.push(b'.');
        let mut h255_port = mk_multi(3, 63);
        h255_port.push(b'.'); h255_port.extend(core::iter::repeat_n(b'b', 58)); h255_port.extend_from_slice(b":8080");
        let mut h256_port = h255_port.clone(); h256_port.insert(0, b'z');
        let mut l63_port = vec![b'a'; 63]; l63_port.extend_from_slice(b":8080");
        let mut l64_port = vec![b'a'; 64]; l64_port.extend_from_slice(b":80");
        for (h, expect) in [
            (vec![b'a'; 63], true), (l63_port, true), (vec![b'a'; 64], false), (l64_port, false),
            (h64, true), (h65_port, true), (h255, true), (h256, false), (h255_port, true), (h256_port, false),
        ] {
            assert_eq!(host_valid(&h), expect, "len={}", h.len());
            assert_eq!(ref_host_valid(&h), expect, "ref len={}", h.len());
        }
    }

    #[test]
    fn framing_state_new_response_and_preparsed_response_headers() {
        let c = cfg();
        // Valid response without Host succeeds in both FramingState::new_response and validate_preparsed_response_headers.
        let ok_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let hs = split_trimmed(ok_cl);
        let meta_strict = validate_response_headers(ok_cl, &hs, &c, 1, Some(200)).unwrap();
        let meta_pre = validate_preparsed_response_headers(ok_cl, &hs, &c, 1, Some(200)).unwrap();
        assert_eq!(meta_strict, meta_pre);
        assert_eq!(meta_pre.content_length, Some(42));
        assert!(!meta_pre.is_chunked);
        assert_eq!(meta_pre.host, None);
        assert!(meta_pre.upgrade.is_some());
        assert!(meta_pre.h2c_upgrade);
        assert_eq!(feed_response(ok_cl, &c, 1, Some(200)).unwrap(), meta_pre);

        // Response with duplicate Host is ignored (Host is a request header).
        let dup_host = b"HTTP/1.1 200 OK\r\nHost: a.com\r\nHost: b.com\r\nContent-Length: 1\r\n\r\n";
        assert!(validate_preparsed_response_headers(dup_host, &split_trimmed(dup_host), &c, 1, Some(200)).is_ok());
        assert_eq!(feed_response(dup_host, &c, 1, Some(200)).unwrap().content_length, Some(1));

        // Security rejections match across validate_response_headers, validate_preparsed_response_headers, and FramingState::new_response.
        let err_cases = [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"[..], 1u8, Some(200u16), c, SecureError::DuplicateContentLength),
            (&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"[..], 1, Some(200), c, SecureError::DuplicateTransferEncoding),
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"[..], 1, Some(200), c, SecureError::ContentLengthAndTransferEncoding),
            (&b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..], 0, Some(200), c, SecureError::MalformedTransferEncoding),
            (&b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n"[..], 1, Some(100), c, SecureError::UnexpectedBody),
            (&b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"[..], 1, Some(204), c, SecureError::UnexpectedBody),
            (&b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"[..], 1, Some(304), c, SecureError::UnexpectedBody),
            (&b"HTTP/1.1 200 OK\r\nContent_Length: 5\r\n\r\n"[..], 1, Some(200), c.with_strict_no_underscores(false), SecureError::UnderscoreInHeaderName),
            (&b"HTTP/1.1 200 OK\r\nConnection: content-length\r\n\r\n"[..], 1, Some(200), c, SecureError::ConnectionListsFramingHeader),
        ];
        for (buf, ver, status, config, expected) in err_cases {
            let hs = split_trimmed(buf);
            assert_eq!(validate_response_headers(buf, &hs, &config, ver, status), Err(expected));
            assert_eq!(validate_preparsed_response_headers(buf, &hs, &config, ver, status), Err(expected));
            assert_eq!(feed_response(buf, &config, ver, status), Err(expected));
        }

        // Verify SecureResponseOutcome and SecureResponseStatus derives against independent construction.
        let outcome = SecureResponseOutcome {
            consumed: ok_cl.len(),
            version: 1,
            code: 200,
            reason: Span { off: 13, len: 2 },
            header_count: hs.len(),
            content_length: meta_pre.content_length,
            is_chunked: meta_pre.is_chunked,
            upgrade: meta_pre.upgrade,
            h2c_upgrade: meta_pre.h2c_upgrade,
        };
        let outcome_expected = SecureResponseOutcome {
            consumed: ok_cl.len(),
            version: 1,
            code: 200,
            reason: Span { off: 13, len: 2 },
            header_count: 3,
            content_length: Some(42),
            is_chunked: false,
            upgrade: meta_strict.upgrade,
            h2c_upgrade: true,
        };
        assert_eq!(SecureResponseStatus::Complete(outcome), SecureResponseStatus::Complete(outcome_expected));
        assert_ne!(SecureResponseStatus::Complete(outcome), SecureResponseStatus::Partial);
        let diff_code = SecureResponseOutcome { code: 201, ..outcome_expected };
        assert_ne!(SecureResponseStatus::Complete(outcome), SecureResponseStatus::Complete(diff_code));
        let diff_cl = SecureResponseOutcome { content_length: Some(99), ..outcome_expected };
        assert_ne!(SecureResponseStatus::Complete(outcome), SecureResponseStatus::Complete(diff_cl));
        let diff_chunked = SecureResponseOutcome { is_chunked: true, ..outcome_expected };
        assert_ne!(SecureResponseStatus::Complete(outcome), SecureResponseStatus::Complete(diff_chunked));
    }

    #[test]
    fn header_names_17_to_32_bytes_swar_and_framing_parity() {
        let c = cfg();
        for len in 17..=40 {
            let mut name = vec![b'X'; len];
            name[1] = b'-';
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend_from_slice(&name);
            buf.extend_from_slice(b": v\r\n\r\n");

            assert_eq!(classify_name(&buf, Span { off: noff as u32, len: len as u32 }), (false, NameKind::Other));
            assert!(feed_req(&buf, &c).is_ok(), "ordinary len={len}");
            assert!(req(&buf).is_ok(), "strict ordinary len={len}");
            if len <= 32 {
                for pos in 0..len {
                    let mut b2 = buf.clone();
                    b2[noff + pos] = b'_';
                    assert_eq!(classify_name(&b2, Span { off: noff as u32, len: len as u32 }), (true, NameKind::Other), "classify underscore at {pos}/{len}");
                    assert_eq!(feed_req(&b2, &c).unwrap_err(), SecureError::UnderscoreInHeaderName, "framing underscore at {pos}/{len}");
                }
            }
        }
        for te_name in [b"Transfer-Encoding".as_slice(), b"transfer-encoding", b"TRANSFER-ENCODING", b"TrAnSfEr-EnCoDiNg"] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend_from_slice(te_name);
            buf.extend_from_slice(b": chunked\r\n\r\n");
            assert_eq!(classify_name(&buf, Span { off: noff as u32, len: 17 }), (false, NameKind::TransferEncoding));
            assert!(feed_req(&buf, &c).unwrap().is_chunked);
        }
        assert_eq!(feed_req(b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer_Encoding: chunked\r\n\r\n", &c.with_strict_no_underscores(false)).unwrap_err(), SecureError::UnderscoreInHeaderName);

        for len in [17usize, 18, 23, 24, 25, 31, 32] {
            let raw = vec![b'A'; len];
            assert_eq!(classify_name(&raw, Span { off: 0, len: len as u32 }), (false, NameKind::Other));
            let mut st = FramingState::new_response(&c);
            st.header(&raw, Span { off: 0, len: len as u32 }, Span { off: 0, len: 0 }, 1, true);
            assert!(st.error().is_none());

            let mut raw_us = raw.clone();
            raw_us[len - 1] = b'_';
            assert_eq!(classify_name(&raw_us, Span { off: 0, len: len as u32 }), (true, NameKind::Other));
            let mut st2 = FramingState::new_response(&c);
            st2.header(&raw_us, Span { off: 0, len: len as u32 }, Span { off: 0, len: 0 }, 1, true);
            assert_eq!(st2.error(), Some(SecureError::UnderscoreInHeaderName));
        }
        assert_eq!(feed_req(b"GET / HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: gzip\r\n\r\n", &c).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(feed_req(b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Custom-Long-Header_24: v\r\n\r\n", &c).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(feed_req(b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Header-Name-Len-21x: v\r\n\r\n", &c.with_max_name(20)).unwrap_err(), SecureError::TooLarge);
    }

    #[test]
    fn direct_length_dispatch_non_security_and_security_headers() {
        let c = cfg();
        for name in [
            b"Help".as_slice(), b"Date", b"Up-Test", b"Expires", b"User-Agent",
            b"Keep-Alive", b"Cache-Ctrl", b"Accept-Charset", b"Content-Digest", b"Host-Forwarded",
        ] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend_from_slice(name);
            buf.extend_from_slice(b": value\r\n\r\n");
            assert_eq!(classify_name(&buf, Span { off: noff as u32, len: name.len() as u32 }), (false, NameKind::Other), "{:?}", String::from_utf8_lossy(name));
            assert!(feed_req(&buf, &c).is_ok());
        }
        for &(name, expected) in &[
            (b"hOsT".as_slice(), NameKind::Host), (b"uPgRaDe", NameKind::Upgrade), (b"cOnNeCtIoN", NameKind::Connection),
            (b"cOnTeNt-LeNgTh", NameKind::ContentLength), (b"hTtP2-sEtTiNgS", NameKind::Http2Settings), (b"tRaNsFeR-eNcOdInG", NameKind::TransferEncoding),
        ] {
            let mut buf = name.to_vec();
            buf.extend_from_slice(b": val\r\n\r\n");
            assert_eq!(classify_name(&buf, Span { off: 0, len: name.len() as u32 }), (false, expected));
        }
    }

    #[test]
    fn host_17_to_24_and_ipv4_port_edge_cases() {
        for h in [
            b"www.kittyhell.com".as_slice(), b"www.kittyhell.com:8080", b"a2345678901234567", b"a2345678.b12345678",
            b"sub.domain.example.com", b"sub1.domain.example.com", b"sub12.domain.example.com", b"sub12.domain.example.com.",
            b"sub12.domain.example.com:443", b"127.0.0.1:8090", b"127.0.0.1.:8090", b"127.0.0.1:", b"1.2.3.4.:",
            b"0.0.0.0:0", b"255.255.255.255:65535", b"10.0.0.1:00080",
        ] {
            assert!(host_valid(h), "expected valid: {:?}", String::from_utf8_lossy(h));
            assert!(ref_host_valid(h), "ref expected valid: {:?}", String::from_utf8_lossy(h));
        }
        for h in [
            b"a2345678.012345678".as_slice(), b"a23456789012345..a", b"a23456789012345..bcdefgh", b"a234567890123456..cdefgh",
            b"a234567..012345678901234", b"a234567890123456.1234567", b"a23456789012345/example",
            b"127.0.0.1:65536", b"127.0.0.1:000080", b"127.0.0.1:80:90", b"127.0.0.1..:80",
            b"127.00.0.1:80", b"018.0.0.1:80", b"1.2.3:80", b"1.2.3.256:80", b"1.2.3.4.5:80",
        ] {
            assert!(!host_valid(h), "expected invalid: {:?}", String::from_utf8_lossy(h));
            assert!(!ref_host_valid(h), "ref expected invalid: {:?}", String::from_utf8_lossy(h));
        }
    }

    #[test]
    fn pchar_short_0_to_7_and_swar_exhaustive_parity() {
        for p in [b"".as_slice(), b"/", b"/a", b"/a_b=1", b"/a?b=c&", b"/%20", b"/a%2Fb", b"/%7e"] {
            assert!(pchar_path_query(p, false) && pchar_path_query(p, true), "{:?}", String::from_utf8_lossy(p));
        }
        for p in [b"/%".as_slice(), b"/%2", b"/%2G", b"/a#b", b"/a b", b"/a\x00b", b"/a\x7fb", b"/a\x80b"] {
            assert!(!pchar_path_query(p, false) && !pchar_path_query(p, true), "{:?}", String::from_utf8_lossy(p));
        }
        for p in [b"/a<b".as_slice(), b"/a>b", b"/a[0]", b"/a^b", b"/a`b", b"/a\\b"] {
            assert!(!pchar_path_query(p, false) && pchar_path_query(p, true), "{:?}", String::from_utf8_lossy(p));
        }
        for b in 0u8..=255 {
            for pos in 0..16 {
                let mut w = *b"________________";
                w[pos] = b;
                let bad = common_pchar_bad_16(&w);
                if bad == [0u8; 16] {
                    assert!(PCHAR[b as usize], "common_pchar_bad_16 accepted non-PCHAR {b:#x} at lane {pos}");
                }
                if matches!(b, b'<' | b'>' | b'\\' | b'^' | b'`' | b'[' | b']') || !(0x20..0x7f).contains(&b) {
                    assert_ne!(bad, [0u8; 16], "common_pchar_bad_16 must reject {b:#x} at lane {pos}");
                }
            }
        }
    }

    #[test]
    fn span_slicing_helpers_bounds_and_overflow() {
        let buf = b"GET /hello HTTP/1.1\r\n";
        for &(sp, expect_empty, range_start, range_end, slice) in &[
            (Span { off: 0, len: 0 }, true, 0usize, 0usize, b"".as_slice()),
            (Span { off: buf.len() as u32, len: 0 }, true, buf.len(), buf.len(), b""),
            (Span { off: 4, len: 6 }, false, 4, 10, b"/hello"),
        ] {
            assert_eq!(sp.is_empty(), expect_empty);
            assert_eq!(sp.as_range(), range_start..range_end);
            assert_eq!(sp.as_slice(buf), slice);
            assert_eq!(sp.get(buf), Some(slice));
        }
        for sp in [
            Span { off: 4, len: buf.len() as u32 },
            Span { off: (buf.len() + 1) as u32, len: 0 },
            Span { off: u32::MAX, len: 1 },
            Span { off: u32::MAX, len: u32::MAX },
        ] {
            assert_eq!(sp.get(buf), None);
        }
        assert!(!(Span { off: u32::MAX, len: 1 }).is_empty());
    }

    #[test]
    fn swar_content_length_and_transfer_encoding_helpers() {
        for ok in [b"content-length".as_slice(), b"Content-Length", b"CONTENT-LENGTH", b"cOnTeNt-LeNgTh"] {
            assert!(_swar::is_content_length_14(ok));
        }
        for bad in [b"content\rlength".as_slice(), b"Content\rLength", b"content_length", b"content-lengt", b"content-lengthx"] {
            assert!(!_swar::is_content_length_14(bad));
        }
        for ok in [b"transfer-encoding".as_slice(), b"Transfer-Encoding", b"TRANSFER-ENCODING", b"tRaNsFeR-eNcOdInG"] {
            assert!(_swar::is_transfer_encoding_17(ok));
        }
        for bad in [b"transfer\rencoding".as_slice(), b"Transfer\rEncoding", b"transfer_encoding", b"transfer-encodin", b"transfer-encodingx"] {
            assert!(!_swar::is_transfer_encoding_17(bad));
        }
    }

    #[test]
    fn connection_word_mask_fast_path_and_edge_cases() {
        for ok in [b"keep-alive".as_slice(), b"Keep-Alive", b"KEEP-ALIVE", b"kEeP-aLiVe", b"close", b"Close", b"CLOSE", b"closE"] {
            assert!(is_common_connection_value(ok) && !connection_lists_framing_header(ok), "{:?}", String::from_utf8_lossy(ok));
        }
        for non_fast in [b"keep\ralive".as_slice(), b"KEEP\rALIVE", b"keep_alive", b"keep\x00alive", b"clos\x05", b"\x0blose", b"keep-alive ", b" close"] {
            assert!(!is_common_connection_value(non_fast), "must not fast-path {:?}", non_fast);
        }
        for bad in [b"host".as_slice(), b"Host", b"keep-alive, content-length", b"transfer-encoding", b"close, Host"] {
            assert!(connection_lists_framing_header(bad), "must reject {:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn inline_transfer_encoding_chunked_fast_path_and_fallbacks() {
        let c = cfg();
        for r in [
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: a.com\r\ntransfer-encoding: Chunked\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nTRANSFER-ENCODING: CHUNKED\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: cHuNkEd\r\n\r\n",
        ] {
            assert!(feed_req(r, &c).unwrap().is_chunked);
        }
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", &c).unwrap_err(), SecureError::DuplicateTransferEncoding);
        let mut st10 = FramingState::new(&c);
        let b10 = b"GET /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
        st10.header(b10, Span { off: 17, len: 17 }, Span { off: 36, len: 7 }, 0, true);
        assert_eq!(st10.error(), Some(SecureError::MalformedTransferEncoding));
        assert_eq!(feed_req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", &c).unwrap_err(), SecureError::ContentLengthAndTransferEncoding);
        for r in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: gzip\r\n\r\n",
        ] {
            assert_eq!(feed_req(r, &c).unwrap_err(), SecureError::MalformedHost);
        }
    }

    #[test]
    fn fused_classify_name_core_17_to_33_bytes() {
        for len in [17usize, 18, 23, 24, 25, 31, 32, 33] {
            // Pure alnum-hyphen with trailing padding (full word loads in bounds).
            let mut padded = vec![b'X'; len];
            padded[1] = b'-';
            padded[len - 1] = b'9';
            padded.extend_from_slice(b": val\r\n\r\n");
            assert_eq!(classify_name_core::<true>(&padded, 0, len), Ok((false, NameKind::Other)), "padded alnum len={len}");

            // Pure alnum-hyphen at exact end of buffer (boundary fallback).
            let exact = &padded[..len];
            assert_eq!(classify_name_core::<true>(exact, 0, len), Ok((false, NameKind::Other)), "exact alnum len={len}");

            // Valid non-alnum tchar symbols (!, ., ~, $).
            for pos in [0, 8, 16, len - 1] {
                let mut sym = padded.clone();
                sym[pos] = b'!';
                assert_eq!(classify_name_core::<true>(&sym, 0, len), Ok((false, NameKind::Other)), "sym padded {pos}/{len}");
                assert_eq!(classify_name_core::<true>(&sym[..len], 0, len), Ok((false, NameKind::Other)), "sym exact {pos}/{len}");

                // Underscore detected.
                let mut us = padded.clone();
                us[pos] = b'_';
                assert_eq!(classify_name_core::<true>(&us, 0, len), Ok((true, NameKind::Other)), "us padded {pos}/{len}");
                assert_eq!(classify_name_core::<true>(&us[..len], 0, len), Ok((true, NameKind::Other)), "us exact {pos}/{len}");

                // Invalid bytes (space, control, semicolon) rejected.
                for bad in [b' ', b'\r', b';', 0x7f, 0x80] {
                    let mut inv = padded.clone();
                    inv[pos] = bad;
                    assert_eq!(classify_name_core::<true>(&inv, 0, len), Err(SecureError::MalformedHeaderName), "inv padded {bad:#x} at {pos}/{len}");
                    assert_eq!(classify_name_core::<true>(&inv[..len], 0, len), Err(SecureError::MalformedHeaderName), "inv exact {bad:#x} at {pos}/{len}");
                }
            }
        }
        // 17-byte Transfer-Encoding classified accurately under VALIDATE_TCHAR=true.
        let te = b"Transfer-Encoding: chunked\r\n\r\n";
        assert_eq!(classify_name_core::<true>(te, 0, 17), Ok((false, NameKind::TransferEncoding)));
        let te_bad = b"Transfer\rEncoding: chunked\r\n\r\n";
        assert_eq!(classify_name_core::<true>(te_bad, 0, 17), Err(SecureError::MalformedHeaderName));
    }

    #[test]
    fn validate_headers_loop_deferred_host_first_error_precedence() {
        let c = cfg();
        for r in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nHost: ok.com\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 00000000000000000005\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nUpgrade: websocket\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: host\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: keep-alive, content-length\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: transfer-encoding\r\n\r\n",
        ] {
            assert_eq!(req_with(r, &c, 1).unwrap_err(), SecureError::MalformedHost, "{:?}", String::from_utf8_lossy(r));
            assert_eq!(req_preparsed(r, &c).unwrap_err(), SecureError::MalformedHost, "{:?}", String::from_utf8_lossy(r));
            assert_eq!(feed_req(r, &c).unwrap_err(), SecureError::MalformedHost, "{:?}", String::from_utf8_lossy(r));
        }
        // HTTP/1.0 Transfer-Encoding after malformed Host must still report MalformedHost.
        let r10 = b"GET /x HTTP/1.0\r\nHost: bad..host\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (m10, p10) = req_line_spans(r10);
        assert_eq!(req_with(r10, &c, 0).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(validate_preparsed_request_headers(r10, &split_trimmed(r10), &c, Some(p10), 0, Some(m10)).unwrap_err(), SecureError::MalformedHost);

        let small = c.with_max_value(10);
        let req_large = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Big: 0123456789abcdef\r\n\r\n";
        assert_eq!(req_with(req_large, &small, 1).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(req_preparsed(req_large, &small).unwrap_err(), SecureError::MalformedHost);

        assert_eq!(req(b"GET /x HTTP/1.1\r\nHost: bad..host\r\nBad;Name: ok\r\n\r\n").unwrap_err(), SecureError::MalformedHost);
        let req_empty_name = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX: ok\r\n\r\n";
        let (method, path) = req_line_spans(req_empty_name);
        let mut hs_empty = split(req_empty_name);
        hs_empty[1].name.len = 0;
        assert_eq!(validate_request_headers_strict(req_empty_name, &hs_empty, &c, Some(path), 1, Some(method)).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(validate_preparsed_request_headers(req_empty_name, &hs_empty, &c, Some(path), 1, Some(method)).unwrap_err(), SecureError::MalformedHost);

        for r in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Ctrl: \x01\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Bare: ok\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\n\n",
        ] {
            assert_eq!(req(r).unwrap_err(), SecureError::MalformedHost);
        }

        let req_oob = b"GET /x HTTP/1.1\r\nHost: bad..host\r\n\r\n";
        let hs_oob = vec![
            Header { name: Span { off: 17, len: 4 }, value: Span { off: 22, len: 10 } },
            Header { name: Span { off: 999, len: 4 }, value: Span { off: 999, len: 4 } },
        ];
        assert_eq!(validate_request_headers_strict(req_oob, &hs_oob, &c, Some(path), 1, Some(method)).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(validate_preparsed_request_headers(req_oob, &hs_oob, &c, Some(path), 1, Some(method)).unwrap_err(), SecureError::MalformedHost);
    }

    #[test]
    fn header_no_underscores_parity_and_record_crlf() {
        let c = cfg();
        let (method, path) = (Some(Span { off: 0, len: 3 }), Some(Span { off: 4, len: 1 }));
        for nlen in 1..=64usize {
            let mut r = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
            let noff = r.len();
            for i in 0..nlen { r.push(b'a' + ((i % 26) as u8)); }
            r.extend_from_slice(b": val\r\n\r\n");
            let (host_n, host_v) = (Span { off: 16, len: 4 }, Span { off: 22, len: 11 });
            let (custom_n, custom_v) = (Span { off: noff as u32, len: nlen as u32 }, Span { off: (noff + nlen + 2) as u32, len: 3 });

            let mut st_full = FramingState::new(&c);
            st_full.header(&r, host_n, host_v, 1, true);
            st_full.header(&r, custom_n, custom_v, 1, true);

            let mut st_fast = FramingState::new(&c);
            st_fast.record_crlf(true);
            st_fast.header_no_underscores(&r, host_n, host_v, 1);
            st_fast.header_no_underscores(&r, custom_n, custom_v, 1);
            assert_eq!(st_fast.finish(&r, method, path, 1, None), st_full.finish(&r, method, path, 1, None), "nlen={nlen}");
        }

        for r in [
            b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: host\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n",
        ] {
            let mut st_full = FramingState::new(&c);
            let mut st_fast = FramingState::new(&c);
            st_fast.record_crlf(true);
            for h in split_trimmed(r) {
                st_full.header(r, h.name, h.value, 1, true);
                st_fast.header_no_underscores(r, h.name, h.value, 1);
            }
            assert_eq!(st_fast.finish(r, method, path, 1, None), st_full.finish(r, method, path, 1, None), "{:?}", String::from_utf8_lossy(r));
        }

        let strict_c = SecureConfig::new().with_strict_crlf(true);
        let r = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let mut st = FramingState::new(&strict_c);
        st.record_crlf(false);
        st.header_no_underscores(r, Span { off: 16, len: 4 }, Span { off: 22, len: 5 }, 1);
        assert!(!st.crlf_ok());
        assert_eq!(st.finish(r, method, path, 1, None), Err(SecureError::BareLineEnding));

        let tight = SecureConfig::new().with_max_name(8).with_max_value(8);
        let req_big = b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Too-Long-Name: v\r\n\r\n";
        let mut st_tight = FramingState::new(&tight);
        st_tight.record_crlf(true);
        st_tight.header_no_underscores(req_big, Span { off: 16, len: 4 }, Span { off: 22, len: 9 }, 1);
        assert_eq!(st_tight.error(), Some(SecureError::TooLarge));
    }

    #[test]
    fn headers_no_underscores_batch_parity() {
        let c = cfg();
        let (method, path) = (Some(Span { off: 0, len: 3 }), Some(Span { off: 4, len: 1 }));
        // Empty slice is a no-op.
        let mut st_empty = FramingState::new_response(&c);
        st_empty.headers_no_underscores(b"", &[], 1);
        assert!(st_empty.error().is_none() && st_empty.finish(b"", None, None, 1, Some(200)).is_ok());

        // Header name lengths 1..=64 parity with per-header `header_no_underscores`.
        for nlen in 1..=64usize {
            let mut r = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
            let noff = r.len();
            for i in 0..nlen { r.push(b'a' + ((i % 26) as u8)); }
            r.extend_from_slice(b": val\r\n\r\n");
            let hs = [
                Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 11 } },
                Header { name: Span { off: noff as u32, len: nlen as u32 }, value: Span { off: (noff + nlen + 2) as u32, len: 3 } },
            ];
            let (mut one, mut batch) = (FramingState::new(&c), FramingState::new(&c));
            for h in hs { one.header_no_underscores(&r, h.name, h.value, 1); }
            batch.headers_no_underscores(&r, &hs, 1);
            assert_eq!(batch.finish(&r, method, path, 1, None), one.finish(&r, method, path, 1, None), "nlen={nlen}");
        }

        // Framing headers, valid slow paths (Upgrade, HTTP2-Settings, 20-digit CL), errors, and first-error precedence.
        let cases: &[(&[u8], u8, SecureConfig)] = &[
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nContent-Length: 00000000000000000005\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\nConnection: host\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 1, c.with_allow_te_list(true)),
            (b"GET / HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", 0, c),
            (b"GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", 1, c),
            (b"GET / HTTP/1.1\r\nHost: bad..host\r\nUpgrade: websocket\r\nX-Too-Long-Name: v\r\n\r\n", 1, c.with_max_name(12)),
            (b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Too-Long-Name: v\r\nConnection: host\r\n\r\n", 1, c.with_max_name(12)),
        ];
        for &(r, ver, conf) in cases {
            let hs = split_trimmed(r);
            let (mut one, mut batch) = (FramingState::new(&conf), FramingState::new(&conf));
            for &h in &hs { one.header_no_underscores(r, h.name, h.value, ver); }
            batch.headers_no_underscores(r, &hs, ver);
            assert_eq!(batch.error(), one.error(), "error {:?}", String::from_utf8_lossy(r));
            assert_eq!(batch.finish(r, method, path, ver, None), one.finish(r, method, path, ver, None), "finish {:?}", String::from_utf8_lossy(r));
        }

        // Pre-existing error skips loop; OOB security-length name returns Parse(Invalid) and exits early.
        let base = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let oob_hs = [
            Header { name: Span { off: 999, len: 4 }, value: Span { off: 0, len: 1 } },
            Header { name: Span { off: 16, len: 4 }, value: Span { off: 22, len: 5 } },
        ];
        let mut st_oob = FramingState::new(&c);
        st_oob.headers_no_underscores(base, &oob_hs, 1);
        assert_eq!(st_oob.error(), Some(SecureError::Parse(ParseError::Invalid)));
        // Subsequent call with pre-existing error is a no-op and preserves the first error.
        st_oob.headers_no_underscores(base, &[Header { name: Span { off: 0, len: 300 }, value: Span { off: 0, len: 1 } }], 1);
        assert_eq!(st_oob.error(), Some(SecureError::Parse(ParseError::Invalid)));
    }

    #[test]
    fn classify_name_core_and_tchar_name_valid_exhaustive_parity() {
        // Empty name semantics: VALIDATE_TCHAR=true rejects, VALIDATE_TCHAR=false returns (false, Other).
        assert_eq!(classify_name_core::<true>(b"", 0, 0), Err(SecureError::MalformedHeaderName));
        assert_eq!(classify_name_core::<false>(b"", 0, 0), Ok((false, NameKind::Other)));
        assert!(tchar_name_valid(b""));

        // All 256 byte values across lengths 1..=65, both padded (noff+16 <= buf.len()) and exact near-EOF.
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
                    let mut padded = exact.clone();
                    padded.extend_from_slice(b": value\r\n\r\n1234567890123456");

                    let expect_tchar = TE_TOKEN_CHARS[b as usize];
                    let expect_us = b == b'_';
                    assert_eq!(tchar_name_valid(&exact), expect_tchar, "tchar_name_valid {b:#x} at {pos}/{len}");
                    assert_eq!(classify_name_core::<false>(&padded, 0, len), Ok((expect_us, NameKind::Other)), "false padded {b:#x} at {pos}/{len}");
                    assert_eq!(classify_name_core::<false>(&exact, 0, len), Ok((expect_us, NameKind::Other)), "false exact {b:#x} at {pos}/{len}");
                    let expect_strict = if expect_tchar { Ok((expect_us, NameKind::Other)) } else { Err(SecureError::MalformedHeaderName) };
                    assert_eq!(classify_name_core::<true>(&padded, 0, len), expect_strict, "true padded {b:#x} at {pos}/{len}");
                    assert_eq!(classify_name_core::<true>(&exact, 0, len), expect_strict, "true exact {b:#x} at {pos}/{len}");
                }
            }
        }

        // Control-byte aliasing regression: '\r' (0x0D | 0x20 == '-') and 0x12 (0x12 | 0x20 == '2')
        // must never alias into Content-Length, HTTP2-Settings, or Transfer-Encoding.
        for forged in [
            b"Content\rLength".as_slice(),
            b"content\rlength",
            b"HTTP2\rSettings",
            b"HTTP\x12-Settings",
            b"Transfer\rEncoding",
        ] {
            let mut padded = forged.to_vec();
            padded.extend_from_slice(b": v\r\n\r\n0123456789abcdef");
            assert_eq!(classify_name_core::<false>(&padded, 0, forged.len()), Ok((false, NameKind::Other)), "forged false {:?}", forged);
            assert_eq!(classify_name_core::<false>(forged, 0, forged.len()), Ok((false, NameKind::Other)), "forged false exact {:?}", forged);
            assert_eq!(classify_name_core::<true>(&padded, 0, forged.len()), Err(SecureError::MalformedHeaderName), "forged true {:?}", forged);
        }
        // Valid security names at exact EOF (near-EOF fallback path) still classify accurately.
        for &(name, kind) in &[
            (b"Host".as_slice(), NameKind::Host),
            (b"Upgrade", NameKind::Upgrade),
            (b"Connection", NameKind::Connection),
            (b"Content-Length", NameKind::ContentLength),
            (b"HTTP2-Settings", NameKind::Http2Settings),
            (b"Transfer-Encoding", NameKind::TransferEncoding),
        ] {
            assert_eq!(classify_name_core::<false>(name, 0, name.len()), Ok((false, kind)));
            assert_eq!(classify_name_core::<true>(name, 0, name.len()), Ok((false, kind)));
        }
    }

    #[test]
    fn allow_te_list_and_te_chunked_matrix() {
        let te_cases: &[(&[u8], bool, bool)] = &[
            // (value, allow_list=false, allow_list=true)
            (b"chunked", true, true),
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
        ];
        let allow_cfg = cfg().with_allow_te_list(true);
        for &(val, expect_strict, expect_list) in te_cases {
            assert_eq!(te_chunked(val, false), expect_strict, "strict te_chunked({:?})", String::from_utf8_lossy(val));
            assert_eq!(te_chunked(val, true), expect_list, "list te_chunked({:?})", String::from_utf8_lossy(val));

            let mut req_buf = b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: ".to_vec();
            req_buf.extend_from_slice(val);
            req_buf.extend_from_slice(b"\r\n\r\n");
            let mut resp_buf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ".to_vec();
            resp_buf.extend_from_slice(val);
            resp_buf.extend_from_slice(b"\r\n\r\n");

            if expect_list {
                assert!(req_with(&req_buf, &allow_cfg, 1).unwrap().is_chunked, "req allow_te_list {:?}", String::from_utf8_lossy(val));
                assert!(feed_req(&req_buf, &allow_cfg).unwrap().is_chunked, "feed_req allow_te_list {:?}", String::from_utf8_lossy(val));
                assert!(validate_response_headers(&resp_buf, &split(&resp_buf), &allow_cfg, 1, Some(200)).unwrap().is_chunked);
                assert!(feed_response(&resp_buf, &allow_cfg, 1, Some(200)).unwrap().is_chunked);
            } else {
                assert_eq!(req_with(&req_buf, &allow_cfg, 1), Err(SecureError::MalformedTransferEncoding), "req reject {:?}", String::from_utf8_lossy(val));
                assert_eq!(feed_req(&req_buf, &allow_cfg), Err(SecureError::MalformedTransferEncoding), "feed_req reject {:?}", String::from_utf8_lossy(val));
                assert_eq!(validate_response_headers(&resp_buf, &split(&resp_buf), &allow_cfg, 1, Some(200)), Err(SecureError::MalformedTransferEncoding));
                assert_eq!(feed_response(&resp_buf, &allow_cfg, 1, Some(200)), Err(SecureError::MalformedTransferEncoding));
            }
        }

        // TE list + Content-Length desync must still fail with ContentLengthAndTransferEncoding.
        let te_cl_req = b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 5\r\n\r\n";
        assert_eq!(req_with(te_cl_req, &allow_cfg, 1), Err(SecureError::ContentLengthAndTransferEncoding));
        assert_eq!(feed_req(te_cl_req, &allow_cfg), Err(SecureError::ContentLengthAndTransferEncoding));
        let te_cl_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 5\r\n\r\n";
        assert_eq!(validate_response_headers(te_cl_resp, &split(te_cl_resp), &allow_cfg, 1, Some(200)), Err(SecureError::ContentLengthAndTransferEncoding));
    }

    #[test]
    fn limit_boundaries_and_parse_error_invalid_matrix() {
        // max_headers exact boundary: limit succeeds, limit + 1 fails with TooLarge on request and response.
        let lim = 4usize;
        let lim_cfg = cfg().with_max_headers(lim);
        let mk_req = |n: usize| -> Vec<u8> {
            let mut b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            for i in 1..n {
                b.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
            }
            b.extend_from_slice(b"\r\n");
            b
        };
        let req_at = mk_req(lim);
        let req_over = mk_req(lim + 1);
        assert!(req_with(&req_at, &lim_cfg, 1).is_ok());
        assert!(req_preparsed(&req_at, &lim_cfg).is_ok());
        assert_eq!(req_with(&req_over, &lim_cfg, 1), Err(SecureError::TooLarge));
        assert_eq!(req_preparsed(&req_over, &lim_cfg), Err(SecureError::TooLarge));

        let mk_resp = |n: usize| -> Vec<u8> {
            let mut b = b"HTTP/1.1 200 OK\r\n".to_vec();
            for i in 0..n {
                b.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
            }
            b.extend_from_slice(b"\r\n");
            b
        };
        let resp_at = mk_resp(lim);
        let resp_over = mk_resp(lim + 1);
        assert!(validate_response_headers(&resp_at, &split(&resp_at), &lim_cfg, 1, Some(200)).is_ok());
        assert!(validate_preparsed_response_headers(&resp_at, &split_trimmed(&resp_at), &lim_cfg, 1, Some(200)).is_ok());
        assert_eq!(validate_response_headers(&resp_over, &split(&resp_over), &lim_cfg, 1, Some(200)), Err(SecureError::TooLarge));
        assert_eq!(validate_preparsed_response_headers(&resp_over, &split_trimmed(&resp_over), &lim_cfg, 1, Some(200)), Err(SecureError::TooLarge));

        // max_name, max_value, max_target exact boundaries on both FramingState and validate_*_headers*.
        let c_lim = cfg().with_max_name(8).with_max_value(10).with_max_target(6);
        let ok_bounds = b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-123456:0123456789\r\n\r\n";
        assert!(req_with(ok_bounds, &c_lim, 1).is_ok());
        assert!(req_preparsed(ok_bounds, &c_lim).is_ok());
        assert!(feed_req(ok_bounds, &c_lim).is_ok());
        let over_name = b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1234567:v\r\n\r\n";
        assert_eq!(req_with(over_name, &c_lim, 1), Err(SecureError::TooLarge));
        assert_eq!(feed_req(over_name, &c_lim), Err(SecureError::TooLarge));
        let over_val = b"GET /12345 HTTP/1.1\r\nHost: a.com\r\nX-1:0123456789a\r\n\r\n";
        assert_eq!(req_with(over_val, &c_lim, 1), Err(SecureError::TooLarge));
        assert_eq!(feed_req(over_val, &c_lim), Err(SecureError::TooLarge));
        let over_target = b"GET /123456 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        assert_eq!(req_with(over_target, &c_lim, 1), Err(SecureError::TargetTooLarge));
        assert_eq!(feed_req(over_target, &c_lim), Err(SecureError::TargetTooLarge));

        // ParseError::Invalid surface coverage: out-of-bounds spans without malformed Host.
        let base = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let (method, path) = req_line_spans(base);
        let oob_name = [Header { name: Span { off: 999, len: 4 }, value: Span { off: 23, len: 5 } }];
        let oob_val = [Header { name: Span { off: 17, len: 4 }, value: Span { off: 23, len: 999 } }];
        assert_eq!(validate_request_headers_strict(base, &oob_name, &cfg(), Some(path), 1, Some(method)), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(validate_preparsed_request_headers(base, &oob_name, &cfg(), Some(path), 1, Some(method)), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(validate_request_headers_strict(base, &oob_val, &cfg(), Some(path), 1, Some(method)), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(validate_response_headers(base, &oob_val, &cfg(), 1, Some(200)), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(validate_request_headers_strict(base, &split(base), &cfg(), Some(Span { off: 999, len: 2 }), 1, Some(method)), Err(SecureError::Parse(ParseError::Invalid)));
        assert_eq!(validate_request_headers_strict(base, &split(base), &cfg(), Some(path), 1, Some(Span { off: 999, len: 3 })), Err(SecureError::Parse(ParseError::Invalid)));

        let mut st = FramingState::new(&cfg());
        st.header(base, Span { off: 999, len: 4 }, Span { off: 0, len: 1 }, 1, true);
        assert_eq!(st.error(), Some(SecureError::Parse(ParseError::Invalid)));
        let mut st2 = FramingState::new(&cfg());
        st2.header_no_underscores(base, Span { off: 999, len: 4 }, Span { off: 0, len: 1 }, 1);
        assert_eq!(st2.error(), Some(SecureError::Parse(ParseError::Invalid)));
    }

    #[test]
    fn request_target_and_host_security_matrix() {
        // OPTIONS * accepted; non-OPTIONS * rejected.
        assert!(req(b"OPTIONS * HTTP/1.1\r\nHost: a.com\r\n\r\n").is_ok());
        for m in [b"GET".as_slice(), b"POST", b"HEAD", b"DELETE"] {
            let mut b = m.to_vec();
            b.extend_from_slice(b" * HTTP/1.1\r\nHost: a.com\r\n\r\n");
            assert_eq!(req(&b), Err(SecureError::MalformedRequestTarget), "method {:?} *", String::from_utf8_lossy(m));
        }

        // HTTP/1.0 missing Host accepted; HTTP/1.1 missing Host rejected; empty Host rejected.
        assert!(req_with(b"GET /x HTTP/1.0\r\n\r\n", &cfg(), 0).is_ok());
        assert_eq!(req_with(b"GET /x HTTP/1.1\r\n\r\n", &cfg(), 1), Err(SecureError::MissingHost));
        assert_eq!(req(b"GET /x HTTP/1.1\r\nHost: \r\n\r\n"), Err(SecureError::MalformedHost));
        assert_eq!(req(b"GET /x HTTP/1.1\r\nHost:\r\n\r\n"), Err(SecureError::MalformedHost));

        // CONNECT authority-form matrix.
        assert!(req(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").is_ok());
        assert!(req(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n").is_ok());
        let connect_err_cases: &[(&[u8], SecureError)] = &[
            (b"CONNECT internal.corp:443 HTTP/1.1\r\nHost: public.com:443\r\n\r\n", SecureError::HostAuthorityMismatch),
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n", SecureError::UnexpectedBody),
            (b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT /path HTTP/1.1\r\nHost: example.com\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"CONNECT http://example.com:443/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n", SecureError::MalformedRequestTarget),
            (b"GET example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", SecureError::MalformedRequestTarget),
        ];
        for &(b, expected) in connect_err_cases {
            assert_eq!(req(b), Err(expected), "{:?}", String::from_utf8_lossy(b));
        }

        // IPv6 boundary cases: zone IDs, non-hex, 5-digit groups, 8-group compression rules.
        for valid_v6 in [
            b"[1:2:3:4:5:6:7:8]".as_slice(),
            b"[1:2:3:4:5:6::7]",
            b"[::]",
            b"[fe80::1]:8080",
        ] {
            assert!(host_valid(valid_v6), "valid IPv6 {:?}", String::from_utf8_lossy(valid_v6));
            assert!(ref_host_valid(valid_v6), "ref valid IPv6 {:?}", String::from_utf8_lossy(valid_v6));
        }
        for invalid_v6 in [
            b"[::1%25eth0]".as_slice(),
            b"[2001:db8::gggg]",
            b"[2001:db8::12345]",
            b"[1:2:3:4:5:6:7::8]",
            b"[1:2:3:4:5:6:7]",
            b"[1:2:3:4:5:6:7:8::]",
            b"[::1:2:3:4:5:6:7:8]",
        ] {
            assert!(!host_valid(invalid_v6), "invalid IPv6 {:?}", String::from_utf8_lossy(invalid_v6));
            assert!(!ref_host_valid(invalid_v6), "ref invalid IPv6 {:?}", String::from_utf8_lossy(invalid_v6));
        }
    }

    #[test]
    fn smuggling_bare_cr_response_status_and_helpers_matrix() {
        // Differing duplicate CL, comma-separated CL, negative/spaced CL, obs-fold value span.
        let cl_cases: &[(&[u8], SecureError)] = &[
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n", SecureError::DuplicateContentLength),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5, 5\r\n\r\n", SecureError::MalformedContentLength),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5, 10\r\n\r\n", SecureError::MalformedContentLength),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: -5\r\n\r\n", SecureError::MalformedContentLength),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5 5\r\n\r\n", SecureError::MalformedContentLength),
        ];
        for &(b, expected) in cl_cases {
            assert_eq!(req(b), Err(expected), "{:?}", String::from_utf8_lossy(b));
        }
        // Obs-fold value span containing CR/LF fails value_control_free -> MalformedHeaderValue.
        let obs_buf = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Fold: a\r\n b\r\n\r\n";
        let (method, path) = req_line_spans(obs_buf);
        let obs_hs = [
            Header { name: Span { off: 17, len: 4 }, value: Span { off: 22, len: 6 } },
            Header { name: Span { off: 30, len: 6 }, value: Span { off: 37, len: 6 } }, // " a\r\n b"
        ];
        assert_eq!(validate_request_headers_strict(obs_buf, &obs_hs, &cfg(), Some(path), 1, Some(method)), Err(SecureError::MalformedHeaderValue));

        // Bare CR in start line, header line, blank line, and leading empty lines (check_leading_crlf).
        let strict = cfg();
        let lenient = cfg().with_strict_crlf(false);
        // Bare CR at start-line end (noff - 1 == '\r')
        let req_cr_start = b"GET /x HTTP/1.1\rHost: a.com\r\n\r\n";
        let hs_cr_start = [Header { name: Span { off: 16, len: 4 }, value: Span { off: 21, len: 6 } }];
        assert_eq!(validate_request_headers_strict(req_cr_start, &hs_cr_start, &strict, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::BareLineEnding));
        assert!(validate_request_headers_strict(req_cr_start, &hs_cr_start, &lenient, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).is_ok());

        // Bare CR at header EOL
        let req_cr_hdr = b"GET /x HTTP/1.1\r\nHost: a.com\rX: y\r\n\r\n";
        let hs_cr_hdr = [
            Header { name: Span { off: 17, len: 4 }, value: Span { off: 22, len: 6 } },
            Header { name: Span { off: 29, len: 1 }, value: Span { off: 31, len: 2 } },
        ];
        assert_eq!(validate_request_headers_strict(req_cr_hdr, &hs_cr_hdr, &strict, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::BareLineEnding));

        // Bare CR on blank line after headers
        let req_cr_blank = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r";
        let hs_cr_blank = [Header { name: Span { off: 17, len: 4 }, value: Span { off: 22, len: 6 } }];
        assert_eq!(validate_request_headers_strict(req_cr_blank, &hs_cr_blank, &strict, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })), Err(SecureError::BareLineEnding));

        // Leading empty lines via check_leading_crlf: valid \r\n vs bare \r / bare \n / \r\r\n.
        let lead_ok = b"\r\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs_lead_ok = [Header { name: Span { off: 19, len: 4 }, value: Span { off: 24, len: 6 } }];
        assert!(validate_request_headers_strict(lead_ok, &hs_lead_ok, &strict, Some(Span { off: 6, len: 2 }), 1, Some(Span { off: 2, len: 3 })).is_ok());
        for (lead_bad, moff, noff, voff) in [
            (b"\rGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 1u32, 18u32, 23u32),
            (b"\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", 1, 18, 23),
            (b"\r\r\nGET /x HTTP/1.1\r\nHost: a.com\r\n\r\n", 3, 20, 25),
        ] {
            let hs = [Header { name: Span { off: noff, len: 4 }, value: Span { off: voff, len: 6 } }];
            assert_eq!(
                validate_request_headers_strict(lead_bad, &hs, &strict, Some(Span { off: moff + 4, len: 2 }), 1, Some(Span { off: moff, len: 3 })),
                Err(SecureError::BareLineEnding),
                "leading {:?}",
                String::from_utf8_lossy(lead_bad)
            );
        }
        // Empty headers with bare CR on response start line.
        assert_eq!(validate_response_headers(b"HTTP/1.1 204 No Content\r\r\n", &[], &strict, 1, Some(204)), Err(SecureError::BareLineEnding));

        // Response status code boundary matrix with both Content-Length and Transfer-Encoding.
        let resp_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        let resp_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let status_cases: &[(Option<u16>, bool)] = &[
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
        ];
        for &(status, body_allowed) in status_cases {
            if body_allowed {
                assert!(resp(resp_cl, 1, status).is_ok(), "CL status={status:?}");
                assert!(resp(resp_te, 1, status).is_ok(), "TE status={status:?}");
            } else {
                assert_eq!(resp(resp_cl, 1, status), Err(SecureError::UnexpectedBody), "CL status={status:?}");
                assert_eq!(resp(resp_te, 1, status), Err(SecureError::UnexpectedBody), "TE status={status:?}");
            }
        }

        // Direct unit tests for validate_method, eq_ignore_case, normalized_eq_security, stripped_eq_security, tchar_name_valid.
        let mbuf = b"GET PROPFIND BAD;M";
        assert_eq!(validate_method(mbuf, Span { off: 0, len: 3 }, &cfg()), Ok(()));
        assert_eq!(validate_method(mbuf, Span { off: 4, len: 8 }, &cfg()), Err(SecureError::UnknownMethod));
        assert_eq!(validate_method(mbuf, Span { off: 4, len: 8 }, &cfg().with_allow_any_method(true)), Ok(()));
        assert_eq!(validate_method(mbuf, Span { off: 13, len: 5 }, &cfg().with_allow_any_method(true)), Err(SecureError::MalformedMethod));
        assert_eq!(validate_method(mbuf, Span { off: 0, len: 0 }, &cfg().with_allow_any_method(true)), Err(SecureError::MalformedMethod));
        assert_eq!(validate_method(mbuf, Span { off: 99, len: 3 }, &cfg()), Err(SecureError::Parse(ParseError::Invalid)));

        assert!(eq_ignore_case(b"Content-Length", b"content-length"));
        assert!(!eq_ignore_case(b"Content-Length", b"Content-Lengt"));
        assert!(!eq_ignore_case(b"Content\rLength", b"Content-Length"));

        assert!(normalized_eq_security(b"Content_Length", b"content-length"));
        assert!(normalized_eq_security(b"TRANSFER_ENCODING", b"transfer-encoding"));
        assert!(!normalized_eq_security(b"H_ost", b"host"));
        assert!(!normalized_eq_security(b"Content_Length", b"host"));

        assert!(stripped_eq_security(b"H_ost", b"host"));
        assert!(stripped_eq_security(b"_Host_", b"host"));
        assert!(stripped_eq_security(b"Content__-Length", b"content-length"));
        assert!(!stripped_eq_security(b"Content_Length", b"content-length"));
        assert!(!stripped_eq_security(b"HostX", b"host"));

        assert!(tchar_name_valid(b"X-Custom-Header-0123456789"));
        assert!(tchar_name_valid(b"X_Custom!#$%&'*+-.^`|~"));
        assert!(!tchar_name_valid(b"Bad Header"));
        assert!(!tchar_name_valid(b"Very-Long-Header-Name-With-Bad;Semicolon"));
    }
}
