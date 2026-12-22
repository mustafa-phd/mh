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
enum SecureKind { Request, Response }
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
use _swar::{NAME_CONTENT_LENGTH, NAME_HOST, name_word, pack8, word_has_mask};
const NAME_UPGRADE: u64 = pack8(b"upgrade", 0);
const NAME_CONNECTION: (u64, u64) = (pack8(b"connection", 0), pack8(b"connection", 8));
const NAME_HTTP2_SETTINGS: (u64, u64) = (pack8(b"http2-settings", 0), pack8(b"http2-settings", 8));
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
/// SWAR byte search for `c` across a slice (used for >17B header names).
#[cold]
#[inline(never)]
fn slice_has_byte(s: &[u8], c: u8) -> bool {
    let (chunks, rem) = s.as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_le_bytes(*chunk);
        if word_has(w, c) { return true; }
    }
    rem.contains(&c)
}
/// Unified header-name classification (and optional tchar validation when
/// `VALIDATE_TCHAR == true`) when `noff + nlen <= buf.len()` is already proven.
/// Constant-folded by LLVM so `VALIDATE_TCHAR == false` has zero overhead.
#[inline(always)]
fn classify_name_core<const VALIDATE_TCHAR: bool>(buf: &[u8], noff: usize, nlen: usize) -> Result<(bool, NameKind), SecureError> {
    if nlen == 0 {
        return if VALIDATE_TCHAR { Err(SecureError::MalformedHeaderName) } else { Ok((false, NameKind::Other)) };
    }
    if nlen <= 8 {
        let m_bytes = u64::MAX >> (64 - 8 * nlen);
        let w0 = if noff + 8 <= buf.len() {
            u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap()) & m_bytes
        } else {
            name_word(&buf[noff..noff + nlen], 0)
        };
        let has_us = if VALIDATE_TCHAR {
            if swar_alnum_hyphen_masked(w0, m_bytes & SWAR_H8) {
                false
            } else {
                for &b in &buf[noff..noff + nlen] {
                    if !TE_TOKEN_CHARS[b as usize] { return Err(SecureError::MalformedHeaderName); }
                }
                word_has(w0, b'_')
            }
        } else {
            word_has(w0, b'_')
        };
        let kind = match nlen {
            4 if (w0 | 0x2020_2020) == NAME_HOST => NameKind::Host,
            7 if (w0 | 0x0020_2020_2020_2020) == NAME_UPGRADE => NameKind::Upgrade,
            _ => NameKind::Other,
        };
        return Ok((has_us, kind));
    }
    if nlen <= 16 {
        let m1_bytes = u64::MAX >> (64 - 8 * (nlen - 8));
        let (w0, w1) = if noff + 16 <= buf.len() {
            let raw0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
            let raw1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
            (raw0, raw1 & m1_bytes)
        } else {
            let name = &buf[noff..noff + nlen];
            (name_word(name, 0), name_word(name, 8))
        };
        let has_us = if VALIDATE_TCHAR {
            if swar_alnum_hyphen_masked(w0, SWAR_H8) && swar_alnum_hyphen_masked(w1, m1_bytes & SWAR_H8) {
                false
            } else {
                for &b in &buf[noff..noff + nlen] {
                    if !TE_TOKEN_CHARS[b as usize] { return Err(SecureError::MalformedHeaderName); }
                }
                (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0
            }
        } else {
            (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0
        };
        let kind = match nlen {
            10 if (w0 | 0x2020_2020_2020_2020) == NAME_CONNECTION.0
                && (w1 | 0x2020) == NAME_CONNECTION.1 => NameKind::Connection,
            14 => {
                let f0 = w0 | 0x2020_2020_2020_2020;
                let f1 = w1 | 0x0000_2020_2020_2020;
                if f0 == NAME_CONTENT_LENGTH.0 && f1 == NAME_CONTENT_LENGTH.1 { NameKind::ContentLength }
                else if f0 == NAME_HTTP2_SETTINGS.0 && f1 == NAME_HTTP2_SETTINGS.1 { NameKind::Http2Settings }
                else { NameKind::Other }
            }
            _ => NameKind::Other,
        };
        return Ok((has_us, kind));
    }
    if nlen == 17 {
        let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
        let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
        let last = buf[noff + 16];
        let has_us = if VALIDATE_TCHAR {
            if swar_alnum_hyphen_masked(w0, SWAR_H8)
                && swar_alnum_hyphen_masked(w1, SWAR_H8)
                && (last.is_ascii_alphanumeric() || last == b'-')
            {
                false
            } else {
                for &b in &buf[noff..noff + 17] {
                    if !TE_TOKEN_CHARS[b as usize] { return Err(SecureError::MalformedHeaderName); }
                }
                ((word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0) || last == b'_'
            }
        } else {
            ((word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) != 0) || last == b'_'
        };
        let kind = if (w0 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.0
            && (w1 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.1
            && (last | 0x20) == b'g'
        {
            NameKind::TransferEncoding
        } else {
            NameKind::Other
        };
        return Ok((has_us, kind));
    }
    if nlen <= 24 {
        if noff + 24 <= buf.len() {
            let m2_bytes = u64::MAX >> (64 - 8 * (nlen - 16));
            let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
            let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
            let w2 = u64::from_le_bytes(buf[noff + 16..noff + 24].try_into().unwrap()) & m2_bytes;
            let has_us = if VALIDATE_TCHAR {
                if swar_alnum_hyphen_masked(w0, SWAR_H8)
                    && swar_alnum_hyphen_masked(w1, SWAR_H8)
                    && swar_alnum_hyphen_masked(w2, m2_bytes & SWAR_H8)
                {
                    false
                } else {
                    for &b in &buf[noff..noff + nlen] {
                        if !TE_TOKEN_CHARS[b as usize] { return Err(SecureError::MalformedHeaderName); }
                    }
                    (word_has_mask(w0, b'_') | word_has_mask(w1, b'_') | word_has_mask(w2, b'_')) != 0
                }
            } else {
                (word_has_mask(w0, b'_') | word_has_mask(w1, b'_') | word_has_mask(w2, b'_')) != 0
            };
            return Ok((has_us, NameKind::Other));
        }
        if VALIDATE_TCHAR && !tchar_name_valid(&buf[noff..noff + nlen]) {
            return Err(SecureError::MalformedHeaderName);
        }
        return Ok((slice_has_byte(&buf[noff..noff + nlen], b'_'), NameKind::Other));
    }
    if nlen <= 32 {
        if noff + 32 <= buf.len() {
            let m3_bytes = u64::MAX >> (64 - 8 * (nlen - 24));
            let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
            let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
            let w2 = u64::from_le_bytes(buf[noff + 16..noff + 24].try_into().unwrap());
            let w3 = u64::from_le_bytes(buf[noff + 24..noff + 32].try_into().unwrap()) & m3_bytes;
            let has_us = if VALIDATE_TCHAR {
                if swar_alnum_hyphen_masked(w0, SWAR_H8)
                    && swar_alnum_hyphen_masked(w1, SWAR_H8)
                    && swar_alnum_hyphen_masked(w2, SWAR_H8)
                    && swar_alnum_hyphen_masked(w3, m3_bytes & SWAR_H8)
                {
                    false
                } else {
                    for &b in &buf[noff..noff + nlen] {
                        if !TE_TOKEN_CHARS[b as usize] { return Err(SecureError::MalformedHeaderName); }
                    }
                    (word_has_mask(w0, b'_')
                        | word_has_mask(w1, b'_')
                        | word_has_mask(w2, b'_')
                        | word_has_mask(w3, b'_'))
                        != 0
                }
            } else {
                (word_has_mask(w0, b'_')
                    | word_has_mask(w1, b'_')
                    | word_has_mask(w2, b'_')
                    | word_has_mask(w3, b'_'))
                    != 0
            };
            return Ok((has_us, NameKind::Other));
        }
        if VALIDATE_TCHAR && !tchar_name_valid(&buf[noff..noff + nlen]) {
            return Err(SecureError::MalformedHeaderName);
        }
        return Ok((slice_has_byte(&buf[noff..noff + nlen], b'_'), NameKind::Other));
    }
    if VALIDATE_TCHAR && !tchar_name_valid(&buf[noff..noff + nlen]) {
        return Err(SecureError::MalformedHeaderName);
    }
    Ok((slice_has_byte(&buf[noff..noff + nlen], b'_'), NameKind::Other))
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
/// Parses a Content-Length value: digits only, with checked arithmetic.
/// Returns `None` on empty, non-digit, or overflowing input. Leading
/// zeros are accepted.
#[inline]
pub fn parse_content_length(value: &[u8]) -> Option<u64> {
    let len = value.len();
    if len == 0 { return None; }
    // Up to 19 decimal digits (max 9_999_999_999_999_999_999 < u64::MAX)
    // can never overflow u64.
    if len <= 19 {
        let mut n: u64 = 0;
        for &b in value {
            let d = b.wrapping_sub(b'0');
            if d > 9 { return None; }
            n = n * 10 + d as u64;
        }
        return Some(n);
    }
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
    // 0x2d..=0x39 covers '-', '.', '/', '0'..='9'; exclude '/'.
    let r = x.wrapping_add(0x5353_5353_5353_5353) & !x.wrapping_add(0x4646_4646_4646_4646);
    let slash = swar_zero_mask(x, b'/');
    let dots = swar_zero_mask(x, b'.');
    let bad = ((x | !(alpha | r) | slash) & SWAR_H8) | (dots & (dots >> 8));
    (bad, dots)
}
#[inline(always)]
fn host_fast_ok_swar_8_16(s: &[u8]) -> bool {
    let slen = s.len();
    let tail_start = slen - 8;
    let (bad0, dots0) = swar_plain_host_word_branchless(u64::from_le_bytes(s[0..8].try_into().unwrap()));
    let (bad1, dots1) = swar_plain_host_word_branchless(u64::from_le_bytes(s[tail_start..slen].try_into().unwrap()));
    let boundary = if tail_start == 8 { (dots0 >> 56) & dots1 & 0x80 } else { 0 };
    if (bad0 | bad1 | boundary) != 0 { return false; }
    let last_start = if dots1 != 0 {
        tail_start + 8 - (dots1.leading_zeros() as usize >> 3)
    } else if dots0 != 0 {
        8 - (dots0.leading_zeros() as usize >> 3)
    } else {
        0
    };
    !s[last_start].is_ascii_digit()
}
#[inline(always)]
fn host_fast_ok_swar_17_24(s: &[u8]) -> bool {
    let slen = s.len();
    let tail_start = slen - 8;
    let (bad0, dots0) = swar_plain_host_word_branchless(u64::from_le_bytes(s[0..8].try_into().unwrap()));
    let (bad1, dots1) = swar_plain_host_word_branchless(u64::from_le_bytes(s[8..16].try_into().unwrap()));
    let (bad2, dots2) = swar_plain_host_word_branchless(u64::from_le_bytes(s[tail_start..slen].try_into().unwrap()));
    let boundary01 = (dots0 >> 56) & dots1 & 0x80;
    let boundary12 = if tail_start == 16 { (dots1 >> 56) & dots2 & 0x80 } else { 0 };
    if (bad0 | bad1 | bad2 | boundary01 | boundary12) != 0 { return false; }
    let last_start = if dots2 != 0 {
        tail_start + 8 - (dots2.leading_zeros() as usize >> 3)
    } else if dots1 != 0 {
        16 - (dots1.leading_zeros() as usize >> 3)
    } else if dots0 != 0 {
        8 - (dots0.leading_zeros() as usize >> 3)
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
    let slen = s.len();
    if slen < 8 {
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
    if slen <= 16 {
        return host_fast_ok_swar_8_16(s);
    }
    if slen <= 24 {
        return host_fast_ok_swar_17_24(s);
    }
    let mut i = 0usize;
    let mut prev_hi_dot = 0u64;
    let mut any_bad = 0u64;
    let mut last_start = 0usize;
    while i + 8 <= slen {
        let (bad, dots) = swar_plain_host_word_branchless(u64::from_le_bytes(s[i..i + 8].try_into().unwrap()));
        any_bad |= bad | (prev_hi_dot & dots & 0x80);
        prev_hi_dot = dots >> 56;
        if dots != 0 {
            last_start = i + 8 - (dots.leading_zeros() as usize >> 3);
        }
        i += 8;
    }
    if i < slen {
        let tail_start = slen - 8;
        let (bad, dots) = swar_plain_host_word_branchless(u64::from_le_bytes(s[tail_start..slen].try_into().unwrap()));
        any_bad |= bad;
        if dots != 0 {
            last_start = tail_start + 8 - (dots.leading_zeros() as usize >> 3);
        }
    }
    if any_bad != 0 { return false; }
    !s[last_start].is_ascii_digit()
}
/// Fast accept for canonical dotted-decimal IPv4 (4 parts, each 1..=3 digits,
/// no leading zeros when len > 1, each <= 255), with optional single trailing dot.
#[inline(always)]
fn fast_canonical_ipv4(s: &[u8]) -> bool {
    let s = if s.len() > 1 && s[s.len() - 1] == b'.' { &s[..s.len() - 1] } else { s };
    let len = s.len();
    if !(7..=15).contains(&len) { return false; }
    let mut i = 0usize;
    macro_rules! parse_octet_dot {
        () => {{
            if i >= len { return false; }
            let d0 = s[i].wrapping_sub(b'0');
            if d0 > 9 { return false; }
            i += 1;
            if d0 == 0 {
                if i >= len || s[i] != b'.' { return false; }
                i += 1;
            } else {
                let mut val = d0 as u32;
                if i < len && s[i] != b'.' {
                    let d1 = s[i].wrapping_sub(b'0');
                    if d1 > 9 { return false; }
                    val = val * 10 + d1 as u32;
                    i += 1;
                    if i < len && s[i] != b'.' {
                        let d2 = s[i].wrapping_sub(b'0');
                        if d2 > 9 { return false; }
                        val = val * 10 + d2 as u32;
                        if val > 255 { return false; }
                        i += 1;
                    }
                }
                if i >= len || s[i] != b'.' { return false; }
                i += 1;
            }
        }};
    }
    parse_octet_dot!();
    parse_octet_dot!();
    parse_octet_dot!();
    let rem = len - i;
    if rem == 0 || rem > 3 { return false; }
    let d0 = s[i].wrapping_sub(b'0');
    if d0 > 9 { return false; }
    if rem == 1 { return true; }
    if d0 == 0 { return false; }
    let d1 = s[i + 1].wrapping_sub(b'0');
    if d1 > 9 { return false; }
    if rem == 2 { return true; }
    let d2 = s[i + 2].wrapping_sub(b'0');
    if d2 > 9 { return false; }
    (d0 as u32) * 100 + (d1 as u32) * 10 + (d2 as u32) <= 255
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
    if !last.is_ascii_digit() {
        if value[0] != b'.' && last != b'.' {
            if (8..=16).contains(&len) {
                if host_fast_ok_swar_8_16(value) { return true; }
            } else if (17..=24).contains(&len) {
                if host_fast_ok_swar_17_24(value) { return true; }
            } else if host_fast_ok_swar(value) {
                return true;
            }
        } else if host_fast_ok_swar(value) {
            return true;
        }
    }
    if value[0] != b'[' {
        // Single-pass bounded backward scan for optional `:port` in the last 6 bytes (port is 0..=5 digits).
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
        let host = if let Some(colon) = colon_opt {
            if colon == 0 || port > 65_535 {
                return host_valid_slow(value);
            }
            &value[..colon]
        } else {
            value
        };
        if !host[host.len() - 1].is_ascii_digit() {
            if host.len() != len && host_fast_ok_swar(host) { return true; }
        } else {
            if fast_canonical_ipv4(host) { return true; }
            if host_fast_ok_swar(host) { return true; }
        }
    }
    host_valid_slow(value)
}
#[cold]
#[inline(never)]
#[allow(unused_assignments)] // the segment macro resets state that the final segment leaves unread
fn host_valid_slow(value: &[u8]) -> bool {
    if value[0] == b'[' {
        // table first: the table rejects '@', '/', '?', '#' and
        // controls in one iterator pass.
        if !value.iter().all(|&b| HOST_CHARS[b as usize]) { return false; }
        let close = match value.iter().position(|&b| b == b']') { Some(c) if c > 1 => c, _ => return false };
        // real IPv6, not hex/':'/'.'/'%' only: '[:::::::]'
        // and '[::1%eth0]' are not valid IPv6. '%' (zone ID)
        // and malformed groups are rejected by ipv6_valid.
        if !ipv6_valid(&value[1..close]) { return false; }
        if close + 1 == value.len() { return true; }
        if value[close + 1] != b':' { return false; }
        return parse_port(&value[close + 2..]);
    }
    // reg-name, one pass: the table check, the port split, the
    // label rules, the pct triplets, and the ambiguous-IP
    // accounting all read the same bytes, so they share one
    // loop. State is the current segment (one label = one IP
    // part), finalized at each '.' and at the port colon: its
    // length is the label length, and a segment that starts
    // with a digit is parsed as an inet_aton number on the
    // fly (decimal, octal with a leading 0, hex with a 0x
    // prefix; overflow or a foreign digit makes it a name
    // part, not a number), while any other segment is a name
    // part from its first byte and skips the number state.
    // A single trailing dot is a valid FQDN root label: the
    // empty segment it leaves is dropped when the host part
    // ends.
    let mut in_port = false;
    let mut port_len = 0usize;
    let mut port_val: u32 = 0;
    let mut seg_len = 0usize;
    let mut seg_val: u64 = 0;
    let mut seg_numeric = true;
    let mut seg_live = false;
    let mut seg_hex = false;
    let mut seg_octal = false;
    let mut all_numeric = true;
    let mut all_decimal = true;
    let mut last_seg_numericish = false;
    let mut seg_all_digits = true;
    let mut parts_val = [0u64; 4];
    let mut nparts = 0usize;
    let mut pct_need = 0usize;
    let mut last_was_dot = false;
    macro_rules! end_segment {
        () => {{
            if pct_need != 0 { return false; }
            if seg_len == 0 || seg_len > 63 { return false; }
            // "0x" with no digits is not a number.
            if seg_hex && seg_len == 2 { seg_numeric = false; }
            // A segment reads as a number when it parses as
            // one (decimal, octal, or hex), when it is all
            // digits ("08" fails octal but still reads as a
            // number to a URL parser), or when it carries a
            // hex prefix.
            last_seg_numericish = seg_numeric || seg_all_digits || seg_hex;
            if nparts < 4 { parts_val[nparts] = seg_val; }
            nparts += 1;
            all_numeric = all_numeric && seg_numeric;
            all_decimal = all_decimal && !seg_hex && !seg_octal;
            seg_len = 0; seg_val = 0; seg_numeric = true; seg_live = false; seg_hex = false; seg_octal = false; seg_all_digits = true;
        }};
    }
    for (i, &b) in value.iter().enumerate() {
        if in_port {
            if !b.is_ascii_digit() { return false; }
            port_len += 1;
            if port_len > 5 { return false; }
            port_val = port_val * 10 + (b - b'0') as u32;
            continue;
        }
        if !HOST_CHARS[b as usize] || b == b'[' || b == b']' { return false; }
        if b == b':' {
            // Host part ends: a trailing empty segment from a
            // final '.' is dropped (host part longer than 1),
            // anything else finalizes normally.
            if !(seg_len == 0 && last_was_dot && i > 1) { end_segment!(); }
            in_port = true;
            continue;
        }
        if b == b'.' {
            end_segment!();
            last_was_dot = true;
            continue;
        }
        last_was_dot = false;
        if pct_need != 0 {
            if !b.is_ascii_hexdigit() { return false; }
            pct_need -= 1;
            seg_len += 1;
            continue;
        }
        if b == b'%' { pct_need = 2; seg_len += 1; seg_numeric = false; seg_live = false; seg_all_digits = false; continue; }
        // One inet_aton digit, only while the segment can
        // still be a number: the form is fixed by the first
        // two bytes ("0x" hex, leading '0' octal, else
        // decimal; a lone '0' stays decimal, its value is 0
        // either way).
        seg_all_digits = seg_all_digits && b.is_ascii_digit();
        if seg_len == 0 { seg_numeric = b.is_ascii_digit(); seg_live = seg_numeric; }
        if seg_live {
            if seg_hex {
                let d = match b { b'0'..=b'9' => (b - b'0') as u64, b'a'..=b'f' => (b - b'a') as u64 + 10, b'A'..=b'F' => (b - b'A') as u64 + 10, _ => { seg_numeric = false; seg_live = false; seg_len += 1; continue; } };
                match seg_val.checked_mul(16).and_then(|v| v.checked_add(d)) { Some(v) => seg_val = v, None => { seg_numeric = false; seg_live = false; } }
            } else if seg_len == 1 && seg_val == 0 && value[i - 1] == b'0' && (b == b'x' || b == b'X') {
                seg_hex = true;
            } else if seg_len >= 1 && (seg_octal || (seg_len == 1 && value[i - 1] == b'0')) {
                if matches!(b, b'0'..=b'7') {
                    seg_octal = true;
                    match seg_val.checked_mul(8).and_then(|v| v.checked_add((b - b'0') as u64)) { Some(v) => seg_val = v, None => { seg_numeric = false; seg_live = false; } }
                } else { seg_numeric = false; seg_live = false; }
            } else if b.is_ascii_digit() {
                match seg_val.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) { Some(v) => seg_val = v, None => { seg_numeric = false; seg_live = false; } }
            } else { seg_numeric = false; seg_live = false; }
        }
        seg_len += 1;
    }
    if in_port {
        if port_val > 65_535 { return false; }
    } else if !(seg_len == 0 && last_was_dot && value.len() > 1) {
        end_segment!();
    }
    // RFC 3986 §7.4: a host a platform resolver would read as
    // an IP (inet_aton forms: octal, hex, short, single-number)
    // but that is not canonical dotted-decimal IPv4 is
    // rejected. A filter comparing strings would miss it while
    // the resolver connects to the numeric address. Anything
    // else (a non-numeric label, 5+ parts, an out-of-range
    // part, a bad octal digit) is a name and stays accepted.
    if all_numeric && nparts <= 4 {
        let mut in_range = true;
        for &v in parts_val.iter().take(nparts - 1) { if v > 255 { in_range = false; } }
        if parts_val[nparts - 1] > 256u64.pow((5 - nparts) as u32) - 1 { in_range = false; }
        if in_range && !(nparts == 4 && all_decimal) { return false; }
    }
    // WHATWG "ends in a number": when the final label reads
    // as a number, browsers and URL parsers treat the whole
    // host as an IPv4 candidate, so the host must then BE a
    // canonical dotted-decimal IPv4 address — four plain
    // decimal parts, each at most 255 (a leading zero would
    // have taken the octal branch, so all_decimal already
    // excludes padded parts). "example.123", "1.2.3.4.5",
    // and "1.2.3.256" all end in a number without being
    // one, and are rejected on the same section 7.4 ground.
    let canonical_ipv4 = nparts == 4 && all_numeric && all_decimal && parts_val[0] <= 255 && parts_val[1] <= 255 && parts_val[2] <= 255 && parts_val[3] <= 255;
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
/// `0x61..=0x7a` (`a-z`), all of which are in `PCHAR`. Auto-vectorizes to SSE2.
#[inline(always)]
fn common_pchar_bad_16(chunk: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        let b = chunk[i];
        let alpha = (b | 0x20).wrapping_sub(b'a') < 26;
        let range = (b.wrapping_sub(0x26) < 26) & ((b | 2) != b'>');
        let ok = alpha | range | (b == b'_');
        out[i] = u8::from(!ok);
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
// Secure only: Normal keeps its wider byte rule (33..=126).
// '%' must open a valid pct sequence (2 hex digits); every
// other byte must be pchar, '/' or '?'.
#[inline(always)]
fn pchar_path_query(pq: &[u8], browser: bool) -> bool {
    let len = pq.len();
    if len < 16 {
        for &b in pq {
            if !PCHAR[b as usize] {
                return pchar_path_query_scalar(pq, browser);
            }
        }
        return true;
    }
    let mut bad = [0u8; 16];
    let (chunks, rem) = pq.as_chunks::<16>();
    for chunk in chunks {
        let lane_bad = common_pchar_bad_16(chunk);
        for i in 0..16 {
            bad[i] |= lane_bad[i];
        }
    }
    if !rem.is_empty() {
        let tail: &[u8; 16] = pq[len - 16..].try_into().unwrap();
        let lane_bad = common_pchar_bad_16(tail);
        for i in 0..16 {
            bad[i] |= lane_bad[i];
        }
    }
    if bad == [0u8; 16] {
        return true;
    }
    pchar_path_query_scalar(pq, browser)
}
#[inline]
fn is_connect_method(m: &[u8]) -> bool {
    m.len() == 7 && m.eq_ignore_ascii_case(b"CONNECT")
}
#[inline(always)]
fn validate_request_target_slices(buf: &[u8], m: &[u8], ps: &[u8], host_span: Option<Span>, max_target: usize, allow_browser_target: bool) -> Result<(), SecureError> {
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
        if !pchar_path_query(ps, allow_browser_target) { return Err(SecureError::MalformedRequestTarget); }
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
            if acc == [0u8; 8] {
                return true;
            }
            return value_control_free_scalar(value);
        }
        for &b in value {
            if !(b == 9 || b > 31) || b == 127 { return false; }
        }
        return true;
    }
    let mut bad = 0u8;
    for &b in &value[..len & !15] {
        bad |= b.wrapping_sub(0x20).saturating_sub(0x5e);
    }
    if (len & 15) != 0 {
        for &b in &value[len - 16..] {
            bad |= b.wrapping_sub(0x20).saturating_sub(0x5e);
        }
    }
    if bad == 0 {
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

/// SWAR check for common RFC 9110 tchar bytes (`A-Za-z0-9-`), falling back
/// to the full `TE_TOKEN_CHARS` table only on other bytes (like `_`, `!`, etc.).
#[doc(hidden)]
#[inline]
pub fn tchar_name_valid(name: &[u8]) -> bool {
    let (chunks, rem) = name.as_chunks::<8>();
    for chunk in chunks {
        let x = u64::from_le_bytes(*chunk);
        if swar_alnum_hyphen_masked(x, SWAR_H8) { continue; }
        for &b in chunk {
            if !TE_TOKEN_CHARS[b as usize] { return false; }
        }
    }
    for &b in rem {
        if !TE_TOKEN_CHARS[b as usize] { return false; }
    }
    true
}

impl FramingState {
    /// A state for a request head, used by the fused request parser.
    #[inline]
    pub fn new(config: &SecureConfig) -> FramingState { FramingState::with_kind(SecureKind::Request, config) }

    /// A state for a response head, used by the fused response parser.
    #[inline]
    pub fn new_response(config: &SecureConfig) -> FramingState { FramingState::with_kind(SecureKind::Response, config) }

    #[inline(always)]
    fn with_kind(kind: SecureKind, config: &SecureConfig) -> FramingState {
        let mut flags = 0u16;
        if kind == SecureKind::Response { flags |= FS_RESPONSE; }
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
        // Inline fast path for ordinary headers plus the common `Host`,
        // `Connection: keep-alive|close`, and valid single `Content-Length`
        // (1..=19 ASCII digits within `max_content_length`) headers: stays
        // completely inline in the caller's SIMD loop without spilling vector
        // registers or issuing `vzeroupper`. `Host` validation is deferred to
        // `finish()` (or flushed before any later framing header error in
        // `header_slow`), preserving exact first-error precedence. Any error,
        // duplicate, or >19-byte `Content-Length`, as well as oversized
        // names/values, fall through to the single cold `header_slow` path so
        // the hot SIMD loop keeps a single cold call site.
        if nlen > 0 && nlen <= 32 && name.len <= self.max_name && value.len <= self.max_value {
            if nlen <= 8 {
                if noff + 8 <= buf.len() {
                    let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap()) & (u64::MAX >> (64 - 8 * nlen));
                    if !word_has(w0, b'_') {
                        match nlen {
                            4 if (w0 | 0x2020_2020) == NAME_HOST => {
                                if (self.flags & (FS_RESPONSE | FS_SEEN_HOST)) == 0 {
                                    self.flags |= FS_SEEN_HOST | FS_HOST_UNCHECKED;
                                    self.host_span = value;
                                    return;
                                }
                                if (self.flags & FS_RESPONSE) != 0 {
                                    return;
                                }
                            }
                            7 if (w0 | 0x0020_2020_2020_2020) == NAME_UPGRADE => {}
                            _ => return,
                        }
                    }
                }
            } else if nlen <= 16 {
                if noff + 16 <= buf.len() {
                    let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
                    let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap()) & (u64::MAX >> (64 - 8 * (nlen - 8)));
                    if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) == 0 {
                        match nlen {
                            10 if (w0 | 0x2020_2020_2020_2020) == NAME_CONNECTION.0
                                && (w1 | 0x2020) == NAME_CONNECTION.1 =>
                            {
                                let voff = value.off as usize;
                                let vlen = value.len as usize;
                                if vlen == 10 && (voff as u64 + 10) <= buf.len() as u64 {
                                    let v0 = u64::from_le_bytes(buf[voff..voff + 8].try_into().unwrap()) | 0x2020_2000_2020_2020;
                                    let v1 = u16::from_le_bytes(buf[voff + 8..voff + 10].try_into().unwrap()) | 0x2020;
                                    if v0 == CONN_KEEP_ALIVE_0 && v1 == CONN_KEEP_ALIVE_1 {
                                        return;
                                    }
                                } else if vlen == 5 && (voff as u64 + 5) <= buf.len() as u64 {
                                    let v0 = u32::from_le_bytes(buf[voff..voff + 4].try_into().unwrap()) | 0x2020_2020;
                                    if v0 == CONN_CLOSE_0 && (buf[voff + 4] | 0x20) == b'e' {
                                        return;
                                    }
                                }
                            }
                            14 => {
                                let f0 = w0 | 0x2020_2020_2020_2020;
                                let f1 = w1 | 0x0000_2020_2020_2020;
                                if f0 == NAME_CONTENT_LENGTH.0 && f1 == NAME_CONTENT_LENGTH.1 {
                                    let voff = value.off as usize;
                                    let vlen = value.len as usize;
                                    if (self.flags & FS_SEEN_CL) == 0
                                        && vlen > 0
                                        && vlen <= 19
                                        && (voff as u64 + vlen as u64) <= buf.len() as u64
                                    {
                                        let mut cl: u64 = 0;
                                        let mut ok = true;
                                        for &b in &buf[voff..voff + vlen] {
                                            let d = b.wrapping_sub(b'0');
                                            if d > 9 {
                                                ok = false;
                                                break;
                                            }
                                            cl = cl * 10 + d as u64;
                                        }
                                        if ok && cl <= self.max_content_length {
                                            self.flags |= FS_SEEN_CL;
                                            self.cl_value = cl;
                                            return;
                                        }
                                    }
                                } else if !(f0 == NAME_HTTP2_SETTINGS.0 && f1 == NAME_HTTP2_SETTINGS.1) {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                }
            } else if nlen == 17 {
                let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
                let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
                let last = buf[noff + 16];
                if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_')) == 0 && last != b'_' {
                    if (w0 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.0
                        && (w1 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.1
                        && (last | 0x20) == b'g'
                    {
                        let voff = value.off as usize;
                        let vlen = value.len as usize;
                        if version == 1
                            && (self.flags & FS_SEEN_TE) == 0
                            && vlen == 7
                            && (voff as u64 + 7) <= buf.len() as u64
                        {
                            let v0 = u32::from_le_bytes(buf[voff..voff + 4].try_into().unwrap()) | 0x2020_2020;
                            let v1 = u16::from_le_bytes(buf[voff + 4..voff + 6].try_into().unwrap()) | 0x2020;
                            if v0 == TE_CHUNKED_0 && v1 == TE_CHUNKED_1 && (buf[voff + 6] | 0x20) == b'd' {
                                self.flags |= FS_SEEN_TE | FS_IS_CHUNKED;
                                return;
                            }
                        }
                    } else {
                        return;
                    }
                }
            } else if nlen <= 24 {
                if noff + 24 <= buf.len() {
                    let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
                    let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
                    let w2 = u64::from_le_bytes(buf[noff + 16..noff + 24].try_into().unwrap())
                        & (u64::MAX >> (64 - 8 * (nlen - 16)));
                    if (word_has_mask(w0, b'_') | word_has_mask(w1, b'_') | word_has_mask(w2, b'_')) == 0 {
                        return;
                    }
                }
            } else if noff + 32 <= buf.len() {
                let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
                let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
                let w2 = u64::from_le_bytes(buf[noff + 16..noff + 24].try_into().unwrap());
                let w3 = u64::from_le_bytes(buf[noff + 24..noff + 32].try_into().unwrap())
                    & (u64::MAX >> (64 - 8 * (nlen - 24)));
                if (word_has_mask(w0, b'_')
                    | word_has_mask(w1, b'_')
                    | word_has_mask(w2, b'_')
                    | word_has_mask(w3, b'_'))
                    == 0
                {
                    return;
                }
            }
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
        match nlen {
            4 => {
                let w0 = u32::from_le_bytes(buf[noff..noff + 4].try_into().unwrap());
                if (w0 | 0x2020_2020) == (NAME_HOST as u32) {
                    if (self.flags & (FS_RESPONSE | FS_SEEN_HOST)) == 0 {
                        self.flags |= FS_SEEN_HOST | FS_HOST_UNCHECKED;
                        self.host_span = value;
                        return;
                    }
                    if (self.flags & FS_RESPONSE) != 0 {
                        return;
                    }
                    self.header_slow(buf, name, value, version);
                }
            }
            7 => {
                let w0 = u32::from_le_bytes(buf[noff..noff + 4].try_into().unwrap()) | 0x2020_2020;
                let w1 = u16::from_le_bytes(buf[noff + 4..noff + 6].try_into().unwrap()) | 0x2020;
                if w0 == (NAME_UPGRADE as u32)
                    && w1 == ((NAME_UPGRADE >> 32) as u16)
                    && (buf[noff + 6] | 0x20) == b'e'
                {
                    self.header_slow(buf, name, value, version);
                }
            }
            10 => {
                let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap()) | 0x2020_2020_2020_2020;
                let w1 = u16::from_le_bytes(buf[noff + 8..noff + 10].try_into().unwrap()) | 0x2020;
                if w0 == NAME_CONNECTION.0 && (w1 as u64) == NAME_CONNECTION.1 {
                    let voff = value.off as usize;
                    let vlen = value.len as usize;
                    if vlen == 10 && (voff as u64 + 10) <= buf.len() as u64 {
                        let v0 = u64::from_le_bytes(buf[voff..voff + 8].try_into().unwrap()) | 0x2020_2000_2020_2020;
                        let v1 = u16::from_le_bytes(buf[voff + 8..voff + 10].try_into().unwrap()) | 0x2020;
                        if v0 == CONN_KEEP_ALIVE_0 && v1 == CONN_KEEP_ALIVE_1 {
                            return;
                        }
                    } else if vlen == 5 && (voff as u64 + 5) <= buf.len() as u64 {
                        let v0 = u32::from_le_bytes(buf[voff..voff + 4].try_into().unwrap()) | 0x2020_2020;
                        if v0 == CONN_CLOSE_0 && (buf[voff + 4] | 0x20) == b'e' {
                            return;
                        }
                    }
                    self.header_slow(buf, name, value, version);
                }
            }
            14 => {
                let f0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap()) | 0x2020_2020_2020_2020;
                let w1 = (u32::from_le_bytes(buf[noff + 8..noff + 12].try_into().unwrap()) as u64)
                    | ((u16::from_le_bytes(buf[noff + 12..noff + 14].try_into().unwrap()) as u64) << 32);
                let f1 = w1 | 0x0000_2020_2020_2020;
                if f0 == NAME_CONTENT_LENGTH.0 && f1 == NAME_CONTENT_LENGTH.1 {
                    let voff = value.off as usize;
                    let vlen = value.len as usize;
                    if (self.flags & FS_SEEN_CL) == 0
                        && vlen > 0
                        && vlen <= 19
                        && (voff as u64 + vlen as u64) <= buf.len() as u64
                    {
                        let mut cl: u64 = 0;
                        let mut ok = true;
                        for &b in &buf[voff..voff + vlen] {
                            let d = b.wrapping_sub(b'0');
                            if d > 9 {
                                ok = false;
                                break;
                            }
                            cl = cl * 10 + d as u64;
                        }
                        if ok && cl <= self.max_content_length {
                            self.flags |= FS_SEEN_CL;
                            self.cl_value = cl;
                            return;
                        }
                    }
                    self.header_slow(buf, name, value, version);
                } else if f0 == NAME_HTTP2_SETTINGS.0 && f1 == NAME_HTTP2_SETTINGS.1 {
                    self.header_slow(buf, name, value, version);
                }
            }
            17 => {
                let w0 = u64::from_le_bytes(buf[noff..noff + 8].try_into().unwrap());
                let w1 = u64::from_le_bytes(buf[noff + 8..noff + 16].try_into().unwrap());
                let last = buf[noff + 16];
                if (w0 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.0
                    && (w1 | 0x2020_2020_2020_2020) == NAME_TRANSFER_ENCODING.1
                    && (last | 0x20) == b'g'
                {
                    let voff = value.off as usize;
                    let vlen = value.len as usize;
                    if version == 1
                        && (self.flags & FS_SEEN_TE) == 0
                        && vlen == 7
                        && (voff as u64 + 7) <= buf.len() as u64
                    {
                        let v0 = u32::from_le_bytes(buf[voff..voff + 4].try_into().unwrap()) | 0x2020_2020;
                        let v1 = u16::from_le_bytes(buf[voff + 4..voff + 6].try_into().unwrap()) | 0x2020;
                        if v0 == TE_CHUNKED_0 && v1 == TE_CHUNKED_1 && (buf[voff + 6] | 0x20) == b'd' {
                            self.flags |= FS_SEEN_TE | FS_IS_CHUNKED;
                            return;
                        }
                    }
                    self.header_slow(buf, name, value, version);
                }
            }
            _ => {}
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
        // Flush any deferred Host validation before another framing header
        // can record an error, preserving exact first-error precedence.
        if !self.flush_deferred_host(buf) { return; }
        if let Err(e) = self.apply_framing(buf, name, value, version, has_us, name_kind) {
            self.error = Some(e);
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
        if !self.flush_deferred_host(buf) {
            return Err(self.error.unwrap_or(SecureError::MalformedHost));
        }
        self.apply_framing_slices(name_bytes, val_bytes, val_span, version, has_us, name_kind)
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
                    validate_request_target_slices(buf, m, ps, host_opt, self.max_target, (f & FS_ALLOW_BROWSER) != 0)?;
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
#[allow(clippy::too_many_arguments)]
fn validate_headers_loop<const TRUST_SYNTAX: bool>(buf: &[u8], headers: &[Header], config: &SecureConfig, kind: SecureKind, path: Option<Span>, version: u8, method: Option<Span>, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    // Method whitelist first (see validate_method).
    let method_bytes = if kind == SecureKind::Request {
        if let Some(ms) = method {
            let m = span_bytes(buf, ms)?;
            validate_method_slice(m, config)?;
            Some(m)
        } else {
            None
        }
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
            let (s, l) = trim_span(buf, voff, vlen);
            let vb = &buf[s..s + l];
            if !value_control_free(vb) {
                return Err(framing.deferred_host_or(buf, SecureError::MalformedHeaderValue));
            }
            let (has_us, name_kind) = match classify_name_core::<true>(buf, noff, nlen) {
                Ok(pair) => pair,
                Err(e) => return Err(framing.deferred_host_or(buf, e)),
            };
            (Span { off: s as u32, len: l as u32 }, vb, has_us, name_kind)
        };
        // Framing: inline first-Host deferral and common Connection fast paths;
        // outline all remaining framing headers to a single cold helper so the
        // hot loop stays compact without an indirect jump table or XMM spills.
        if name_kind != NameKind::Other || has_us {
            if !has_us {
                if name_kind == NameKind::Host {
                    if (framing.flags & (FS_RESPONSE | FS_SEEN_HOST)) == 0 {
                        framing.flags |= FS_SEEN_HOST | FS_HOST_UNCHECKED;
                        framing.host_span = val_span;
                        continue;
                    }
                    if (framing.flags & FS_RESPONSE) != 0 {
                        continue;
                    }
                } else if name_kind == NameKind::Connection && is_common_connection_value(val_bytes) {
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
    validate_headers_loop::<false>(buf, headers, config, SecureKind::Response, None, version, None, status)
}
/// Response validation over header spans already syntax-validated by
/// `marbhttp-header`'s parser in the same call (skips redundant OWS
/// trimming, value control-byte, tchar, and CRLF re-checks while
/// enforcing all response framing rules). Prefer `validate_response_headers`
/// for any caller-supplied or untrusted spans.
#[inline]
pub fn validate_preparsed_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<true>(buf, headers, config, SecureKind::Response, None, version, None, status)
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
    if trusted {
        validate_headers_loop::<true>(buf, headers, config, SecureKind::Request, path, version, method, None)
    } else {
        validate_headers_loop::<false>(buf, headers, config, SecureKind::Request, path, version, method, None)
    }
}
/// Fail-closed request validation over already-parsed header spans.
/// Always enforces full OWS trimming, value control-byte checks,
/// RFC 9110 tchar header-name validation, strict CRLF checks (per
/// `config.strict_crlf`), and all framing rules.
#[inline]
pub fn validate_request_headers_strict(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<false>(buf, headers, config, SecureKind::Request, path, version, method, None)
}
/// Request validation over header spans already syntax-validated by
/// `marbhttp-header`'s parser in the same call (skips redundant OWS
/// trimming, value control-byte, tchar, and CRLF re-checks while
/// enforcing all framing rules). Prefer `validate_request_headers_strict`
/// for any caller-supplied or untrusted spans.
#[inline]
pub fn validate_preparsed_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>) -> Result<SecureMetadata, SecureError> {
    validate_headers_loop::<true>(buf, headers, config, SecureKind::Request, path, version, method, None)
}
#[cfg(all(test, not(feature = "std")))]
extern crate std;
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use std::{format, println, string::String, vec, vec::Vec};
    fn cfg() -> SecureConfig { SecureConfig::default() }
    // Build header spans for a buffer of the form "GET /x HTTP/1.1\r\nName: value\r\n...\r\n\r\n".
    // Spans are raw (value untrimmed); validation with trusted=false trims itself.
    fn split(buf: &[u8]) -> Vec<Header> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() {
            let eol = buf[pos..].windows(2).position(|w| w == b"\r\n").map(|i| pos + i).unwrap_or(buf.len());
            let line = &buf[pos..eol];
            if line.is_empty() { break; }
            if pos > 0 {
                if let Some(c) = line.iter().position(|&b| b == b':') {
                    out.push(Header { name: Span { off: (pos) as u32, len: c as u32 }, value: Span { off: (pos + c + 1) as u32, len: (line.len() - c - 1) as u32 } });
                }
            }
            pos = eol + 2;
        }
        out
    }
    fn split_trimmed(buf: &[u8]) -> Vec<Header> {
        split(buf).into_iter().map(|h| {
            let (off, len) = trim_span(buf, h.value.off as usize, h.value.len as usize);
            Header { name: h.name, value: Span { off: off as u32, len: len as u32 } }
        }).collect()
    }
    fn feed_request(buf: &[u8], config: &SecureConfig, path: Span) -> Result<SecureMetadata, SecureError> {
        let mut st = FramingState::new(config);
        for h in split_trimmed(buf) {
            st.header(buf, h.name, h.value, 1, true);
        }
        st.finish(buf, Some(Span { off: 0, len: 3 }), Some(path), 1, None)
    }
    fn feed_response(buf: &[u8], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        let mut st = FramingState::new_response(config);
        for h in split_trimmed(buf) {
            st.header(buf, h.name, h.value, version, true);
        }
        st.finish(buf, None, None, version, status)
    }
    fn req(buf: &[u8]) -> Result<SecureMetadata, SecureError> {
        let hs = split(buf);
        let method = Span { off: 0, len: 3 };
        let path = Span { off: 4, len: 2 };
        validate_request_headers_strict(buf, &hs, &cfg(), Some(path), 1, Some(method))
    }
    fn req_path(buf: &[u8]) -> Result<SecureMetadata, SecureError> {
        let hs = split(buf);
        let path_len = buf.windows(5).position(|w| w == b" HTTP").unwrap() - 4;
        validate_request_headers_strict(buf, &hs, &cfg(), Some(Span { off: 4, len: path_len as u32 }), 1, Some(Span { off: 0, len: 3 }))
    }
    fn resp(buf: &[u8], version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        let hs = split(buf);
        validate_response_headers(buf, &hs, &cfg(), version, status)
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
        let te10 = b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(validate_request_headers_strict(te10, &split(te10), &cfg(), Some(Span { off: 4, len: 2 }), 0, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::MalformedTransferEncoding);
        let lenient = cfg().with_strict_no_underscores(false);
        let obs = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent_Length: 5\r\n\r\n";
        assert_eq!(validate_request_headers_strict(obs, &split(obs), &lenient, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::UnderscoreInHeaderName);
    }
    #[test]
    fn valid_request_metadata() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 42\r\n\r\n"; let m = req(b).unwrap(); assert_eq!(m.content_length, Some(42)); assert!(!m.is_chunked); assert!(m.host.is_some()); }
    #[test]
    fn request_target_mismatch_rejected() { let b = b"GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); let path = Span { off: 4, len: 17 }; assert_eq!(validate_request_headers_strict(b, &hs, &cfg(), Some(path), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::HostAuthorityMismatch); }
    #[test]
    fn response_validator_no_host_and_status_body() { let b = b"GET /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n"; assert!(resp(b, 1, Some(200)).is_ok()); assert_eq!(resp(b, 1, Some(204)).unwrap_err(), SecureError::UnexpectedBody); }
    #[test]
    fn post_without_body_length_ok() { let b = b"POST /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); let m = validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 })).unwrap(); assert_eq!(m.content_length, None); assert!(!m.is_chunked); }
    #[test]
    fn put_without_body_length_ok() { let b = b"PUT /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let m = req(b).unwrap(); assert_eq!(m.content_length, None); assert!(!m.is_chunked); }
    #[test]
    fn empty_port_host_accepted() { let b = b"GET /x HTTP/1.1\r\nHost: a.com:\r\n\r\n"; assert!(req(b).is_ok()); let b = b"GET /x HTTP/1.1\r\nHost: [::1]:\r\n\r\n"; assert!(req(b).is_ok()); }
    #[test]
    fn connect_empty_port_rejected() { let b = b"CONNECT a.com: HTTP/1.1\r\nHost: a.com:\r\n\r\n"; let hs = split(b); let method = Span { off: 0, len: 7 }; let path = Span { off: 8, len: 6 }; assert_eq!(validate_request_headers_strict(b, &hs, &cfg(), Some(path), 1, Some(method)).unwrap_err(), SecureError::MalformedRequestTarget); }
    #[test]
    fn absolute_empty_port_matches_host() { let b = b"GET http://a.com:/x HTTP/1.1\r\nHost: a.com\r\n\r\n"; assert!(req_path(b).is_ok()); let b = b"GET http://a.com/x HTTP/1.1\r\nHost: a.com:\r\n\r\n"; assert!(req_path(b).is_ok()); }
    #[test]
    fn upgrade_metadata_and_h2c_signal() {
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\n\r\n";
        let m = validate_request_headers_strict(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert_eq!(m.upgrade.map(|sp| &b[sp.off as usize..(sp.off + sp.len) as usize]), Some(&b"websocket"[..]));
        assert!(!m.h2c_upgrade);
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let m = validate_request_headers_strict(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert!(m.h2c_upgrade);
        // h2c listed without the settings header is not the upgrade shape.
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket, H2C\r\n\r\n";
        let m = validate_request_headers_strict(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert!(!m.h2c_upgrade);
        // No Upgrade header: both signals empty.
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let m = validate_request_headers_strict(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert_eq!(m.upgrade, None); assert!(!m.h2c_upgrade);
    }
    #[test]
    fn browser_target_chars_gated_by_config() {
        let mut on = cfg(); on.allow_browser_target = true;
        for t in ["/search?q=a[0]", "/a|b", "/x{y}", "/a^b", "/a`b", "/a\"b", "/a<b>", "/a\\b"] {
            let b = format!("GET {t} HTTP/1.1\r\nHost: a.com\r\n\r\n").into_bytes();
            assert_eq!(validate_request_headers_strict(&b, &split(&b), &cfg(), Some(Span { off: 4, len: t.len() as u32 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::MalformedRequestTarget, "default rejects {t}");
            assert!(validate_request_headers_strict(&b, &split(&b), &on, Some(Span { off: 4, len: t.len() as u32 }), 1, Some(Span { off: 0, len: 3 })).is_ok(), "knob accepts {t}");
        }
        // Absolute-form path+query follows the same rule.
        let b = b"GET http://a.com/s?q=[1] HTTP/1.1\r\nHost: a.com\r\n\r\n";
        assert!(validate_request_headers_strict(b, &split(b), &on, Some(Span { off: 4, len: 19 }), 1, Some(Span { off: 0, len: 3 })).is_ok());
        // Delimiters and controls stay rejected with the knob on,
        // and '//' is rejected in every mode.
        for t in ["/a#b", "/a\tb", "//evil.com/x"] {
            let b = format!("GET {t} HTTP/1.1\r\nHost: a.com\r\n\r\n").into_bytes();
            assert_eq!(validate_request_headers_strict(&b, &split(&b), &on, Some(Span { off: 4, len: t.len() as u32 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::MalformedRequestTarget, "knob still rejects {t:?}");
        }
    }
    #[test]
    fn target_too_large() { let b = b"GET /index.html HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); let mut c = cfg(); c.max_target = 4; assert_eq!(validate_request_headers_strict(b, &hs, &c, Some(Span { off: 4, len: 11 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::TargetTooLarge); assert!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 4, len: 11 }), 1, Some(Span { off: 0, len: 3 })).is_ok()); }
    #[test]
    fn post_with_content_length_zero_ok() { let b = b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n"; let hs = split(b); let m = validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 })).unwrap(); assert_eq!(m.content_length, Some(0)); }
    #[test]
    fn post_with_chunked_ok() { let b = b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"; let hs = split(b); let m = validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 })).unwrap(); assert!(m.is_chunked); }
    #[test]
    fn get_without_body_length_ok() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; assert!(req(b).is_ok()); }
    #[test]
    fn forged_version_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); assert!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 4, len: 2 }), 2, Some(Span { off: 0, len: 3 })).is_err()); }
    #[test]
    fn limits_too_large() { let mut c = cfg(); c.max_name = 2; let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); assert_eq!(validate_request_headers_strict(b, &hs, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::TooLarge); }
    #[test]
    fn value_control_free_all_bytes() { for b in 0u8..=255 { let v = [b]; let expect = b == 9 || (b > 31 && b != 127); assert_eq!(value_control_free(&v), expect, "byte {b}"); } assert!(value_control_free(b"abcdefgh")); }
    #[test]
    fn connect_with_body_rejected() { let b = b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n"; let hs = split(b); let method = Span { off: 0, len: 7 }; let path = Span { off: 8, len: 9 }; assert_eq!(validate_request_headers_strict(b, &hs, &cfg(), Some(path), 1, Some(method)).unwrap_err(), SecureError::UnexpectedBody); }
    #[test]
    fn unknown_method_rejected() {
        for (b, mlen) in [(b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 3usize), (b"get /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 3usize), (b"DELEXY /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 6usize)] {
            let hs = split(b);
            assert_eq!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: (mlen + 1) as u32, len: 2 }), 1, Some(Span { off: 0, len: mlen as u32 })).unwrap_err(), SecureError::UnknownMethod, "{:?}", b);
        }
        for b in [b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), b"DELETE /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice()] {
            let hs = split(b);
            let mlen = if b[0] == b'G' { 3 } else { 6 };
            assert!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: (mlen + 1) as u32, len: 2 }), 1, Some(Span { off: 0, len: mlen as u32 })).is_ok(), "{:?}", b);
        }
    }
    #[test]
    fn non_ascii_target_rejected() {
        let b = b"GET /caf\xc3 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs = split(b);
        assert_eq!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 4, len: 5 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::MalformedRequestTarget);
        // Raw bytes >= 0x80 are malformed in Secure even when
        // valid UTF-8 (RFC 9112 §3.2 forms over RFC 3986 pchar,
        // ASCII only); the percent-encoded form completes.
        let ok = b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs2 = split(ok);
        assert_eq!(validate_request_headers_strict(ok, &hs2, &cfg(), Some(Span { off: 4, len: 6 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::MalformedRequestTarget);
        let enc = b"GET /caf%C3%A9 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs3 = split(enc);
        assert!(validate_request_headers_strict(enc, &hs3, &cfg(), Some(Span { off: 4, len: 10 }), 1, Some(Span { off: 0, len: 3 })).is_ok());
    }
    #[test]
    fn pchar_target_rejected() {
        // Bytes outside pchar, and malformed pct sequences,
        // are malformed in Secure (origin and absolute path
        // part alike). Normal keeps its wider byte rule.
        // req() hardcodes a 2-byte path, so these tests use
        // req_path, which measures the real path span.
        for b in [&b"GET /a\\b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a\"b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a<b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a{b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a|b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a^b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a`b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a%zz HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a% HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a%2 HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a%2G HTTP/1.1\r\nHost: a.com\r\n\r\n"[..]] { assert_eq!(req_path(b).unwrap_err(), SecureError::MalformedRequestTarget, "{:?}", b); }
        assert_eq!(req_path(b"GET http://example.com/a\\b HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
        assert_eq!(req_path(b"GET http://example.com/a%zz HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
    }
    #[test]
    fn pchar_target_accepted() {
        for b in [&b"GET /a%20b HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /%D8%A7 HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a:b@c~d HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a/b?x=1&y=2 HTTP/1.1\r\nHost: a.com\r\n\r\n"[..], &b"GET /a?b?c HTTP/1.1\r\nHost: a.com\r\n\r\n"[..]] { assert!(req_path(b).is_ok(), "{:?}", b); }
    }
    #[test]
    fn ambiguous_ip_host_rejected() {
        // RFC 3986 §7.4 forms: octal, hex, short, single-number.
        // All read as 127.0.0.1 by a resolver, none is canonical.
        for h in [&b"0177.0.0.1"[..], &b"0x7f.0.0.1"[..], &b"2130706433"[..], &b"127.1"[..], &b"127.0.1"[..], &b"0x7f000001"[..], &b"0x7f.1"[..], &b"0177.0.0.1."[..], &b"0177.0.0.1:80"[..], &b"0"[..], &b"01"[..]] {
            let mut b = b"GET /x HTTP/1.1\r\nHost: ".to_vec(); b.extend_from_slice(h); b.extend_from_slice(b"\r\n\r\n");
            assert_eq!(req(&b).unwrap_err(), SecureError::MalformedHost, "{:?}", h);
        }
    }
    #[test]
    fn ambiguous_ip_host_accepted() {
        // Canonical IPv4 stays accepted, and so does anything
        // whose final label does not read as a number: plain
        // names, and bracketed IPv6 (leading zeros inside
        // brackets stay accepted, as before).
        for h in [&b"127.0.0.1"[..], &b"1.2.3.4"[..], &b"0.0.0.0"[..], &b"255.255.255.255"[..], &b"127.0.0.1:80"[..], &b"dead.beef"[..], &b"example.com"[..], &b"[::ffff:01.2.3.4]"[..], &b"example.com."[..]] {
            let mut b = b"GET /x HTTP/1.1\r\nHost: ".to_vec(); b.extend_from_slice(h); b.extend_from_slice(b"\r\n\r\n");
            assert!(req(&b).is_ok(), "{:?}", h);
        }
    }
    #[test]
    fn ends_in_number_host_rejected() {
        // WHATWG "ends in a number": a numeric final label
        // makes the host an IPv4 candidate to URL parsers,
        // so anything that is not then a canonical IPv4 is
        // rejected like the other ambiguous forms — after a
        // name label, and equally when every label is
        // digit-led but the whole is not a legal address
        // (5+ parts, an out-of-range part, a bad octal digit).
        for h in [&b"example.123"[..], &b"example.123."[..], &b"example.123:80"[..], &b"a.0x7f"[..], &b"foo.999"[..], &b"123.example.456"[..], &b"127.0.0.256"[..], &b"1.2.3.4.5"[..], &b"018.0.0.1"[..]] {
            let mut b = b"GET /x HTTP/1.1\r\nHost: ".to_vec(); b.extend_from_slice(h); b.extend_from_slice(b"\r\n\r\n");
            assert_eq!(req(&b).unwrap_err(), SecureError::MalformedHost, "{:?}", h);
        }
        for h in [&b"123.example.com"[..], &b"example.123.com"[..], &b"a1.example"[..]] {
            let mut b = b"GET /x HTTP/1.1\r\nHost: ".to_vec(); b.extend_from_slice(h); b.extend_from_slice(b"\r\n\r\n");
            assert!(req(&b).is_ok(), "{:?}", h);
        }
    }
    #[test]
    fn ambiguous_ip_authority_rejected() {
        // Absolute-form authority is host_valid-gated too, so
        // an ambiguous authority fails even with a valid Host.
        assert_eq!(req_path(b"GET http://0177.0.0.1/ HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap_err(), SecureError::MalformedRequestTarget);
        let b = b"CONNECT 0177.0.0.1:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let hs = split(b);
        assert_eq!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 8, len: 14 }), 1, Some(Span { off: 0, len: 7 })).unwrap_err(), SecureError::MalformedRequestTarget);
        let ok = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let hs2 = split(ok);
        assert!(validate_request_headers_strict(ok, &hs2, &cfg(), Some(Span { off: 8, len: 15 }), 1, Some(Span { off: 0, len: 7 })).is_ok());
    }
    #[test]
    fn content_length_cap() {
        // Default cap is 2^63 - 1: the largest value a signed
        // consumer reads the same way.
        assert!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9223372036854775807\r\n\r\n").is_ok());
        assert_eq!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9223372036854775808\r\n\r\n").unwrap_err(), SecureError::ContentLengthTooLarge);
        assert_eq!(req(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 18446744073709551615\r\n\r\n").unwrap_err(), SecureError::ContentLengthTooLarge);
        let mut c = cfg(); c.max_content_length = 10;
        let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 11\r\n\r\n";
        let hs = split(b);
        assert_eq!(validate_request_headers_strict(b, &hs, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::ContentLengthTooLarge);
        let b2 = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\n\r\n";
        let hs2 = split(b2);
        assert!(validate_request_headers_strict(b2, &hs2, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).is_ok());
    }
    #[test]
    fn allow_any_method() {
        let mut c = cfg(); c.allow_any_method = true;
        for (buf, mlen, plen) in [(b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 8u32, 2u32), (b"QUERY /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 5u32, 2u32), (b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 3u32, 2u32)] {
            let hs = split(buf);
            let poff = (mlen + 1) as usize;
            assert!(validate_request_headers_strict(buf, &hs, &c, Some(Span { off: poff as u32, len: plen }), 1, Some(Span { off: 0, len: mlen })).is_ok(), "{:?}", buf);
        }
        // Default config still rejects the whitelist outsiders.
        let b = b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs = split(b);
        assert_eq!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 9, len: 2 }), 1, Some(Span { off: 0, len: 8 })).unwrap_err(), SecureError::UnknownMethod);
        // A non-token method is malformed, not merely unknown,
        // even with the whitelist lifted.
        let bad = b"GE\x01T /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs2 = split(bad);
        assert_eq!(validate_request_headers_strict(bad, &hs2, &c, Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 })).unwrap_err(), SecureError::MalformedMethod);
        assert_eq!(validate_request_headers_strict(bad, &hs2, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 })).unwrap_err(), SecureError::UnknownMethod);
    }
    #[test]
    fn default_port_equivalence() {
        for b in [&b"GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], &b"GET http://example.com/ HTTP/1.1\r\nHost: example.com:80\r\n\r\n"[..], &b"GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], &b"GET https://example.com/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n"[..]] { assert!(req_path(b).is_ok(), "{:?}", b); }
        // Uppercase scheme: req_path's " HTTP" search would
        // match inside "GET HTTP://", so this case passes
        // explicit spans instead.
        let b = b"GET HTTP://EXAMPLE.COM:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let hs = split(b);
        assert!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 4, len: 19 }), 1, Some(Span { off: 0, len: 3 })).is_ok());
        for b in [&b"GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], &b"GET http://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], &b"GET https://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..]] { assert_eq!(req_path(b).unwrap_err(), SecureError::HostAuthorityMismatch, "{:?}", b); }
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
        // Connection is a legal request header; the parser
        // accepts it. Forwarding nominations are a proxy
        // concern, not a parser check.
        let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\n\r\n";
        assert!(req(b).is_ok());
    }

    // Reference host validation: the multi-pass form (table
    // pass, port split, label loop, separate ambiguous-IP
    // walk). host_valid above is the one-pass form; the two
    // must agree on every input.
    // Reuses super::ipv6_valid (and super::ipv4_valid) directly.
// True when a resolver (inet_aton / WHATWG) would read the
// host as an IP address, but the host is not canonical
// dotted-decimal IPv4. A part is a number when it is decimal
// digits, octal (leading 0, digits 0-7), or hex (0x prefix +
// hex digits); 1-4 parts, with inet_aton ranges (leading
// parts <= 255, last part <= 256^(5-n) - 1). Anything else
// (a non-numeric label, 5+ parts, an out-of-range part, a
// bad octal digit) is a name, not an IP, and is left alone:
// "dead.beef", "127.0.0.256", "1.2.3.4.5" all stay accepted.
fn ref_host_is_ambiguous_ip(host: &[u8]) -> bool {
    // No allocation: parts are walked by index, values kept
    // in a fixed array. Overflow in a part means out of
    // range, so the host is a name, not an IP.
    let mut vals = [0u64; 4];
    let mut nparts = 0usize;
    let mut all_decimal = true;
    let mut start = 0usize;
    let mut i = 0usize;
    loop {
        if i >= host.len() || host[i] == b'.' {
            let part = &host[start..i];
            if part.is_empty() { return false; }
            if nparts >= 4 { return false; }
            let (v, decimal) = match ref_parse_ip_part(part) { Some(x) => x, None => return false };
            vals[nparts] = v;
            all_decimal = all_decimal && decimal;
            nparts += 1;
            if i >= host.len() { break; }
            start = i + 1;
        }
        i += 1;
    }
    if vals[..nparts - 1].iter().any(|&v| v > 255) { return false; }
    let last_limit = 256u64.pow((5 - nparts) as u32) - 1;
    if vals[nparts - 1] > last_limit { return false; }
    !(nparts == 4 && all_decimal)
}
// One inet_aton number: (value, is-plain-decimal). Plain
// decimal has no leading zero by construction (a leading 0
// with more digits takes the octal branch), so a part that
// parses here as decimal is canonical-form.
fn ref_parse_ip_part(part: &[u8]) -> Option<(u64, bool)> {
    if part.len() >= 2 && part[0] == b'0' && (part[1] == b'x' || part[1] == b'X') {
        if part.len() == 2 { return None; }
        let mut v: u64 = 0;
        for &b in &part[2..] {
            let d = (b as char).to_digit(16)? as u64;
            v = v.checked_mul(16)?.checked_add(d)?;
        }
        return Some((v, false));
    }
    if part.len() > 1 && part[0] == b'0' {
        let mut v: u64 = 0;
        for &b in part {
            if !matches!(b, b'0'..=b'7') { return None; }
            v = v.checked_mul(8)?.checked_add((b - b'0') as u64)?;
        }
        return Some((v, false));
    }
    let mut v: u64 = 0;
    for &b in part {
        if !b.is_ascii_digit() { return None; }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some((v, true))
}
/// Validates a Host value (`host[:port]` or `[IPv6][:port]`) per RFC 3986:
/// real IPv6 validation, single port colon, no userinfo or delimiters.
/// A host a resolver would read as an IP but that is not canonical
/// dotted-decimal IPv4 (octal, hex, short, single-number forms) is
/// rejected per RFC 3986 §7.4.
fn ref_host_valid(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > 255 { return false; }
    // table first, labels second: the table rejects '@', '/',
    // '?', '#' and controls in one iterator pass, so the label
    // loop below does not re-scan every byte. Labels are checked
    // only for emptiness and DNS length, plus pct triplets only
    // when '%' is present (rare), because RFC 3986 reg-name
    // allows sub-delims in a label; a stricter hostname-only
    // check would reject valid reg-names and is a downstream
    // routing decision, not a framing decision.
    if !value.iter().all(|&b| HOST_CHARS[b as usize]) { return false; }
    if value[0] == b'[' {
        let close = match value.iter().position(|&b| b == b']') { Some(c) if c > 1 => c, _ => return false };
        // real IPv6, not hex/':'/'.'/'%' only: '[:::::::]'
        // and '[::1%eth0]' are not valid IPv6. '%' (zone ID)
        // and malformed groups are rejected by ipv6_valid.
        if !ipv6_valid(&value[1..close]) { return false; }
        if close + 1 == value.len() { return true; }
        if value[close + 1] != b':' { return false; }
        return parse_port(&value[close + 2..]);
    }
    // brackets rejected in reg-name: '[' and ']' are
    // gen-delims, allowed only inside an IP-literal. The table
    // must include brackets for the IPv6 branch above, so
    // reg-names check them separately.
    if value.iter().any(|&b| b == b'[' || b == b']') { return false; }
    let (host_part, port_part) = match value.iter().position(|&b| b == b':') {
        Some(c) => (&value[..c], Some(&value[c + 1..])),
        None => (value, None),
    };
    if let Some(port) = port_part {
        // Single port colon: any second ':' in the port part is
        // a double port, and a non-digit port is malformed.
        if port.contains(&b':') || !parse_port(port) { return false; }
    }
    if host_part.is_empty() { return false; }
    // a single trailing dot is a valid FQDN root label
    // ("example.com."), not an empty label. Strip it for label
    // checking; leading dots and ".." still fail, because their
    // first label is empty.
    let host_part = if host_part.len() > 1 && host_part[host_part.len() - 1] == b'.' { &host_part[..host_part.len() - 1] } else { host_part };
    // RFC 3986 §7.4: a host a platform resolver would read as
    // an IP (inet_aton forms: octal, hex, short, single-number)
    // but that is not canonical dotted-decimal IPv4 is
    // rejected. A filter comparing strings would miss it while
    // the resolver connects to the numeric address.
    if ref_host_is_ambiguous_ip(host_part) { return false; }
    // WHATWG "ends in a number", independently: a final
    // label that reads as a number (all digits, an inet_aton
    // number, or a hex-prefixed part) makes the whole host
    // an IPv4 candidate, which must then be a canonical
    // dotted-decimal IPv4 address.
    let last_label = match host_part.iter().rposition(|&b| b == b'.') { Some(d) => &host_part[d + 1..], None => host_part };
    let last_numericish = ref_parse_ip_part(last_label).is_some() || (!last_label.is_empty() && last_label.iter().all(|b| b.is_ascii_digit())) || (last_label.len() >= 2 && last_label[0] == b'0' && (last_label[1] | 0x20) == b'x');
    if last_numericish {
        let parts: Vec<&[u8]> = host_part.split(|&b| b == b'.').collect();
        let canonical = parts.len() == 4 && parts.iter().all(|p| { !p.is_empty() && p.len() <= 3 && p.iter().all(|b| b.is_ascii_digit()) && (p.len() == 1 || p[0] != b'0') && p.iter().fold(0u32, |a, b| a * 10 + (b - b'0') as u32) <= 255 });
        if !canonical { return false; }
    }
    for label in host_part.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 { return false; }
        if label.contains(&b'%') {
            // Pct triplets only when '%' is present, rare path.
            let mut i = 0usize;
            while i < label.len() {
                if label[i] == b'%' { if i + 2 >= label.len() || !label[i + 1].is_ascii_hexdigit() || !label[i + 2].is_ascii_hexdigit() { return false; } i += 3; } else { i += 1; }
            }
        }
    }
    true
}

    #[test]
    #[allow(deprecated)]
    fn secure_error_implements_display_and_core_error() {
        fn assert_error<E: core::error::Error + core::fmt::Display>(e: &E) -> String {
            format!("{e}")
        }
        for pe in [ParseError::Incomplete, ParseError::Invalid, ParseError::TooManyHeaders] {
            let msg = assert_error(&pe);
            let dbg = format!("{pe:?}");
            assert!(!msg.is_empty());
            assert_ne!(msg, dbg, "ParseError Display must be prose, not Debug");
            assert!(core::error::Error::source(&pe).is_none());

            let wrapped = SecureError::Parse(pe);
            assert_eq!(assert_error(&wrapped), msg);
            let src = core::error::Error::source(&wrapped).expect("SecureError::Parse must chain Error::source");
            assert_eq!(format!("{src}"), msg);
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
            let msg = assert_error(&err);
            let dbg = format!("{err:?}");
            assert!(!msg.is_empty());
            assert_ne!(msg, dbg, "SecureError Display must be prose, not Debug");
            if matches!(err, SecureError::Parse(_)) {
                assert!(core::error::Error::source(&err).is_some());
            } else {
                assert!(core::error::Error::source(&err).is_none());
            }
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
        // Digit-led final label after boundary dot
        for boundary in [7usize, 15, 23, 31] {
            let mut h = vec![b'a'; boundary + 4];
            h[boundary] = b'.';
            h[boundary + 1] = b'1';
            h[boundary + 2] = b'2';
            h[boundary + 3] = b'3';
            assert!(!host_valid(&h), "numeric final label at {boundary}");
            assert!(!ref_host_valid(&h), "ref numeric final label at {boundary}");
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
        }
    }

    #[test]
    fn classify_and_tchar_swar_positions() {
        for len in 1..=25 {
            let name = vec![b'X'; len];
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend_from_slice(&name);
            buf.extend_from_slice(b": v\r\n\r\n");
            let hs = split(&buf);
            assert!(validate_request_headers_strict(&buf, &hs, &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).is_ok(), "valid name len={len}");
            // Underscore at every position must be rejected in strict mode
            for pos in 0..len {
                let mut b2 = buf.clone();
                b2[noff + pos] = b'_';
                let hs2 = split(&b2);
                assert_eq!(validate_request_headers_strict(&b2, &hs2, &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::UnderscoreInHeaderName, "underscore at {pos}/{len}");
                // Non-tchar at every position must be rejected when trusted=false
                let mut b3 = buf.clone();
                b3[noff + pos] = b';';
                let hs3 = split(&b3);
                assert_eq!(validate_request_headers_strict(&b3, &hs3, &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::MalformedHeaderName, "non-tchar at {pos}/{len}");
            }
        }
        // Valid non-alnum tchar symbols (!#$%&'*+-.^`|~) must still be accepted
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Custom!~.$: v\r\n\r\n";
        let hs = split(b);
        assert!(validate_request_headers_strict(b, &hs, &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).is_ok());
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
        // websocket first, h2c second: must still flag h2c_upgrade = true.
        let b1 = b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let m1 = validate_request_headers_strict(b1, &split(b1), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert!(m1.h2c_upgrade, "websocket then h2c must set h2c_upgrade");
        assert_eq!(m1.upgrade.map(|sp| &b1[sp.off as usize..(sp.off + sp.len) as usize]), Some(&b"websocket"[..]));

        // h2c first, websocket second: must also flag h2c_upgrade = true.
        let b2 = b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nUpgrade: websocket\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let m2 = validate_request_headers_strict(b2, &split(b2), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert!(m2.h2c_upgrade, "h2c then websocket must set h2c_upgrade");
        assert_eq!(m2.upgrade.map(|sp| &b2[sp.off as usize..(sp.off + sp.len) as usize]), Some(&b"h2c"[..]));

        // Multi-token list in second Upgrade header (case-insensitive).
        let b3 = b"GET / HTTP/1.1\r\nHost: a.com\r\nHTTP2-Settings: AAMAAABkAAQC\r\nUpgrade: websocket\r\nUpgrade: tls/1.2, H2C\r\n\r\n";
        let m3 = validate_request_headers_strict(b3, &split(b3), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert!(m3.h2c_upgrade);

        // Two non-h2c Upgrade headers with HTTP2-Settings: must remain false.
        let b4 = b"GET / HTTP/1.1\r\nHost: a.com\r\nHTTP2-Settings: AAMAAABkAAQC\r\nUpgrade: websocket\r\nUpgrade: tls/1.2\r\n\r\n";
        let m4 = validate_request_headers_strict(b4, &split(b4), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert!(!m4.h2c_upgrade);

        // Duplicate Upgrade with h2c but no HTTP2-Settings: must remain false.
        let b5 = b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n\r\n";
        let m5 = validate_request_headers_strict(b5, &split(b5), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).unwrap();
        assert!(!m5.h2c_upgrade);
    }

    #[test]
    fn lenient_underscore_rejects_obscured_connection_http2_settings_upgrade() {
        let mut c = cfg();
        c.strict_no_underscores = false;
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
            let mut b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            b.extend_from_slice(name);
            b.extend_from_slice(b": val\r\n\r\n");
            let hs = split(&b);
            assert_eq!(
                validate_request_headers_strict(&b, &hs, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(),
                SecureError::UnderscoreInHeaderName,
                "expected rejection for {:?}",
                String::from_utf8_lossy(name)
            );
        }
        // Benign custom underscore header remains accepted when strict_no_underscores = false.
        let ok = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_Custom_Id: 123\r\n\r\n";
        assert!(validate_request_headers_strict(ok, &split(ok), &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).is_ok());
    }

    #[test]
    fn ipv4_overlong_numeric_labels_do_not_panic() {
        for h in [
            b"999999999999999999999".as_slice(),
            b"1.2.3.99999999999999",
            b"99999999999999.2.3.4",
            b"1.99999999999999.3.4",
            b"1.2.99999999999999.4",
            b"1.2.3.99999999999999:80",
            b"[::ffff:1.2.3.99999999999999]",
            b"[::ffff:99999999999999.2.3.4]",
            b"[::ffff:999999999999999999999.1.1.1]",
        ] {
            assert!(!host_valid(h), "host_valid must reject {:?}", String::from_utf8_lossy(h));
            assert!(!ref_host_valid(h), "ref_host_valid must reject {:?}", String::from_utf8_lossy(h));
        }
        assert!(!super::ipv4_valid(b"1.2.3.99999999999999"));
        assert!(!super::ipv4_valid(b"999999999999999999999.2.3.4"));
    }

    #[test]
    fn strict_crlf_enforced_in_direct_validators_and_framing_state() {
        // Helper to split lines on either \r\n or bare \n for building raw test spans.
        fn split_any_eol(buf: &[u8]) -> Vec<Header> {
            let mut out = Vec::new();
            let mut pos = 0usize;
            while pos < buf.len() {
                let lf = buf[pos..].iter().position(|&b| b == b'\n').map(|i| pos + i).unwrap_or(buf.len());
                let line_end = if lf > pos && buf[lf - 1] == b'\r' { lf - 1 } else { lf };
                let line = &buf[pos..line_end];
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

        let strict = cfg();
        let lenient = cfg().with_strict_crlf(false);

        // 1-3. Bare LF after request line, after header line, and at blank line.
        for b in [
            b"GET /x HTTP/1.1\nHost: a.com\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: a.com\nX: y\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: a.com\r\n\n",
        ] {
            let hs = split_any_eol(b);
            assert_eq!(validate_request_headers_strict(b, &hs, &strict, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).unwrap_err(), SecureError::BareLineEnding);
            assert!(validate_request_headers_strict(b, &hs, &lenient, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })).is_ok());
        }

        // 4. Response validator: bare LF after status line, after header, and at blank line.
        for b in [
            b"HTTP/1.1 200 OK\nContent-Length: 5\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\n",
            b"HTTP/1.1 204 No Content\n\n",
            b"HTTP/1.1 204 No Content\r\n\n",
        ] {
            let hs = split_any_eol(b);
            assert_eq!(validate_response_headers(b, &hs, &strict, 1, Some(200)).unwrap_err(), SecureError::BareLineEnding, "strict response {:?}", String::from_utf8_lossy(b));
            assert!(validate_response_headers(b, &hs, &lenient, 1, Some(200)).is_ok(), "lenient response {:?}", String::from_utf8_lossy(b));
        }

        // 5. Valid CRLF head followed by a body containing bare LF must still pass.
        let with_body = b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\n\r\nab\ncd";
        let hs_body = split(with_body);
        assert!(validate_request_headers_strict(with_body, &hs_body, &strict, Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 })).is_ok());

        // 6. FramingState::finish enforces strict_crlf when header() recorded crlf = false.
        let buf = b"GET /x HTTP/1.1\r\nHost: a.com\n\r\n";
        let mut st = FramingState::new(&strict);
        st.header(buf, Span { off: 17, len: 4 }, Span { off: 23, len: 5 }, 1, false);
        assert_eq!(st.finish(buf, Some(Span { off: 0, len: 3 }), Some(Span { off: 4, len: 2 }), 1, None).unwrap_err(), SecureError::BareLineEnding);

        let mut st_lenient = FramingState::new(&lenient);
        st_lenient.header(buf, Span { off: 17, len: 4 }, Span { off: 23, len: 5 }, 1, false);
        assert!(st_lenient.finish(buf, Some(Span { off: 0, len: 3 }), Some(Span { off: 4, len: 2 }), 1, None).is_ok());
    }

    #[test]
    fn deferred_host_validation_preserves_first_error_precedence() {
        let c = cfg();
        let path = Span { off: 4, len: 2 };
        let cases: &[(&[u8], SecureError)] = &[
            (b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n", SecureError::MalformedHost),
            (b"GET /x HTTP/1.1\r\nHost: bad..host\r\nHost: ok.com\r\n\r\n", SecureError::MalformedHost),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", SecureError::DuplicateHost),
            (b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: keep-alive\r\n\r\n", SecureError::MalformedHost),
        ];
        for &(b, expected) in cases {
            assert_eq!(feed_request(b, &c, path).unwrap_err(), expected);
        }

        // 5. Host: 127.0.0.1:8090 and example.com:8080 fast paths match reference.
        for h in [
            b"127.0.0.1:8090".as_slice(),
            b"127.0.0.1",
            b"127.0.0.1.:80",
            b"example.com:8080",
            b"example.com:",
            b"0177.0.0.1:80",
            b"127.0.0.1:99999",
            b"a:b:80",
            b":80",
        ] {
            assert_eq!(host_valid(h), ref_host_valid(h), "host {:?}", String::from_utf8_lossy(h));
        }

        // 6. '=' accepted in pchar SWAR while adjacent '<' (0x3c) and '>' (0x3e) stay rejected.
        assert!(pchar_path_query(b"/search?q=hello+world&lang=en&sort=date", false));
        assert!(!pchar_path_query(b"/search?q=hello<world&lang=en", false));
        assert!(!pchar_path_query(b"/search?q=hello>world&lang=en", false));
    }

    #[test]
    fn inline_content_length_fast_path_and_fallbacks() {
        let c = cfg();
        let path = Span { off: 4, len: 2 };

        // 1. Valid inline Content-Length (single digit, multi-digit, zero, leading zeros, 19 digits within max).
        for &(req, expected_cl) in &[
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n".as_slice(), 0u64),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\ncontent-length: 128\r\n\r\n", 128),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nCONTENT-LENGTH: 00128\r\n\r\n", 128),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9223372036854775807\r\n\r\n", i64::MAX as u64),
            // >19 digits with leading zeros falls through to header_slow and still parses validly.
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0000000000000000000128\r\n\r\n", 128),
        ] {
            let meta = feed_request(req, &c, path).expect("valid CL should succeed");
            assert_eq!(meta.content_length, Some(expected_cl));
        }

        // 2. Duplicate Content-Length (first handled inline, second falls through to header_slow).
        assert_eq!(
            feed_request(
                b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\nContent-Length: 10\r\n\r\n",
                &c,
                path,
            )
            .unwrap_err(),
            SecureError::DuplicateContentLength,
        );

        // 3. Empty, malformed, >19-digit overflow, and > max_content_length fall through to header_slow.
        for &(req, expected_err) in &[
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: \r\n\r\n".as_slice(), SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 12a\r\n\r\n", SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: +5\r\n\r\n", SecureError::MalformedContentLength),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 9999999999999999999\r\n\r\n", SecureError::ContentLengthTooLarge),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10000000000000000000\r\n\r\n", SecureError::ContentLengthTooLarge),
            (b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 999999999999999999999999\r\n\r\n", SecureError::MalformedContentLength),
        ] {
            assert_eq!(feed_request(req, &c, path).unwrap_err(), expected_err);
        }

        // 4. Custom max_content_length respected on the inline fast path.
        let small_cl = cfg().with_max_content_length(100);
        assert_eq!(
            feed_request(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 100\r\n\r\n", &small_cl, path)
                .unwrap()
                .content_length,
            Some(100),
        );
        assert_eq!(
            feed_request(b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 101\r\n\r\n", &small_cl, path)
                .unwrap_err(),
            SecureError::ContentLengthTooLarge,
        );

        // 5. Malformed Host precedence preserved when followed by valid or invalid Content-Length.
        for req in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 128\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 128\r\nContent-Length: 128\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 9999999999999999999\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: \r\n\r\n",
        ] {
            assert_eq!(feed_request(req, &c, path).unwrap_err(), SecureError::MalformedHost);
        }
    }

    #[test]
    fn trim_span_fast_and_slow_paths() {
        // Empty spans at start, middle, and end of buffer.
        let buf = b"abcdef";
        assert_eq!(trim_span(buf, 0, 0), (0, 0));
        assert_eq!(trim_span(buf, 3, 0), (3, 0));
        assert_eq!(trim_span(buf, 6, 0), (6, 0));
        assert_eq!(trim_span(b"", 0, 0), (0, 0));

        // Already-trimmed values (including internal SP/HTAB).
        let b = b"prefix:hello \t world:suffix";
        assert_eq!(trim_span(b, 7, 13), (7, 13));
        assert_eq!(&b[7..20], b"hello \t world");

        // Leading, trailing, and mixed OWS (SP and HTAB).
        let b = b"xx   \tvalue\t  yy";
        assert_eq!(trim_span(b, 2, 12), (6, 5));
        let b = b"   value";
        assert_eq!(trim_span(b, 0, b.len()), (3, 5));
        let b = b"\t\tvalue";
        assert_eq!(trim_span(b, 0, b.len()), (2, 5));
        let b = b"value   ";
        assert_eq!(trim_span(b, 0, b.len()), (0, 5));
        let b = b"value\t \t";
        assert_eq!(trim_span(b, 0, b.len()), (0, 5));
        let b = b" \t a b \t ";
        assert_eq!(trim_span(b, 0, b.len()), (3, 3));

        // Single-byte spans: non-OWS, SP, and HTAB.
        assert_eq!(trim_span(b"x", 0, 1), (0, 1));
        assert_eq!(trim_span(b" ", 0, 1), (1, 0));
        assert_eq!(trim_span(b"\t", 0, 1), (1, 0));
        assert_eq!(trim_span(b"a b", 1, 1), (2, 0));

        // All-whitespace spans.
        assert_eq!(trim_span(b"    ", 0, 4), (4, 0));
        assert_eq!(trim_span(b" \t \t", 0, 4), (4, 0));
        assert_eq!(trim_span(b"xx \t yy", 2, 3), (5, 0));

        // Non-OWS control bytes (\r, \n, \x0b, \x0c) must never be trimmed.
        for ctrl in [b'\r', b'\n', 0x0b, 0x0c] {
            let only = [ctrl];
            assert_eq!(trim_span(&only, 0, 1), (0, 1), "ctrl {ctrl:#x} alone");
            let ends = [ctrl, b'a', ctrl];
            assert_eq!(trim_span(&ends, 0, 3), (0, 3), "ctrl {ctrl:#x} at ends");
            let wrapped = [b' ', b'\t', ctrl, b'a', ctrl, b'\t', b' '];
            assert_eq!(trim_span(&wrapped, 0, wrapped.len()), (2, 3), "ctrl {ctrl:#x} inside OWS");
        }
        // Single leading space inline fast path and edge cases.
        assert_eq!(trim_span(b" value", 0, 6), (1, 5));
        assert_eq!(trim_span(b" x", 0, 2), (1, 1));
        assert_eq!(trim_span(b" value ", 0, 7), (1, 5));
        assert_eq!(trim_span(b" \tvalue", 0, 7), (2, 5));
        assert_eq!(trim_span(b" \r", 0, 2), (1, 1));
        assert_eq!(trim_span(b" \x0b", 0, 2), (1, 1));

        // Exhaustive parity with trim_span_slow across OWS and control bytes up to length 4.
        let alphabet = [b' ', b'\t', b'a', b'\r', b'\n', 0x0b];
        for len in 0..=4usize {
            let total = alphabet.len().pow(len as u32);
            for mut idx in 0..total {
                let mut buf = vec![b'Z'; len + 2];
                for i in 0..len {
                    buf[i + 1] = alphabet[idx % alphabet.len()];
                    idx /= alphabet.len();
                }
                assert_eq!(
                    trim_span(&buf, 1, len),
                    trim_span_slow(&buf[1..1 + len], 1),
                    "trim_span mismatch on {:?}",
                    &buf[1..1 + len]
                );
            }
        }

        // Raw post-colon spans vs pre-trimmed spans produce identical results in untrusted validators.
        let req = b"GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n";
        let raw_hs = split(req);
        let trimmed_hs: Vec<Header> = raw_hs
            .iter()
            .map(|h| {
                let (s, l) = trim_span_slow(&req[h.value.off as usize..(h.value.off + h.value.len) as usize], h.value.off as usize);
                Header { name: h.name, value: Span { off: s as u32, len: l as u32 } }
            })
            .collect();
        assert_eq!(
            validate_request_headers_strict(req, &raw_hs, &cfg(), Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })),
            validate_request_headers_strict(req, &trimmed_hs, &cfg(), Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 })),
        );
        let resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n";
        let raw_rhs = split(resp);
        let trimmed_rhs: Vec<Header> = raw_rhs
            .iter()
            .map(|h| {
                let (s, l) = trim_span_slow(&resp[h.value.off as usize..(h.value.off + h.value.len) as usize], h.value.off as usize);
                Header { name: h.name, value: Span { off: s as u32, len: l as u32 } }
            })
            .collect();
        assert_eq!(
            validate_response_headers(resp, &raw_rhs, &cfg(), 1, Some(200)),
            validate_response_headers(resp, &trimmed_rhs, &cfg(), 1, Some(200)),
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
        let hs = split(ok);
        let method = Some(Span { off: 0, len: 3 });
        let path = Some(Span { off: 4, len: 18 });

        let meta_strict = validate_request_headers_strict(ok, &hs, &c, path, 1, method).unwrap();
        assert_eq!(meta_strict.content_length, Some(5));
        assert!(!meta_strict.is_chunked);

        // Strict wrapper always enforces tchar name, value controls, and OWS trimming.
        let bad_name = b"GET /x HTTP/1.1\r\nHost: a.com\r\nBad;Name: v\r\n\r\n";
        assert_eq!(
            validate_request_headers_strict(bad_name, &split(bad_name), &c, Some(Span { off: 4, len: 2 }), 1, method).unwrap_err(),
            SecureError::MalformedHeaderName
        );
        let bad_val = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Test: a\x01b\r\n\r\n";
        assert_eq!(
            validate_request_headers_strict(bad_val, &split(bad_val), &c, Some(Span { off: 4, len: 2 }), 1, method).unwrap_err(),
            SecureError::MalformedHeaderValue
        );

        // Preparsed wrapper accepts already-trimmed valid spans and still enforces framing rules.
        let meta_preparsed = validate_preparsed_request_headers(ok, &split_trimmed(ok), &c, path, 1, method).unwrap();
        assert_eq!(meta_preparsed, meta_strict);

        let dup_cl = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n";
        assert_eq!(
            validate_preparsed_request_headers(dup_cl, &split_trimmed(dup_cl), &c, Some(Span { off: 4, len: 2 }), 1, method).unwrap_err(),
            SecureError::DuplicateContentLength
        );
    }

    #[test]
    fn framing_state_enforces_max_name_and_max_value_with_precedence() {
        let p = Span { off: 4, len: 2 };
        let feed_all = |buf: &[u8], config: &SecureConfig| feed_request(buf, config, p);

        // 1. Default max_name (256): exact boundary passes, 257 fails with TooLarge.
        let c = cfg();
        let mut ok_name = b"GET /x HTTP/1.1\r\nHost: a.com\r\n".to_vec();
        ok_name.extend(core::iter::repeat_n(b'A', 256));
        ok_name.extend_from_slice(b": v\r\n\r\n");
        assert!(feed_all(&ok_name, &c).is_ok());

        let mut bad_name = b"GET /x HTTP/1.1\r\nHost: a.com\r\n".to_vec();
        bad_name.extend(core::iter::repeat_n(b'A', 257));
        bad_name.extend_from_slice(b": v\r\n\r\n");
        assert_eq!(feed_all(&bad_name, &c).unwrap_err(), SecureError::TooLarge);

        // 2. Custom max_name and max_value: exact boundaries pass, +1 fails with TooLarge.
        let custom = SecureConfig::new().with_max_name(12).with_max_value(16);
        let ok_custom = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-1234567890: 0123456789abcdef\r\n\r\n";
        assert!(feed_all(ok_custom, &custom).is_ok());
        let bad_custom_name = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-12345678901: v\r\n\r\n";
        assert_eq!(feed_all(bad_custom_name, &custom).unwrap_err(), SecureError::TooLarge);
        let bad_custom_val = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Big: 0123456789abcdefg\r\n\r\n";
        assert_eq!(feed_all(bad_custom_val, &custom).unwrap_err(), SecureError::TooLarge);

        // 3. Deferred invalid Host before an oversized header: MalformedHost must win.
        let mut bad_host_then_big = b"GET /x HTTP/1.1\r\nHost: bad..host\r\n".to_vec();
        bad_host_then_big.extend(core::iter::repeat_n(b'A', 300));
        bad_host_then_big.extend_from_slice(b": v\r\n\r\n");
        assert_eq!(feed_all(&bad_host_then_big, &c).unwrap_err(), SecureError::MalformedHost);

        let bad_host_then_big_val = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Big: 0123456789abcdefg\r\n\r\n";
        assert_eq!(feed_all(bad_host_then_big_val, &custom).unwrap_err(), SecureError::MalformedHost);

        // 4. Oversized Host itself: TooLarge wins over MalformedHost.
        let oversized_host = b"GET /x HTTP/1.1\r\nHost: bad..host..0123456789\r\n\r\n";
        assert_eq!(feed_all(oversized_host, &custom).unwrap_err(), SecureError::TooLarge);

        // 5. Earlier framing error before an oversized header: earlier error wins.
        let custom_val_only = SecureConfig::new().with_max_value(16);
        let cl_err_then_big = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: abc\r\nX-Big: 0123456789abcdefg\r\n\r\n";
        assert_eq!(feed_all(cl_err_then_big, &custom_val_only).unwrap_err(), SecureError::MalformedContentLength);

        // 6. Oversized header that also contains '_': TooLarge wins over UnderscoreInHeaderName.
        let big_us_name = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_12345678901: v\r\n\r\n";
        assert_eq!(feed_all(big_us_name, &custom).unwrap_err(), SecureError::TooLarge);

        // 7. Oversized header followed by bare LF under strict_crlf: BareLineEnding wins in finish().
        let mut st = FramingState::new(&custom);
        let b_lf = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX-Big: 0123456789abcdefg\r\nX-Next: 1\n\r\n";
        st.header(b_lf, Span { off: 17, len: 4 }, Span { off: 23, len: 5 }, 1, true);
        st.header(b_lf, Span { off: 30, len: 5 }, Span { off: 37, len: 17 }, 1, true);
        st.header(b_lf, Span { off: 56, len: 6 }, Span { off: 64, len: 1 }, 1, false);
        assert_eq!(
            st.finish(b_lf, Some(Span { off: 0, len: 3 }), Some(Span { off: 4, len: 2 }), 1, None).unwrap_err(),
            SecureError::BareLineEnding
        );
    }

    #[test]
    fn host_valid_comprehensive_parity() {
        let valid_cases: &[&[u8]] = &[
            // Plain DNS across length tiers (<8, 8..=16, 17..=63)
            b"a",
            b"a.b",
            b"api.io",
            b"localhost",
            b"example.com",
            b"sub-1.Example.COM",
            b"api-v2.internal.service.example.com",
            b"123.example.com",
            b"3com.example",
            b"example.3com",
            b"a.b-c.d1",
            // Trailing dots
            b"a.",
            b"example.com.",
            b"example.com.:80",
            b"example.com.:",
            // Canonical IPv4 (plain, trailing dot, with port)
            b"0.0.0.0",
            b"127.0.0.1",
            b"255.255.255.255",
            b"127.0.0.1.",
            b"127.0.0.1:80",
            b"127.0.0.1:0",
            b"127.0.0.1:65535",
            b"127.0.0.1:",
            b"127.0.0.1.:8080",
            // IPv6 bracketed literals (plain, embedded IPv4, with port)
            b"[::]",
            b"[::1]",
            b"[::1]:",
            b"[::1]:443",
            b"[::1]:65535",
            b"[2001:db8::1]",
            b"[2001:db8:85a3:0:0:8a2e:370:7334]:8080",
            b"[::ffff:192.0.2.1]",
            b"[::ffff:192.0.2.1]:443",
            // host:port variations
            b"example.com:80",
            b"example.com:0",
            b"example.com:65535",
            b"example.com:",
            b"a:80",
            // RFC 3986 reg-name sub-delims and percent-encoding
            b"foo_bar.example.com",
            b"foo~bar.example.com",
            b"foo%20bar.example.com",
            b"foo%2Fbar.com:8080",
        ];
        for &h in valid_cases {
            assert!(host_valid(h), "expected valid: {:?}", String::from_utf8_lossy(h));
            assert!(ref_host_valid(h), "ref expected valid: {:?}", String::from_utf8_lossy(h));
        }

        let invalid_cases: &[&[u8]] = &[
            // Empty & empty labels & bad trailing dots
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
            // Invalid ports & multiple colons
            b"example.com:65536",
            b"example.com:99999",
            b"example.com:000080",
            b"example.com:abc",
            b"example.com:80a",
            b"a:b:80",
            b"example.com::80",
            // Non-canonical / ambiguous IPv4 (RFC 3986 §7.4 & WHATWG ends-in-a-number)
            b"0177.0.0.1",
            b"127.0.0.01",
            b"0x7f.0.0.1",
            b"0x7f000001",
            b"2130706433",
            b"127.1",
            b"127.0.1",
            b"1.2.3.256",
            b"256.1.1.1",
            b"1.2.3.4.5",
            b"example.123",
            b"example.0x10",
            b"0177.0.0.1:80",
            // Malformed IPv6 literals
            b"[",
            b"]",
            b"[]",
            b"[::1",
            b"::1]",
            b"[::1]x",
            b"[::1]:65536",
            b"[::1]:abc",
            b"[::1%eth0]",
            b"[:::1]",
            b"[::1:]",
            b"[:1::]",
            b"[1::2::3]",
            b"[1:2:3:4:5:6:7:8:9]",
            b"[::ffff:192.0.2.256]",
            b"[::ffff:192.0.2.1:80]",
            // Invalid characters & broken percent-encoding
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
        for &h in invalid_cases {
            assert!(!host_valid(h), "expected invalid: {:?}", String::from_utf8_lossy(h));
            assert!(!ref_host_valid(h), "ref expected invalid: {:?}", String::from_utf8_lossy(h));
        }

        // Exact label/host length boundaries: 63/64 labels, 64/65 multi-label, 255/256 total (with/without port).
        let mk_multi = |n: usize, len: usize| -> Vec<u8> {
            (0..n).map(|_| vec![b'a'; len]).collect::<Vec<_>>().join(&b'.')
        };
        let mut h64 = vec![b'a'; 32];
        h64.push(b'.');
        h64.extend(core::iter::repeat_n(b'b', 31));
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

        // Verify SecureResponseOutcome and SecureResponseStatus derives.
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
        assert_eq!(SecureResponseStatus::Complete(outcome), SecureResponseStatus::Complete(outcome));
        assert_ne!(SecureResponseStatus::Complete(outcome), SecureResponseStatus::Partial);
    }

    #[test]
    fn header_names_17_to_32_bytes_swar_and_framing_parity() {
        let c = cfg();
        let feed_all = |buf: &[u8], config: &SecureConfig| feed_request(buf, config, Span { off: 4, len: 1 });

        // 1. Ordinary 17..=32-byte header names, plus >32-byte fallback (33..=40).
        for len in 17..=40 {
            let mut name = vec![b'X'; len];
            name[1] = b'-';
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend_from_slice(&name);
            buf.extend_from_slice(b": v\r\n\r\n");

            assert_eq!(classify_name(&buf, Span { off: noff as u32, len: len as u32 }), (false, NameKind::Other));
            assert!(feed_all(&buf, &c).is_ok(), "ordinary len={len}");
            assert!(
                validate_request_headers_strict(&buf, &split(&buf), &c, Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 })).is_ok(),
                "strict ordinary len={len}"
            );

            // Underscore at every byte offset in 17..=32 must be caught in both classify_name and FramingState::header.
            if len <= 32 {
                for pos in 0..len {
                    let mut b2 = buf.clone();
                    b2[noff + pos] = b'_';
                    assert_eq!(
                        classify_name(&b2, Span { off: noff as u32, len: len as u32 }),
                        (true, NameKind::Other),
                        "classify underscore at {pos}/{len}"
                    );
                    assert_eq!(
                        feed_all(&b2, &c).unwrap_err(),
                        SecureError::UnderscoreInHeaderName,
                        "framing underscore at {pos}/{len}"
                    );
                }
            }
        }

        // 2. 17-byte Transfer-Encoding case variants and underscore-obscured variant.
        for te_name in [
            b"Transfer-Encoding".as_slice(),
            b"transfer-encoding",
            b"TRANSFER-ENCODING",
            b"TrAnSfEr-EnCoDiNg",
        ] {
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend_from_slice(te_name);
            buf.extend_from_slice(b": chunked\r\n\r\n");
            assert_eq!(classify_name(&buf, Span { off: noff as u32, len: 17 }), (false, NameKind::TransferEncoding));
            let meta = feed_all(&buf, &c).unwrap();
            assert!(meta.is_chunked);
        }
        // 17-byte Transfer_Encoding with strict_no_underscores=false still rejected.
        let te_us = b"GET / HTTP/1.1\r\nHost: a.com\r\nTransfer_Encoding: chunked\r\n\r\n";
        assert_eq!(feed_all(te_us, &c.with_strict_no_underscores(false)).unwrap_err(), SecureError::UnderscoreInHeaderName);

        // 3. Buffer-tail names where noff + 24 > buf.len() or noff + 32 > buf.len() (no trailing padding).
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

        // 4. Deferred invalid Host followed by 17..=32B underscore header or Transfer-Encoding: MalformedHost must win.
        let b_host_te = b"GET / HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: gzip\r\n\r\n";
        assert_eq!(feed_all(b_host_te, &c).unwrap_err(), SecureError::MalformedHost);
        let b_host_us24 = b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Custom-Long-Header_24: v\r\n\r\n";
        assert_eq!(feed_all(b_host_us24, &c).unwrap_err(), SecureError::MalformedHost);

        // 5. max_name / max_value enforcement on 17..=32B headers.
        let small_name = c.with_max_name(20);
        let b_21 = b"GET / HTTP/1.1\r\nHost: a.com\r\nX-Header-Name-Len-21x: v\r\n\r\n";
        assert_eq!(feed_all(b_21, &small_name).unwrap_err(), SecureError::TooLarge);
    }

    #[test]
    fn direct_length_dispatch_non_security_and_security_headers() {
        let c = cfg();
        // Non-security headers of lengths 4, 7, 10, 14 sharing first letters with security headers.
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
            let mut buf = b"GET / HTTP/1.1\r\nHost: a.com\r\n".to_vec();
            let noff = buf.len();
            buf.extend_from_slice(name);
            buf.extend_from_slice(b": value\r\n\r\n");
            assert_eq!(
                classify_name(&buf, Span { off: noff as u32, len: name.len() as u32 }),
                (false, NameKind::Other),
                "non-security {:?}",
                String::from_utf8_lossy(name)
            );
            assert!(feed_request(&buf, &c, Span { off: 4, len: 1 }).is_ok());
        }

        // Mixed-case security headers of lengths 4, 7, 10, 14, 17 still classify accurately.
        let sec_cases: &[(&[u8], NameKind)] = &[
            (b"hOsT", NameKind::Host),
            (b"uPgRaDe", NameKind::Upgrade),
            (b"cOnNeCtIoN", NameKind::Connection),
            (b"cOnTeNt-LeNgTh", NameKind::ContentLength),
            (b"hTtP2-sEtTiNgS", NameKind::Http2Settings),
            (b"tRaNsFeR-eNcOdInG", NameKind::TransferEncoding),
        ];
        for &(name, expected) in sec_cases {
            let mut buf = name.to_vec();
            buf.extend_from_slice(b": val\r\n\r\n");
            assert_eq!(classify_name(&buf, Span { off: 0, len: name.len() as u32 }), (false, expected));
        }
    }

    #[test]
    fn host_17_to_24_and_ipv4_port_edge_cases() {
        // 17..=24B plain hostnames (including www.kittyhell.com = 17B) and with ports.
        for h in [
            b"www.kittyhell.com".as_slice(),
            b"www.kittyhell.com:8080",
            b"a2345678901234567",        // 17B
            b"a2345678.b12345678",       // 18B
            b"sub.domain.example.com",   // 22B
            b"sub1.domain.example.com",  // 23B
            b"sub12.domain.example.com", // 24B
            b"sub12.domain.example.com.",
            b"sub12.domain.example.com:443",
            b"127.0.0.1:8090",
            b"127.0.0.1.:8090",
            b"127.0.0.1:",
            b"0.0.0.0:0",
            b"255.255.255.255:65535",
            b"10.0.0.1:00080",
        ] {
            assert!(host_valid(h), "expected valid: {:?}", String::from_utf8_lossy(h));
            assert!(ref_host_valid(h), "ref expected valid: {:?}", String::from_utf8_lossy(h));
        }

        // Invalid 17..=24B boundary double dots, slashes, digit-led final labels, bad IPv4/ports.
        for h in [
            b"a2345678.012345678".as_slice(),      // 18B, numeric final label
            b"a23456789012345..a",                 // 18B, double dot at 15/16
            b"a23456789012345..bcdefgh",           // 24B, double dot at 15/16
            b"a234567890123456..cdefgh",           // 24B, double dot at 16/17
            b"a234567..012345678901234",           // 24B, double dot at 7/8
            b"a234567890123456.1234567",           // 24B, digit-led final label
            b"a23456789012345/example",            // 23B, slash
            b"127.0.0.1:65536",
            b"127.0.0.1:000080",
            b"127.0.0.1:80:90",
            b"127.0.0.1..:80",
            b"127.00.0.1:80",
            b"018.0.0.1:80",
            b"1.2.3.4.:",
            b"1.2.3:80",
            b"1.2.3.256:80",
            b"1.2.3.4.5:80",
        ] {
            assert_eq!(host_valid(h), ref_host_valid(h), "parity mismatch for {:?}", String::from_utf8_lossy(h));
        }
    }

    #[test]
    fn pchar_short_0_to_7_and_swar_exhaustive_parity() {
        // Lengths 0..=7: valid PCHAR, valid %XX, malformed %, browser-extra, invalid.
        for p in [
            b"".as_slice(),
            b"/",
            b"/a",
            b"/a_b=1",
            b"/a?b=c&",
            b"/%20",
            b"/a%2Fb",
            b"/%7e",
        ] {
            assert!(pchar_path_query(p, false), "expected valid short {:?}", String::from_utf8_lossy(p));
            assert!(pchar_path_query(p, true), "expected browser valid short {:?}", String::from_utf8_lossy(p));
        }
        for p in [b"/%".as_slice(), b"/%2", b"/%2G", b"/a#b", b"/a b", b"/a\x00b", b"/a\x7fb", b"/a\x80b"] {
            assert!(!pchar_path_query(p, false), "expected invalid short {:?}", String::from_utf8_lossy(p));
            assert!(!pchar_path_query(p, true), "expected browser invalid short {:?}", String::from_utf8_lossy(p));
        }
        for p in [b"/a<b".as_slice(), b"/a>b", b"/a[0]", b"/a^b", b"/a`b", b"/a\\b"] {
            assert!(!pchar_path_query(p, false), "strict must reject short {:?}", String::from_utf8_lossy(p));
            assert!(pchar_path_query(p, true), "browser must accept short {:?}", String::from_utf8_lossy(p));
        }

        // Exhaustive 0..=255 check at every byte lane of common_pchar_bad_16.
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

        let empty = Span { off: 0, len: 0 };
        assert!(empty.is_empty());
        assert_eq!(empty.as_range(), 0..0);
        assert_eq!(empty.as_slice(buf), b"");
        assert_eq!(empty.get(buf), Some(b"".as_slice()));

        let end_empty = Span { off: buf.len() as u32, len: 0 };
        assert!(end_empty.is_empty());
        assert_eq!(end_empty.as_range(), buf.len()..buf.len());
        assert_eq!(end_empty.as_slice(buf), b"");
        assert_eq!(end_empty.get(buf), Some(b"".as_slice()));

        let path = Span { off: 4, len: 6 };
        assert!(!path.is_empty());
        assert_eq!(path.as_range(), 4..10);
        assert_eq!(path.as_slice(buf), b"/hello");
        assert_eq!(path.get(buf), Some(b"/hello".as_slice()));

        let oob_len = Span { off: 4, len: buf.len() as u32 };
        assert_eq!(oob_len.get(buf), None);

        let oob_off = Span { off: (buf.len() + 1) as u32, len: 0 };
        assert_eq!(oob_off.get(buf), None);

        // Overflow edge case (off + len > u32::MAX, and would wrap usize on 32-bit).
        let max_overflow = Span { off: u32::MAX, len: 1 };
        assert!(!max_overflow.is_empty());
        assert_eq!(max_overflow.get(buf), None);
        let max_both = Span { off: u32::MAX, len: u32::MAX };
        assert_eq!(max_both.get(buf), None);
    }

    #[test]
    fn swar_content_length_and_transfer_encoding_helpers() {
        assert!(_swar::is_content_length_14(b"content-length"));
        assert!(_swar::is_content_length_14(b"Content-Length"));
        assert!(_swar::is_content_length_14(b"CONTENT-LENGTH"));
        assert!(_swar::is_content_length_14(b"cOnTeNt-LeNgTh"));
        // Reject '\r' in the hyphen lane (0x0D | 0x20 == 0x2D == '-').
        assert!(!_swar::is_content_length_14(b"content\rlength"));
        assert!(!_swar::is_content_length_14(b"Content\rLength"));
        assert!(!_swar::is_content_length_14(b"content_length"));
        assert!(!_swar::is_content_length_14(b"content-lengt"));
        assert!(!_swar::is_content_length_14(b"content-lengthx"));

        assert!(_swar::is_transfer_encoding_17(b"transfer-encoding"));
        assert!(_swar::is_transfer_encoding_17(b"Transfer-Encoding"));
        assert!(_swar::is_transfer_encoding_17(b"TRANSFER-ENCODING"));
        assert!(_swar::is_transfer_encoding_17(b"tRaNsFeR-eNcOdInG"));
        // Reject '\r' in the hyphen lane (0x0D | 0x20 == 0x2D == '-').
        assert!(!_swar::is_transfer_encoding_17(b"transfer\rencoding"));
        assert!(!_swar::is_transfer_encoding_17(b"Transfer\rEncoding"));
        assert!(!_swar::is_transfer_encoding_17(b"transfer_encoding"));
        assert!(!_swar::is_transfer_encoding_17(b"transfer-encodin"));
        assert!(!_swar::is_transfer_encoding_17(b"transfer-encodingx"));
    }

    #[test]
    fn connection_word_mask_fast_path_and_edge_cases() {
        // Common single-token values (all case variants).
        for ok in [b"keep-alive".as_slice(), b"Keep-Alive", b"KEEP-ALIVE", b"kEeP-aLiVe", b"close", b"Close", b"CLOSE", b"closE"] {
            assert!(is_common_connection_value(ok), "expected fast-path match for {:?}", String::from_utf8_lossy(ok));
            assert!(!connection_lists_framing_header(ok));
        }
        // Non-letter bit-5 edge cases must NOT match the word-mask fast path.
        for non_fast in [
            b"keep\ralive".as_slice(),
            b"KEEP\rALIVE",
            b"keep_alive",
            b"keep\x00alive",
            b"clos\x05",
            b"\x0blose",
            b"keep-alive ",
            b" close",
        ] {
            assert!(!is_common_connection_value(non_fast), "must not fast-path {:?}", non_fast);
        }
        // Forbidden framing header tokens must still be rejected.
        for bad in [
            b"host".as_slice(),
            b"Host",
            b"keep-alive, content-length",
            b"transfer-encoding",
            b"close, Host",
        ] {
            assert!(connection_lists_framing_header(bad), "must reject {:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn inline_transfer_encoding_chunked_fast_path_and_fallbacks() {
        let c = cfg();
        let path = Span { off: 4, len: 2 };

        // Mixed-case Transfer-Encoding: chunked handled inline on HTTP/1.1.
        for req in [
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: a.com\r\ntransfer-encoding: Chunked\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nTRANSFER-ENCODING: CHUNKED\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: cHuNkEd\r\n\r\n",
        ] {
            let meta = feed_request(req, &c, path).expect("valid chunked TE should succeed");
            assert!(meta.is_chunked);
        }

        // Duplicate Transfer-Encoding falls through to header_slow.
        assert_eq!(
            feed_request(
                b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
                &c,
                path,
            )
            .unwrap_err(),
            SecureError::DuplicateTransferEncoding,
        );

        // HTTP/1.0 Transfer-Encoding: chunked rejected via header_slow.
        let mut st10 = FramingState::new(&c);
        let b10 = b"GET /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
        st10.header(b10, Span { off: 17, len: 17 }, Span { off: 36, len: 7 }, 0, true);
        assert_eq!(st10.error(), Some(SecureError::MalformedTransferEncoding));

        // Combined Content-Length + Transfer-Encoding rejected in finish().
        assert_eq!(
            feed_request(
                b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
                &c,
                path,
            )
            .unwrap_err(),
            SecureError::ContentLengthAndTransferEncoding,
        );

        // Deferred Host error precedence when malformed Host precedes Transfer-Encoding.
        for req in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nTransfer-Encoding: gzip\r\n\r\n",
        ] {
            assert_eq!(feed_request(req, &c, path).unwrap_err(), SecureError::MalformedHost);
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
        let method = Some(Span { off: 0, len: 3 });
        let path = Some(Span { off: 4, len: 2 });

        // 1. Malformed Host followed by DuplicateHost, DuplicateContentLength, ConnectionListsFramingHeader.
        for req in [
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nHost: ok.com\r\n\r\n".as_slice(),
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: host\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: keep-alive, content-length\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad..host\r\nConnection: transfer-encoding\r\n\r\n",
        ] {
            let hs = split(req);
            assert_eq!(
                validate_request_headers_strict(req, &hs, &c, path, 1, method).unwrap_err(),
                SecureError::MalformedHost,
                "strict precedence for {:?}",
                String::from_utf8_lossy(req)
            );
            let trimmed: Vec<Header> = hs
                .iter()
                .map(|h| {
                    let (s, l) = trim_span(req, h.value.off as usize, h.value.len as usize);
                    Header { name: h.name, value: Span { off: s as u32, len: l as u32 } }
                })
                .collect();
            assert_eq!(
                validate_preparsed_request_headers(req, &trimmed, &c, path, 1, method).unwrap_err(),
                SecureError::MalformedHost,
                "preparsed precedence for {:?}",
                String::from_utf8_lossy(req)
            );
        }

        // 2. Malformed Host followed by TooLarge.
        let small = c.with_max_value(10);
        let req_large = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Big: 0123456789abcdef\r\n\r\n";
        let hs_large = split(req_large);
        assert_eq!(validate_request_headers_strict(req_large, &hs_large, &small, path, 1, method).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(validate_preparsed_request_headers(req_large, &hs_large, &small, path, 1, method).unwrap_err(), SecureError::MalformedHost);

        // 3. Malformed Host followed by MalformedHeaderName (empty name and non-tchar name).
        let req_bad_name = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nBad;Name: ok\r\n\r\n";
        assert_eq!(validate_request_headers_strict(req_bad_name, &split(req_bad_name), &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);
        let req_empty_name = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX: ok\r\n\r\n";
        let mut hs_empty = split(req_empty_name);
        hs_empty[1].name.len = 0;
        assert_eq!(validate_request_headers_strict(req_empty_name, &hs_empty, &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(validate_preparsed_request_headers(req_empty_name, &hs_empty, &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);

        // 4. Malformed Host followed by MalformedHeaderValue (control byte).
        let req_bad_val = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Ctrl: \x01\r\n\r\n";
        assert_eq!(validate_request_headers_strict(req_bad_val, &split(req_bad_val), &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);

        // 5. Malformed Host followed by BareLineEnding (on later header and on blank line).
        let req_bare_hdr = b"GET /x HTTP/1.1\r\nHost: bad..host\r\nX-Bare: ok\n\r\n";
        let hs_bare_hdr = vec![
            Header { name: Span { off: 17, len: 4 }, value: Span { off: 22, len: 10 } },
            Header { name: Span { off: 34, len: 6 }, value: Span { off: 41, len: 3 } },
        ];
        assert_eq!(validate_request_headers_strict(req_bare_hdr, &hs_bare_hdr, &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);
        let req_bare_blank = b"GET /x HTTP/1.1\r\nHost: bad..host\r\n\n";
        let hs_bare_blank = vec![Header { name: Span { off: 17, len: 4 }, value: Span { off: 22, len: 10 } }];
        assert_eq!(validate_request_headers_strict(req_bare_blank, &hs_bare_blank, &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);

        // 6. Malformed Host followed by out-of-bounds Parse(Invalid).
        let req_oob = b"GET /x HTTP/1.1\r\nHost: bad..host\r\n\r\n";
        let hs_oob = vec![
            Header { name: Span { off: 17, len: 4 }, value: Span { off: 22, len: 10 } },
            Header { name: Span { off: 999, len: 4 }, value: Span { off: 999, len: 4 } },
        ];
        assert_eq!(validate_request_headers_strict(req_oob, &hs_oob, &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);
        assert_eq!(validate_preparsed_request_headers(req_oob, &hs_oob, &c, path, 1, method).unwrap_err(), SecureError::MalformedHost);
    }

    #[test]
    fn header_no_underscores_parity_and_record_crlf() {
        let c = cfg();
        let method = Some(Span { off: 0, len: 3 });
        let path = Some(Span { off: 4, len: 1 });

        // 1. Non-security header names of lengths 1..=64 skip cleanly and match FramingState::header.
        for nlen in 1..=64usize {
            let mut req = b"GET / HTTP/1.1\r\nHost: example.com\r\n".to_vec();
            let noff = req.len();
            for i in 0..nlen {
                req.push(b'a' + ((i % 26) as u8));
            }
            // Avoid accidentally forming a security header name (none of "aaaa..." match,
            // and "abcd..." won't match host/upgrade/connection/content-length/transfer-encoding).
            req.extend_from_slice(b": val\r\n\r\n");
            let voff = noff + nlen + 2;
            let host_n = Span { off: 16, len: 4 };
            let host_v = Span { off: 22, len: 11 };
            let custom_n = Span { off: noff as u32, len: nlen as u32 };
            let custom_v = Span { off: voff as u32, len: 3 };

            let mut st_full = FramingState::new(&c);
            st_full.header(&req, host_n, host_v, 1, true);
            st_full.header(&req, custom_n, custom_v, 1, true);

            let mut st_fast = FramingState::new(&c);
            st_fast.record_crlf(true);
            st_fast.header_no_underscores(&req, host_n, host_v, 1);
            st_fast.header_no_underscores(&req, custom_n, custom_v, 1);

            assert_eq!(
                st_fast.finish(&req, method, path, 1, None),
                st_full.finish(&req, method, path, 1, None),
                "parity mismatch for nlen={nlen}",
            );
        }

        // 2. All 6 security headers (Host, Upgrade, Connection, Content-Length, HTTP2-Settings, Transfer-Encoding).
        let sec_cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: keep-alive\r\nContent-Length: 42\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: host\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: bad..host\r\nContent-Length: abc\r\n\r\n",
        ];
        for &req in sec_cases {
            let mut st_full = FramingState::new(&c);
            let mut st_fast = FramingState::new(&c);
            st_fast.record_crlf(true);
            let mut p = 16usize;
            while p + 1 < req.len() && &req[p..p + 2] != b"\r\n" {
                let colon = req[p..].iter().position(|&b| b == b':').unwrap() + p;
                let eol = req[colon..].windows(2).position(|w| w == b"\r\n").unwrap() + colon;
                let mut vs = colon + 1;
                while vs < eol && (req[vs] == b' ' || req[vs] == b'\t') { vs += 1; }
                let ns = Span { off: p as u32, len: (colon - p) as u32 };
                let vsp = Span { off: vs as u32, len: (eol - vs) as u32 };
                st_full.header(req, ns, vsp, 1, true);
                st_fast.header_no_underscores(req, ns, vsp, 1);
                p = eol + 2;
            }
            assert_eq!(
                st_fast.finish(req, method, path, 1, None),
                st_full.finish(req, method, path, 1, None),
                "parity mismatch on {:?}",
                String::from_utf8_lossy(req),
            );
        }

        // 3. record_crlf(false) enforces BareLineEnding under strict_crlf.
        let strict_c = SecureConfig::new().with_strict_crlf(true);
        let req = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let mut st = FramingState::new(&strict_c);
        st.record_crlf(false);
        st.header_no_underscores(req, Span { off: 16, len: 4 }, Span { off: 22, len: 5 }, 1);
        assert!(!st.crlf_ok());
        assert_eq!(st.finish(req, method, path, 1, None), Err(SecureError::BareLineEnding));

        // 4. max_name / max_value enforcement and deferred Host precedence.
        let tight = SecureConfig::new().with_max_name(8).with_max_value(8);
        let req_big = b"GET / HTTP/1.1\r\nHost: bad..host\r\nX-Too-Long-Name: v\r\n\r\n";
        let mut st_tight = FramingState::new(&tight);
        st_tight.record_crlf(true);
        st_tight.header_no_underscores(req_big, Span { off: 16, len: 4 }, Span { off: 22, len: 9 }, 1);
        assert_eq!(st_tight.error(), Some(SecureError::TooLarge));
    }
}
