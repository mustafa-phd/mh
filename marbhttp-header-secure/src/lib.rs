//! marbhttp-header-secure: standalone secure HTTP/1.x head validation.
//! Zero runtime dependencies, no_std-capable (feature "std" only
//! adds the std::error::Error impl). This crate owns ONE source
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span { pub off: u32, pub len: u32 }
/// One parsed header as name/value spans.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header { pub name: Span, pub value: Span }
/// Syntax-parse failure, mirroring marbhttp-header's Error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError { Incomplete, Invalid, TooManyHeaders }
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
/// the defaults are fail-closed. Adding a field is a breaking change
/// for struct literals; prefer `..Default::default()`.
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
impl Default for SecureConfig {
    fn default() -> Self { SecureConfig { max_head: 65_536, max_headers: DEFAULT_MAX_HEADERS, max_name: 256, max_value: 65_536, strict_no_underscores: true, allow_te_list: false, strict_crlf: true, max_leading_empty_lines: 1, max_content_length: i64::MAX as u64, allow_any_method: false, max_target: 65_536, allow_browser_target: false } }
}
/// Errors from the secure entry point. Granular by design:
/// a caller can count rejections by variant (Prometheus /
/// OpenTelemetry) without parsing a string. `Parse` wraps the
/// span parser's own error; the rest are framing rejections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureError { Parse(ParseError), TooLarge, DuplicateContentLength, DuplicateTransferEncoding, ContentLengthAndTransferEncoding, DuplicateHost, MissingHost, MissingBodyLength, UnknownMethod, MalformedMethod, HostAuthorityMismatch, UnderscoreInHeaderName, MalformedContentLength, ContentLengthTooLarge, MalformedTransferEncoding, MalformedHost, MalformedRequestTarget, MalformedHeaderName, MalformedHeaderValue, BareLineEnding, UnexpectedBody, TooManyLeadingEmptyLines, ConnectionListsFramingHeader, TargetTooLarge }
impl core::fmt::Display for SecureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "{:?}", self) }
}
#[cfg(feature = "std")]
impl std::error::Error for SecureError {}
/// Framing metadata returned by `parse_request_secure`, so the caller
/// never re-parses Content-Length or re-searches for Host /
/// Transfer-Encoding. `content_length` is `None` and `is_chunked`
/// is false when the head carries neither header: the body is
/// then empty (RFC 9112 §6.3), for every method. `upgrade` carries
/// the first Upgrade header's value span when one is present, and
/// `h2c_upgrade` is true when that value lists `h2c` and an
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecureKind { Request, Response }
/// Case-insensitive ASCII byte equality.
pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase()) }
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
const fn pack8(s: &[u8], at: usize) -> u64 { let mut w = 0u64; let mut i = 0; while i < 8 { if at + i < s.len() { w |= (s[at + i] as u64) << (8 * i); } i += 1; } w }
const NAME_HOST: u64 = pack8(b"host", 0);
const NAME_UPGRADE: u64 = pack8(b"upgrade", 0);
const NAME_CONNECTION: (u64, u64) = (pack8(b"connection", 0), pack8(b"connection", 8));
const NAME_CONTENT_LENGTH: (u64, u64) = (pack8(b"content-length", 0), pack8(b"content-length", 8));
const NAME_HTTP2_SETTINGS: (u64, u64) = (pack8(b"http2-settings", 0), pack8(b"http2-settings", 8));
const NAME_TRANSFER_ENCODING: (u64, u64) = (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 8));
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameKind { Other, Host, Connection, Upgrade, ContentLength, Http2Settings, TransferEncoding }
/// Loads `name[at..at + 8]`, zero-padded past the name's end.
/// A byte loop, not copy_from_slice: at these sizes a memcpy
/// call costs more than the loads it replaces.
fn name_word(name: &[u8], at: usize) -> u64 {
    let mut w = 0u64;
    let avail = name.len() - at; let k = if avail < 8 { avail } else { 8 };
    for i in 0..k { w |= (name[at + i] as u64) << (8 * i); }
    w
}
/// The name's first two words, masked to its own bytes, from
/// two unaligned loads when the buffer has room (the common
/// case mid-head) and from `name_word` near the buffer's end.
/// Masking matters: the loads may cover bytes past the name,
/// and those bytes must not answer for the name.
fn name_words(buf: &[u8], off: usize, nlen: usize) -> (u64, u64) {
    if nlen == 0 { return (0, 0); }
    if off + 16 <= buf.len() {
        let w0 = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        let w1 = u64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap());
        let m0 = if nlen >= 8 { u64::MAX } else { u64::MAX >> (64 - 8 * nlen) };
        let m1 = if nlen <= 8 { 0 } else if nlen >= 16 { u64::MAX } else { u64::MAX >> (64 - 8 * (nlen - 8)) };
        (w0 & m0, w1 & m1)
    } else {
        let name = &buf[off..off + nlen];
        (name_word(name, 0), if nlen > 8 { name_word(name, 8) } else { 0 })
    }
}
/// True when any byte of `w` equals `c` (existence is exact:
/// the has-zero trick never misses a matching byte, and the
/// zero padding in `name_word` never equals a target byte).
fn word_has(w: u64, c: u8) -> bool { let z = w ^ (c as u64 * 0x0101010101010101); (z.wrapping_sub(0x0101010101010101) & !z & 0x8080808080808080) != 0 }
/// Identifies a framing header from its length and folded
/// words. Every comparison is masked to the name's own bytes.
fn recognize(nlen: usize, w0: u64, w1: u64, last: u8) -> NameKind {
    let f0 = w0 | 0x2020202020202020; let f1 = w1 | 0x2020202020202020;
    match nlen {
        4 => if f0 & 0xffff_ffff == NAME_HOST { NameKind::Host } else { NameKind::Other },
        7 => if f0 & 0x00ff_ffff_ffff_ffff == NAME_UPGRADE { NameKind::Upgrade } else { NameKind::Other },
        10 => if f0 == NAME_CONNECTION.0 && f1 & 0xffff == NAME_CONNECTION.1 { NameKind::Connection } else { NameKind::Other },
        14 => if f0 == NAME_CONTENT_LENGTH.0 && f1 & 0xffff_ffff_ffff == NAME_CONTENT_LENGTH.1 { NameKind::ContentLength } else if f0 == NAME_HTTP2_SETTINGS.0 && f1 & 0xffff_ffff_ffff == NAME_HTTP2_SETTINGS.1 { NameKind::Http2Settings } else { NameKind::Other },
        17 => if f0 == NAME_TRANSFER_ENCODING.0 && f1 == NAME_TRANSFER_ENCODING.1 && (last | 0x20) == b'g' { NameKind::TransferEncoding } else { NameKind::Other },
        _ => NameKind::Other,
    }
}
// Known methods, exact case-sensitive match. Syntax accepts
// any token as a method; secure mode accepts only these nine,
// so a custom method that syntax passes is rejected here.
fn is_known_method(m: &[u8]) -> bool { matches!(m, b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"CONNECT" | b"OPTIONS" | b"TRACE" | b"PATCH") }
// span_bytes, not repeated checked_add: three places did
// the same off+len bounds check (target, CONNECT, Host). One
// helper, one proof, no copy-paste drift.
fn span_bytes<'a>(buf: &'a [u8], span: Span) -> Result<&'a [u8], SecureError> {
    let off = span.off as usize; let end = off.checked_add(span.len as usize).ok_or(SecureError::Parse(ParseError::Invalid))?;
    if end > buf.len() { return Err(SecureError::Parse(ParseError::Invalid)); }
    Ok(&buf[off..end])
}
// parse_port, not two copies: bracket and non-bracket Host
// branches both parse a port (empty allowed: RFC 3986 port
// is *DIGIT, so "host:" is "host" with no port; otherwise
// digits, len<=5, <=65535). One helper.
fn parse_port(port: &[u8]) -> bool {
    if port.len() > 5 || !port.iter().all(|b| b.is_ascii_digit()) { return false; }
    let mut n: u32 = 0; for &b in port { n = n * 10 + (b - b'0') as u32; }
    n <= 65_535
}
/// Parses a Content-Length value: digits only, with checked arithmetic.
/// Returns `None` on empty, non-digit, or overflowing input. Leading
/// zeros are accepted.
pub fn parse_content_length(value: &[u8]) -> Option<u64> { if value.is_empty() { return None; } let mut n: u64 = 0; for &b in value { if !b.is_ascii_digit() { return None; } n = n.checked_mul(10)?.checked_add((b - b'0') as u64)?; } Some(n) }
/// Trims SP/TAB from both ends of a span; returns (offset, length).
pub fn trim_span(buf: &[u8], off: usize, len: usize) -> (usize, usize) { let mut s = off; let mut e = off + len; while s < e && (buf[s] == b' ' || buf[s] == b'\t') { s += 1; } while e > s && (buf[e - 1] == b' ' || buf[e - 1] == b'\t') { e -= 1; } (s, e - s) }
// Same OWS trim, on a slice instead of a span: one helper
// for te_chunked and the Connection check, not two copies
// of the same four lines.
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
        if b == b'.' { if cur_len == 0 || cur_len > 3 || cur_val > 255 { return false; } parts += 1; cur_len = 0; cur_val = 0; }
        else if b.is_ascii_digit() { cur_len += 1; cur_val = cur_val * 10 + (b - b'0') as u32; }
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
    if s.is_empty() || s.iter().any(|&b| b == b'%') { return false; }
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
/// Byte classes for the fast host check below: one table
/// lookup per byte instead of a range-match chain.
const HOST_FAST_DIGIT: u8 = 1;
const HOST_FAST_DOT: u8 = 2;
const HOST_FAST_COLON: u8 = 4;
const HOST_FAST_LABEL: u8 = 8;
const fn make_host_fast_table() -> [u8; 256] { let mut t = [0u8; 256]; let mut i = 0; while i < 256 { let b = i as u8; t[i] = match b { b'0'..=b'9' => HOST_FAST_DIGIT | HOST_FAST_LABEL, b'.' => HOST_FAST_DOT, b':' => HOST_FAST_COLON, b'a'..=b'z' | b'A'..=b'Z' | b'-' => HOST_FAST_LABEL, _ => 0 }; i += 1; } t }
const HOST_FAST: [u8; 256] = make_host_fast_table();
/// Fast accept for the plain host shape: dot-separated labels
/// of letters, digits, and hyphens, with an optional numeric
/// port. Returns true only for values the full check below is
/// certain to accept — an all-digit final label must complete
/// a canonical IPv4 address, and a digit-led final label that
/// is not all digits defers to the full check. Anything else
/// (brackets, '%', '_', sub-delims, structural doubts) returns
/// false here and is decided by the full check, so this path
/// can only ever cost time, never change a verdict.
#[allow(unused_assignments)]
fn host_fast_ok_scalar(value: &[u8]) -> bool {
    // Current label: length, all-digits flag, first byte, and
    // (while it stays all-digits) its value and leading-zero
    // flag. Finalised all-digit labels are recorded only while
    // every label so far is all-digits — the one case where
    // the canonical-IPv4 question below needs them.
    let (mut nlabels, mut cur_len, mut cur_digits, mut cur_first, mut cur_val, mut cur_zero) = (0usize, 0usize, true, 0u8, 0u32, false);
    let (mut all_digits, mut dig_len, mut dig_val, mut dig_zero) = (true, [0u32; 4], [0u32; 4], [false; 4]);
    let (mut last_digits, mut last_first, mut prev_dot, mut in_port, mut port_len, mut port_val) = (false, 0u8, false, false, 0usize, 0u32);
    macro_rules! finish_label {
        () => {{
            if all_digits {
                if cur_digits { if nlabels < 4 { dig_len[nlabels] = cur_len as u32; dig_val[nlabels] = cur_val; dig_zero[nlabels] = cur_zero; } } else { all_digits = false; }
            }
            nlabels += 1;
            last_digits = cur_digits; last_first = cur_first;
            cur_len = 0; cur_digits = true; cur_val = 0; cur_zero = false;
        }};
    }
    for &b in value.iter() {
        let class = HOST_FAST[b as usize];
        if class == 0 { return false; }
        if in_port {
            if class & HOST_FAST_DIGIT == 0 { return false; }
            port_len += 1;
            if port_len > 5 { return false; }
            port_val = port_val * 10 + (b - b'0') as u32;
            continue;
        }
        if class & HOST_FAST_COLON != 0 {
            // The host part ends here: a pending label
            // finalises, or a single trailing dot just
            // ended it. An empty host part defers.
            if cur_len > 0 { finish_label!(); } else if !(prev_dot && nlabels > 0) { return false; }
            in_port = true;
        } else if class & HOST_FAST_DOT != 0 {
            if cur_len == 0 { return false; }
            finish_label!();
            prev_dot = true;
        } else {
            if cur_len == 0 { cur_first = b; cur_zero = b == b'0'; }
            if cur_len >= 63 { return false; }
            cur_len += 1;
            if class & HOST_FAST_DIGIT != 0 { if cur_val <= 255 { cur_val = cur_val * 10 + (b - b'0') as u32; } } else { cur_digits = false; }
            prev_dot = false;
        }
    }
    if in_port { if port_len > 0 && port_val > 65_535 { return false; } } else if cur_len > 0 { finish_label!(); } else if !(prev_dot && nlabels > 0) { return false; }
    if last_digits {
        // An all-digit final label: only a canonical IPv4
        // address may pass on the fast path.
        if !all_digits || nlabels != 4 { return false; }
        for j in 0..4 { if dig_len[j] > 3 || dig_val[j] > 255 || (dig_zero[j] && dig_len[j] > 1) { return false; } }
        return true;
    }
    // A digit-led final label that is not all digits ("3com",
    // "0x10") is for the full check to decide.
    if last_first.is_ascii_digit() { return false; }
    true
}
/// Word-at-a-time byte-class masks in 0x80-bit form (a set
/// high bit marks the byte). The range tests use 7-bit
/// additions whose sums stay inside the byte, so no carry
/// ever crosses a byte boundary and every mask bit is exact
/// for its own byte; the tests cross-check all three masks
/// against scalar classification on generated words.
#[cfg(test)]
const SWAR_H8: u64 = 0x8080808080808080;
#[cfg(test)]
const SWAR_M7: u64 = 0x7f7f7f7f7f7f7f7f;
#[cfg(test)]
fn swar_zero_mask(x: u64, c: u8) -> u64 { let z = x ^ (c as u64 * 0x0101010101010101); !(((z & SWAR_M7) + SWAR_M7) | z) & SWAR_H8 }
#[cfg(test)]
fn swar_digit_mask(x: u64) -> u64 { let y = x & SWAR_M7; let ge = (y + 0x5050505050505050) & SWAR_H8; let gt = (y + 0x4646464646464646) & SWAR_H8; ge & !gt & !(x & SWAR_H8) }
#[cfg(test)]
fn swar_alpha_mask(x: u64) -> u64 { let y = x & SWAR_M7; let f = y | 0x2020202020202020; let ge = (f + 0x1f1f1f1f1f1f1f1f) & SWAR_H8; let gt = (f + 0x0505050505050505) & SWAR_H8; (ge & !gt) & !(x & SWAR_H8) }
/// Fast host accept for values up to 64 bytes: one table
/// pass over the bytes verifies the fast class (letters,
/// digits, '-', '.', ':') and records dot positions in a
/// bitmask plus the colon position; label structure is then
/// decided from the mask, and only the final label and any
/// port are re-read (a few bytes each). Same contract as the
/// scalar fast path: true is a certain accept, false defers
/// to the full check.
fn host_fast_ok_bits(value: &[u8]) -> bool {
    let len = value.len();
    let (mut dots, mut colon, mut ncolons) = (0u64, 0usize, 0usize);
    for (i, &b) in value.iter().enumerate() {
        let class = HOST_FAST[b as usize];
        if class == 0 { return false; }
        if class == HOST_FAST_DOT { dots |= 1u64 << i; } else if class == HOST_FAST_COLON { ncolons += 1; colon = i; }
    }
    if ncolons > 1 { return false; }
    let host_end = if ncolons == 1 {
        // Port: 0-5 digits, value at most 65535 (an empty
        // port is no port). Host part must be non-empty.
        let port = &value[colon + 1..];
        if colon == 0 || port.len() > 5 { return false; }
        let mut v: u32 = 0;
        for &b in port { if !b.is_ascii_digit() { return false; } v = v * 10 + (b - b'0') as u32; }
        if v > 65_535 { return false; }
        colon
    } else { len };
    // One trailing dot is the FQDN root label, not an empty
    // label: exclude it from the label walk.
    let end = if host_end > 0 && value[host_end - 1] == b'.' { dots &= !(1u64 << (host_end - 1)); host_end - 1 } else { host_end };
    if end == 0 { return false; }
    // Label walk over the dot mask: every label 1..=63.
    let (mut prev, mut nlabels, mut last_start) = (0usize, 0usize, 0usize);
    let mut d = dots & ((1u64 << end) - 1);
    while d != 0 {
        let p = d.trailing_zeros() as usize;
        let l = p - prev;
        if l == 0 || l > 63 { return false; }
        nlabels += 1; last_start = p + 1; prev = p + 1;
        d &= d - 1;
    }
    let last_len = end - prev;
    if last_len == 0 || last_len > 63 { return false; }
    nlabels += 1;
    let last = &value[last_start..end];
    if last.iter().all(|b| b.is_ascii_digit()) {
        // An all-digit final label: only a canonical IPv4
        // address may pass on the fast path. One scalar pass
        // over the host part (digits and dots only, at most
        // 15 bytes for a canonical address) decides it.
        if nlabels != 4 { return false; }
        let (mut val, mut digits, mut zero) = (0u32, 0usize, false);
        for &b in &value[..end] {
            if b == b'.' {
                if digits == 0 || digits > 3 || val > 255 || (zero && digits > 1) { return false; }
                val = 0; digits = 0; zero = false;
            } else if b.is_ascii_digit() {
                if digits == 0 { zero = b == b'0'; }
                digits += 1;
                val = val * 10 + (b - b'0') as u32;
            } else { return false; }
        }
        if digits == 0 || digits > 3 || val > 255 || (zero && digits > 1) { return false; }
        return true;
    }
    // A digit-led final label that is not all digits ("3com",
    // "0x10") is for the full check to decide.
    if last[0].is_ascii_digit() { return false; }
    true
}
fn host_fast_ok(value: &[u8]) -> bool { if value.len() <= 64 { host_fast_ok_bits(value) } else { host_fast_ok_scalar(value) } }
/// Validates a Host value (`host[:port]` or `[IPv6][:port]`) per RFC 3986:
/// real IPv6 validation, single port colon, no userinfo or delimiters.
/// A host a resolver would read as an IP but that is not canonical
/// dotted-decimal IPv4 (octal, hex, short, single-number forms) is
/// rejected per RFC 3986 §7.4.
#[allow(unused_assignments)] // the segment macro resets state that the final segment leaves unread
pub fn host_valid(value: &[u8]) -> bool {
    if value.is_empty() || value.len() > 255 { return false; }
    if host_fast_ok(value) { return true; }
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
        if port_len > 5 || port_val > 65_535 { return false; }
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
        for j in 0..nparts - 1 { if parts_val[j] > 255 { in_range = false; } }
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
    if last_seg_numericish && !canonical_ipv4 { return false; }
    true
}
/// True when the Transfer-Encoding value is exactly `chunked`, or
/// (with `allow_list`) a comma-separated token list ending in a single
/// `chunked`.
pub fn te_chunked(value: &[u8], allow_list: bool) -> bool {
    if !allow_list { return eq_ignore_case(value, b"chunked"); }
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
        if b.to_ascii_lowercase() != target[ti].to_ascii_lowercase() { return false; }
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
// Secure only: Normal keeps its wider byte rule (33..=126).
// '%' must open a valid pct sequence (2 hex digits); every
// other byte must be pchar, '/' or '?'.
fn pchar_path_query(pq: &[u8], browser: bool) -> bool {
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
pub(crate) fn validate_request_target(buf: &[u8], method: Span, path: Span, host_span: Option<Span>, config: &SecureConfig) -> Result<(), SecureError> {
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
    let m = span_bytes(buf, method)?; let ps = span_bytes(buf, path)?;
    if ps.is_empty() { return Err(SecureError::MalformedRequestTarget); }
    if ps.len() > config.max_target { return Err(SecureError::TargetTooLarge); }
    if ps == b"*" {
        if !eq_ignore_case(m, b"OPTIONS") { return Err(SecureError::MalformedRequestTarget); }
        return Ok(());
    }
    // Protocol-relative: starts '//' but is not origin-form.
    if ps.len() >= 2 && &ps[..2] == b"//" { return Err(SecureError::MalformedRequestTarget); }
    if ps[0] == b'/' {
        if eq_ignore_case(m, b"CONNECT") { return Err(SecureError::MalformedRequestTarget); }
        if !pchar_path_query(ps, config.allow_browser_target) { return Err(SecureError::MalformedRequestTarget); }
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
        if eq_ignore_case(m, b"CONNECT") { return Err(SecureError::MalformedRequestTarget); }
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
        if !pchar_path_query(&ps[auth_end..], config.allow_browser_target) { return Err(SecureError::MalformedRequestTarget); }
        return Ok(());
    }
    // No "://": authority-form candidate iff no '/' and no '?'.
    // A bare host, or host:port, with no path/query. Any '/' or
    // '?' here means it is neither origin (no leading '/'), nor
    // absolute (no "://"), nor authority (no slash/query), so
    // it is malformed: "http:/evil.com", "http:evil.com",
    // "evil.com/path" all land here and are rejected.
    if ps.contains(&b'/') || ps.contains(&b'?') { return Err(SecureError::MalformedRequestTarget); }
    if !eq_ignore_case(m, b"CONNECT") { return Err(SecureError::MalformedRequestTarget); }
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
// SWAR filter + scalar authority: the forged-value control
// check is O(value bytes). The SWAR filter below only
// decides whether a chunk NEEDS a scalar check: it flags any
// byte <32 (including TAB, which the scalar then allows) or
// ==127, and the scalar loop is the authority for flagged
// chunks. A SWAR miss would be a bug, so the test below
// covers every single byte value 0..=255 plus TAB-mixed
// chunks; the filter itself never accepts a value, it only
// skips chunks it proves control-free.
/// True when the value contains no control bytes except TAB and no 0x7F.
pub fn value_control_free(value: &[u8]) -> bool {
    for chunk in value.chunks(8) {
        if chunk.len() < 8 {
            for &b in chunk { if !(b == 9 || b > 31) || b == 127 { return false; } }
            continue;
        }
        let mut arr = [0u8; 8]; arr.copy_from_slice(chunk);
        let x = u64::from_le_bytes(arr);
        // Byte <32 iff (b | 0x1f) == 0x1f; detect that byte
        // value with the standard has-zero trick.
        let y = x | 0x1f1f1f1f1f1f1f1f;
        let z = y ^ 0x1f1f1f1f1f1f1f1f;
        let has_lt32 = (z.wrapping_sub(0x0101010101010101) & !z & 0x8080808080808080) != 0;
        let d = x ^ 0x7f7f7f7f7f7f7f7f;
        let has_127 = (d.wrapping_sub(0x0101010101010101) & !d & 0x8080808080808080) != 0;
        if has_lt32 || has_127 {
            for &b in chunk { if !(b == 9 || b > 31) || b == 127 { return false; } }
        }
    }
    true
}

/// Classifies a header name for the framing checks: whether
/// it contains '_', and whether it is one of the framing
/// headers. Pure (no state); it is the whole per-header work
/// `FramingState` does for an ordinary header.
#[inline]
pub fn classify_name(buf: &[u8], name: Span) -> (bool, NameKind) {
    let nlen = name.len as usize;
    let noff = name.off as usize;
    if noff.checked_add(nlen).is_none_or(|e| e > buf.len()) { return (false, NameKind::Other); }
    if nlen <= 17 {
        let (w0, w1) = name_words(buf, noff, nlen);
        let last = if nlen > 8 { buf[noff + nlen - 1] } else { 0 };
        (word_has(w0, b'_') || (nlen > 8 && (word_has(w1, b'_') || last == b'_')), recognize(nlen, w0, w1, last))
    } else { (buf[noff..noff + nlen].contains(&b'_'), NameKind::Other) }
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
pub struct FramingState {
    kind: SecureKind,
    config: SecureConfig,
    seen_cl: bool,
    seen_te: bool,
    seen_host: bool,
    cl_value: Option<u64>,
    is_chunked: bool,
    host_span: Option<Span>,
    upgrade_span: Option<Span>,
    seen_http2_settings: bool,
    crlf_ok: bool,
    error: Option<SecureError>,
}

impl FramingState {
    /// A state for a request head (the parse-time driver only
    /// parses requests; responses go through the validator).
    pub fn new(config: &SecureConfig) -> FramingState { FramingState::with_kind(SecureKind::Request, config) }

    fn with_kind(kind: SecureKind, config: &SecureConfig) -> FramingState {
        FramingState { kind, config: *config, seen_cl: false, seen_te: false, seen_host: false, cl_value: None, is_chunked: false, host_span: None, upgrade_span: None, seen_http2_settings: false, crlf_ok: true, error: None }
    }

    /// Feeds one parsed header (value already OWS-trimmed by
    /// the parser) and records the first framing error, if
    /// any. `crlf` is whether the header's line ended in a
    /// full CRLF; it is tracked, not enforced here, so the
    /// driver keeps control of error precedence.
    #[inline]
    pub fn header(&mut self, buf: &[u8], name: Span, value: Span, version: u8, crlf: bool) {
        self.crlf_ok = self.crlf_ok && crlf;
        if self.error.is_some() { return; }
        if let Err(e) = self.check(buf, name, value, version) { self.error = Some(e); }
    }

    /// The first framing error recorded by `header`, if any.
    pub fn error(&self) -> Option<SecureError> { self.error }

    /// Whether every header line fed so far ended in CRLF.
    pub fn crlf_ok(&self) -> bool { self.crlf_ok }

    /// Per-header framing checks, in the validator's order:
    /// the underscore rule, then the framing dispatch. Name
    /// syntax (tchar, non-empty), value controls, and the size
    /// caps are the caller's side of the contract: the parser
    /// has already enforced them on its own output, and the
    /// span-walking validator checks them before calling here.
    #[inline]
    fn check(&mut self, buf: &[u8], name_span: Span, value_span: Span, version: u8) -> Result<(), SecureError> {
        let nlen = name_span.len as usize;
        let noff = name_span.off as usize;
        if noff.checked_add(nlen).is_none_or(|e| e > buf.len()) { return Err(SecureError::Parse(ParseError::Invalid)); }
        let (has_us, name_kind) = classify_name(buf, name_span);
        if name_kind == NameKind::Other && !has_us { return Ok(()); }
        self.check_slow(buf, name_span, value_span, version, has_us, name_kind)
    }

    /// The framing-bearing and underscore cases of `check`,
    /// outlined so the common case (an ordinary header) stays
    /// a handful of instructions in the caller's loop: at most
    /// a few headers per head reach here.
    #[inline(never)]
    fn check_slow(&mut self, buf: &[u8], name_span: Span, value_span: Span, version: u8, has_us: bool, name_kind: NameKind) -> Result<(), SecureError> {
        let config = self.config;
        let noff = name_span.off as usize;
        let nlen = name_span.len as usize;
        if has_us {
            if config.strict_no_underscores { return Err(SecureError::UnderscoreInHeaderName); }
            // Strict=false: '_' as tchar is allowed for custom
            // headers, but a name that normalises (either model)
            // to a security header is still rejected.
            let name = &buf[noff..noff + nlen];
            let obscured = (normalized_eq_security(name, b"content-length") || normalized_eq_security(name, b"transfer-encoding") || normalized_eq_security(name, b"host") || stripped_eq_security(name, b"content-length") || stripped_eq_security(name, b"transfer-encoding") || stripped_eq_security(name, b"host")) && !eq_ignore_case(name, b"content-length") && !eq_ignore_case(name, b"transfer-encoding") && !eq_ignore_case(name, b"host");
            if obscured { return Err(SecureError::UnderscoreInHeaderName); }
        }
        match name_kind {
            NameKind::Host => {
                if self.kind == SecureKind::Request {
                    if self.seen_host { return Err(SecureError::DuplicateHost); }
                    self.seen_host = true;
                    if !host_valid(span_bytes(buf, value_span)?) { return Err(SecureError::MalformedHost); }
                    self.host_span = Some(value_span);
                }
            }
            NameKind::Connection => {
                // Connection listing a framing header: a proxy
                // that honors Connection tokens strips the
                // listed header when forwarding, while the
                // backend still frames on it, so the two sides
                // desync. Token equality only, never substring:
                // "XContent-Length" is a different token.
                for part in span_bytes(buf, value_span)?.split(|&b| b == b',') {
                    let tok = trim_ows(part);
                    if eq_ignore_case(tok, b"content-length") || eq_ignore_case(tok, b"transfer-encoding") || eq_ignore_case(tok, b"host") { return Err(SecureError::ConnectionListsFramingHeader); }
                }
            }
            NameKind::Upgrade => { if self.upgrade_span.is_none() { self.upgrade_span = Some(value_span); } }
            NameKind::Http2Settings => { self.seen_http2_settings = true; }
            NameKind::ContentLength => {
                if self.seen_cl { return Err(SecureError::DuplicateContentLength); }
                self.seen_cl = true;
                let cl = parse_content_length(span_bytes(buf, value_span)?).ok_or(SecureError::MalformedContentLength)?;
                if cl > config.max_content_length { return Err(SecureError::ContentLengthTooLarge); }
                self.cl_value = Some(cl);
            }
            NameKind::TransferEncoding => {
                if self.seen_te { return Err(SecureError::DuplicateTransferEncoding); }
                self.seen_te = true;
                // TE in HTTP/1.0 has no chunked framing,
                // for requests and responses.
                if version == 0 { return Err(SecureError::MalformedTransferEncoding); }
                if !te_chunked(span_bytes(buf, value_span)?, config.allow_te_list) { return Err(SecureError::MalformedTransferEncoding); }
                self.is_chunked = true;
            }
            NameKind::Other => {}
        }
        Ok(())
    }

    /// Post-header verdicts and the metadata: a recorded error
    /// first, then the combination rules (CL+TE together,
    /// MissingHost, body-where-none-is-allowed), then, for
    /// requests, the request-target form.
    pub fn finish(&self, buf: &[u8], method: Option<Span>, path: Option<Span>, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        if let Some(e) = self.error { return Err(e); }
        let config = self.config;
        if self.seen_cl && self.seen_te { return Err(SecureError::ContentLengthAndTransferEncoding); }
        if self.kind == SecureKind::Request && version == 1 && !self.seen_host { return Err(SecureError::MissingHost); }
        // body-not-allowed: CONNECT has no body in secure mode,
        // and 1xx / 204 / 304 responses have no body per RFC 9112
        // §6.3 (terminated by the first empty line regardless of
        // headers). HEAD responses and 2xx CONNECT-tunnel responses
        // cannot be checked here (validator takes no request
        // method); those remain documented caller responsibilities.
        // A CL/TE there is a smuggling vector, not a framing hint.
        if self.kind == SecureKind::Request {
            if let Some(ms) = method {
                if eq_ignore_case(span_bytes(buf, ms)?, b"CONNECT") && (self.seen_cl || self.seen_te) { return Err(SecureError::UnexpectedBody); }
            }
        }
        if self.kind == SecureKind::Response {
            if let Some(s) = status {
                if (s < 200 || s == 204 || s == 304) && (self.seen_cl || self.seen_te) { return Err(SecureError::UnexpectedBody); }
            }
        }
        // Request-target form, validated even without Host (see
        // validate_request_target): absolute-form authority is
        // checked on its own, Host equality only if Host present.
        if self.kind == SecureKind::Request {
            if let (Some(ms), Some(p)) = (method, path) {
                validate_request_target(buf, ms, p, self.host_span, &config)?;
            }
        }
        let h2c_upgrade = self.seen_http2_settings && self.upgrade_span.is_some_and(|sp| { let v = &buf[sp.off as usize..(sp.off + sp.len) as usize]; v.split(|&b| b == b',').any(|part| eq_ignore_case(trim_ows(part), b"h2c")) });
        Ok(SecureMetadata { content_length: self.cl_value, is_chunked: self.is_chunked, host: self.host_span, upgrade: self.upgrade_span, h2c_upgrade })
    }
}

/// Method gate for a request head: the nine-method whitelist
/// (or, with `allow_any_method`, token syntax). Syntax accepts
/// any token, so a custom method reaches here and must fail
/// before any framing check, the same precedence as a parse
/// failure; a non-token method under `allow_any_method` is
/// malformed, not merely unknown.
pub fn validate_method(buf: &[u8], method: Span, config: &SecureConfig) -> Result<(), SecureError> {
    let m = span_bytes(buf, method)?;
    if !config.allow_any_method {
        if !is_known_method(m) { return Err(SecureError::UnknownMethod); }
    } else if m.is_empty() || !m.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
        return Err(SecureError::MalformedMethod);
    }
    Ok(())
}

fn validate_headers_internal(buf: &[u8], headers: &[Header], count: usize, config: &SecureConfig, kind: SecureKind, path: Option<Span>, version: u8, method: Option<Span>, status: Option<u16>, trust_syntax: bool) -> Result<SecureMetadata, SecureError> {
    // Method whitelist first (see validate_method).
    if kind == SecureKind::Request {
        if let Some(ms) = method { validate_method(buf, ms, config)?; }
    }
    // version range here, not just in the response entry:
    // the parser only produces 0 (HTTP/1.0) and 1 (HTTP/1.1).
    // A caller-forged version 2 with TE
    // (TE check is version==0 only, MissingHost is version==1
    // only), so version 2 fell through both. Reject it here,
    // for both request and response, as a forged version.
    if version > 1 { return Err(SecureError::Parse(ParseError::Invalid)); }
    if count > config.max_headers { return Err(SecureError::TooLarge); }
    if count > headers.len() { return Err(SecureError::Parse(ParseError::Invalid)); }
    let mut framing = FramingState::with_kind(kind, config);
    for idx in 0..count {
        let h = headers[idx];
        let noff = h.name.off as usize; let nlen = h.name.len as usize; let voff = h.value.off as usize; let vlen = h.value.len as usize;
        // a caller-constructed header list could carry forged
        // spans. Never index with them unchecked.
        let nend = noff.checked_add(nlen).ok_or(SecureError::Parse(ParseError::Invalid))?; let vend0 = voff.checked_add(vlen).ok_or(SecureError::Parse(ParseError::Invalid))?;
        if nend > buf.len() || vend0 > buf.len() { return Err(SecureError::Parse(ParseError::Invalid)); }
        if nlen > config.max_name || vlen > config.max_value { return Err(SecureError::TooLarge); }
        let name = &buf[noff..nend];
        // trust_syntax skips trim/control/tchar, not framing:
        // parse_request already trimmed (leading OWS skipped,
        // trailing OWS trimmed), rejected value controls
        // (control-free except TAB, no 127), and validated
        // names as tchar, so re-running trim_span,
        // value_control_free, and the tchar loop in secure mode
        // is a second pass over the same bytes. Trust is used
        // ONLY when headers come directly from parse_request
        // in the same parse_request_secure call; the response
        // validator below uses trust=false and does the full
        // checks, because its caller-supplied headers were not
        // parsed by marbhttp-header. Framing checks below are
        // never skipped.
        let (vs, vlen2, value) = if trust_syntax { (voff, vlen, &buf[voff..vend0]) } else { let (s, l) = trim_span(buf, voff, vlen); (s, l, &buf[s..s + l]) };
        // empty name checked explicitly: tchar is 1*tchar, not
        // *tchar, so the tchar loop below is vacuous for
        // nlen==0. Parser-derived names are never empty.
        if nlen == 0 { return Err(SecureError::MalformedHeaderName); }
        if !trust_syntax && !value_control_free(value) { return Err(SecureError::MalformedHeaderValue); }
        // tchar-minus-underscore, once, before dispatch:
        // with trust_syntax=false, every name byte must be RFC
        // 9110 tchar (TE_TOKEN_CHARS is exactly tchar), so a
        // forged non-tchar name (Content-Length;foo,
        // Transfer-Encoding(x)) fails here. With trust_syntax
        // true, syntax already validated the names, so only the
        // underscore rule below runs. The table INCLUDES '_',
        // so it alone would still allow '_' and contradict
        // strict_no_underscores: check '_' separately. When
        // strict is false, '_' as tchar is allowed, except a
        // name that normalises to a security header.
        if !trust_syntax {
            for &b in name {
                if !TE_TOKEN_CHARS[b as usize] { return Err(SecureError::MalformedHeaderName); }
            }
        }
        // Framing: underscore rule + dispatch, in the shared
        // FramingState the fused parse also feeds.
        framing.check(buf, h.name, Span { off: vs as u32, len: vlen2 as u32 }, version)?;
    }
    framing.finish(buf, method, path, version, status)
}
/// Separate response validator, kept as a helper pending a
/// response parser, NOT as a mode: official modes are exactly
/// Lazy, Normal, and Secure. It does NOT require Host, and it
/// does not do absolute-form matching, because Host is a request
/// header and is meaningless for a response. It still checks
/// Content-Length / Transfer-Encoding framing, duplicates, TE
/// chunked, and underscore names, with the same config.
/// Response validator: caller MUST pass the actual response
/// version and status from its own response-line parser (there
/// is no full span response parser yet, see SECURITY.md roadmap).
/// version is NOT defaulted to 1: a HTTP/1.0 response with TE
/// must be rejected. status is Option: if None, the 1xx/204/304
/// body check is skipped and documented as caller responsibility,
/// it is not silently assumed to be 200.
pub fn validate_response_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
    validate_headers_internal(buf, headers, headers.len(), config, SecureKind::Response, None, version, None, status, false)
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
pub fn validate_request_headers(buf: &[u8], headers: &[Header], config: &SecureConfig, path: Option<Span>, version: u8, method: Option<Span>, trusted: bool) -> Result<SecureMetadata, SecureError> {
    validate_headers_internal(buf, headers, headers.len(), config, SecureKind::Request, path, version, method, None, trusted)
}
#[cfg(test)]
mod tests {
    use super::*;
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
    fn req(buf: &[u8]) -> Result<SecureMetadata, SecureError> {
        let hs = split(buf);
        let method = Span { off: 0, len: 3 };
        let path = Span { off: 4, len: 2 };
        validate_request_headers(buf, &hs, &cfg(), Some(path), 1, Some(method), false)
    }
    fn req_path(buf: &[u8]) -> Result<SecureMetadata, SecureError> {
        let hs = split(buf);
        let path_len = buf.windows(5).position(|w| w == b" HTTP").unwrap() - 4;
        validate_request_headers(buf, &hs, &cfg(), Some(Span { off: 4, len: path_len as u32 }), 1, Some(Span { off: 0, len: 3 }), false)
    }
    fn resp(buf: &[u8], version: u8, status: Option<u16>) -> Result<SecureMetadata, SecureError> {
        let hs = split(buf);
        validate_response_headers(buf, &hs, &cfg(), version, status)
    }
    #[test]
    fn duplicate_cl_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::DuplicateContentLength); }
    #[test]
    fn duplicate_te_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::DuplicateTransferEncoding); }
    #[test]
    fn cl_and_te_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::ContentLengthAndTransferEncoding); }
    #[test]
    fn te_not_chunked_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::MalformedTransferEncoding); }
    #[test]
    fn te_http10_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"; let hs = split(b); assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: 4, len: 2 }), 0, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::MalformedTransferEncoding); }
    #[test]
    fn missing_host_http11_rejected() { let b = b"GET /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::MissingHost); }
    #[test]
    fn duplicate_host_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::DuplicateHost); }
    #[test]
    fn underscore_strict_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX_Custom: v\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::UnderscoreInHeaderName); }
    #[test]
    fn obscured_security_name_rejected_when_lenient() { let mut c = cfg(); c.strict_no_underscores = false; let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent_Length: 5\r\n\r\n"; let hs = split(b); assert_eq!(validate_request_headers(b, &hs, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::UnderscoreInHeaderName); }
    #[test]
    fn tchar_name_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nBad;Name: v\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::MalformedHeaderName); }
    #[test]
    fn empty_name_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n: v\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::MalformedHeaderName); }
    #[test]
    fn value_control_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nX: a\x01b\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::MalformedHeaderValue); }
    #[test]
    fn malformed_cl_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 12x\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::MalformedContentLength); }
    #[test]
    fn malformed_host_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a..b\r\n\r\n"; assert_eq!(req(b).unwrap_err(), SecureError::MalformedHost); }
    #[test]
    fn valid_request_metadata() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 42\r\n\r\n"; let m = req(b).unwrap(); assert_eq!(m.content_length, Some(42)); assert!(!m.is_chunked); assert!(m.host.is_some()); }
    #[test]
    fn request_target_mismatch_rejected() { let b = b"GET http://evil.com/ HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); let path = Span { off: 4, len: 17 }; assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(path), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::HostAuthorityMismatch); }
    #[test]
    fn response_validator_no_host_and_status_body() { let b = b"GET /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n"; assert!(resp(b, 1, Some(200)).is_ok()); assert_eq!(resp(b, 1, Some(204)).unwrap_err(), SecureError::UnexpectedBody); }
    #[test]
    fn post_without_body_length_ok() { let b = b"POST /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); let m = validate_request_headers(b, &hs, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 }), false).unwrap(); assert_eq!(m.content_length, None); assert!(!m.is_chunked); }
    #[test]
    fn put_without_body_length_ok() { let b = b"PUT /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let m = req(b).unwrap(); assert_eq!(m.content_length, None); assert!(!m.is_chunked); }
    #[test]
    fn empty_port_host_accepted() { let b = b"GET /x HTTP/1.1\r\nHost: a.com:\r\n\r\n"; assert!(req(b).is_ok()); let b = b"GET /x HTTP/1.1\r\nHost: [::1]:\r\n\r\n"; assert!(req(b).is_ok()); }
    #[test]
    fn connect_empty_port_rejected() { let b = b"CONNECT a.com: HTTP/1.1\r\nHost: a.com:\r\n\r\n"; let hs = split(b); let method = Span { off: 0, len: 7 }; let path = Span { off: 8, len: 6 }; assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(path), 1, Some(method), false).unwrap_err(), SecureError::MalformedRequestTarget); }
    #[test]
    fn absolute_empty_port_matches_host() { let b = b"GET http://a.com:/x HTTP/1.1\r\nHost: a.com\r\n\r\n"; assert!(req_path(b).is_ok()); let b = b"GET http://a.com/x HTTP/1.1\r\nHost: a.com:\r\n\r\n"; assert!(req_path(b).is_ok()); }
    #[test]
    fn upgrade_metadata_and_h2c_signal() {
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\n\r\n";
        let m = validate_request_headers(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap();
        assert_eq!(m.upgrade.map(|sp| &b[sp.off as usize..(sp.off + sp.len) as usize]), Some(&b"websocket"[..]));
        assert!(!m.h2c_upgrade);
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQC\r\n\r\n";
        let m = validate_request_headers(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap();
        assert!(m.h2c_upgrade);
        // h2c listed without the settings header is not the upgrade shape.
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket, H2C\r\n\r\n";
        let m = validate_request_headers(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap();
        assert!(!m.h2c_upgrade);
        // No Upgrade header: both signals empty.
        let b = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let m = validate_request_headers(b, &split(b), &cfg(), Some(Span { off: 4, len: 1 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap();
        assert_eq!(m.upgrade, None); assert!(!m.h2c_upgrade);
    }
    #[test]
    fn browser_target_chars_gated_by_config() {
        let mut on = cfg(); on.allow_browser_target = true;
        for t in ["/search?q=a[0]", "/a|b", "/x{y}", "/a^b", "/a`b", "/a\"b", "/a<b>", "/a\\b"] {
            let b = format!("GET {t} HTTP/1.1\r\nHost: a.com\r\n\r\n").into_bytes();
            assert_eq!(validate_request_headers(&b, &split(&b), &cfg(), Some(Span { off: 4, len: t.len() as u32 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::MalformedRequestTarget, "default rejects {t}");
            assert!(validate_request_headers(&b, &split(&b), &on, Some(Span { off: 4, len: t.len() as u32 }), 1, Some(Span { off: 0, len: 3 }), false).is_ok(), "knob accepts {t}");
        }
        // Absolute-form path+query follows the same rule.
        let b = b"GET http://a.com/s?q=[1] HTTP/1.1\r\nHost: a.com\r\n\r\n";
        assert!(validate_request_headers(b, &split(b), &on, Some(Span { off: 4, len: 19 }), 1, Some(Span { off: 0, len: 3 }), false).is_ok());
        // Delimiters and controls stay rejected with the knob on,
        // and '//' is rejected in every mode.
        for t in ["/a#b", "/a\tb", "//evil.com/x"] {
            let b = format!("GET {t} HTTP/1.1\r\nHost: a.com\r\n\r\n").into_bytes();
            assert_eq!(validate_request_headers(&b, &split(&b), &on, Some(Span { off: 4, len: t.len() as u32 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::MalformedRequestTarget, "knob still rejects {t:?}");
        }
    }
    #[test]
    fn target_too_large() { let b = b"GET /index.html HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); let mut c = cfg(); c.max_target = 4; assert_eq!(validate_request_headers(b, &hs, &c, Some(Span { off: 4, len: 11 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::TargetTooLarge); assert!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: 4, len: 11 }), 1, Some(Span { off: 0, len: 3 }), false).is_ok()); }
    #[test]
    fn post_with_content_length_zero_ok() { let b = b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\n\r\n"; let hs = split(b); let m = validate_request_headers(b, &hs, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 }), false).unwrap(); assert_eq!(m.content_length, Some(0)); }
    #[test]
    fn post_with_chunked_ok() { let b = b"POST /x HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n"; let hs = split(b); let m = validate_request_headers(b, &hs, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 }), false).unwrap(); assert!(m.is_chunked); }
    #[test]
    fn get_without_body_length_ok() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; assert!(req(b).is_ok()); }
    #[test]
    fn forged_version_rejected() { let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); assert!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: 4, len: 2 }), 2, Some(Span { off: 0, len: 3 }), false).is_err()); }
    #[test]
    fn limits_too_large() { let mut c = cfg(); c.max_name = 2; let b = b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n"; let hs = split(b); assert_eq!(validate_request_headers(b, &hs, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::TooLarge); }
    #[test]
    fn value_control_free_all_bytes() { for b in 0u8..=255 { let v = [b]; let expect = b == 9 || (b > 31 && b != 127); assert_eq!(value_control_free(&v), expect, "byte {b}"); } assert!(value_control_free(b"abcdefgh")); }
    #[test]
    fn connect_with_body_rejected() { let b = b"CONNECT a.com:443 HTTP/1.1\r\nHost: a.com:443\r\nContent-Length: 5\r\n\r\n"; let hs = split(b); let method = Span { off: 0, len: 7 }; let path = Span { off: 8, len: 9 }; assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(path), 1, Some(method), false).unwrap_err(), SecureError::UnexpectedBody); }
    #[test]
    fn unknown_method_rejected() {
        for (b, mlen) in [(b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 3usize), (b"get /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 3usize), (b"DELEXY /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 6usize)] {
            let hs = split(b);
            assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: (mlen + 1) as u32, len: 2 }), 1, Some(Span { off: 0, len: mlen as u32 }), false).unwrap_err(), SecureError::UnknownMethod, "{:?}", b);
        }
        for b in [b"GET /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), b"DELETE /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice()] {
            let hs = split(b);
            let mlen = if b[0] == b'G' { 3 } else { 6 };
            assert!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: (mlen + 1) as u32, len: 2 }), 1, Some(Span { off: 0, len: mlen as u32 }), false).is_ok(), "{:?}", b);
        }
    }
    #[test]
    fn non_ascii_target_rejected() {
        let b = b"GET /caf\xc3 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs = split(b);
        assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: 4, len: 5 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::MalformedRequestTarget);
        // Raw bytes >= 0x80 are malformed in Secure even when
        // valid UTF-8 (RFC 9112 §3.2 forms over RFC 3986 pchar,
        // ASCII only); the percent-encoded form completes.
        let ok = b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs2 = split(ok);
        assert_eq!(validate_request_headers(ok, &hs2, &cfg(), Some(Span { off: 4, len: 6 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::MalformedRequestTarget);
        let enc = b"GET /caf%C3%A9 HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs3 = split(enc);
        assert!(validate_request_headers(enc, &hs3, &cfg(), Some(Span { off: 4, len: 10 }), 1, Some(Span { off: 0, len: 3 }), false).is_ok());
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
        assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: 8, len: 14 }), 1, Some(Span { off: 0, len: 7 }), false).unwrap_err(), SecureError::MalformedRequestTarget);
        let ok = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let hs2 = split(ok);
        assert!(validate_request_headers(ok, &hs2, &cfg(), Some(Span { off: 8, len: 15 }), 1, Some(Span { off: 0, len: 7 }), false).is_ok());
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
        assert_eq!(validate_request_headers(b, &hs, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 }), false).unwrap_err(), SecureError::ContentLengthTooLarge);
        let b2 = b"GET /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 10\r\n\r\n";
        let hs2 = split(b2);
        assert!(validate_request_headers(b2, &hs2, &c, Some(Span { off: 4, len: 2 }), 1, Some(Span { off: 0, len: 3 }), false).is_ok());
    }
    #[test]
    fn allow_any_method() {
        let mut c = cfg(); c.allow_any_method = true;
        for (buf, mlen, plen) in [(b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 8u32, 2u32), (b"QUERY /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 5u32, 2u32), (b"FOO /x HTTP/1.1\r\nHost: a.com\r\n\r\n".as_slice(), 3u32, 2u32)] {
            let hs = split(buf);
            let poff = (mlen + 1) as usize;
            assert!(validate_request_headers(buf, &hs, &c, Some(Span { off: poff as u32, len: plen }), 1, Some(Span { off: 0, len: mlen }), false).is_ok(), "{:?}", buf);
        }
        // Default config still rejects the whitelist outsiders.
        let b = b"PROPFIND /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs = split(b);
        assert_eq!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: 9, len: 2 }), 1, Some(Span { off: 0, len: 8 }), false).unwrap_err(), SecureError::UnknownMethod);
        // A non-token method is malformed, not merely unknown,
        // even with the whitelist lifted.
        let bad = b"GE\x01T /x HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let hs2 = split(bad);
        assert_eq!(validate_request_headers(bad, &hs2, &c, Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 }), false).unwrap_err(), SecureError::MalformedMethod);
        assert_eq!(validate_request_headers(bad, &hs2, &cfg(), Some(Span { off: 5, len: 2 }), 1, Some(Span { off: 0, len: 4 }), false).unwrap_err(), SecureError::UnknownMethod);
    }
    #[test]
    fn default_port_equivalence() {
        for b in [&b"GET http://example.com:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], &b"GET http://example.com/ HTTP/1.1\r\nHost: example.com:80\r\n\r\n"[..], &b"GET https://example.com:443/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..], &b"GET https://example.com/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n"[..]] { assert!(req_path(b).is_ok(), "{:?}", b); }
        // Uppercase scheme: req_path's " HTTP" search would
        // match inside "GET HTTP://", so this case passes
        // explicit spans instead.
        let b = b"GET HTTP://EXAMPLE.COM:80/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let hs = split(b);
        assert!(validate_request_headers(b, &hs, &cfg(), Some(Span { off: 4, len: 19 }), 1, Some(Span { off: 0, len: 3 }), false).is_ok());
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
fn ipv4_valid(s: &[u8]) -> bool {
    let mut parts = 0usize; let mut cur_len = 0usize; let mut cur_val = 0u32;
    for &b in s.iter().chain(core::iter::once(&b'.')) {
        if b == b'.' { if cur_len == 0 || cur_len > 3 || cur_val > 255 { return false; } parts += 1; cur_len = 0; cur_val = 0; }
        else if b.is_ascii_digit() { cur_len += 1; cur_val = cur_val * 10 + (b - b'0') as u32; }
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
    if s.is_empty() || s.iter().any(|&b| b == b'%') { return false; }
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
    for j in 0..nparts - 1 { if vals[j] > 255 { return false; } }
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
        if port.iter().any(|&b| b == b':') || !parse_port(port) { return false; }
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
    fn swar_host_masks_match_scalar() {
        fn bits(m: u64) -> [bool; 8] { let mut out = [false; 8]; let mut w = m; while w != 0 { out[(w.trailing_zeros() / 8) as usize] = true; w &= w - 1; } out }
        let mut st = 0x243F6A8885A308D3u64;
        for _ in 0..500_000 {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let x = st ^ (st << 13) ^ (st >> 7);
            let bytes = x.to_le_bytes();
            let (d, a, z) = (bits(swar_digit_mask(x)), bits(swar_alpha_mask(x)), bits(swar_zero_mask(x, b'.')));
            for j in 0..8 {
                assert_eq!(d[j], bytes[j].is_ascii_digit(), "digit {x:016x} byte {j}");
                assert_eq!(a[j], bytes[j].is_ascii_alphabetic(), "alpha {x:016x} byte {j}");
                assert_eq!(z[j], bytes[j] == b'.', "dot {x:016x} byte {j}");
            }
        }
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
}
