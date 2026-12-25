//! Standalone, zero-dependency, `no_std`-capable HTTP/1.x head security validator.
//!
//! ```
//! use marbhttp_header_secure::{Header, SecureConfig, Span, validate_request_headers_strict, validate_response_headers};
//! let sp = |off, len| Span { off, len };
//! let raw = b"GET /ws HTTP/1.1\r\nHost: ex.com\r\nConnection: keep-alive, upgrade\r\nUpgrade: websocket\r\n\r\n";
//! let hs = [Header { name: sp(18, 4), value: sp(24, 6) }, Header { name: sp(32, 10), value: sp(44, 19) }, Header { name: sp(65, 7), value: sp(74, 9) }];
//! let cfg = SecureConfig::new().with_max_headers(32).with_max_content_length(1 << 20);
//! let m = validate_request_headers_strict(raw, &hs, &cfg, Some(sp(4, 3)), 1, Some(sp(0, 3))).unwrap();
//! assert!(m.should_keep_alive_request(1) && m.is_protocol_upgrade());
//! let r = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
//! let rm = validate_response_headers(r, &[Header { name: sp(17, 14), value: sp(33, 1) }], &cfg, 1, Some(200)).unwrap();
//! assert_eq!((rm.content_length, rm.should_keep_alive_response(1, Some(200))), (Some(4), true));
//! let r304 = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n";
//! let m304 = validate_response_headers(r304, &[Header { name: sp(27, 14), value: sp(43, 2) }], &cfg, 1, Some(304)).unwrap();
//! assert_eq!((m304.content_length, m304.should_keep_alive_response(1, Some(304))), (Some(42), true));
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
mod arena;
pub mod auth;
#[doc(hidden)]
pub mod binary_http;
mod codec;
pub mod cookie;
pub mod cors;
pub mod forwarded;
#[cfg(feature = "alloc")]
mod header_map;
mod http1_encode;
#[doc(hidden)]
pub mod huffman;
mod known_header;
mod priority;
mod sink;
mod types;
pub mod uri;
mod validate;

pub use binary_http::RequestMethod;
pub use codec::prefixed_int;
#[cfg(feature = "alloc")]
pub use header_map::{HeaderKey, HeaderMap, HeaderMapIter, HeaderMapValues};
pub use http1_encode::{canonical_reason, encode_http1_request_head, encode_http1_response_head, Http1EncodeError};
#[cfg(feature = "alloc")]
pub use http1_encode::{encode_http1_request_head_map, encode_http1_response_head_map};
pub use known_header::{classify_known_header, HeaderIndex, IndexedHeaderValuesIter, KnownHeader};
pub use priority::{sfv, ExtensiblePriority};
pub use sink::{ByteSink, SinkOverflow, SliceSink};
pub use types::{ConnectionSignals, HeadMeta, Header, ParseError, ResponseFraming, SecureConfig, SecureError, SecureMetadata, SecureOutcome, SecureResponseOutcome, SecureResponseStatus, SecureStatus, Span};
pub use validate::{is_forbidden_trailer_name, validate_method, validate_preparsed_request_headers, validate_preparsed_response_headers, validate_request_headers_strict, validate_response_headers, FramingState};
#[doc(hidden)]
pub use validate::{matches_obfuscated_header, OBF_CONN, OBF_FRAMING, OBF_TRAILER};

pub(crate) use http1_encode::{http1_status_prefix, write_http1_head};
pub(crate) use types::{is_connect_2xx, is_no_body_response};
use validate::NameKind;

#[doc(hidden)]
#[macro_export]
macro_rules! compact_items { ($($i:item)*) => { $($i)* }; }
#[doc(hidden)]
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $err:expr) => {
        if !($cond) {
            return Err($err);
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! bail_if {
    ($cond:expr, $err:expr) => {
        if $cond {
            return Err($err);
        }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_struct {
    ($(#[$m:meta])* pub struct $name:ident { $($f:ident: $t:ty => $d:literal;)* }) => { $(#[$m])* pub struct $name { $(#[doc = $d] pub $f: $t,)* } };
    ($(#[$meta:meta])* pub struct $name:ident { $($fdoc:literal => $fvis:vis $f:ident: $ft:ty),* $(,)? }) => { $(#[$meta])* pub struct $name { $(#[doc = $fdoc] $fvis $f: $ft,)* } };
}
#[doc(hidden)]
#[macro_export]
macro_rules! doc_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($v:ident $(($($t:ty),*))? => $d:literal;)* }) => { $(#[$m])* pub enum $name { $(#[doc = $d] $v $(($($t),*))?,)* } };
    ($(#[$meta:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($vdoc:literal => $(#[$vmeta:meta])* $var:ident $({ $($fdoc:literal => $f:ident: $ft:ty),* $(,)? })? $(($($tt:ty),*))?;)* }) => {
        $(#[$meta])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $(#[$vmeta])* $var $({ $(#[doc = $fdoc] $f: $ft,)* })? $(($($tt,)*))?,)* }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! pub_consts { ($($doc:literal => $name:ident: $ty:ty = $val:expr;)*) => { $(#[doc = $doc] pub const $name: $ty = $val;)* }; }
#[doc(hidden)]
#[macro_export]
macro_rules! impl_default {
    ($ty:ty => $expr:expr) => { impl Default for $ty { #[inline] fn default() -> Self { $expr } } };
    ($($ty:ty => $expr:expr;)+) => { $(impl Default for $ty { #[inline] fn default() -> Self { $expr } })+ };
}
macro_rules! impl_error_display {
    ($ty:ty { $($var:ident => $msg:literal),+ $(,)? }) => {
        impl core::fmt::Display for $ty { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { $(Self::$var => $msg,)+ }) } }
        impl core::error::Error for $ty {}
    };
}
pub(crate) use impl_error_display;
#[doc(hidden)]
#[macro_export]
macro_rules! doc_struct_enum {
    ($(#[$m:meta])* pub enum $name:ident $(<$lt:lifetime>)? { $($var:ident => $vdoc:literal { $($field:ident: $ty:ty => $fdoc:literal,)* })* }) => {
        $(#[$m])* pub enum $name $(<$lt>)? { $(#[doc = $vdoc] $var { $(#[doc = $fdoc] $field: $ty,)* },)* }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! pub_getters {
    () => {};
    ($(#[$a:meta])* const $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub const fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($(#[$a:meta])* $name:ident $(<$lt:lifetime>)? (&$self:ident $(, $p:ident: $pt:ty)*) -> $ty:ty => $body:expr, $doc:literal; $($rest:tt)*) => {
        #[doc = $doc] $(#[$a])* pub fn $name $(<$lt>)? (&$self $(, $p: $pt)*) -> $ty { $body }
        $crate::pub_getters!($($rest)*);
    };
    ($($doc:literal => $vis:vis fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => {
        $(#[doc = $doc] #[inline] $vis fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })+
    };
    ($($doc:literal => $vis:vis const fn $name:ident(&$this:ident $(, $arg:ident: $aty:ty)*) -> $ret:ty { $($body:tt)* };)+) => {
        $(#[doc = $doc] #[inline] $vis const fn $name(&$this $(, $arg: $aty)*) -> $ret { $($body)* })+
    };
    ($($doc:literal => $vis:vis fn $name:ident(&mut $this:ident $(, $arg:ident: $aty:ty)*) $(-> $ret:ty)? { $($body:tt)* };)+) => {
        $(#[doc = $doc] #[inline] $vis fn $name(&mut $this $(, $arg: $aty)*) $(-> $ret)? { $($body)* })+
    };
}

/// Canonical internal SWAR helpers shared across workspace crates.
#[doc(hidden)]
pub mod _swar {
    use super::read_le_u64;
    compact_items! {
        pub(crate) const fn pack8(s: &[u8], at: usize) -> u64 {
            let (mut w, mut i) = (0u64, 0usize);
            while i < 8 { if at + i < s.len() { w |= (s[at + i] as u64) << (8 * i); } i += 1; }
            w
        }
        const CL: (u64, u64) = (pack8(b"content-length", 0), pack8(b"content-length", 6));
        const TE: (u64, u64) = (pack8(b"transfer-encoding", 0), pack8(b"transfer-encoding", 9));
        pub(crate) const LOWER: u64 = 0x2020_2020_2020_2020;
        const H8: u64 = 0x8080_8080_8080_8080;
        /// Returns a SWAR bitmask with bit 7 set in each lane of `w` equal to `c`.
        #[inline(always)] pub const fn word_has_mask(w: u64, c: u8) -> u64 { let z = w ^ (c as u64 * 0x0101_0101_0101_0101); z.wrapping_sub(0x0101_0101_0101_0101) & !z & H8 }
        /// Returns `true` when `n` is ASCII case-insensitively `"content-length"`.
        #[inline(always)] pub fn is_content_length_14(n: &[u8]) -> bool { n.len() == 14 && (read_le_u64(n, 0) | 0x0020_2020_2020_2020) == CL.0 && (read_le_u64(n, 6) | 0x2020_2020_2020_0020) == CL.1 }
        /// Returns `true` when `n` is ASCII case-insensitively `"transfer-encoding"`.
        #[inline(always)] pub fn is_transfer_encoding_17(n: &[u8]) -> bool { n.len() == 17 && n[8] == b'-' && (read_le_u64(n, 0) | LOWER) == TE.0 && (read_le_u64(n, 9) | LOWER) == TE.1 }
        /// Returns `true` when lowercase 4-byte little-endian `w4_lower` equals `"host"`.
        #[inline(always)] pub const fn is_host_w4(w4_lower: u32) -> bool { w4_lower == u32::from_le_bytes(*b"host") }
        /// Returns `true` if a header name of length `len` starting with `first_byte` could match any HTTP/1.x security/framing header.
        #[inline(always)] pub const fn maybe_security_header_first(len: usize, first_byte: u8) -> bool {
            if len > 17 { return false; }
            let f = first_byte | 0x20;
            (f == super::SEC_FIRST_BYTE[len]) | ((len == 14) & (f == b'h'))
        }
        /// Returns a SWAR bitmask with bit 7 set in each byte of `w` outside `lo..=hi`.
        #[inline(always)] pub const fn swar_out8(w: u64, lo: u8, hi: u8) -> u64 { super::swar_out8(w, lo, hi) }
        /// Returns a 4-byte SWAR bitmask with bit 7 set in each byte of `w` outside `lo..=hi`.
        #[inline(always)] pub const fn swar_out4(w: u32, lo: u8, hi: u8) -> u32 { super::swar_out4(w, lo, hi) }
        /// Returns a SWAR bitmask with bit 7 set in each byte of `w` that is not ASCII `[A-Za-z0-9-]`.
        #[inline(always)] pub const fn swar_bad_alnum8(w: u64) -> u64 { super::swar_bad_alnum8(w) }
        /// Returns `true` if the 4 bytes at `s[off..off + 4]` ASCII case-insensitively equal `lower4`.
        #[inline(always)] pub fn eq_ascii_4(s: &[u8], off: usize, lower4: &[u8; 4]) -> bool { super::eq_ascii_4(s, off, lower4) }
        /// Returns `true` if the 8 bytes at `s[off..off + 8]` ASCII case-insensitively equal `lower8`.
        #[inline(always)] pub fn eq_ascii_8(s: &[u8], off: usize, lower8: &[u8; 8]) -> bool { super::eq_ascii_8(s, off, lower8) }
    }
}
compact_items! {
    #[inline(always)] pub(crate) fn read_le_u16(s: &[u8], off: usize) -> u16 { u16::from_le_bytes(s[off..off + 2].try_into().unwrap()) }
    #[inline(always)] pub(crate) fn read_le_u32(s: &[u8], off: usize) -> u32 { u32::from_le_bytes(s[off..off + 4].try_into().unwrap()) }
    #[inline(always)] pub(crate) fn read_le_u64(s: &[u8], off: usize) -> u64 { u64::from_le_bytes(s[off..off + 8].try_into().unwrap()) }
    #[inline(always)] pub(crate) fn chunk16(s: &[u8], off: usize) -> &[u8; 16] { s[off..off + 16].try_into().unwrap() }
    #[inline(always)] pub(crate) fn or16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] { let mut r = [0u8; 16]; for i in 0..16 { r[i] = a[i] | b[i]; } r }
    #[inline(always)] pub(crate) fn is_nonzero16(a: [u8; 16]) -> bool { u128::from_ne_bytes(a) != 0 }
    #[inline(always)] pub(crate) fn masked_nonzero16(a: [u8; 16], len: usize) -> bool { let (mask, mut r) = (LEN_MASK[len], [0u8; 16]); for i in 0..16 { r[i] = a[i] & mask[i]; } is_nonzero16(r) }
    #[inline(always)] pub(crate) fn eq_ascii_4(s: &[u8], off: usize, lower4: &[u8; 4]) -> bool { (read_le_u32(s, off) | 0x2020_2020) == u32::from_le_bytes(*lower4) }
    #[inline(always)] pub(crate) fn eq_ascii_7(s: &[u8], a: &[u8; 4], b: &[u8; 4]) -> bool { s.len() == 7 && eq_ascii_4(s, 0, a) && eq_ascii_4(s, 3, b) }
    #[inline(always)] pub(crate) fn eq_ascii_8(s: &[u8], off: usize, lower8: &[u8; 8]) -> bool { (read_le_u64(s, off) | _swar::LOWER) == _swar::pack8(lower8, 0) }
    #[inline(always)] pub(crate) fn is_host_name_4(s: &[u8], off: usize) -> bool { eq_ascii_4(s, off, b"host") }
    #[inline(always)] pub(crate) fn is_connection_name_10(s: &[u8], off: usize) -> bool { eq_ascii_8(s, off, b"connecti") && (read_le_u16(s, off + 8) | 0x2020) == u16::from_le_bytes(*b"on") }
    /// The RFC 9110 tchar table, used for header-name validation.
    pub const TE_TOKEN_CHARS: [bool; 256] = {
        let (mut t, mut i) = ([false; 256], 0usize);
        while i < 256 { t[i] = matches!(i as u8, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'); i += 1; }
        t
    };
    /// Shared RFC 9110 tchar lookup table alias for sibling crates.
    #[doc(hidden)] pub const TOKEN_MAP: [bool; 256] = TE_TOKEN_CHARS;
    /// Shared ASCII hexadecimal nibble lookup table (`0..=15`, or `0xFF` for non-hex bytes).
    #[doc(hidden)] pub const HEX_LUT: [u8; 256] = {
        let (mut t, mut i) = ([0xFFu8; 256], 0usize);
        while i < 256 { t[i] = match i as u8 { b'0'..=b'9' => i as u8 - b'0', b'a'..=b'f' => i as u8 - b'a' + 10, b'A'..=b'F' => i as u8 - b'A' + 10, _ => 0xFF }; i += 1; }
        t
    };
    pub(crate) const PCHAR_LUT: [u8; 256] = {
        let (mut t, mut i) = ([0u8; 256], 0usize);
        while i < 256 {
            t[i] = match i as u8 {
                b'%' => 3,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@' | b'/' | b'?' => 1,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'[' | b']' => 2,
                _ => 0,
            };
            i += 1;
        }
        t
    };
    pub(crate) const LEN_MASK: [[u8; 16]; 17] = { let (mut t, mut l) = ([[0u8; 16]; 17], 0usize); while l <= 16 { let mut i = 0; while i < l { t[l][i] = 0xff; i += 1; } l += 1; } t };
    pub(crate) const SEC_FIRST_BYTE: [u8; 18] = [0, 0, 0, 0, b'h', 0, b'e', b'u', 0, 0, b'c', 0, 0, 0, b'c', 0, 0, b't'];
    pub(crate) const SEC_FIRST_MASK_M1: [u32; 16] = [0, 0, 0, 1 << (b'h' & 31), 0, 1 << (b'e' & 31), 1 << (b'u' & 31), 0, 0, 1 << (b'c' & 31), 0, 0, 0, (1 << (b'c' & 31)) | (1 << (b'h' & 31)), 0, 0];
    #[inline(always)] pub(crate) fn skip_ows(s: &[u8], mut i: usize) -> usize { while i < s.len() && matches!(s[i], b' ' | b'\t') { i += 1; } i }
    #[inline(always)] pub(crate) fn is_tchar(s: &[u8]) -> bool { !s.is_empty() && s.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) }
    #[inline(always)] pub(crate) fn walk_quoted_pairs<E: Copy>(raw: &[u8], bad: impl Fn(u8) -> bool, ctl_err: E, syn_err: E, mut f: impl FnMut(u8) -> Result<(), E>) -> Result<(), E> {
        let mut i = 0usize;
        while i < raw.len() {
            let b = raw[i]; bail_if!(bad(b), ctl_err);
            let ch = if b == b'\\' { i += 1; let &c = raw.get(i).ok_or(syn_err)?; bail_if!(bad(c), ctl_err); c } else { bail_if!(b == b'"', syn_err); b };
            f(ch)?; i += 1;
        }
        Ok(())
    }
    #[inline(always)] fn write_dec_sink<S: ByteSink + ?Sized>(mut u: u64, neg: bool, out: &mut S) -> Result<(), SinkOverflow> {
        let (mut buf, mut i) = ([0u8; 21], 21usize);
        loop { i -= 1; buf[i] = b'0' + (u % 10) as u8; u /= 10; if u == 0 { break; } }
        if neg { i -= 1; buf[i] = b'-'; }
        out.try_extend_from_slice(&buf[i..])
    }
    #[inline(always)] pub(crate) fn write_u64_sink<S: ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<(), SinkOverflow> { write_dec_sink(v, false, out) }
    #[inline(always)] pub(crate) fn write_i64_sink<S: ByteSink + ?Sized>(v: i64, out: &mut S) -> Result<(), SinkOverflow> { write_dec_sink(v.unsigned_abs(), v < 0, out) }
    #[inline(always)] pub(crate) fn byte_mask_16(c: &[u8; 16], target: u8) -> u16 { let mut m = 0u16; for (i, &b) in c.iter().enumerate() { m |= u16::from(b == target) << i; } m }
    #[inline(always)] pub(crate) fn scan_all_16(s: &[u8], f: impl Fn(&[u8; 16]) -> [u8; 16]) -> bool {
        let ((chunks, rem), mut acc) = (s.as_chunks::<16>(), [0u8; 16]);
        for c in chunks { acc = or16(acc, f(c)); }
        if !rem.is_empty() { acc = or16(acc, f(chunk16(s, s.len() - 16))); }
        !is_nonzero16(acc)
    }
    #[inline(always)] pub(crate) fn scan_clean_quoted(s: &[u8], mut i: usize) -> usize {
        while i + 8 <= s.len() {
            let w = read_le_u64(s, i);
            let m = swar_bad_vchar8(w) | _swar::word_has_mask(w, b'"') | _swar::word_has_mask(w, b'\\');
            if m != 0 { return i + (m.trailing_zeros() >> 3) as usize; }
            i += 8;
        }
        while i < s.len() { let b = s[i]; if !(0x20..=0x7e).contains(&b) || b == b'"' || b == b'\\' { break; } i += 1; }
        i
    }
    #[derive(Clone, Debug)] pub(crate) struct StreamCursor<'a> { pub rest: &'a [u8], pub started: bool, pub done: bool }
    impl<'a> StreamCursor<'a> {
        #[inline(always)] pub const fn new(rest: &'a [u8]) -> Self { Self { rest, started: false, done: false } }
        #[inline(always)] pub fn step<T, E>(&mut self, empty_err: Option<E>, f: impl FnOnce(&'a [u8]) -> Result<(T, Option<&'a [u8]>), E>) -> Option<Result<T, E>> {
            if self.done { return None; }
            if !self.started { self.started = true; self.rest = trim_ows(self.rest); if self.rest.is_empty() { self.done = true; return empty_err.map(Err); } }
            match f(self.rest) { Ok((v, nx)) => { match nx { Some(r) => self.rest = r, None => self.done = true } Some(Ok(v)) } Err(e) => { self.done = true; Some(Err(e)) } }
        }
    }
    #[inline(always)] pub(crate) fn split_byte_swar(s: &[u8], delim: u8) -> (&[u8], Option<&[u8]>) {
        let mut i = 0usize;
        while i + 8 <= s.len() { let m = _swar::word_has_mask(read_le_u64(s, i), delim); if m != 0 { let p = i + (m.trailing_zeros() >> 3) as usize; return (&s[..p], Some(&s[p + 1..])); } i += 8; }
        while i < s.len() { if s[i] == delim { return (&s[..i], Some(&s[i + 1..])); } i += 1; }
        (s, None)
    }
    #[inline(always)] pub(crate) const fn is_ctl_byte(b: u8) -> bool { (b < 0x20 && b != b'\t') || b == 0x7f }
    #[inline(always)] pub(crate) const fn swar_out8(w: u64, lo: u8, hi: u8) -> u64 { const B: u64 = 0x0101_0101_0101_0101; !((w | 0x8080_8080_8080_8080).wrapping_sub(lo as u64 * B)) | w.wrapping_add((127 - hi) as u64 * B) }
    #[inline(always)] pub(crate) const fn swar_out4(w: u32, lo: u8, hi: u8) -> u32 { const B: u32 = 0x0101_0101; !((w | 0x8080_8080).wrapping_sub(lo as u32 * B)) | w.wrapping_add((127 - hi) as u32 * B) }
    #[inline(always)] pub(crate) const fn swar_bad_alnum8(w: u64) -> u64 { (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'0', b'9') & !_swar::word_has_mask(w, b'-'))) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_bad_alnum4(w: u32) -> u32 { let z = w ^ 0x2d2d_2d2d; (w | (swar_out4(w | 0x2020_2020, b'a', b'z') & swar_out4(w, b'0', b'9') & !(z.wrapping_sub(0x0101_0101) & !z & 0x8080_8080))) & 0x8080_8080 }
    #[inline(always)] pub(crate) fn bad_alnum(c: &[u8; 16]) -> [u8; 16] { let mut r = [0u8; 16]; for i in 0..16 { r[i] = (c[i] | 0x20).wrapping_sub(b'a').saturating_sub(25).min(c[i].wrapping_sub(b'0').saturating_sub(9)).min(c[i] ^ b'-'); } r }
    #[inline(always)] pub(crate) const fn swar_bad_vchar8(w: u64) -> u64 { (w | w.wrapping_sub(0x2020_2020_2020_2020) | w.wrapping_add(0x0101_0101_0101_0101)) & 0x8080_8080_8080_8080 }
    #[inline(always)] const fn swar_bad_vchar4(w: u32) -> u32 { (w | w.wrapping_sub(0x2020_2020) | w.wrapping_add(0x0101_0101)) & 0x8080_8080 }
    #[inline(always)] fn bad_val_byte(b: u8) -> u8 { 0x20u8.saturating_sub(b).min(b ^ 0x09) | 1u8.saturating_sub(b ^ 0x7f) }
    #[inline(always)] pub(crate) fn bad_val(c: &[u8; 16]) -> [u8; 16] { let mut r = [0u8; 16]; for i in 0..16 { r[i] = bad_val_byte(c[i]); } r }
    #[inline(always)] pub(crate) fn bad_val_fast(c: &[u8; 16]) -> [u8; 16] { let mut r = [0u8; 16]; for i in 0..16 { r[i] = c[i].wrapping_sub(0x20).saturating_sub(0x5e); } r }
    #[inline(always)] pub(crate) fn bad_alnum_mask16(c: &[u8; 16], mask: &[u8; 16]) -> [u8; 16] { let b = bad_alnum(c); let mut r = [0u8; 16]; for i in 0..16 { r[i] = b[i] & mask[i]; } r }
    #[inline(always)] pub(crate) fn us_mask16(c: &[u8; 16], mask: &[u8; 16]) -> [u8; 16] { let mut r = [0u8; 16]; for i in 0..16 { r[i] = (if c[i] == b'_' { 0xff } else { 0 }) & mask[i]; } r }
    #[inline(always)] pub(crate) fn has_us_le16(c: &[u8; 16], nl: usize) -> bool { is_nonzero16(us_mask16(c, &LEN_MASK[nl])) }
    #[inline(always)]
    pub(crate) fn scan_ge16_pos(v: &[u8], f: fn(&[u8; 16]) -> [u8; 16]) -> usize {
        let l = v.len();
        if l <= 32 {
            if is_nonzero16(f(chunk16(v, 0))) { return 0; }
            return if l == 16 || !is_nonzero16(f(chunk16(v, l - 16))) { l } else { l - 16 };
        }
        let ((chunks64, _), mut off) = (v.as_chunks::<64>(), 0usize);
        for ch in chunks64 {
            if is_nonzero16(or16(or16(f(chunk16(ch, 0)), f(chunk16(ch, 16))), or16(f(chunk16(ch, 32)), f(chunk16(ch, 48))))) { return off; }
            off += 64;
        }
        if l - off >= 32 { if is_nonzero16(or16(f(chunk16(v, off)), f(chunk16(v, off + 16)))) { return off; } off += 32; }
        if l - off >= 16 { if is_nonzero16(f(chunk16(v, off))) { return off; } off += 16; }
        if off == l || !is_nonzero16(f(chunk16(v, l - 16))) { l } else { l - 16 }
    }
    #[inline(always)]
    pub(crate) fn classify_name_kind(n: &[u8]) -> NameKind {
        use NameKind::*;
        match n.len() {
            4 if is_host_name_4(n, 0) => Host,
            6 if eq_ascii_4(n, 0, b"expe") && (read_le_u16(n, 4) | 0x2020) == u16::from_le_bytes(*b"ct") => Expect,
            7 if eq_ascii_4(n, 0, b"upgr") && eq_ascii_4(n, 3, b"rade") => Upgrade,
            10 if is_connection_name_10(n, 0) => Connection,
            14 if _swar::is_content_length_14(n) => ContentLength,
            14 if n[4] == b'2' && n[5] == b'-' && eq_ascii_4(n, 0, b"http") && eq_ascii_8(n, 6, b"settings") => Http2Settings,
            17 if _swar::is_transfer_encoding_17(n) => TransferEncoding,
            _ => Other,
        }
    }
    #[cold] #[inline(never)] fn validate_tchar_slow(n: &[u8]) -> Result<bool, SecureError> {
        let mut has_us = false;
        for &b in n {
            ensure!(TE_TOKEN_CHARS[b as usize], SecureError::MalformedHeaderName);
            has_us |= b == b'_';
        }
        Ok(has_us)
    }
    #[inline(always)]
    pub(crate) fn name_has_no_us_fast(b: &[u8], no: usize, nl: usize) -> bool {
        if nl == 0 || nl > 32 { return false; }
        if nl <= 8 { no + 8 <= b.len() && _swar::word_has_mask(read_le_u64(b, no) & (u64::MAX >> (64 - 8 * nl)), b'_') == 0 }
        else if nl <= 16 { (_swar::word_has_mask(read_le_u64(b, no), b'_') | _swar::word_has_mask(read_le_u64(b, no + nl - 8), b'_')) == 0 }
        else { (_swar::word_has_mask(read_le_u64(b, no), b'_') | _swar::word_has_mask(read_le_u64(b, no + 8), b'_') | _swar::word_has_mask(read_le_u64(b, no + nl - 16), b'_') | _swar::word_has_mask(read_le_u64(b, no + nl - 8), b'_')) == 0 }
    }
    #[inline(always)]
    pub(crate) fn classify_name_trusted(b: &[u8], no: usize, nl: usize) -> (bool, NameKind) {
        if name_has_no_us_fast(b, no, nl) { return (false, if _swar::maybe_security_header_first(nl, b[no]) { classify_name_kind(&b[no..no + nl]) } else { NameKind::Other }); }
        let n = &b[no..no + nl];
        let us = n.contains(&b'_');
        (us, if us || nl > 17 { NameKind::Other } else { classify_name_kind(n) })
    }
    #[inline(always)]
    pub(crate) fn classify_name_untrusted(b: &[u8], no: usize, nl: usize) -> Result<(bool, NameKind), SecureError> {
        let n = &b[no..no + nl];
        let us = if nl <= 16 && no + 16 <= b.len() { masked_nonzero16(bad_alnum(chunk16(b, no)), nl) && validate_tchar_slow(n)? }
        else if (17..=32).contains(&nl) { is_nonzero16(or16(bad_alnum(chunk16(n, 0)), bad_alnum(chunk16(n, nl - 16)))) && validate_tchar_slow(n)? }
        else { validate_tchar_slow(n)? };
        Ok((us, if us || !_swar::maybe_security_header_first(nl, b[no]) { NameKind::Other } else { classify_name_kind(n) }))
    }
    #[inline(always)] pub(crate) fn span_bytes(buf: &[u8], s: Span) -> Result<&[u8], SecureError> { s.get(buf).ok_or(SecureError::Parse(ParseError::Invalid)) }
    #[inline(always)] pub(crate) fn parse_cl_le19(v: &[u8]) -> Option<u64> { v.iter().try_fold(0u64, |n, &b| { let d = b.wrapping_sub(b'0'); (d <= 9).then_some(n * 10 + d as u64) }) }
    /// Parses an RFC 9110 §8.6 `Content-Length` value (`1*DIGIT`, checked arithmetic).
    #[inline]
    pub fn parse_content_length(value: &[u8]) -> Option<u64> {
        match value.len() {
            0 => None,
            1..=19 => parse_cl_le19(value),
            _ => value.iter().try_fold(0u64, |n, &b| { let d = b.wrapping_sub(b'0'); (d <= 9).then(|| n.checked_mul(10)?.checked_add(d as u64)).flatten() }),
        }
    }
    /// Trims leading and trailing HTTP OWS (`SP` / `HTAB`) from `value`.
    #[doc(hidden)] #[inline(always)] pub fn trim_ows(value: &[u8]) -> &[u8] { trim_slice(value, 0).0 }
    #[cold] #[inline(never)]
    pub(crate) fn trim_slice_slow(sl: &[u8], off: usize) -> (&[u8], usize) {
        let ows = |b: &u8| !matches!(b, b' ' | b'\t');
        let s = sl.iter().position(ows).unwrap_or(sl.len());
        let e = sl[s..].iter().rposition(ows).map_or(s, |i| s + i + 1);
        (&sl[s..e], off + s)
    }
    #[inline(always)]
    pub(crate) fn trim_slice(mut sl: &[u8], mut off: usize) -> (&[u8], usize) {
        if let Some((&b' ', r)) = sl.split_first() { (sl, off) = (r, off + 1); }
        if sl.is_empty() { return (sl, off); }
        let (a, b) = (sl[0], sl[sl.len() - 1]);
        if (a == b' ') | (a == b'\t') | (b == b' ') | (b == b'\t') { return trim_slice_slow(sl, off); }
        (sl, off)
    }
    #[inline(always)]
    pub(crate) fn host_alpha_fast(v: &[u8]) -> bool {
        let l = v.len();
        if !(8..=31).contains(&l) || v[0] == b'.' || v[l - 1] == b'.' { return false; }
        if l < 16 {
            let (w0, w1) = (read_le_u64(v, 0), read_le_u64(v, l - 8));
            let bad = |w: u64| (w | (swar_out8(w | _swar::LOWER, b'a', b'z') & swar_out8(w, b'-', b'.'))) & 0x8080_8080_8080_8080;
            if (bad(w0) | bad(w1)) != 0 { return false; }
            let (d0, d1) = (_swar::word_has_mask(w0, b'.'), _swar::word_has_mask(w1, b'.'));
            return ((d0 & (d0 >> 8)) | (d1 & (d1 >> 8))) == 0;
        }
        let (c0, c1) = (chunk16(v, 0), chunk16(v, l - 16));
        let (mut bad, mut m0, mut m1) = ([0u8; 16], 0u16, 0u16);
        for i in 0..16 {
            let (a, b) = (c0[i], c1[i]);
            bad[i] = (a | 0x20).wrapping_sub(b'a').saturating_sub(25).min(a.wrapping_sub(b'-').saturating_sub(1))
                | (b | 0x20).wrapping_sub(b'a').saturating_sub(25).min(b.wrapping_sub(b'-').saturating_sub(1));
            m0 |= u16::from(a == b'.') << i;
            m1 |= u16::from(b == b'.') << i;
        }
        !is_nonzero16(bad) && ((m0 & (m0 >> 1)) | (m1 & (m1 >> 1))) == 0
    }
    /// Validates a `Host` value (`host[:port]` or `[IPv6][:port]`) per RFC 3986 §3.2.3.
    #[inline(always)] pub fn host_valid(value: &[u8]) -> bool { host_alpha_fast(value) || uri::host_valid_impl(value) }
    #[inline]
    pub(crate) fn te_list_line(value: &[u8]) -> Option<bool> {
        let (mut last, mut cnt) = (b"".as_slice(), 0usize);
        let ok = !value.is_empty() && value.split(|&b| b == b',').all(|p| {
            let t = trim_slice_slow(p, 0).0;
            cnt += usize::from(t.eq_ignore_ascii_case(b"chunked"));
            last = t;
            !t.is_empty() && t.iter().all(|&b| TE_TOKEN_CHARS[b as usize])
        });
        let last_chunked = last.eq_ignore_ascii_case(b"chunked");
        (ok && (cnt == 0 || (cnt == 1 && last_chunked))).then_some(last_chunked)
    }
    /// True when `value` is `chunked`, or (with `allow_list`) a tchar token list ending in a single `chunked`.
    #[inline] pub fn te_chunked(value: &[u8], allow_list: bool) -> bool { if !allow_list { trim_slice(value, 0).0.eq_ignore_ascii_case(b"chunked") } else { te_list_line(value) == Some(true) } }
    /// Compares `name` against `target` after replacing `_` with `-` and ASCII lower-casing.
    #[doc(hidden)] pub fn normalized_eq_security(n: &[u8], t: &[u8]) -> bool { n.len() == t.len() && n.iter().zip(t).all(|(&a, &b)| (if a == b'_' { b'-' } else { a.to_ascii_lowercase() }) == b.to_ascii_lowercase()) }
    /// Compares `name` against `target` after stripping all `_` and ASCII lower-casing.
    #[doc(hidden)] pub fn stripped_eq_security(n: &[u8], t: &[u8]) -> bool { let mut ti = 0; n.iter().all(|&b| b == b'_' || (ti < t.len() && b.eq_ignore_ascii_case(&t[ti]) && { ti += 1; true })) && ti == t.len() }
    #[inline(always)] fn is_security_target_lower(s: &[u8]) -> bool {
        match (s.len(), s.first().copied().unwrap_or(0)) {
            (2, b't') => s == b"te", (4, b'h') => s == b"host", (7, b'u') => s == b"upgrade", (10, b'c') => s == b"connection", (10, b'k') => s == b"keep-alive",
            (14, b'c') => s == b"content-length", (14, b'h') => s == b"http2-settings", (16, b'p') => s == b"proxy-connection", (17, b't') => s == b"transfer-encoding", _ => false,
        }
    }
    #[cold] #[inline(never)] pub(crate) fn is_obscured_security_name(name: &[u8]) -> bool {
        let (mut norm, mut strip, mut nl, mut sl, mut has_us) = ([0u8; 17], [0u8; 17], 0usize, 0usize, false);
        for &b in name {
            if b == b'_' { has_us = true; if nl < 17 { norm[nl] = b'-'; } nl += 1; }
            else { let lo = b.to_ascii_lowercase(); if nl < 17 { norm[nl] = lo; } nl += 1; if sl >= 17 { return false; } (strip[sl], sl) = (lo, sl + 1); }
        }
        has_us && ((nl <= 17 && is_security_target_lower(&norm[..nl])) || is_security_target_lower(&strip[..sl]))
    }
    #[inline(always)] pub(crate) fn reject_if_forbidden_underscore(name: &[u8], strict_no_underscores: bool) -> Result<(), SecureError> { ensure!(!(strict_no_underscores || is_obscured_security_name(name)), SecureError::UnderscoreInHeaderName); Ok(()) }
    #[inline(always)] pub(crate) fn is_all_vchar_sp(value: &[u8]) -> bool {
        let l = value.len();
        if l >= 32 {
            let (mut acc, (chunks, _)) = ([0u8; 32], value.as_chunks::<32>());
            for ch in chunks { for i in 0..32 { acc[i] |= ch[i].wrapping_sub(0x20).saturating_sub(0x5e); } }
            let tail: &[u8; 32] = value[l - 32..].try_into().unwrap();
            for i in 0..32 { acc[i] |= tail[i].wrapping_sub(0x20).saturating_sub(0x5e); }
            !is_nonzero16(or16(*chunk16(&acc, 0), *chunk16(&acc, 16)))
        } else if l >= 16 { !is_nonzero16(or16(bad_val_fast(chunk16(value, 0)), bad_val_fast(chunk16(value, l - 16)))) }
        else if l >= 8 { (swar_bad_vchar8(read_le_u64(value, 0)) | swar_bad_vchar8(read_le_u64(value, l - 8))) == 0 }
        else if l >= 4 { (swar_bad_vchar4(read_le_u32(value, 0)) | swar_bad_vchar4(read_le_u32(value, l - 4))) == 0 }
        else { value.iter().fold(0u8, |a, &b| a | b.wrapping_sub(0x20).saturating_sub(0x5e)) == 0 }
    }
    #[cold] #[inline(never)] fn value_control_free_slow(value: &[u8]) -> bool { value.iter().all(|&b| !is_ctl_byte(b)) }
    /// True when `value` contains no control bytes except TAB and no `0x7F`.
    #[inline] pub fn value_control_free(value: &[u8]) -> bool { is_all_vchar_sp(value) || value_control_free_slow(value) }
    #[inline(always)] pub(crate) fn tchar_name_valid_no_us(n: &[u8]) -> Result<bool, SecureError> {
        let l = n.len();
        if l >= 16 { if scan_all_16(n, bad_alnum) { return Ok(false); } }
        else if l >= 8 { if (swar_bad_alnum8(read_le_u64(n, 0)) | swar_bad_alnum8(read_le_u64(n, l - 8))) == 0 { return Ok(false); } }
        else if l >= 4 && (swar_bad_alnum4(read_le_u32(n, 0)) | swar_bad_alnum4(read_le_u32(n, l - 4))) == 0 { return Ok(false); }
        validate_tchar_slow(n)
    }
    #[inline] pub(crate) fn tchar_name_valid(n: &[u8]) -> bool { tchar_name_valid_no_us(n).is_ok() }
}
