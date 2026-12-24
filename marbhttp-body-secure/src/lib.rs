//! marbhttp-body-secure: zero-copy, zero-dependency, `no_std`-capable secure HTTP/1.1 body decoder
//! coupled to `marbhttp-header-secure` outcomes and `FramingState`. Shares chunk syntax with
//! `marbhttp-body` via generic [`BodyPolicy`] and adds secure RFC 9110 §6.5.1 trailer validation,
//! underscore policy, and CWE-444 raw-header framing enforcement.
//!
//! ```
//! use marbhttp_body_secure::{Framing, SecureBodyConfig, SecureBodyDecoder, Step};
//! let cfg = SecureBodyConfig::new().with_max_body(1024).with_max_trailers(8);
//! let mut dec = SecureBodyDecoder::new(Framing::Chunked, cfg).unwrap();
//! let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256\r\n\r\n";
//! let Step::Data { data, consumed } = dec.step(wire).unwrap() else { unreachable!() };
//! assert_eq!(data, b"hello");
//! let Step::End { trailers, .. } = dec.step(&wire[consumed..]).unwrap() else { unreachable!() };
//! assert_eq!(trailers, b"X-Digest: sha256\r\n");
//! ```
//!
//! # Validating trailers and iterating with `SecureTrailerIter`
//! ```
//! use marbhttp_body_secure::{SecureBodyConfig, SecureBodyError, SecureTrailerIter, Trailer, validate_trailers};
//! let cfg = SecureBodyConfig::new();
//! let raw = b"X-Digest: sha256=abc\r\n";
//! assert_eq!(validate_trailers(raw, &cfg), Ok(()));
//! let mut it = SecureTrailerIter::new(raw, cfg);
//! assert_eq!(it.next(), Some(Ok(Trailer { name: b"X-Digest", value: b"sha256=abc" })));
//! assert_eq!(validate_trailers(b"Content-Length: 5\r\n", &cfg), Err(SecureBodyError::TrailerFramingHeader));
//! ```
//!
//! # In-place secure chunked decoding
//! ```
//! use marbhttp_body_secure::{SecureBodyConfig, decode_secure_chunked_in_place};
//! let mut buf = *b"5\r\nhello\r\n0\r\nX-Check: ok\r\n\r\n";
//! let dec = decode_secure_chunked_in_place(&mut buf, &SecureBodyConfig::new()).unwrap();
//! assert_eq!(dec.body(&buf), b"hello");
//! assert_eq!(dec.trailers(&buf), b"X-Check: ok\r\n");
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use marbhttp_body::{
    apply_te_slow, decide_framing, decode_chunked_in_place_policy, decode_chunked_with_policy, decode_chunked_with_trailer_cb_policy, decode_chunked_with_trailers_policy, decode_cl_with_policy, is_chunked_7,
    response_has_no_body, scan_trailer_line, scan_trailers_simd_with, starts_with_crlf, BodyError as BE,
};
pub use marbhttp_body::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, frame_chunk_vectored, BodyPolicy, ByteSink, ClEncoder, DecodedChunked, EncodeError, Framing, InPlaceDecoded, InPlaceStep, IntoHeaderPair, RequestMethod,
    SinkOverflow, SliceSink, Step, Trailer, VectoredChunk,
};
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17, word_has_mask};
use marbhttp_header_secure::{host_valid, normalized_eq_security, parse_content_length, stripped_eq_security, trim_ows, value_control_free, SecureOutcome as SO, SecureResponseOutcome as SRO, TE_TOKEN_CHARS};

use {Framing as SF, RequestMethod as RM, SecureBodyConfig as SC, SecureBodyError as SE};

type R<T> = Result<T, SE>;

/// Errors returned by secure HTTP body decoders and trailer validators.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBodyError {
    /// Incomplete HTTP body.
    Incomplete,
    /// Body exceeds configured maximum size.
    BodyTooLarge,
    /// Malformed chunk size.
    MalformedChunkSize,
    /// Chunk size overflow.
    ChunkSizeOverflow,
    /// Malformed chunk extension.
    MalformedChunkExtension,
    /// Missing chunk terminator.
    MissingChunkTerminator,
    /// Malformed trailer.
    MalformedTrailer,
    /// Forbidden framing, routing, authentication, conditional, or range header in trailer (RFC 9110 §6.5.1).
    TrailerFramingHeader,
    /// Underscore not allowed in trailer name.
    TrailerUnderscore,
    /// Malformed trailer header name.
    TrailerMalformedName,
    /// Malformed trailer header value.
    TrailerMalformedValue,
    /// Conflicting HTTP body framing headers.
    FramingConflict,
    /// Malformed Content-Length header.
    MalformedContentLength,
    /// Chunked framing overhead exceeds limit.
    OverheadTooLarge,
}

impl core::fmt::Display for SecureBodyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Self::Incomplete => "incomplete HTTP body",
            Self::BodyTooLarge => "body exceeds configured maximum size",
            Self::MalformedChunkSize => "malformed chunk size",
            Self::ChunkSizeOverflow => "chunk size overflow",
            Self::MalformedChunkExtension => "malformed chunk extension",
            Self::MissingChunkTerminator => "missing chunk terminator",
            Self::MalformedTrailer => "malformed trailer",
            Self::TrailerFramingHeader => "forbidden framing header in trailer",
            Self::TrailerUnderscore => "underscore not allowed in trailer name",
            Self::TrailerMalformedName => "malformed trailer header name",
            Self::TrailerMalformedValue => "malformed trailer header value",
            Self::FramingConflict => "conflicting HTTP body framing headers",
            Self::MalformedContentLength => "malformed Content-Length header",
            Self::OverheadTooLarge => "chunked framing overhead exceeds limit",
        })
    }
}

impl core::error::Error for SecureBodyError {}

impl From<BE> for SecureBodyError {
    #[inline(always)]
    fn from(e: BE) -> Self {
        match e {
            BE::Incomplete => Self::Incomplete,
            BE::MalformedChunkSize => Self::MalformedChunkSize,
            BE::ChunkSizeOverflow => Self::ChunkSizeOverflow,
            BE::MalformedChunkExtension => Self::MalformedChunkExtension,
            BE::MissingChunkTerminator => Self::MissingChunkTerminator,
            BE::MalformedTrailer => Self::MalformedTrailer,
            BE::BodyTooLarge => Self::BodyTooLarge,
            BE::MalformedContentLength => Self::MalformedContentLength,
            BE::FramingConflict => Self::FramingConflict,
            BE::OverheadTooLarge => Self::OverheadTooLarge,
            _ => Self::FramingConflict,
        }
    }
}

macro_rules! define_secure_config {
    ($(#[$sm:meta])* $name:ident { $($(#[$m:meta])* $f:ident : $t:ty = $d:expr => $w:ident),* $(,)? }) => {
        $(#[$sm])*
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name { $($(#[$m])* pub $f: $t),* }
        impl $name {
            /// Creates a new configuration with secure defaults.
            #[inline(always)]
            pub const fn new() -> Self { Self { $($f: $d),* } }
            $($(#[$m])* #[inline(always)] pub const fn $w(mut self, $f: $t) -> Self { self.$f = $f; self })*
        }
        impl Default for $name {
            #[inline(always)]
            fn default() -> Self { Self::new() }
        }
    };
}

define_secure_config!(
    /// Secure-by-default body decoding limits.
    SecureBodyConfig {
    /// Maximum decoded body size in bytes (default: 16 MiB).
    max_body: u64 = 16 * 1024 * 1024 => with_max_body,
    /// Maximum chunk-extension byte length (default: 1024).
    max_extension: usize = 1024 => with_max_extension,
    /// Require strict `\r\n` line terminators (default: `true`).
    strict_crlf: bool = true => with_strict_crlf,
    /// Reject underscores `_` in trailer and raw header names (default: `true`).
    strict_no_underscores: bool = true => with_strict_no_underscores,
    /// Maximum number of trailer header lines (default: 64).
    max_trailers: usize = 64 => with_max_trailers,
    /// Maximum byte length of a single trailer line (default: 8192).
    max_trailer_line: usize = 8192 => with_max_trailer_line,
    /// Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).
    allow_te_list: bool = false => with_allow_te_list,
});

/// Body framing decided from a validated secure head outcome (alias for [`Framing`]).
pub type SecureFraming = Framing;

/// Zero-allocation iterator over a raw HTTP trailer block with full [`SecureBodyConfig`] validation.
pub type SecureTrailerIter<'a> = marbhttp_body::TrailerIter<'a, SecureBodyConfig>;

/// Zero-copy streaming / pull secure chunked decoder enforcing all [`SecureBodyConfig`] invariants.
pub type SecureChunkedDecoder = marbhttp_body::ChunkedDecoder<SecureBodyConfig>;

/// Stateful, zero-allocation, safe in-place secure chunked decoder.
pub type SecureInPlaceChunkedDecoder = marbhttp_body::InPlaceChunkedDecoder<SecureBodyConfig>;

/// Zero-copy streaming / pull secure Content-Length decoder.
pub type SecureClDecoder = marbhttp_body::ClDecoder<SecureBodyConfig>;

/// Zero-copy streaming decoder for close-delimited secure HTTP response bodies.
pub type SecureCloseDelimitedDecoder = marbhttp_body::CloseDelimitedDecoder<SecureBodyConfig>;

/// Unified, stack-allocated streaming secure HTTP/1.1 body decoder with config-preserving [`Self::reset`].
pub type SecureBodyDecoder = marbhttp_body::BodyDecoder<SecureBodyConfig>;

#[inline(always)]
const fn swar_bad_alnum_dash8(w: u64) -> u64 {
    let lw = w | (0x20 * SWAR_LO);
    let not_alpha = !((lw | SWAR_HI).wrapping_sub(b'a' as u64 * SWAR_LO)) | lw.wrapping_add((127 - b'z') as u64 * SWAR_LO);
    let not_digit = !((w | SWAR_HI).wrapping_sub(b'0' as u64 * SWAR_LO)) | w.wrapping_add((127 - b'9') as u64 * SWAR_LO);
    let not_dash = ((w ^ (b'-' as u64 * SWAR_LO)) | SWAR_HI).wrapping_sub(SWAR_LO);
    (w | (not_alpha & not_digit & not_dash)) & SWAR_HI
}

#[inline(always)]
fn name_fast_ok(n: &[u8]) -> bool {
    let l = n.len();
    if l < 8 {
        let mut ok = true;
        let mut i = 0;
        while i < l {
            ok &= TCHAR_NO_UNDERSCORE[n[i] as usize];
            i += 1;
        }
        return ok;
    }
    if l <= 16 {
        let w0 = u64::from_le_bytes([n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]]);
        let w1 = u64::from_le_bytes([n[l - 8], n[l - 7], n[l - 6], n[l - 5], n[l - 4], n[l - 3], n[l - 2], n[l - 1]]);
        return (swar_bad_alnum_dash8(w0) | swar_bad_alnum_dash8(w1)) == 0;
    }
    let (chunks, _) = n.as_chunks::<8>();
    let mut acc = swar_bad_alnum_dash8(u64::from_le_bytes([n[l - 8], n[l - 7], n[l - 6], n[l - 5], n[l - 4], n[l - 3], n[l - 2], n[l - 1]]));
    for c in chunks {
        acc |= swar_bad_alnum_dash8(u64::from_le_bytes(*c));
    }
    acc == 0
}

#[cold]
#[inline(never)]
fn validate_name_slow(name: &[u8], strict_no_underscores: bool) -> R<()> {
    if !name.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) {
        return Err(SE::FramingConflict);
    }
    if has_underscore(name) {
        if strict_no_underscores {
            return Err(SE::FramingConflict);
        }
        const SEC: [&[u8]; 6] = [b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade"];
        if SEC.iter().any(|&t| (normalized_eq_security(name, t) || stripped_eq_security(name, t)) && !name.eq_ignore_ascii_case(t)) {
            return Err(SE::FramingConflict);
        }
    }
    Ok(())
}

#[inline(always)]
fn is_host_4(n: &[u8]) -> bool {
    (u32::from_le_bytes([n[0], n[1], n[2], n[3]]) | 0x2020_2020) == u32::from_le_bytes(*b"host")
}

#[inline(always)]
fn is_connection_10(n: &[u8]) -> bool {
    (u64::from_le_bytes([n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7]]) | 0x2020_2020_2020_2020) == u64::from_le_bytes(*b"connecti") && (u16::from_le_bytes([n[8], n[9]]) | 0x2020) == u16::from_le_bytes(*b"on")
}

#[inline(always)]
fn is_conn_fast(v: &[u8]) -> bool {
    const L4: u32 = 0x2020_2020;
    match v.len() {
        10 => {
            v[4] == b'-'
                && (u32::from_le_bytes([v[0], v[1], v[2], v[3]]) | L4) == u32::from_le_bytes(*b"keep")
                && (u32::from_le_bytes([v[5], v[6], v[7], v[8]]) | L4) == u32::from_le_bytes(*b"aliv")
                && (v[9] | 0x20) == b'e'
        }
        5 => (u32::from_le_bytes([v[0], v[1], v[2], v[3]]) | L4) == u32::from_le_bytes(*b"clos") && (v[4] | 0x20) == b'e',
        7 => (u32::from_le_bytes([v[0], v[1], v[2], v[3]]) | L4) == u32::from_le_bytes(*b"upgr") && (u32::from_le_bytes([v[3], v[4], v[5], v[6]]) | L4) == u32::from_le_bytes(*b"rade"),
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn validate_connection_slow(val: &[u8], v: &[u8]) -> R<()> {
    if !value_control_free(val) {
        return Err(SE::FramingConflict);
    }
    for p in v.split(|&c| c == b',') {
        let t = trim_ows(p);
        if t.eq_ignore_ascii_case(b"host") || t.eq_ignore_ascii_case(b"content-length") || t.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(SE::FramingConflict);
        }
    }
    Ok(())
}

#[inline]
fn framing_from_secure_pairs<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, response_status: Option<u16>, default: SF, max_cl: u64, cfg: &SC) -> R<SF> {
    let (mut cl, mut te_seen, mut is_chunked, mut host_seen) = (None, false, false, false);
    for (name, val) in headers {
        let nl = name.len();
        if nl == 0 || nl > 256 || val.len() > 65_536 {
            return Err(SE::FramingConflict);
        }
        if nl == 14 && is_content_length_14(name) {
            if cl.is_some() {
                return Err(SE::FramingConflict);
            }
            let n = parse_content_length(trim_ows(val)).ok_or(SE::MalformedContentLength)?;
            if n > max_cl {
                return Err(SE::BodyTooLarge);
            }
            cl = Some(n);
            continue;
        }
        if nl == 17 && is_transfer_encoding_17(name) {
            let v = trim_ows(val);
            if version == 1 && !te_seen && is_chunked_7(v) {
                te_seen = true;
                is_chunked = true;
            } else {
                apply_te_slow(v, version, cfg.allow_te_list, &mut te_seen, &mut is_chunked)?;
            }
            continue;
        }
        if nl == 4 && response_status.is_none() && is_host_4(name) {
            if host_seen || !host_valid(trim_ows(val)) {
                return Err(SE::FramingConflict);
            }
            host_seen = true;
            continue;
        }
        if nl == 10 && is_connection_10(name) {
            let v = trim_ows(val);
            if !is_conn_fast(v) {
                validate_connection_slow(val, v)?;
            }
            continue;
        }
        if !name_fast_ok(name) {
            validate_name_slow(name, cfg.strict_no_underscores)?;
        }
        if !value_control_free(val) {
            return Err(SE::FramingConflict);
        }
    }
    if version > 1 || (te_seen && (cl.is_some() || !is_chunked)) {
        return Err(SE::FramingConflict);
    }
    if let Some(s) = response_status {
        if ((s < 200 || s == 204) && (cl.is_some() || te_seen)) || (s == 304 && te_seen) {
            return Err(SE::FramingConflict);
        }
    }
    Ok(if is_chunked { SF::Chunked } else { cl.map_or(default, SF::ContentLength) })
}

/// Decides secure request body framing from a validated [`SecureOutcome`](marbhttp_header_secure::SecureOutcome).
#[inline]
pub fn framing_from_secure_outcome(o: &SO) -> R<SF> {
    decide_framing(o.content_length, o.is_chunked, SF::NoBody)
}

/// Decides secure response body framing from Content-Length, chunked flag, status code, and originating [`RequestMethod`].
#[inline]
pub fn framing_from_secure_response(cl: Option<u64>, ch: bool, st: u16, m: RM) -> R<SF> {
    let f = decide_framing::<SE>(cl, ch, SF::CloseDelimited)?;
    Ok(if response_has_no_body(st, m) { SF::NoBody } else { f })
}

/// Decides secure response body framing from a validated [`SecureResponseOutcome`](marbhttp_header_secure::SecureResponseOutcome) and originating [`RequestMethod`].
#[inline]
pub fn framing_from_secure_response_outcome(o: &SRO, m: RM) -> R<SF> {
    framing_from_secure_response(o.content_length, o.is_chunked, o.code, m)
}

/// Decides secure body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, default: SF, cfg: &SC) -> R<SF> {
    framing_from_secure_pairs(headers, version, None, default, cfg.max_body, cfg)
}

/// Decides secure request body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_request_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, cfg: &SC) -> R<SF> {
    framing_from_secure_pairs(headers, version, None, SF::NoBody, cfg.max_body, cfg)
}

/// Decides secure response body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_response_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, code: u16, method: RM, cfg: &SC) -> R<SF> {
    let no_body = response_has_no_body(code, method);
    let f = framing_from_secure_pairs(headers, version, Some(code), SF::CloseDelimited, if no_body { u64::MAX } else { cfg.max_body }, cfg)?;
    Ok(if no_body { SF::NoBody } else { f })
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_0X60: u64 = 0x6060_6060_6060_6060;
const TCHAR_NO_UNDERSCORE: [bool; 256] = {
    let mut t = TE_TOKEN_CHARS;
    t[b'_' as usize] = false;
    t
};

/// Branchless 8-byte SWAR scan for `_` (eliminates `memchr` calls on trailer names).
#[inline(always)]
fn has_underscore(s: &[u8]) -> bool {
    let (chunks, rem) = s.as_chunks::<8>();
    for chunk in chunks {
        if word_has_mask(u64::from_le_bytes(*chunk), b'_') != 0 {
            return true;
        }
    }
    let mut i = 0usize;
    while i < rem.len() {
        if rem[i] == b'_' {
            return true;
        }
        i += 1;
    }
    false
}

macro_rules! define_forbidden_trailers {
    ($($len:literal $ch:literal => [$($lit:literal),+];)*) => {
        const FORBIDDEN_FIRST_LEN_MASK: [u32; 32] = {
            let mut t = [0u32; 32];
            $(t[($ch & 0x1F) as usize] |= 1u32 << $len;)*
            t
        };
        #[cold]
        #[inline(never)]
        fn is_forbidden_trailer_match(name: &[u8]) -> bool {
            match (name.len(), name[0] | 0x20) {
                $(($len, $ch) => false $(|| name.eq_ignore_ascii_case($lit))+,)*
                _ => false,
            }
        }
    };
}

// RFC 9110 §6.5.1 forbidden trailer field names (framing, hop-by-hop, routing, modifiers, conditionals, range, auth, cookies, representation framing).
define_forbidden_trailers! {
    2 b't' => [b"te"];
    4 b'h' => [b"host"];
    5 b'r' => [b"range"];
    6 b'c' => [b"cookie"];
    6 b'e' => [b"expect"];
    6 b'p' => [b"pragma"];
    7 b't' => [b"trailer"];
    7 b'u' => [b"upgrade"];
    8 b'i' => [b"if-match", b"if-range"];
    10 b'c' => [b"connection"];
    10 b'k' => [b"keep-alive"];
    10 b's' => [b"set-cookie"];
    12 b'c' => [b"content-type"];
    12 b'm' => [b"max-forwards"];
    13 b'a' => [b"authorization"];
    13 b'c' => [b"cache-control", b"content-range"];
    13 b'i' => [b"if-none-match"];
    14 b'c' => [b"content-length"];
    14 b'h' => [b"http2-settings"];
    16 b'c' => [b"content-encoding"];
    16 b'p' => [b"proxy-connection"];
    16 b'w' => [b"www-authenticate"];
    17 b'i' => [b"if-modified-since"];
    17 b't' => [b"transfer-encoding"];
    18 b'p' => [b"proxy-authenticate"];
    19 b'a' => [b"authentication-info"];
    19 b'i' => [b"if-unmodified-since"];
    19 b'p' => [b"proxy-authorization"];
    25 b'p' => [b"proxy-authentication-info"];
}

/// O(1) first-byte + length bitmask prefilter for RFC 9110 §6.5.1 forbidden trailer names.
#[inline(always)]
fn is_forbidden_trailer_fast(name: &[u8]) -> bool {
    let len = name.len();
    len != 0 && len < 32 && ((FORBIDDEN_FIRST_LEN_MASK[(name[0] & 0x1F) as usize] >> len) & 1) != 0 && is_forbidden_trailer_match(name)
}

/// O(1) forbidden check for underscore-obfuscated trailer names via stack normalize (`_` -> `-`) + strip.
#[cold]
#[inline(never)]
fn is_forbidden_trailer_obfuscated(name: &[u8]) -> bool {
    let mut norm = [0u8; 32];
    let mut strip = [0u8; 32];
    let (mut slen, mut overflow) = (0usize, false);
    let can_norm = name.len() < 32;
    for (i, &b) in name.iter().enumerate() {
        if b == b'_' {
            if can_norm {
                norm[i] = b'-';
            }
        } else {
            if can_norm {
                norm[i] = b;
            }
            if slen < 32 {
                strip[slen] = b;
                slen += 1;
            } else {
                overflow = true;
            }
        }
    }
    (can_norm && is_forbidden_trailer_fast(&norm[..name.len()])) || (!overflow && is_forbidden_trailer_fast(&strip[..slen]))
}

#[cold]
#[inline(never)]
fn scan_and_validate_trailer_line_slow(s: &[u8], c: &SC) -> R<(usize, usize, usize)> {
    let (colon, eol, after) = scan_trailer_line(s, 0, c.strict_crlf, c.max_trailer_line)?.ok_or(SE::Incomplete)?;
    if colon > 256 {
        return Err(SE::TrailerMalformedName);
    }
    let name = &s[..colon];
    if is_forbidden_trailer_fast(name) {
        return Err(SE::TrailerFramingHeader);
    }
    if has_underscore(name) {
        if is_forbidden_trailer_obfuscated(name) {
            return Err(SE::TrailerFramingHeader);
        }
        if c.strict_no_underscores {
            return Err(SE::TrailerUnderscore);
        }
    }
    if !name.iter().all(|&b| b == b'_' || TE_TOKEN_CHARS[b as usize]) {
        return Err(SE::TrailerMalformedName);
    }
    if !value_control_free(&s[colon + 1..eol]) {
        return Err(SE::TrailerMalformedValue);
    }
    Ok((after, colon, eol))
}

/// Leaf 4-byte unrolled `TCHAR_NO_UNDERSCORE` LUT name scan (zero SWAR constant pressure).
#[inline(always)]
fn scan_trl_name(ns: &[u8]) -> usize {
    let mut col = 0usize;
    while col + 4 <= ns.len() && (TCHAR_NO_UNDERSCORE[ns[col] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 1] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 2] as usize] & TCHAR_NO_UNDERSCORE[ns[col + 3] as usize]) {
        col += 4;
    }
    while col < ns.len() && TCHAR_NO_UNDERSCORE[ns[col] as usize] {
        col += 1;
    }
    col
}

/// Leaf 16-byte unrolled GPR SWAR scan for trailer value EOL; returns `usize::MAX` on missing EOL or CTL byte.
#[inline(always)]
fn scan_trl_val(v: &[u8]) -> usize {
    #[inline(always)]
    const fn ctrl_mask(vw: u64) -> u64 {
        (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI
    }
    let (c16, r16) = v.as_chunks::<16>();
    let mut i = 0usize;
    let mut hit = false;
    for chunk in c16 {
        let w0 = u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7]]);
        let w1 = u64::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15]]);
        let (m0, m1) = (ctrl_mask(w0), ctrl_mask(w1));
        if (m0 | m1) != 0 {
            i += if m0 != 0 { (m0.trailing_zeros() >> 3) as usize } else { 8 + (m1.trailing_zeros() >> 3) as usize };
            hit = true;
            break;
        }
        i += 16;
    }
    if !hit {
        let (c8, _) = r16.as_chunks::<8>();
        for chunk in c8 {
            let m = ctrl_mask(u64::from_le_bytes(*chunk));
            if m != 0 {
                i += (m.trailing_zeros() >> 3) as usize;
                break;
            }
            i += 8;
        }
    }
    while i < v.len() {
        let b = v[i];
        if b == b'\r' || b == b'\n' {
            return i;
        }
        if (b < 0x20 && b != b'\t') || b == 0x7F {
            return usize::MAX;
        }
        i += 1;
    }
    usize::MAX
}

/// SWAR name scan + 16-byte unrolled SWAR value scan for one secure trailer line.
#[inline(always)]
fn scan_trl_line(s: &[u8], count: usize, c: &SC) -> R<(usize, usize, usize)> {
    if count > c.max_trailers {
        return Err(SE::MalformedTrailer);
    }
    let scan_end = s.len().min(c.max_trailer_line.saturating_add(1));
    let col = scan_trl_name(&s[..scan_end.min(257)]);
    if col == 0 || col > 256 || col >= scan_end || s[col] != b':' {
        return scan_and_validate_trailer_line_slow(s, c);
    }
    let rel_eol = scan_trl_val(&s[col + 1..scan_end]);
    if rel_eol == usize::MAX {
        return scan_and_validate_trailer_line_slow(s, c);
    }
    let eol = col + 1 + rel_eol;
    let after = if starts_with_crlf(&s[eol..]) {
        eol + 2
    } else if !c.strict_crlf && s[eol] == b'\n' {
        eol + 1
    } else {
        return scan_and_validate_trailer_line_slow(s, c);
    };
    if is_forbidden_trailer_fast(&s[..col]) {
        return Err(SE::TrailerFramingHeader);
    }
    Ok((after, col, eol))
}

#[inline(always)]
fn secure_trailer_name_fast_ok(name: &[u8]) -> bool {
    name.len() <= 256 && !is_forbidden_trailer_fast(name) && !has_underscore(name)
}

/// Validates a raw trailer block against all [`SecureBodyConfig`] rules.
#[inline]
pub fn validate_trailers(raw: &[u8], c: &SC) -> R<()> {
    let (mut rem, mut left) = (raw, c.max_trailers);
    while !rem.is_empty() {
        if left == 0 {
            return Err(SE::MalformedTrailer);
        }
        left -= 1;
        let n = scan_trl_line(rem, 0, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0;
        rem = &rem[n..];
    }
    Ok(())
}

impl BodyPolicy for SecureBodyConfig {
    type Error = SecureBodyError;

    #[inline(always)]
    fn max_body(&self) -> u64 {
        self.max_body
    }

    #[inline(always)]
    fn limits(&self) -> (u64, usize, bool) {
        (self.max_body, self.max_extension, self.strict_crlf)
    }

    #[inline(always)]
    fn trailer_line(&self, b: &[u8], p: usize, nc: usize) -> R<Option<(usize, usize, usize)>> {
        match scan_trl_line(&b[p..], nc, self) {
            Ok((n, col, eol)) => Ok(Some((col, p + eol, p + n))),
            Err(SE::Incomplete) => Ok(None),
            Err(e) => Err(e),
        }
    }

    #[inline(always)]
    fn scan_trailers_fast(&self, buf: &[u8], pos: usize, cnt: usize, lim: usize) -> Option<(usize, usize)> {
        if !self.strict_crlf || cnt != 0 {
            return None;
        }
        let s = buf.get(pos..)?;
        let (end, consumed) = scan_trailers_simd_with(s, self.max_trailers, self.max_trailer_line, secure_trailer_name_fast_ok)?;
        if pos + consumed >= lim {
            return None;
        }
        Some((pos + end, pos + consumed))
    }

    #[inline]
    fn framing_from_request_headers<'a, I>(&self, headers: I, version: u8) -> R<Framing>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>,
    {
        framing_from_secure_request_headers(headers.into_iter().map(IntoHeaderPair::into_header_pair), version, self)
    }

    #[inline]
    fn framing_from_response_headers<'a, I>(&self, headers: I, version: u8, code: u16, method: RequestMethod) -> R<Framing>
    where
        I: IntoIterator,
        I::Item: IntoHeaderPair<'a>,
    {
        framing_from_secure_response_headers(headers.into_iter().map(IntoHeaderPair::into_header_pair), version, code, method, self)
    }
}

/// Eager secure Content-Length decode: returns the first `content_length` bytes without copying.
#[inline(always)]
pub fn decode_secure_cl<'a>(buf: &'a [u8], cl: u64, c: &SC) -> R<&'a [u8]> {
    decode_cl_with_policy(buf, cl, c)
}

/// Eager secure chunked decode: calls `f` per chunk slice, validates trailers, and returns total consumed bytes.
#[inline(always)]
pub fn decode_secure_chunked_with<F: FnMut(&[u8])>(buf: &[u8], c: &SC, f: F) -> R<usize> {
    decode_chunked_with_policy(buf, c, f)
}

/// Eager secure chunked decode returning total `consumed` bytes and validated raw `trailers` slice.
#[inline(always)]
pub fn decode_secure_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &SC, f: F) -> R<DecodedChunked<'a>> {
    decode_chunked_with_trailers_policy(buf, c, f)
}

/// Single-pass eager secure chunked decode invoking `f` per chunk slice and `on_trailer` per validated [`Trailer`].
#[inline(always)]
pub fn decode_secure_chunked_with_trailer_cb<'a, F: FnMut(&'a [u8]), T: FnMut(Trailer<'a>)>(buf: &'a [u8], c: &SC, f: F, on_trailer: T) -> R<usize> {
    decode_chunked_with_trailer_cb_policy(buf, c, f, on_trailer)
}

/// One-shot in-place secure chunked decoder for a buffered `&mut [u8]` slice.
#[inline(always)]
pub fn decode_secure_chunked_in_place(buf: &mut [u8], c: &SC) -> R<InPlaceDecoded> {
    decode_chunked_in_place_policy(buf, c)
}

#[inline]
fn check_outbound_trailer(count: usize, name: &[u8], value: &[u8], cfg: &SC, allowlist: Option<&[&[u8]]>) -> Result<(), EncodeError> {
    if name.len() > 256 {
        return Err(EncodeError::InvalidTrailerName);
    }
    if count > cfg.max_trailers || name.len().saturating_add(2).saturating_add(value.len()) > cfg.max_trailer_line {
        return Err(EncodeError::ForbiddenTrailer);
    }
    if is_forbidden_trailer_fast(name) {
        return Err(EncodeError::ForbiddenTrailer);
    }
    if has_underscore(name) && (is_forbidden_trailer_obfuscated(name) || cfg.strict_no_underscores) {
        return Err(EncodeError::ForbiddenTrailer);
    }
    if let Some(allowed) = allowlist {
        if !allowed.iter().any(|&a| name.eq_ignore_ascii_case(a)) {
            return Err(EncodeError::ForbiddenTrailer);
        }
    }
    Ok(())
}

/// Writes the terminating chunk (`0\r\n`), RFC 9110 §6.5.1-checked trailer lines, and final `\r\n` into `out`.
///
/// Rejects forbidden trailers (including underscore-obfuscated forms), underscores (under default
/// [`SecureBodyConfig`]), invalid `tchar` names, control bytes in values, and configured trailer limits.
#[inline]
pub fn encode_chunk_end_with_trailers<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
    encode_chunk_end_with_trailers_config(trailers, &SC::new(), None, out)
}

/// Writes the terminating chunk and trailer lines checked against `cfg` (RFC 9110 §6.5.1) and optional `allowlist`.
///
/// Forbidden trailers are always rejected even if present in `allowlist`.
#[inline]
pub fn encode_chunk_end_with_trailers_config<'a, S: ByteSink + ?Sized>(trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, cfg: &SC, allowlist: Option<&[&[u8]]>, out: &mut S) -> Result<usize, EncodeError> {
    marbhttp_body::encode::encode_chunk_end_with_trailers_checked(trailers, out, |n, name, val| check_outbound_trailer(n, name, val, cfg, allowlist))
}

/// Outbound trailer security policy enforcing RFC 9110 §6.5.1 forbidden checks and an optional allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureEncodePolicy {
    config: SC,
    allowlist: Option<&'static [&'static [u8]]>,
}

impl SecureEncodePolicy {
    /// Creates a new outbound policy using `config` with no allowlist restriction.
    #[inline(always)]
    pub const fn new(config: SC) -> Self {
        Self { config, allowlist: None }
    }
    /// Restricts emitted trailer names (case-insensitively) to `allowlist` in addition to RFC 9110 §6.5.1 checks.
    #[inline(always)]
    pub const fn with_trailer_allowlist(mut self, allowlist: &'static [&'static [u8]]) -> Self {
        self.allowlist = Some(allowlist);
        self
    }
}

impl Default for SecureEncodePolicy {
    #[inline(always)]
    fn default() -> Self {
        Self::new(SC::new())
    }
}

impl marbhttp_body::EncodePolicy for SecureEncodePolicy {
    #[inline]
    fn check_trailer(&self, count: usize, name: &[u8], value: &[u8]) -> Result<(), EncodeError> {
        check_outbound_trailer(count, name, value, &self.config, self.allowlist)
    }
}

macro_rules! impl_secure_encoder_common {
    ($name:ident) => {
        impl $name {
            /// Restricts emitted trailer names (case-insensitively) to `allowlist` in addition to RFC 9110 §6.5.1 forbidden checks.
            #[inline(always)]
            pub const fn with_trailer_allowlist(self, allowlist: &'static [&'static [u8]]) -> Self {
                Self(self.0.set_policy(self.0.policy().with_trailer_allowlist(allowlist)))
            }
            /// Returns total unframed payload bytes written so far.
            #[inline(always)]
            pub const fn total_payload(&self) -> u64 {
                self.0.total_payload()
            }
            /// Returns total wire bytes written so far (including chunked framing overhead).
            #[inline(always)]
            pub const fn wire_written(&self) -> u64 {
                self.0.wire_written()
            }
            /// Returns `true` when the outbound body is complete.
            #[inline(always)]
            pub const fn is_finished(&self) -> bool {
                self.0.is_finished()
            }
            /// Finishes the body (writing `0\r\n\r\n` for chunked, or checking `Content-Length` completion).
            #[inline]
            pub fn finish<S: ByteSink + ?Sized>(&mut self, out: &mut S) -> Result<usize, EncodeError> {
                self.0.finish(out)
            }
            /// Finishes with RFC 9110 §6.5.1-checked trailer lines into `out`.
            #[inline]
            pub fn finish_with_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, out: &mut S) -> Result<usize, EncodeError> {
                self.0.finish_with_trailers(trailers, out)
            }
            /// Finishes with trailer lines checked against RFC 9110 §6.5.1 and runtime `allowlist`.
            #[inline]
            pub fn finish_with_allowed_trailers<'a, S: ByteSink + ?Sized>(&mut self, trailers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, allowlist: &[&[u8]], out: &mut S) -> Result<usize, EncodeError> {
                let cfg = self.0.policy().config;
                self.0.finish_with_trailers_checked(trailers, out, |n, name, val| check_outbound_trailer(n, name, val, &cfg, Some(allowlist)))
            }
        }
    };
}

/// Stateful, zero-allocation secure HTTP/1.1 chunked encoder enforcing RFC 9110 §6.5.1 forbidden trailer checks and optional allowlist.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChunkedEncoder(marbhttp_body::ChunkedEncoder<SecureEncodePolicy>);

/// Alias for [`ChunkedEncoder`].
pub type SecureChunkedEncoder = ChunkedEncoder;
impl_secure_encoder_common!(ChunkedEncoder);

impl ChunkedEncoder {
    /// Creates a new secure chunked encoder with default [`SecureBodyConfig`].
    #[inline(always)]
    pub const fn new() -> Self {
        Self::with_config(SC::new())
    }
    /// Creates a new secure chunked encoder enforcing `config`.
    #[inline(always)]
    pub const fn with_config(config: SC) -> Self {
        Self(marbhttp_body::ChunkedEncoder::with_policy(SecureEncodePolicy::new(config)))
    }
    /// Resets the encoder for reuse on a new message while preserving config and allowlist.
    #[inline(always)]
    pub fn reset(&mut self) {
        self.0.reset();
    }
    /// Frames `payload` as a zero-copy [`VectoredChunk`] without copying payload bytes.
    #[inline]
    pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
        self.0.frame_chunk(payload)
    }
    /// Encodes `data` as one chunk frame into `out`, returning wire bytes written.
    #[inline]
    pub fn write_chunk<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
        self.0.write_chunk(data, out)
    }
}

/// Unified, stack-allocated secure outbound HTTP/1.1 body encoder enforcing RFC 9110 §6.5.1 trailer policy and optional allowlist.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyEncoder(marbhttp_body::BodyEncoder<SecureEncodePolicy>);

/// Alias for [`BodyEncoder`].
pub type SecureBodyEncoder = BodyEncoder;
impl_secure_encoder_common!(BodyEncoder);

impl BodyEncoder {
    /// Creates a new unified secure body encoder for `framing` with default [`SecureBodyConfig`].
    #[inline(always)]
    pub const fn new(framing: Framing) -> Self {
        Self::with_config(framing, SC::new())
    }
    /// Creates a new unified secure body encoder for `framing` enforcing `config`.
    #[inline(always)]
    pub const fn with_config(framing: Framing, config: SC) -> Self {
        Self(marbhttp_body::BodyEncoder::with_policy(framing, SecureEncodePolicy::new(config)))
    }
    /// Resets the encoder for a new `framing` mode while preserving config and allowlist.
    #[inline(always)]
    pub fn reset(&mut self, framing: Framing) {
        self.0.reset(framing);
    }
    /// Returns the active [`Framing`] mode of this encoder.
    #[inline(always)]
    pub const fn framing(&self) -> Framing {
        self.0.framing()
    }
    /// Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written.
    #[inline]
    pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
        self.0.write(data, out)
    }
}
