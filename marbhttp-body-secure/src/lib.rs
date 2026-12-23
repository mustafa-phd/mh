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

pub use marbhttp_body::{
    chunk_encoded_len, encode_chunk, encode_chunk_end, encode_chunk_end_with_trailers, BodyEncoder, BodyPolicy, ByteSink, ChunkedEncoder, ClEncoder, DecodedChunked, EncodeError, Framing, InPlaceDecoded, InPlaceStep,
    IntoHeaderPair, RequestMethod, SinkOverflow, SliceSink, Step, Trailer,
};
use marbhttp_body::{
    decode_chunked_in_place_policy, decode_chunked_with_policy, decode_chunked_with_trailer_cb_policy, decode_chunked_with_trailers_policy, decode_cl_with_policy, response_has_no_body, scan_trailer_line,
    scan_trailers_simd_with, BodyError as BE,
};
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17, NAME_HOST};
use marbhttp_header_secure::{normalized_eq_security, stripped_eq_security, value_control_free, FramingState, SecureConfig, SecureError, SecureOutcome as SO, SecureResponseOutcome as SRO, TE_TOKEN_CHARS};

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

/// Secure-by-default body decoding limits.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureBodyConfig {
    /// Maximum decoded body size in bytes (default: 16 MiB).
    pub max_body: u64,
    /// Maximum chunk-extension byte length (default: 1024).
    pub max_extension: usize,
    /// Require strict `\r\n` line terminators (default: `true`).
    pub strict_crlf: bool,
    /// Reject underscores `_` in trailer and raw header names (default: `true`).
    pub strict_no_underscores: bool,
    /// Maximum number of trailer header lines (default: 64).
    pub max_trailers: usize,
    /// Maximum byte length of a single trailer line (default: 8192).
    pub max_trailer_line: usize,
    /// Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).
    pub allow_te_list: bool,
}

impl SecureBodyConfig {
    /// Creates a new configuration with secure defaults.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { max_body: 16 * 1024 * 1024, max_extension: 1024, strict_crlf: true, strict_no_underscores: true, max_trailers: 64, max_trailer_line: 8192, allow_te_list: false }
    }
    /// Maximum decoded body size in bytes (default: 16 MiB).
    #[inline(always)]
    pub const fn with_max_body(mut self, max_body: u64) -> Self {
        self.max_body = max_body;
        self
    }
    /// Maximum chunk-extension byte length (default: 1024).
    #[inline(always)]
    pub const fn with_max_extension(mut self, max_extension: usize) -> Self {
        self.max_extension = max_extension;
        self
    }
    /// Require strict `\r\n` line terminators (default: `true`).
    #[inline(always)]
    pub const fn with_strict_crlf(mut self, strict_crlf: bool) -> Self {
        self.strict_crlf = strict_crlf;
        self
    }
    /// Reject underscores `_` in trailer and raw header names (default: `true`).
    #[inline(always)]
    pub const fn with_strict_no_underscores(mut self, strict_no_underscores: bool) -> Self {
        self.strict_no_underscores = strict_no_underscores;
        self
    }
    /// Maximum number of trailer header lines (default: 64).
    #[inline(always)]
    pub const fn with_max_trailers(mut self, max_trailers: usize) -> Self {
        self.max_trailers = max_trailers;
        self
    }
    /// Maximum byte length of a single trailer line (default: 8192).
    #[inline(always)]
    pub const fn with_max_trailer_line(mut self, max_trailer_line: usize) -> Self {
        self.max_trailer_line = max_trailer_line;
        self
    }
    /// Accept RFC 9112 stacked `Transfer-Encoding` lists ending in a single `chunked` (default: `false`).
    #[inline(always)]
    pub const fn with_allow_te_list(mut self, allow_te_list: bool) -> Self {
        self.allow_te_list = allow_te_list;
        self
    }
}

impl Default for SecureBodyConfig {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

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
fn decide(cl: Option<u64>, ch: bool, def: SF) -> R<SF> {
    match (ch, cl) {
        (true, Some(_)) => Err(SE::FramingConflict),
        (true, None) => Ok(SF::Chunked),
        (false, c) => Ok(c.map_or(def, SF::ContentLength)),
    }
}

#[inline(always)]
fn map_secure_error(e: SecureError) -> SE {
    match e {
        SecureError::MalformedContentLength => SE::MalformedContentLength,
        SecureError::ContentLengthTooLarge => SE::BodyTooLarge,
        _ => SE::FramingConflict,
    }
}

#[inline]
fn framing_from_secure_pairs<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, response_status: Option<u16>, default: SF, cfg: &SC) -> R<SF> {
    let scfg = SecureConfig::new().with_strict_no_underscores(cfg.strict_no_underscores).with_allow_te_list(cfg.allow_te_list).with_strict_crlf(cfg.strict_crlf).with_max_content_length(u64::MAX);
    let mut fr = if response_status.is_some() { FramingState::new_response(&scfg) } else { FramingState::new(&scfg) };
    for (name, val) in headers {
        fr.header_pair(name, val, version);
        if let Some(e) = fr.error() {
            return Err(map_secure_error(e));
        }
        if !name.iter().all(|&b| TE_TOKEN_CHARS[b as usize]) || !value_control_free(val) {
            return Err(SE::FramingConflict);
        }
    }
    let (cl, is_chunked) = fr.finish_framing(version, response_status).map_err(map_secure_error)?;
    decide(cl, is_chunked, default)
}

/// Decides secure request body framing from a validated [`SecureOutcome`](marbhttp_header_secure::SecureOutcome).
#[inline]
pub fn framing_from_secure_outcome(o: &SO) -> R<SF> {
    decide(o.content_length, o.is_chunked, SF::NoBody)
}

/// Decides secure response body framing from Content-Length, chunked flag, status code, and originating [`RequestMethod`].
#[inline]
pub fn framing_from_secure_response(cl: Option<u64>, ch: bool, st: u16, m: RM) -> R<SF> {
    if response_has_no_body(st, m) {
        Ok(SF::NoBody)
    } else {
        decide(cl, ch, SF::CloseDelimited)
    }
}

/// Decides secure response body framing from a validated [`SecureResponseOutcome`](marbhttp_header_secure::SecureResponseOutcome) and originating [`RequestMethod`].
#[inline]
pub fn framing_from_secure_response_outcome(o: &SRO, m: RM) -> R<SF> {
    framing_from_secure_response(o.content_length, o.is_chunked, o.code, m)
}

/// Decides secure body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, default: SF, cfg: &SC) -> R<SF> {
    framing_from_secure_pairs(headers, version, None, default, cfg)
}

/// Decides secure request body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_request_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, cfg: &SC) -> R<SF> {
    framing_from_secure_pairs(headers, version, None, SF::NoBody, cfg)
}

/// Decides secure response body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_response_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, code: u16, method: RM, cfg: &SC) -> R<SF> {
    let f = framing_from_secure_pairs(headers, version, Some(code), SF::CloseDelimited, cfg)?;
    Ok(if response_has_no_body(code, method) { SF::NoBody } else { f })
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_0X60: u64 = 0x6060_6060_6060_6060;
const TCHAR_NO_UNDERSCORE: [bool; 256] = {
    let mut t = TE_TOKEN_CHARS;
    t[b'_' as usize] = false;
    t
};

/// RFC 9110 §6.5.1 forbidden trailer field names (framing, hop-by-hop, routing, modifiers, conditionals, range, auth, cookies, representation framing).
const FORBIDDEN_TRAILERS: &[&[u8]] = &[
    b"te",
    b"host",
    b"range",
    b"cookie",
    b"expect",
    b"pragma",
    b"trailer",
    b"upgrade",
    b"if-match",
    b"if-range",
    b"connection",
    b"keep-alive",
    b"set-cookie",
    b"content-type",
    b"max-forwards",
    b"authorization",
    b"cache-control",
    b"content-range",
    b"if-none-match",
    b"content-length",
    b"http2-settings",
    b"content-encoding",
    b"proxy-connection",
    b"www-authenticate",
    b"if-modified-since",
    b"transfer-encoding",
    b"proxy-authenticate",
    b"authentication-info",
    b"if-unmodified-since",
    b"proxy-authorization",
    b"proxy-authentication-info",
];

/// Bitmask of forbidden trailer lengths (`len` -> bit `len`) indexed by `first_byte & 0x1F`.
const FORBIDDEN_FIRST_LEN_MASK: [u32; 32] = {
    let mut t = [0u32; 32];
    let mut i = 0usize;
    while i < FORBIDDEN_TRAILERS.len() {
        let s = FORBIDDEN_TRAILERS[i];
        t[(s[0] & 0x1F) as usize] |= 1u32 << s.len();
        i += 1;
    }
    t
};

/// O(1) first-byte + length bitmask prefilter for RFC 9110 §6.5.1 forbidden trailer names.
#[inline(always)]
fn is_forbidden_trailer_fast(name: &[u8]) -> bool {
    let len = name.len();
    if len == 0 || len >= 32 || ((FORBIDDEN_FIRST_LEN_MASK[(name[0] & 0x1F) as usize] >> len) & 1) == 0 {
        return false;
    }
    is_forbidden_trailer_match(name)
}

#[cold]
#[inline(never)]
fn is_forbidden_trailer_match(name: &[u8]) -> bool {
    match (name.len(), name[0] | 0x20) {
        (2, b't') => name.eq_ignore_ascii_case(b"te"),
        (4, b'h') => ((u32::from_le_bytes([name[0], name[1], name[2], name[3]]) as u64) | 0x2020_2020) == NAME_HOST,
        (5, b'r') => name.eq_ignore_ascii_case(b"range"),
        (6, b'c') => name.eq_ignore_ascii_case(b"cookie"),
        (6, b'e') => name.eq_ignore_ascii_case(b"expect"),
        (6, b'p') => name.eq_ignore_ascii_case(b"pragma"),
        (7, b't') => name.eq_ignore_ascii_case(b"trailer"),
        (7, b'u') => name.eq_ignore_ascii_case(b"upgrade"),
        (8, b'i') => name.eq_ignore_ascii_case(b"if-match") || name.eq_ignore_ascii_case(b"if-range"),
        (10, b'c') => name.eq_ignore_ascii_case(b"connection"),
        (10, b'k') => name.eq_ignore_ascii_case(b"keep-alive"),
        (10, b's') => name.eq_ignore_ascii_case(b"set-cookie"),
        (12, b'c') => name.eq_ignore_ascii_case(b"content-type"),
        (12, b'm') => name.eq_ignore_ascii_case(b"max-forwards"),
        (13, b'a') => name.eq_ignore_ascii_case(b"authorization"),
        (13, b'c') => name.eq_ignore_ascii_case(b"cache-control") || name.eq_ignore_ascii_case(b"content-range"),
        (13, b'i') => name.eq_ignore_ascii_case(b"if-none-match"),
        (14, b'c') => is_content_length_14(name),
        (14, b'h') => name.eq_ignore_ascii_case(b"http2-settings"),
        (16, b'c') => name.eq_ignore_ascii_case(b"content-encoding"),
        (16, b'p') => name.eq_ignore_ascii_case(b"proxy-connection"),
        (16, b'w') => name.eq_ignore_ascii_case(b"www-authenticate"),
        (17, b'i') => name.eq_ignore_ascii_case(b"if-modified-since"),
        (17, b't') => is_transfer_encoding_17(name),
        (18, b'p') => name.eq_ignore_ascii_case(b"proxy-authenticate"),
        (19, b'a') => name.eq_ignore_ascii_case(b"authentication-info"),
        (19, b'i') => name.eq_ignore_ascii_case(b"if-unmodified-since"),
        (19, b'p') => name.eq_ignore_ascii_case(b"proxy-authorization"),
        (25, b'p') => name.eq_ignore_ascii_case(b"proxy-authentication-info"),
        _ => false,
    }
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
    if name.contains(&b'_') {
        if FORBIDDEN_TRAILERS.iter().any(|&t| normalized_eq_security(name, t) || stripped_eq_security(name, t)) {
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

/// Leaf 8-byte GPR SWAR scan for trailer value EOL; returns `usize::MAX` on missing EOL or CTL byte.
#[inline(always)]
fn scan_trl_val(v: &[u8]) -> usize {
    let (chunks, _) = v.as_chunks::<8>();
    let mut i = 0usize;
    for chunk in chunks {
        let vw = u64::from_le_bytes(*chunk);
        let ctrl = (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI;
        if ctrl != 0 {
            i += (ctrl.trailing_zeros() >> 3) as usize;
            break;
        }
        i += 8;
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
    let after = if eol + 1 < s.len() && s[eol] == b'\r' && s[eol + 1] == b'\n' {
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
    name.len() <= 256 && !is_forbidden_trailer_fast(name) && !name.contains(&b'_')
}

/// Validates a raw trailer block against all [`SecureBodyConfig`] rules.
#[inline]
pub fn validate_trailers(raw: &[u8], c: &SC) -> R<()> {
    let (mut rem, mut left) = (raw, c.max_trailers);
    if c.strict_crlf && raw.len() <= c.max_trailer_line {
        while !rem.is_empty() {
            if left == 0 {
                return Err(SE::MalformedTrailer);
            }
            left -= 1;
            let col = scan_trl_name(&rem[..rem.len().min(257)]);
            if col == 0 || col > 256 || col >= rem.len() || rem[col] != b':' {
                let n = scan_and_validate_trailer_line_slow(rem, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0;
                rem = &rem[n..];
                continue;
            }
            let rel_eol = scan_trl_val(&rem[col + 1..]);
            if rel_eol == usize::MAX {
                let n = scan_and_validate_trailer_line_slow(rem, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0;
                rem = &rem[n..];
                continue;
            }
            let eol = col + 1 + rel_eol;
            if eol + 1 >= rem.len() || rem[eol] != b'\r' || rem[eol + 1] != b'\n' {
                let n = scan_and_validate_trailer_line_slow(rem, c).map_err(|e| if e == SE::Incomplete { SE::MalformedTrailer } else { e })?.0;
                rem = &rem[n..];
                continue;
            }
            if is_forbidden_trailer_fast(&rem[..col]) {
                return Err(SE::TrailerFramingHeader);
            }
            rem = &rem[eol + 2..];
        }
        return Ok(());
    }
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
