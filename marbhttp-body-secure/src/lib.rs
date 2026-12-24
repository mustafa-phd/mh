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
    chunk_encoded_len, encode_chunk, encode_chunk_end, frame_chunk_vectored, frame_final_chunk_vectored, outbound_request_framing, outbound_response_framing, BodyPolicy, ByteSink, ClEncoder, DecodedChunked, DrainStep,
    EncodeError, Framing, InPlaceDecoded, InPlaceStep, IntoHeaderPair, RequestMethod, SinkOverflow, SliceSink, Step, Trailer, VectoredChunk,
};
use marbhttp_body::{
    decide_framing, decode_chunked_in_place_policy, decode_chunked_with_policy, decode_chunked_with_trailer_cb_policy, decode_chunked_with_trailers_policy, decode_cl_with_policy, response_has_no_body, scan_trailer_line,
    scan_trailers_fast_with, starts_with_crlf, swar_find_word_hit, BodyError as BE,
};
use marbhttp_header_secure::_swar::word_has_mask;
use marbhttp_header_secure::{trim_ows, value_control_free, FramingState, SecureConfig, SecureError, SecureOutcome as SO, SecureResponseOutcome as SRO, TE_TOKEN_CHARS};

use {Framing as SF, RequestMethod as RM, SecureBodyConfig as SC, SecureBodyError as SE};

type R<T> = Result<T, SE>;

marbhttp_body::define_body_error!(
    /// Errors returned by secure HTTP body decoders and trailer validators.
    SecureBodyError {
        /// Incomplete HTTP body.
        Incomplete => "incomplete HTTP body",
        /// Body exceeds configured maximum size.
        BodyTooLarge => "body exceeds configured maximum size",
        /// Malformed chunk size.
        MalformedChunkSize => "malformed chunk size",
        /// Chunk size overflow.
        ChunkSizeOverflow => "chunk size overflow",
        /// Malformed chunk extension.
        MalformedChunkExtension => "malformed chunk extension",
        /// Missing chunk terminator.
        MissingChunkTerminator => "missing chunk terminator",
        /// Malformed trailer.
        MalformedTrailer => "malformed trailer",
        /// Forbidden framing, routing, authentication, conditional, or range header in trailer (RFC 9110 §6.5.1).
        TrailerFramingHeader => "forbidden framing header in trailer",
        /// Underscore not allowed in trailer name.
        TrailerUnderscore => "underscore not allowed in trailer name",
        /// Malformed trailer header name.
        TrailerMalformedName => "malformed trailer header name",
        /// Malformed trailer header value.
        TrailerMalformedValue => "malformed trailer header value",
        /// Conflicting HTTP body framing headers.
        FramingConflict => "conflicting HTTP body framing headers",
        /// Malformed Content-Length header.
        MalformedContentLength => "malformed Content-Length header",
        /// Chunked framing overhead exceeds limit.
        OverheadTooLarge => "chunked framing overhead exceeds limit",
    }
);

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

marbhttp_body::define_config_builders!(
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

#[inline]
fn map_header_secure_error(e: SecureError) -> SE {
    match e {
        SecureError::MalformedContentLength => SE::MalformedContentLength,
        SecureError::ContentLengthTooLarge => SE::BodyTooLarge,
        _ => SE::FramingConflict,
    }
}

const FRAMING_HEADERS: &[&[u8]] = &[b"content-length", b"transfer-encoding", b"host", b"connection", b"http2-settings", b"upgrade"];

#[cold]
#[inline(never)]
fn validate_connection_tokens(val: &[u8]) -> R<()> {
    for part in val.split(|&b| b == b',') {
        let tok = trim_ows(part);
        if tok.is_empty() {
            continue;
        }
        let mut has_us = false;
        for &b in tok {
            if !TE_TOKEN_CHARS[b as usize] {
                return Err(SE::FramingConflict);
            }
            has_us |= b == b'_';
        }
        if has_us && matches_obfuscated(tok, &FRAMING_HEADERS[..3]) {
            return Err(SE::FramingConflict);
        }
    }
    Ok(())
}

#[inline]
fn framing_from_secure_pairs<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, response_status: Option<u16>, require_host: bool, default: SF, max_cl: u64, cfg: &SC) -> R<SF> {
    let scfg = SecureConfig::new().with_strict_no_underscores(cfg.strict_no_underscores).with_allow_te_list(cfg.allow_te_list).with_max_content_length(max_cl);
    let mut fs = if response_status.is_some() { FramingState::new_response(&scfg) } else { FramingState::new(&scfg) };
    let mut host_seen = false;
    for (name, val) in headers {
        if name.is_empty() {
            return Err(SE::FramingConflict);
        }
        let mut has_us = false;
        for &b in name {
            if !TE_TOKEN_CHARS[b as usize] {
                return Err(SE::FramingConflict);
            }
            has_us |= b == b'_';
        }
        if !value_control_free(val) {
            return Err(SE::FramingConflict);
        }
        if has_us && !cfg.strict_no_underscores && matches_obfuscated(name, FRAMING_HEADERS) {
            return Err(SE::FramingConflict);
        }
        if require_host && name.len() == 4 && name.eq_ignore_ascii_case(b"host") {
            host_seen = true;
        } else if name.len() == 10 && name.eq_ignore_ascii_case(b"connection") {
            validate_connection_tokens(val)?;
        }
        fs.header_pair(name, val, version);
        if let Some(e) = fs.error() {
            return Err(map_header_secure_error(e));
        }
    }
    let (cl, is_chunked) = fs.finish_framing(version, response_status).map_err(map_header_secure_error)?;
    if require_host && version == 1 && !host_seen {
        return Err(SE::FramingConflict);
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
    framing_from_secure_pairs(headers, version, None, false, default, cfg.max_body, cfg)
}

/// Decides secure request body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_request_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, cfg: &SC) -> R<SF> {
    framing_from_secure_pairs(headers, version, None, true, SF::NoBody, cfg.max_body, cfg)
}

/// Decides secure response body framing from raw `(name, value)` header pairs under `cfg`.
#[inline]
pub fn framing_from_secure_response_headers<'a>(headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, version: u8, code: u16, method: RM, cfg: &SC) -> R<SF> {
    if !(100..=999).contains(&code) {
        return Err(SE::FramingConflict);
    }
    let no_body = response_has_no_body(code, method);
    let f = framing_from_secure_pairs(headers, version, Some(code), false, SF::CloseDelimited, if no_body { u64::MAX } else { cfg.max_body }, cfg)?;
    if matches!(method, RM::Connect) && (200..300).contains(&code) && f != SF::CloseDelimited {
        return Err(SE::FramingConflict);
    }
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

// RFC 9110 §6.5.1 forbidden trailer field names (framing, hop-by-hop, routing, modifiers, conditionals, range, auth, cookies, response control data, representation framing).
const FORBIDDEN_TRAILERS: &[&[u8]] = &[
    b"te",
    b"age",
    b"via",
    b"date",
    b"host",
    b"vary",
    b"range",
    b"cookie",
    b"expect",
    b"pragma",
    b"expires",
    b"trailer",
    b"upgrade",
    b"warning",
    b"if-match",
    b"if-range",
    b"location",
    b"forwarded",
    b"connection",
    b"keep-alive",
    b"set-cookie",
    b"retry-after",
    b"content-type",
    b"max-forwards",
    b"authorization",
    b"cache-control",
    b"content-range",
    b"if-none-match",
    b"content-length",
    b"http2-settings",
    b"content-encoding",
    b"content-location",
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

#[cold]
#[inline(never)]
fn is_forbidden_trailer_match(name: &[u8]) -> bool {
    FORBIDDEN_TRAILERS.iter().any(|&lit| name.eq_ignore_ascii_case(lit))
}

/// O(1) first-byte + length bitmask prefilter for RFC 9110 §6.5.1 forbidden trailer names.
#[inline(always)]
fn is_forbidden_trailer_fast(name: &[u8]) -> bool {
    let len = name.len();
    len != 0 && len < 32 && ((FORBIDDEN_FIRST_LEN_MASK[(name[0] & 0x1F) as usize] >> len) & 1) != 0 && is_forbidden_trailer_match(name)
}

/// Checks if an underscore-containing `name` matches any target in `list` after stripping `_` and `-` (any input length).
#[cold]
#[inline(never)]
fn matches_obfuscated(name: &[u8], list: &[&[u8]]) -> bool {
    let mut buf = [0u8; 32];
    let mut len = 0usize;
    for &b in name {
        if b == b'_' || b == b'-' {
            continue;
        }
        if len >= buf.len() {
            return false;
        }
        buf[len] = b.to_ascii_lowercase();
        len += 1;
    }
    if len == 0 {
        return false;
    }
    let stripped = &buf[..len];
    list.iter().any(|&lit| {
        let mut i = 0usize;
        for &lb in lit {
            if lb == b'-' {
                continue;
            }
            if i >= stripped.len() || stripped[i] != lb {
                return false;
            }
            i += 1;
        }
        i == stripped.len()
    })
}

/// Forbidden check for underscore-obfuscated trailer names (handles combined `_`/`-` and >=32-byte names).
#[cold]
#[inline(never)]
fn is_forbidden_trailer_obfuscated(name: &[u8]) -> bool {
    matches_obfuscated(name, FORBIDDEN_TRAILERS)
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
    let mut i = swar_find_word_hit(v, |vw| (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI);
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
    fn trailer_limits(&self) -> (usize, usize) {
        (self.max_trailers, self.max_trailer_line)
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
        scan_trailers_fast_with(buf, pos, cnt, lim, self.strict_crlf, (self.max_trailers, self.max_trailer_line), secure_trailer_name_fast_ok)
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
fn check_outbound_trailer(count: usize, name: &[u8], value: &[u8], has_us: bool, cfg: &SC, allowlist: Option<&[&[u8]]>) -> Result<(), EncodeError> {
    if name.len() > 256 {
        return Err(EncodeError::InvalidTrailerName);
    }
    if count > cfg.max_trailers || name.len().saturating_add(2).saturating_add(value.len()) > cfg.max_trailer_line {
        return Err(EncodeError::ForbiddenTrailer);
    }
    if is_forbidden_trailer_fast(name) {
        return Err(EncodeError::ForbiddenTrailer);
    }
    if has_us && (is_forbidden_trailer_obfuscated(name) || cfg.strict_no_underscores) {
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
    marbhttp_body::encode::encode_chunk_end_with_trailers_checked(trailers, out, |n, name, val, has_us| check_outbound_trailer(n, name, val, has_us, cfg, allowlist))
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
    fn check_trailer(&self, count: usize, name: &[u8], value: &[u8], has_us: bool) -> Result<(), EncodeError> {
        check_outbound_trailer(count, name, value, has_us, &self.config, self.allowlist)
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
                self.0.finish_with_trailers_checked(trailers, out, |n, name, val, has_us| check_outbound_trailer(n, name, val, has_us, &cfg, Some(allowlist)))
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
    /// Frames the final `payload` coalesced with `0\r\n\r\n` as a zero-copy [`VectoredChunk`], marking the encoder finished.
    #[inline]
    pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
        self.0.frame_final_chunk(payload)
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
    /// Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] with default config.
    #[inline(always)]
    pub const fn for_response(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>) -> Result<Self, EncodeError> {
        Self::for_response_with_config(version, status, method, content_length, SC::new())
    }
    /// Derives RFC 9112 outbound response framing and constructs a secure [`BodyEncoder`] enforcing `config`.
    #[inline(always)]
    pub const fn for_response_with_config(version: u8, status: u16, method: RequestMethod, content_length: Option<u64>, config: SC) -> Result<Self, EncodeError> {
        match marbhttp_body::BodyEncoder::for_response_with_policy(version, status, method, content_length, SecureEncodePolicy::new(config)) {
            Ok(enc) => Ok(Self(enc)),
            Err(e) => Err(e),
        }
    }
    /// Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] with default config.
    #[inline(always)]
    pub const fn for_request(version: u8, content_length: Option<u64>, chunked: bool) -> Result<Self, EncodeError> {
        Self::for_request_with_config(version, content_length, chunked, SC::new())
    }
    /// Derives RFC 9112 outbound request framing and constructs a secure [`BodyEncoder`] enforcing `config`.
    #[inline(always)]
    pub const fn for_request_with_config(version: u8, content_length: Option<u64>, chunked: bool, config: SC) -> Result<Self, EncodeError> {
        match marbhttp_body::BodyEncoder::for_request_with_policy(version, content_length, chunked, SecureEncodePolicy::new(config)) {
            Ok(enc) => Ok(Self(enc)),
            Err(e) => Err(e),
        }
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
    /// Frames `payload` as a zero-copy [`VectoredChunk`] according to the active [`Framing`] mode.
    #[inline]
    pub fn frame_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
        self.0.frame_chunk(payload)
    }
    /// Frames the final `payload` as a zero-copy [`VectoredChunk`] (coalescing `0\r\n\r\n` when chunked) and marks the encoder finished.
    #[inline]
    pub fn frame_final_chunk<'a>(&mut self, payload: &'a [u8]) -> Result<VectoredChunk<'a>, EncodeError> {
        self.0.frame_final_chunk(payload)
    }
    /// Writes `data` into `out` according to the active [`Framing`] mode, returning wire bytes written.
    #[inline]
    pub fn write<S: ByteSink + ?Sized>(&mut self, data: &[u8], out: &mut S) -> Result<usize, EncodeError> {
        self.0.write(data, out)
    }
}
