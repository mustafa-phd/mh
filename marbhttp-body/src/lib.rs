//! marbhttp-body: body decoder for marbhttp-header ONLY.
//! Tight coupling is the point: it takes marbhttp-header types (a
//! parsed `Request` with spans, or a framing decided from
//! those spans) and the original buffer, and NEVER re-parses
//! headers, never re-searches for Content-Length /
//! Transfer-Encoding, never copies body bytes. CL bodies are
//! slices; chunked bodies are chunk-data slices yielded one
//! frame at a time. This is the syntax-level body path,
//! analogous to Normal head: it checks framing shape (exact
//! lengths, chunk grammar, terminators, extension limits) but
//! NOT secure policy (trailer framing headers, cumulative
//! secure limits beyond max_body, underscore/tchar trailers):
//! those live only in marbhttp-body-secure. Zero runtime
//! dependencies, no_std-capable (`core::error::Error` is
//! implemented unconditionally).
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
use marbhttp_header::span::{RequestN, ResponseN};
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17};

/// Lookup table mapping ASCII byte -> hex value (0..=15) or 0xFF for non-hex.
const HEX_LUT: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut b = b'0';
    while b <= b'9' { t[b as usize] = b - b'0'; b += 1; }
    let mut b = b'a';
    while b <= b'f' { t[b as usize] = b - b'a' + 10; b += 1; }
    let mut b = b'A';
    while b <= b'F' { t[b as usize] = b - b'A' + 10; b += 1; }
    t
};

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_CR: u64 = 0x0D0D_0D0D_0D0D_0D0D;
const SWAR_LF: u64 = 0x0A0A_0A0A_0A0A_0A0A;
const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;

#[inline(always)]
fn swar_eq_mask(w: u64, pat: u64) -> u64 {
    let x = w ^ pat;
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

/// SWAR 8-byte scan for the first `\r` (0x0D) or `\n` (0x0A) byte in `s`,
/// and (when `FIND_COLON` is true) the first `:` byte preceding it.
/// Returns `(eol_pos, colon_pos)` with `usize::MAX` for any unfound position.
/// Uses only safe Rust (`#![forbid(unsafe_code)]`).
#[inline(always)]
fn scan_eol_and_colon<const FIND_COLON: bool>(s: &[u8]) -> (usize, usize) {
    let mut colon_pos = usize::MAX;
    let (chunks, rem) = s.as_chunks::<8>();
    let mut idx = 0usize;
    if FIND_COLON {
        // Phase 1: scan 8-byte words for ':', '\r', or '\n' to find colon before EOL.
        while idx < chunks.len() {
            let w = u64::from_le_bytes(chunks[idx]);
            let eol_hit = swar_eq_mask(w, SWAR_CR) | swar_eq_mask(w, SWAR_LF);
            let col_hit = swar_eq_mask(w, SWAR_COLON);
            if (col_hit | eol_hit) != 0 {
                let base = idx * 8;
                if col_hit != 0 && (eol_hit == 0 || col_hit.trailing_zeros() < eol_hit.trailing_zeros()) {
                    colon_pos = base + (col_hit.trailing_zeros() >> 3) as usize;
                }
                if eol_hit != 0 {
                    return (base + (eol_hit.trailing_zeros() >> 3) as usize, colon_pos);
                }
                idx += 1;
                break;
            }
            idx += 1;
        }
    }
    // Phase 2 (or sole phase when !FIND_COLON): EOL-only SWAR loop.
    while idx < chunks.len() {
        let w = u64::from_le_bytes(chunks[idx]);
        let eol_hit = swar_eq_mask(w, SWAR_CR) | swar_eq_mask(w, SWAR_LF);
        if eol_hit != 0 {
            return (idx * 8 + (eol_hit.trailing_zeros() >> 3) as usize, colon_pos);
        }
        idx += 1;
    }
    let base = chunks.len() * 8;
    for (i, &b) in rem.iter().enumerate() {
        let off = base + i;
        if b == b'\r' || b == b'\n' {
            return (off, colon_pos);
        }
        if FIND_COLON && colon_pos == usize::MAX && b == b':' {
            colon_pos = off;
        }
    }
    (usize::MAX, colon_pos)
}

#[inline]
fn find_crlf_byte(s: &[u8]) -> Option<usize> {
    let (eol, _) = scan_eol_and_colon::<false>(s);
    (eol != usize::MAX).then_some(eol)
}

/// Errors from the body decoder. Granular like
/// SecureError: a caller can count rejections by variant.
/// `Incomplete` is Partial, not a truncated body silently
/// accepted: the caller must supply more bytes and retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError { Incomplete, MalformedChunkSize, ChunkSizeOverflow, MalformedChunkExtension, MissingChunkTerminator, MalformedTrailer, BodyTooLarge, MalformedContentLength, FramingConflict, OverheadTooLarge }
impl core::fmt::Display for BodyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            BodyError::Incomplete => "incomplete HTTP body",
            BodyError::MalformedChunkSize => "malformed chunk size",
            BodyError::ChunkSizeOverflow => "chunk size overflow",
            BodyError::MalformedChunkExtension => "malformed chunk extension",
            BodyError::MissingChunkTerminator => "missing chunk terminator",
            BodyError::MalformedTrailer => "malformed trailer",
            BodyError::BodyTooLarge => "body exceeds configured maximum size",
            BodyError::MalformedContentLength => "malformed Content-Length header",
            BodyError::FramingConflict => "conflicting HTTP body framing headers",
            BodyError::OverheadTooLarge => "chunked framing overhead exceeds limit",
        })
    }
}
impl core::error::Error for BodyError {}
/// HTTP request method category relevant to RFC 9112 section 6.3 response
/// body framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestMethod {
    /// Any method other than `HEAD` or `CONNECT`.
    Other,
    /// `HEAD` — responses never carry a message body.
    Head,
    /// `CONNECT` — `2xx` responses establish a tunnel and carry no body;
    /// non-`2xx` responses follow normal framing rules.
    Connect,
}
impl RequestMethod {
    /// Classifies a case-sensitive HTTP method token per RFC 9110.
    #[inline(always)]
    pub const fn from_bytes(method: &[u8]) -> Self {
        match method {
            b"HEAD" => RequestMethod::Head,
            b"CONNECT" => RequestMethod::Connect,
            _ => RequestMethod::Other,
        }
    }
}
/// Framing decided from an already-parsed head, without
/// re-parsing: the caller (or `framing_from_request` /
/// `framing_from_response`) scans the parsed spans once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing { NoBody, ContentLength(u64), Chunked, CloseDelimited }
/// Limits for body decoding. Defaults are secure-by-default,
/// not unlimited: max_body 16 MiB (heads are 64 KiB by default
/// in secure mode, but bodies legitimately exceed heads; 16 MiB
/// bounds decode work and downstream allocation while fitting
/// typical API bodies), max_extension 1024 bytes (chunk
/// extensions are metadata, not data; longer is rejected, not
/// silently truncated), strict CRLF (bare LF line endings are
/// rejected; opt out only for a peer you control). Prefer
/// constructing via [`BodyConfig::new()`] and `with_*` builder
/// methods rather than exhaustive struct literals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyConfig { pub max_body: u64, pub max_extension: usize, pub strict_crlf: bool, pub max_trailers: usize, pub max_trailer_line: usize }
#[doc(hidden)]
#[macro_export]
macro_rules! _body_config_setters {
    ($($(#[$doc:meta])* $fn_name:ident($field:ident: $ty:ty)),* $(,)?) => {
        $(
            $(#[$doc])*
            #[inline(always)]
            pub const fn $fn_name(mut self, $field: $ty) -> Self {
                self.$field = $field;
                self
            }
        )*
    };
}
impl BodyConfig {
    /// Creates a `BodyConfig` with the default secure-by-default limits.
    #[inline(always)]
    pub const fn new() -> Self {
        BodyConfig {
            max_body: 16 * 1024 * 1024,
            max_extension: 1024,
            strict_crlf: true,
            max_trailers: 64,
            max_trailer_line: 8192,
        }
    }
    _body_config_setters!(
        /// Sets the maximum decoded body length in bytes.
        with_max_body(max_body: u64),
        /// Sets the maximum chunk extension (and BWS) length in bytes.
        with_max_extension(max_extension: usize),
        /// Enables or disables strict CRLF line ending enforcement.
        with_strict_crlf(strict_crlf: bool),
        /// Sets the maximum number of trailer lines allowed.
        with_max_trailers(max_trailers: usize),
        /// Sets the maximum length in bytes of a single trailer line.
        with_max_trailer_line(max_trailer_line: usize),
    );
}
impl Default for BodyConfig {
    #[inline(always)]
    fn default() -> Self { Self::new() }
}
/// One body frame from the pull API. `Data` is a zero-copy
/// slice of the caller's buffer; `End` means the body is
/// complete, with the raw trailer block (empty for CL bodies
/// and for chunked bodies without trailers; the final blank
/// CRLF is consumed, not included).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> { Data(&'a [u8]), End { trailers: &'a [u8] } }

/// One step from the explicit-advance pull API (`step()`).
///
/// Every non-fatal outcome carries the exact number of input bytes `consumed`
/// from the slice passed to `step()`, so callers always advance their buffer
/// cursor by `consumed` without querying side-channel state, and `?` exits
/// only on fatal protocol errors.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<'a> {
    /// Zero-copy slice of decoded body bytes, plus total input bytes consumed
    /// (including any framing bytes parsed on this step).
    Data { data: &'a [u8], consumed: usize },
    /// The body is complete, with the raw trailer block (empty for CL bodies
    /// and for chunked bodies without trailers; the final blank CRLF is
    /// consumed, not included) and total input bytes consumed.
    End { trailers: &'a [u8], consumed: usize },
    /// More input bytes are needed. Callers MUST still advance their buffer
    /// cursor by `consumed` (which may be non-zero if framing bytes were
    /// absorbed into decoder state), append more bytes, and call `step()` again.
    Incomplete { consumed: usize },
}

/// Error returned by [`consume_crlf`] when a line terminator is missing or malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlfError {
    /// Need more bytes (empty input or trailing `\r` at end of slice).
    Incomplete,
    /// Invalid terminator (bare `\r` followed by non-`\n`, bare `\n` in strict
    /// mode, or any non-line-ending byte).
    Invalid,
}
impl core::fmt::Display for CrlfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            CrlfError::Incomplete => "incomplete CRLF line terminator",
            CrlfError::Invalid => "invalid CRLF line terminator",
        })
    }
}
impl core::error::Error for CrlfError {}

#[cold]
#[inline(never)]
fn consume_crlf_slow(s: &[u8], strict_crlf: bool) -> Result<&[u8], CrlfError> {
    if s.is_empty() {
        return Err(CrlfError::Incomplete);
    }
    if s[0] == b'\r' {
        if s.len() < 2 {
            Err(CrlfError::Incomplete)
        } else {
            Err(CrlfError::Invalid)
        }
    } else if !strict_crlf && s[0] == b'\n' {
        Ok(&s[1..])
    } else {
        Err(CrlfError::Invalid)
    }
}

/// Shared CRLF / non-strict LF terminator helper used across `marbhttp-body`
/// and `marbhttp-body-secure`. Returns the remaining unconsumed slice on
/// success (`Result<&[u8], CrlfError>` is 16 bytes via niche optimization and
/// returns in registers without stack sret).
#[inline(always)]
pub fn consume_crlf(s: &[u8], strict_crlf: bool) -> Result<&[u8], CrlfError> {
    if s.len() >= 2 && s[0] == b'\r' && s[1] == b'\n' {
        return Ok(&s[2..]);
    }
    consume_crlf_slow(s, strict_crlf)
}

/// CL body, buffered: returns exactly the first `content_length`
/// bytes. Short buffer is Incomplete (never a truncated body);
/// content_length above max_body is BodyTooLarge before any
/// byte is returned; extra bytes after the body (pipelined
/// input) are the caller's, not an error.
#[inline(always)]
pub fn decode_cl<'a>(buf: &'a [u8], content_length: u64, config: &BodyConfig) -> Result<&'a [u8], BodyError> {
    if content_length > config.max_body { return Err(BodyError::BodyTooLarge); }
    let n = usize::try_from(content_length).map_err(|_| BodyError::BodyTooLarge)?;
    match buf.get(..n) {
        Some(s) => Ok(s),
        None => Err(BodyError::Incomplete),
    }
}

/// Handles BWS, `;ext`, non-strict LF, and error cases starting from byte index `i`
/// where `size` has already been parsed from `1..=16` hex digits.
#[inline(never)]
fn parse_chunk_size_after_hex(s: &[u8], mut i: usize, size: u64, max_extension: usize, strict_crlf: bool) -> Result<(u64, &[u8]), BodyError> {
    let total = s.len();
    if s[i] == b' ' || s[i] == b'\t' {
        let bws = i;
        let max_bws = bws.saturating_add(max_extension);
        let bws_end = total.min(max_bws);
        while i < bws_end && (s[i] == b' ' || s[i] == b'\t') { i += 1; }
        if i >= total { return Err(BodyError::Incomplete); }
        if s[i] == b' ' || s[i] == b'\t' { return Err(BodyError::MalformedChunkSize); }
    }
    if s[i] == b';' {
        let ext_start = i + 1;
        let max_j = ext_start.saturating_add(max_extension);
        let scan_end = total.min(max_j);
        let mut j = ext_start;
        while j < scan_end {
            let eb = s[j];
            if eb == b'\r' || eb == b'\n' { break; }
            if !(eb == 9 || eb > 31) || eb == 127 { return Err(BodyError::MalformedChunkExtension); }
            j += 1;
        }
        if j >= total { return Err(BodyError::Incomplete); }
        if s[j] != b'\r' && s[j] != b'\n' { return Err(BodyError::MalformedChunkExtension); }
        i = j;
    }
    match consume_crlf(&s[i..], strict_crlf) {
        Ok(rest) => Ok((size, rest)),
        Err(CrlfError::Incomplete) => Err(BodyError::Incomplete),
        Err(CrlfError::Invalid) => Err(BodyError::MalformedChunkSize),
    }
}

/// Non-cold out-of-line continuation for 5-16 hex-digit chunk sizes (64 KiB+),
/// BWS, `;ext`, non-strict LF, and errors. Resumes from `1 <= i <= 16`
/// already-parsed hex digits without re-scanning `s[..i]`.
#[inline(never)]
fn parse_chunk_size_continue(
    s: &[u8],
    mut i: usize,
    mut size: u64,
    max_extension: usize,
    strict_crlf: bool,
) -> Result<(u64, &[u8]), BodyError> {
    let limit = s.len().min(17);
    while i < limit {
        let b = s[i];
        let d = HEX_LUT[b as usize];
        if d != 0xFF {
            if i == 16 {
                return Err(BodyError::ChunkSizeOverflow);
            }
            size = (size << 4) | (d as u64);
            i += 1;
            continue;
        }
        if b == b'\r' {
            return match s.get(i + 1) {
                Some(&b'\n') => Ok((size, &s[i + 2..])),
                None => Err(BodyError::Incomplete),
                Some(_) => Err(BodyError::MalformedChunkSize),
            };
        }
        return parse_chunk_size_after_hex(s, i, size, max_extension, strict_crlf);
    }
    Err(BodyError::Incomplete)
}

/// Cold entry for short buffers (`s.len() < 5`): validates `s[0]` and delegates
/// to `parse_chunk_size_continue` without duplicating the continuation loop.
#[cold]
#[inline(never)]
fn parse_chunk_size_slice_short(s: &[u8], max_extension: usize, strict_crlf: bool) -> Result<(u64, &[u8]), BodyError> {
    if s.is_empty() {
        return Err(BodyError::Incomplete);
    }
    let d0 = HEX_LUT[s[0] as usize];
    if d0 == 0xFF {
        return Err(BodyError::MalformedChunkSize);
    }
    parse_chunk_size_continue(s, 1, d0 as u64, max_extension, strict_crlf)
}

#[inline(always)]
fn parse_chunk_size_slice(s: &[u8], max_extension: usize, strict_crlf: bool) -> Result<(u64, &[u8]), BodyError> {
    if s.len() >= 5 {
        let d0 = HEX_LUT[s[0] as usize];
        if d0 == 0xFF {
            return Err(BodyError::MalformedChunkSize);
        }
        let b1 = s[1];
        let d1 = HEX_LUT[b1 as usize];
        if d1 == 0xFF {
            if b1 == b'\r' && s[2] == b'\n' {
                return Ok((d0 as u64, &s[3..]));
            }
            return parse_chunk_size_after_hex(s, 1, d0 as u64, max_extension, strict_crlf);
        }
        let v1 = ((d0 as u64) << 4) | (d1 as u64);
        let b2 = s[2];
        let d2 = HEX_LUT[b2 as usize];
        if d2 == 0xFF {
            if b2 == b'\r' && s[3] == b'\n' {
                return Ok((v1, &s[4..]));
            }
            return parse_chunk_size_after_hex(s, 2, v1, max_extension, strict_crlf);
        }
        let v2 = (v1 << 4) | (d2 as u64);
        let b3 = s[3];
        let d3 = HEX_LUT[b3 as usize];
        if d3 == 0xFF {
            if b3 == b'\r' && s[4] == b'\n' {
                return Ok((v2, &s[5..]));
            }
            return parse_chunk_size_after_hex(s, 3, v2, max_extension, strict_crlf);
        }
        let v3 = (v2 << 4) | (d3 as u64);
        let b4 = s[4];
        let d4 = HEX_LUT[b4 as usize];
        if d4 == 0xFF {
            if b4 == b'\r' && s.len() >= 6 && s[5] == b'\n' {
                return Ok((v3, &s[6..]));
            }
            return parse_chunk_size_after_hex(s, 4, v3, max_extension, strict_crlf);
        }
        return parse_chunk_size_continue(s, 5, (v3 << 4) | (d4 as u64), max_extension, strict_crlf);
    }
    parse_chunk_size_slice_short(s, max_extension, strict_crlf)
}

/// One chunk-size line, parsed from `buf` starting at `pos`.
/// Returns (size, data_start) where data_start is the offset of
/// the first data byte. Hex only, 1-16 digits; 17+ digits or a
/// u64 overflow is ChunkSizeOverflow; a non-hex byte, a space
/// inside the number, or a bad line ending is
/// MalformedChunkSize; an extension longer than max_extension is
/// MalformedChunkExtension. Shared by the buffered decoder,
/// the pull decoder, and (through marbhttp-body) the secure
/// decoder: one scanner, one verdict, no fork.
#[inline(always)]
pub fn parse_chunk_size_line(buf: &[u8], pos: usize, config: &BodyConfig) -> Result<(u64, usize), BodyError> {
    let s = buf.get(pos..).ok_or(BodyError::Incomplete)?;
    let (size, rest) = parse_chunk_size_slice(s, config.max_extension, config.strict_crlf)?;
    Ok((size, pos + (s.len() - rest.len())))
}

#[inline]
pub fn line_end(buf: &[u8], pos: usize, strict_crlf: bool) -> Result<Option<usize>, BodyError> {
    let s = match buf.get(pos..) {
        Some(s) => s,
        None => return Ok(None),
    };
    let rel = match find_crlf_byte(s) {
        Some(r) => r,
        None => return Ok(None),
    };
    match consume_crlf(&s[rel..], strict_crlf) {
        Ok(rest) => Ok(Some(buf.len() - rest.len())),
        Err(CrlfError::Incomplete) => Ok(None),
        Err(CrlfError::Invalid) => Err(BodyError::MalformedTrailer),
    }
}
/// One trailer line, shared by the buffered decoder, the pull
/// decoder, and the secure trailer validator: the line end is
/// stripped exactly (CRLF -> after - 2, lone LF -> after - 1),
/// the line must fit max_trailer_line and contain a colon with
/// a non-empty name. Returns None when the line has no
/// terminator yet; callers map that to Incomplete (decoders,
/// truncated input) or MalformedTrailer (validators, complete
/// block). A blank line is the caller's job to detect before
/// stepping (its first byte is CR or LF). One step, one
/// verdict, no per-decoder copy of this logic.
#[derive(Clone, Debug)]
pub struct TrailerStep { pub after: usize, pub eol: usize, pub colon: usize }
#[inline(always)]
pub fn trailer_step(buf: &[u8], pos: usize, config: &BodyConfig) -> Result<Option<TrailerStep>, BodyError> {
    let s = match buf.get(pos..) {
        Some(s) => s,
        None => return Ok(None),
    };
    let scan_limit = s.len().min(config.max_trailer_line.saturating_add(1));
    let (eol_rel, colon_pos) = scan_eol_and_colon::<true>(&s[..scan_limit]);

    if eol_rel == usize::MAX {
        return if s.len() > config.max_trailer_line {
            Err(BodyError::MalformedTrailer)
        } else {
            Ok(None)
        };
    }
    let after = if eol_rel + 1 < s.len() && s[eol_rel] == b'\r' && s[eol_rel + 1] == b'\n' {
        pos + eol_rel + 2
    } else {
        match consume_crlf_slow(&s[eol_rel..], config.strict_crlf) {
            Ok(rest) => buf.len() - rest.len(),
            Err(CrlfError::Incomplete) => return Ok(None),
            Err(CrlfError::Invalid) => return Err(BodyError::MalformedTrailer),
        }
    };
    if colon_pos == usize::MAX || colon_pos == 0 {
        return Err(BodyError::MalformedTrailer);
    }
    Ok(Some(TrailerStep { after, eol: pos + eol_rel, colon: colon_pos }))
}
/// Visit each line of a raw trailer block (bytes between the
/// last-chunk line and the final blank line), calling `f` with
/// (name_off, name_len, value_off, value_len) relative to the
/// block. No allocation: the visitor form keeps this crate
/// core-only. Syntax-level only: each line must contain a colon
/// with a non-empty name and must fit max_trailer_line, else
/// MalformedTrailer; more than max_trailers lines is also
/// MalformedTrailer. Secure trailer policy (tchar, underscore,
/// value control, framing headers) is marbhttp-body-secure's
/// job, using this visitor.
pub fn for_each_trailer_line<F: FnMut(usize, usize, usize, usize)>(raw: &[u8], config: &BodyConfig, mut f: F) -> Result<(), BodyError> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < raw.len() {
        let step = trailer_step(raw, pos, config)?.ok_or(BodyError::MalformedTrailer)?;
        count += 1;
        if count > config.max_trailers { return Err(BodyError::MalformedTrailer); }
        f(pos, step.colon, pos + step.colon + 1, step.eol - pos - step.colon - 1);
        pos = step.after;
    }
    Ok(())
}

/// Result of eager chunked decoding with raw trailer block access.
///
/// `consumed` is the total number of input bytes consumed (chunk framing,
/// payload bytes, trailers, and the final blank line). `trailers` is the raw
/// trailer block slice excluding the final blank line (empty when no trailers
/// are present), ready to pass to [`TrailerIter`] or `SecureTrailerIter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedChunked<'a> {
    pub consumed: usize,
    pub trailers: &'a [u8],
}

/// A single parsed HTTP trailer field with its OWS-trimmed value slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trailer<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

/// Trims leading and trailing HTTP optional whitespace (`SP` / `HTAB`, RFC 9110 §5.6.3).
#[doc(hidden)]
#[inline(always)]
pub fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_trailer_iter {
    ($(#[$doc:meta])* $name:ident, $cfg:ty, $err:ty, |$raw:ident, $pos:ident, $count:ident, $config:ident| $step:block) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name<'a> { raw: &'a [u8], pos: usize, count: usize, config: $cfg, done: bool }
        impl<'a> $name<'a> {
            #[inline(always)]
            pub const fn new(raw: &'a [u8], config: $cfg) -> Self {
                Self { raw, pos: 0, count: 0, config, done: false }
            }
        }
        impl<'a> core::iter::Iterator for $name<'a> {
            type Item = core::result::Result<$crate::Trailer<'a>, $err>;
            #[inline]
            fn next(&mut self) -> core::option::Option<Self::Item> {
                if self.done || self.pos >= self.raw.len() { self.done = true; return None; }
                let ($raw, $pos, $count, $config) = (self.raw, self.pos, self.count, &self.config);
                let step = || -> core::result::Result<(&'a [u8], &'a [u8], usize), $err> { $step };
                let (name, value, next_pos) = match step() {
                    Ok(v) => v,
                    Err(e) => { self.done = true; return Some(Err(e)); }
                };
                self.count += 1;
                self.pos = next_pos;
                Some(Ok($crate::Trailer { name, value }))
            }
        }
        impl core::iter::FusedIterator for $name<'_> {}
    };
}

_define_trailer_iter!(
    /// Zero-allocation iterator over a raw HTTP trailer block (such as
    /// [`DecodedChunked::trailers`] or [`Step::End::trailers`]).
    ///
    /// Enforces [`BodyConfig`] limits (`max_trailers`, `max_trailer_line`,
    /// `strict_crlf`) and trims leading and trailing `SP`/`HTAB` (OWS) from each
    /// trailer value. For secure policy validation (framing headers, underscores,
    /// `tchar`, control-free values), use `marbhttp_body_secure::SecureTrailerIter`.
    TrailerIter,
    BodyConfig,
    BodyError,
    |raw, pos, count, config| {
        let step = trailer_step(raw, pos, config)?.ok_or(BodyError::MalformedTrailer)?;
        if count + 1 > config.max_trailers { return Err(BodyError::MalformedTrailer); }
        Ok((&raw[pos..pos + step.colon], trim_ows(&raw[pos + step.colon + 1..step.eol]), step.after))
    }
);

/// Outcome of [`scan_trailer_block`].
#[doc(hidden)]
pub enum TrailerBlockOutcome {
    Done { trailers_end: usize, consumed: usize },
    Incomplete { p: usize, count: usize },
}

/// Shared trailer-block loop used by buffered and pull decoders across
/// `marbhttp-body` and `marbhttp-body-secure`.
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailer_block<E, StepLine>(
    buf: &[u8],
    mut p: usize,
    mut count: usize,
    strict_crlf: bool,
    mut step_line: StepLine,
) -> Result<TrailerBlockOutcome, E>
where
    E: From<BodyError>,
    StepLine: FnMut(usize, usize) -> Result<Option<usize>, E>,
{
    loop {
        if p >= buf.len() {
            return Ok(TrailerBlockOutcome::Incomplete { p, count });
        }
        let b = buf[p];
        if b == b'\r' || b == b'\n' {
            return match consume_crlf(&buf[p..], strict_crlf) {
                Ok(rest) => Ok(TrailerBlockOutcome::Done { trailers_end: p, consumed: buf.len() - rest.len() }),
                Err(CrlfError::Incomplete) => Ok(TrailerBlockOutcome::Incomplete { p, count }),
                Err(CrlfError::Invalid) => Err(E::from(BodyError::MalformedTrailer)),
            };
        }
        match step_line(p, count + 1)? {
            Some(next_p) => {
                count += 1;
                p = next_p;
            }
            None => return Ok(TrailerBlockOutcome::Incomplete { p, count }),
        }
    }
}

/// Shared non-cold SWAR trailer-block scanner used by buffered and pull
/// non-secure decoders so LLVM compiles one optimized scanner with hoisted
/// SWAR constants instead of duplicating cold `-Oz` loops.
#[inline(never)]
fn scan_body_trailer_block(
    buf: &[u8],
    start: usize,
    count: usize,
    config: &BodyConfig,
    overhead_limit: usize,
) -> Result<TrailerBlockOutcome, BodyError> {
    scan_trailer_block(buf, start, count, config.strict_crlf, |p, next_count| {
        if next_count > config.max_trailers { return Err(BodyError::MalformedTrailer); }
        match trailer_step(buf, p, config)? {
            Some(step) => {
                if step.after >= overhead_limit { return Err(BodyError::OverheadTooLarge); }
                Ok(Some(step.after))
            }
            None => Ok(None),
        }
    })
}

#[inline(never)]
fn finish_buffered_trailers_with_slice<'a>(buf: &'a [u8], pos: usize, total: u64, config: &BodyConfig) -> Result<DecodedChunked<'a>, BodyError> {
    let overhead_limit = if buf.len() >= 102_400 && overhead_exceeded(buf.len() as u64, total) {
        total.saturating_add(102_400).max(total.saturating_add(1).saturating_mul(4)) as usize
    } else {
        usize::MAX
    };
    match scan_body_trailer_block(buf, pos, 0, config, overhead_limit)? {
        TrailerBlockOutcome::Done { trailers_end, consumed } => {
            if consumed >= overhead_limit { return Err(BodyError::OverheadTooLarge); }
            Ok(DecodedChunked { consumed, trailers: &buf[pos..trailers_end] })
        }
        TrailerBlockOutcome::Incomplete { .. } => {
            Err(if overhead_limit != usize::MAX { BodyError::OverheadTooLarge } else { BodyError::Incomplete })
        }
    }
}

/// Scalar, const-generic buffered chunked decoding loop shared by
/// `decode_chunked_with`, `decode_chunked_with_trailers`,
/// `decode_secure_chunked_with`, and `decode_secure_chunked_with_trailers`.
///
/// Accepting unpacked scalar limits avoids constructing/copying a 33-byte
/// `BodyConfig` on the stack, specializing `CHECK_OVERHEAD` eliminates all
/// overhead-guard branches at compile time for sub-100 KiB buffers, and
/// parameterizing over `R` keeps `Result<usize, E>` in registers (no `sret`).
#[doc(hidden)]
#[inline(always)]
pub fn decode_chunked_driver_parts<'a, const CHECK_OVERHEAD: bool, R, E, F, M, T>(
    buf: &'a [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    mut on_data: F,
    mut on_empty_trailers: M,
    mut on_trailers: T,
) -> Result<R, E>
where
    E: From<BodyError>,
    F: FnMut(&'a [u8]),
    M: FnMut(usize) -> R,
    T: FnMut(&'a [u8], usize, u64) -> Result<R, E>,
{
    let mut rem = buf;
    let mut rem_max_body: u64 = max_body;
    loop {
        if CHECK_OVERHEAD {
            let pos = buf.len() - rem.len();
            let total = max_body - rem_max_body;
            if overhead_exceeded(pos as u64, total) { return Err(E::from(BodyError::OverheadTooLarge)); }
        }
        let (size, after_hdr) = match parse_chunk_size_slice(rem, max_extension, strict_crlf) {
            Ok(v) => v,
            Err(BodyError::Incomplete) => {
                if CHECK_OVERHEAD && overhead_exceeded(buf.len() as u64, max_body - rem_max_body) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Err(E::from(BodyError::Incomplete));
            }
            Err(e) => return Err(E::from(e)),
        };
        if size > rem_max_body { return Err(E::from(BodyError::BodyTooLarge)); }
        rem = after_hdr;
        if size == 0 {
            if rem.len() >= 2 && rem[0] == b'\r' && rem[1] == b'\n' {
                let end = buf.len() - rem.len() + 2;
                if CHECK_OVERHEAD && overhead_exceeded(end as u64, max_body - rem_max_body) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Ok(on_empty_trailers(end));
            }
            let pos = buf.len() - rem.len();
            return on_trailers(buf, pos, max_body - rem_max_body);
        }
        rem_max_body -= size;
        if size > rem.len() as u64 {
            if usize::try_from(size).is_err() {
                return Err(E::from(BodyError::ChunkSizeOverflow));
            }
            if CHECK_OVERHEAD && overhead_exceeded((buf.len() - rem.len()) as u64, max_body - rem_max_body - size) {
                return Err(E::from(BodyError::OverheadTooLarge));
            }
            return Err(E::from(BodyError::Incomplete));
        }
        let (data, after_data) = rem.split_at(size as usize);
        on_data(data);
        match consume_crlf(after_data, strict_crlf) {
            Ok(next) => rem = next,
            Err(CrlfError::Incomplete) => {
                if CHECK_OVERHEAD && overhead_exceeded(buf.len() as u64, max_body - rem_max_body) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Err(E::from(BodyError::Incomplete));
            }
            Err(CrlfError::Invalid) => return Err(E::from(BodyError::MissingChunkTerminator)),
        }
    }
}

#[doc(hidden)]
#[inline(never)]
pub fn decode_chunked_driver_parts_checked<'a, R, E, F, M, T>(
    buf: &'a [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    on_data: F,
    on_empty_trailers: M,
    on_trailers: T,
) -> Result<R, E>
where
    E: From<BodyError>,
    F: FnMut(&'a [u8]),
    M: FnMut(usize) -> R,
    T: FnMut(&'a [u8], usize, u64) -> Result<R, E>,
{
    decode_chunked_driver_parts::<true, R, E, F, M, T>(
        buf,
        max_body,
        max_extension,
        strict_crlf,
        on_data,
        on_empty_trailers,
        on_trailers,
    )
}

/// Scalar, const-generic buffered in-place chunked decoding loop shared by
/// `decode_chunked_in_place` and `marbhttp-body-secure::decode_secure_chunked_in_place`.
#[doc(hidden)]
#[inline(always)]
pub fn decode_chunked_in_place_driver<const CHECK_OVERHEAD: bool, E, T>(
    buf: &mut [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    mut on_trailers: T,
) -> Result<InPlaceDecoded, E>
where
    E: From<BodyError>,
    T: FnMut(&[u8], usize, u64) -> Result<(usize, usize), E>,
{
    let len = buf.len();
    let mut read = 0usize;
    let mut written = 0usize;
    let mut rem_max_body = max_body;
    loop {
        if CHECK_OVERHEAD && overhead_exceeded(read as u64, written as u64) {
            return Err(E::from(BodyError::OverheadTooLarge));
        }
        let (size, data_start) = match parse_chunk_size_slice(&buf[read..], max_extension, strict_crlf) {
            Ok((sz, after_hdr)) => (sz, len - after_hdr.len()),
            Err(BodyError::Incomplete) => {
                if CHECK_OVERHEAD && overhead_exceeded(len as u64, written as u64) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Err(E::from(BodyError::Incomplete));
            }
            Err(e) => return Err(E::from(e)),
        };
        if size > rem_max_body {
            return Err(E::from(BodyError::BodyTooLarge));
        }
        if size == 0 {
            let after_hdr = &buf[data_start..];
            if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
                let end = data_start + 2;
                if CHECK_OVERHEAD && overhead_exceeded(end as u64, written as u64) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Ok(InPlaceDecoded {
                    decoded_len: written,
                    consumed: end,
                    trailers_start: data_start,
                    trailers_end: data_start,
                });
            }
            let (trailers_end, consumed) = on_trailers(&buf[..], data_start, written as u64)?;
            return Ok(InPlaceDecoded {
                decoded_len: written,
                consumed,
                trailers_start: data_start,
                trailers_end,
            });
        }
        rem_max_body -= size;
        let avail = len - data_start;
        if size > avail as u64 {
            if usize::try_from(size).is_err() {
                return Err(E::from(BodyError::ChunkSizeOverflow));
            }
            if CHECK_OVERHEAD && overhead_exceeded(data_start as u64, written as u64) {
                return Err(E::from(BodyError::OverheadTooLarge));
            }
            return Err(E::from(BodyError::Incomplete));
        }
        let sz = size as usize;
        let data_end = data_start + sz;
        if data_start != written {
            buf.copy_within(data_start..data_end, written);
        }
        written += sz;
        match consume_crlf(&buf[data_end..], strict_crlf) {
            Ok(next) => read = len - next.len(),
            Err(CrlfError::Incomplete) => {
                if CHECK_OVERHEAD && overhead_exceeded(len as u64, written as u64) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Err(E::from(BodyError::Incomplete));
            }
            Err(CrlfError::Invalid) => return Err(E::from(BodyError::MissingChunkTerminator)),
        }
    }
}

#[doc(hidden)]
#[inline(never)]
pub fn decode_chunked_in_place_driver_checked<E, T>(
    buf: &mut [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    on_trailers: T,
) -> Result<InPlaceDecoded, E>
where
    E: From<BodyError>,
    T: FnMut(&[u8], usize, u64) -> Result<(usize, usize), E>,
{
    decode_chunked_in_place_driver::<true, E, T>(buf, max_body, max_extension, strict_crlf, on_trailers)
}

#[doc(hidden)]
#[macro_export]
macro_rules! _decode_chunked_dispatch {
    ($buf:expr, $max_body:expr, $max_ext:expr, $strict:expr, $on_data:expr, $on_empty:expr, $on_trailers:expr) => {{
        let buf = $buf;
        if buf.len() < 102_400 {
            $crate::decode_chunked_driver_parts::<false, _, _, _, _, _>(
                buf, $max_body, $max_ext, $strict, $on_data, $on_empty, $on_trailers,
            )
        } else {
            $crate::decode_chunked_driver_parts_checked::<_, _, _, _, _>(
                buf, $max_body, $max_ext, $strict, $on_data, $on_empty, $on_trailers,
            )
        }
    }};
}

/// Obsolete compatibility shim kept for semver compatibility; delegates to
/// `_decode_chunked_dispatch!`. Use [`decode_chunked_with`] or
/// [`decode_chunked_with_trailers`] instead.
#[doc(hidden)]
#[deprecated(since = "0.1.1", note = "use decode_chunked_with() or decode_chunked_with_trailers() instead")]
#[inline(always)]
pub fn decode_chunked_driver<E, F, T>(
    buf: &[u8],
    config: &BodyConfig,
    on_data: F,
    on_trailers: T,
) -> Result<usize, E>
where
    E: From<BodyError>,
    F: FnMut(&[u8]),
    T: FnMut(&[u8], usize, u64) -> Result<usize, E>,
{
    _decode_chunked_dispatch!(buf, config.max_body, config.max_extension, config.strict_crlf, on_data, |end| end, on_trailers)
}

/// Buffered chunked decode: calls `f` once per chunk-data
/// slice (zero-copy), returns total consumed (chunk framing +
/// data + trailers + final CRLF). A short buffer anywhere is
/// Incomplete; nothing is delivered twice.
#[inline]
pub fn decode_chunked_with<F: FnMut(&[u8])>(buf: &[u8], config: &BodyConfig, f: F) -> Result<usize, BodyError> {
    _decode_chunked_dispatch!(
        buf, config.max_body, config.max_extension, config.strict_crlf, f, |end| end,
        |b, pos, total| finish_buffered_trailers_with_slice(b, pos, total, config).map(|d| d.consumed)
    )
}

/// Buffered chunked decode returning both the total `consumed` byte count and
/// the raw `trailers` block slice (excluding the final blank line).
#[inline]
pub fn decode_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(
    buf: &'a [u8],
    config: &BodyConfig,
    f: F,
) -> Result<DecodedChunked<'a>, BodyError> {
    _decode_chunked_dispatch!(
        buf, config.max_body, config.max_extension, config.strict_crlf, f,
        |end| DecodedChunked { consumed: end, trailers: &[] },
        |b, pos, total| finish_buffered_trailers_with_slice(b, pos, total, config)
    )
}
/// Pull / lazy chunked decoder. Buffer model (read this before
/// using it): the caller keeps ONE contiguous input buffer and
/// passes its unconsumed suffix (`&buf[cursor..]`) to [`Self::step()`]
/// on every call, advancing `cursor += consumed` for every
/// non-fatal [`Step`] (`Step::Data`, `Step::End`, and
/// `Step::Incomplete`): on `Step::Incomplete { consumed }`,
/// `consumed` reports any framing bytes absorbed into decoder
/// state by that call (a size line, a CRLF), and the caller MUST
/// advance by `consumed`, append more bytes to the SAME buffer,
/// and call `step()` again. Fatal protocol errors return `Err`.
/// State is explicit scalar state only (no buffer held,
/// no allocation): chunk remaining, total decoded, trailer
/// progress. Partial frames are NOT re-parsed from byte 0:
/// chunk data advances by the available slice, trailer lines
/// advance monotonically via `trailer_cursor` / `trailer_count`,
/// and only small framing lines rescan (size line: bounded by
/// 16 + 1 + max_extension + CRLF; terminator: 2 bytes). A chunk
/// that declares more than the remaining max_body allowance is
/// BodyTooLarge at its size line, without waiting for data.
/// The CRLF after chunk data is consumed inside the same call
/// that parses the next size line, so no empty Data frame is
/// ever yielded.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkPullState { Size, Data, DataCrlf, Trailers, Done }
// Chunked overhead guard, shared by all three chunked loops
// (pull, buffered, secure): per-piece caps bound each extension
// and trailer, this bounds their total. A stream whose framing
// overhead reaches 100 KiB while decoded data stays below a
// quarter of input is abusive: endless extensions around
// negligible data would otherwise never hit max_body. The read
// pre-check short-circuits the whole test for sub-100 KiB
// streams, where the guard can never trip.
#[inline(always)]
pub fn overhead_exceeded(read: u64, decoded: u64) -> bool { read >= 102_400 && read.saturating_sub(decoded) >= 102_400 && decoded < read / 4 }
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn overhead_exceeded_slow(read: u64, decoded: u64) -> bool {
    overhead_exceeded(read, decoded)
}
/// Non-generic outcome of a single `ChunkedPullCore` step. Returning
/// `Trailers(tstart)` lets each decoder invoke its own `#[cold] #[inline(never)]`
/// trailer validator without passing closures or generic error types through
/// the hot `Size`/`Data`/`DataCrlf` streaming paths.
#[doc(hidden)]
pub enum PullOutcome<'a> {
    Data { data: &'a [u8], consumed: usize },
    EndEmpty { consumed: usize },
    Trailers(usize),
}
enum CoreOutcome<'a> {
    Data { data: &'a [u8], start: usize, consumed: usize },
    EndEmpty { trailer_pos: usize, consumed: usize },
    Trailers(usize),
}
/// Shared chunked pull state machine core used by `ChunkedDecoder` and
/// `marbhttp-body-secure::SecureChunkedDecoder`. Keeps all split-buffer
/// streaming fast paths and speculative inline `\r\n` consumption inlined
/// while delegating trailer decoding to the caller's cold handler.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct ChunkedPullCore {
    pub state: ChunkPullState,
    pub remaining: u64,
    pub total: u64,
    pub advance: usize,
    pub read: u64,
    pub trailer_cursor: usize,
    pub trailer_count: usize,
}
impl Default for ChunkedPullCore {
    #[inline(always)]
    fn default() -> Self { Self::new() }
}
impl ChunkedPullCore {
    #[inline(always)]
    pub const fn new() -> Self {
        ChunkedPullCore {
            state: ChunkPullState::Size,
            remaining: 0,
            total: 0,
            advance: 0,
            read: 0,
            trailer_cursor: 0,
            trailer_count: 0,
        }
    }
    #[inline(always)]
    pub fn reset(&mut self) {
        self.state = ChunkPullState::Size;
        self.remaining = 0;
        self.total = 0;
        self.advance = 0;
        self.read = 0;
        self.trailer_cursor = 0;
        self.trailer_count = 0;
    }
    #[inline(always)]
    pub fn is_done(&self) -> bool { self.state == ChunkPullState::Done }
    #[inline(always)]
    pub fn commit_advance(&mut self, adv: usize) -> Result<usize, BodyError> {
        self.advance = adv;
        let new_read = self.read + adv as u64;
        self.read = new_read;
        if new_read >= 102_400 && overhead_exceeded_slow(new_read, self.total) {
            return Err(BodyError::OverheadTooLarge);
        }
        Ok(adv)
    }
    #[inline(always)]
    fn handle_data_nonempty<'a>(&mut self, buf: &'a [u8]) -> (&'a [u8], usize) {
        let avail = buf.len();
        let take = match usize::try_from(self.remaining) {
            Ok(rem) => core::cmp::min(avail, rem),
            Err(_) => avail,
        };
        let (data, after) = buf.split_at(take);
        self.remaining -= take as u64;
        self.total += take as u64;
        let adv = if self.remaining == 0 {
            if after.len() >= 2 && after[0] == b'\r' && after[1] == b'\n' {
                self.state = ChunkPullState::Size;
                take + 2
            } else {
                self.state = ChunkPullState::DataCrlf;
                take
            }
        } else {
            take
        };
        (data, adv)
    }
    /// Single cold handler for non-hot states (`DataCrlf` non-CRLF/incomplete,
    /// `Trailers`, `Done`), `size == 0` final chunk, incomplete size lines, and
    /// empty payload after header.
    #[cold]
    #[inline(never)]
    fn handle_size_incomplete(&mut self, pos: usize, rem_len: usize) -> BodyError {
        self.advance = pos;
        self.read += pos as u64;
        let seen = self.read.saturating_add(rem_len as u64);
        if seen >= 102_400 && overhead_exceeded(seen, self.total) {
            return BodyError::OverheadTooLarge;
        }
        BodyError::Incomplete
    }
    #[cold]
    #[inline(never)]
    fn handle_empty_after_hdr_slow(&mut self, buf_len: usize, size: u64) -> BodyError {
        self.remaining = size;
        self.state = ChunkPullState::Data;
        match self.commit_advance(buf_len) {
            Ok(_) => BodyError::Incomplete,
            Err(e) => e,
        }
    }
    #[cold]
    #[inline(never)]
    fn finish_zero_chunk(&mut self, hdr: usize, after_hdr: &[u8]) -> Result<InPlaceOutcome, BodyError> {
        self.trailer_cursor = 0;
        self.trailer_count = 0;
        if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
            let consumed = self.commit_advance(hdr + 2)?;
            self.state = ChunkPullState::Done;
            return Ok(InPlaceOutcome::EndEmpty { trailer_pos: hdr, consumed });
        }
        self.state = ChunkPullState::Trailers;
        Ok(InPlaceOutcome::Trailers(hdr))
    }
    /// Single cold handler for non-hot states (`DataCrlf`, `Trailers`, `Done`).
    #[cold]
    #[inline(never)]
    fn step_non_hot_state<'a>(
        &mut self,
        buf: &'a [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
    ) -> Result<CoreOutcome<'a>, BodyError> {
        match self.state {
            ChunkPullState::DataCrlf => {
                let rest = match consume_crlf(buf, strict_crlf) {
                    Ok(rest) => rest,
                    Err(CrlfError::Incomplete) => {
                        self.advance = 0;
                        let seen = self.read.saturating_add(buf.len() as u64);
                        if seen >= 102_400 && overhead_exceeded_slow(seen, self.total) {
                            return Err(BodyError::OverheadTooLarge);
                        }
                        return Err(BodyError::Incomplete);
                    }
                    Err(CrlfError::Invalid) => return Err(BodyError::MissingChunkTerminator),
                };
                self.state = ChunkPullState::Size;
                self.decode_size_and_chunk(buf, rest, max_body, max_extension, strict_crlf)
            }
            ChunkPullState::Trailers => Ok(CoreOutcome::Trailers(0)),
            ChunkPullState::Done => {
                self.advance = 0;
                Ok(CoreOutcome::EndEmpty { trailer_pos: 0, consumed: 0 })
            }
            ChunkPullState::Size | ChunkPullState::Data => unreachable!(),
        }
    }
    #[inline(always)]
    fn decode_size_and_chunk<'a>(
        &mut self,
        buf: &'a [u8],
        rem: &'a [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
    ) -> Result<CoreOutcome<'a>, BodyError> {
        let (size, after_hdr) = match parse_chunk_size_slice(rem, max_extension, strict_crlf) {
            Ok(v) => v,
            Err(BodyError::Incomplete) => {
                let pos = buf.len() - rem.len();
                return Err(self.handle_size_incomplete(pos, rem.len()));
            }
            Err(e) => return Err(e),
        };
        if size > max_body - self.total {
            return Err(BodyError::BodyTooLarge);
        }
        let hdr = buf.len() - after_hdr.len();
        if size == 0 {
            return Ok(match self.finish_zero_chunk(hdr, after_hdr)? {
                InPlaceOutcome::EndEmpty { trailer_pos, consumed } => CoreOutcome::EndEmpty { trailer_pos, consumed },
                InPlaceOutcome::Trailers(tstart) => CoreOutcome::Trailers(tstart),
                InPlaceOutcome::Data { .. } => unreachable!(),
            });
        }
        let (data, adv) = if size > after_hdr.len() as u64 {
            let avail = after_hdr.len();
            if avail == 0 {
                return Err(self.handle_empty_after_hdr_slow(buf.len(), size));
            }
            self.remaining = size - avail as u64;
            self.state = ChunkPullState::Data;
            self.total += avail as u64;
            (after_hdr, buf.len())
        } else {
            let rem_sz = size as usize;
            let (data, after_data) = after_hdr.split_at(rem_sz);
            let adv = if after_data.len() >= 2 && after_data[0] == b'\r' && after_data[1] == b'\n' {
                hdr + rem_sz + 2
            } else {
                self.remaining = 0;
                self.state = ChunkPullState::DataCrlf;
                hdr + rem_sz
            };
            self.total += rem_sz as u64;
            (data, adv)
        };
        let consumed = self.commit_advance(adv)?;
        Ok(CoreOutcome::Data { data, start: hdr, consumed })
    }
    #[inline(always)]
    fn step_core<'a>(
        &mut self,
        buf: &'a [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
    ) -> Result<CoreOutcome<'a>, BodyError> {
        match self.state {
            ChunkPullState::Size => self.decode_size_and_chunk(buf, buf, max_body, max_extension, strict_crlf),
            ChunkPullState::Data => {
                if buf.is_empty() {
                    self.advance = 0;
                    return Err(BodyError::Incomplete);
                }
                let (data, adv) = self.handle_data_nonempty(buf);
                let consumed = self.commit_advance(adv)?;
                Ok(CoreOutcome::Data { data, start: 0, consumed })
            }
            _ => self.step_non_hot_state(buf, max_body, max_extension, strict_crlf),
        }
    }
    /// Single index-based chunked pull state machine shared by both slice-based
    /// (`next_outcome`) and in-place (`in_place_step_with`) decoders.
    #[doc(hidden)]
    #[inline(always)]
    pub fn next_in_place_outcome(&mut self, buf: &[u8], max_body: u64, max_extension: usize, strict_crlf: bool) -> Result<InPlaceOutcome, BodyError> {
        match self.step_core(buf, max_body, max_extension, strict_crlf)? {
            CoreOutcome::Data { data, start, consumed } => Ok(InPlaceOutcome::Data { data_start: start, data_len: data.len(), consumed }),
            CoreOutcome::EndEmpty { trailer_pos, consumed } => Ok(InPlaceOutcome::EndEmpty { trailer_pos, consumed }),
            CoreOutcome::Trailers(tstart) => Ok(InPlaceOutcome::Trailers(tstart)),
        }
    }
    #[inline(always)]
    pub fn next_outcome<'a>(&mut self, buf: &'a [u8], max_body: u64, max_extension: usize, strict_crlf: bool) -> Result<PullOutcome<'a>, BodyError> {
        match self.step_core(buf, max_body, max_extension, strict_crlf)? {
            CoreOutcome::Data { data, consumed, .. } => Ok(PullOutcome::Data { data, consumed }),
            CoreOutcome::EndEmpty { consumed, .. } => Ok(PullOutcome::EndEmpty { consumed }),
            CoreOutcome::Trailers(tstart) => Ok(PullOutcome::Trailers(tstart)),
        }
    }
    #[cold]
    #[inline(never)]
    pub fn save_trailer_incomplete(&mut self, buf_len: usize, tstart: usize, p: usize, count: usize) -> BodyError {
        self.trailer_cursor = p - tstart;
        self.trailer_count = count;
        self.advance = tstart;
        self.read += tstart as u64;
        let seen = self.read.saturating_add((buf_len - tstart) as u64);
        if seen >= 102_400 && overhead_exceeded_slow(seen, self.total) {
            return BodyError::OverheadTooLarge;
        }
        BodyError::Incomplete
    }
    #[inline(always)]
    pub fn finish_trailers(&mut self, consumed: usize) -> Result<(), BodyError> {
        self.trailer_cursor = 0;
        self.trailer_count = 0;
        self.commit_advance(consumed)?;
        self.state = ChunkPullState::Done;
        Ok(())
    }
    #[inline(always)]
    pub fn next_frame_with<'a, E, T>(
        &mut self,
        buf: &'a [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
        mut decode_trailers: T,
    ) -> Result<Frame<'a>, E>
    where
        E: From<BodyError>,
        T: FnMut(&mut Self, &'a [u8], usize) -> Result<&'a [u8], E>,
    {
        match self.next_outcome(buf, max_body, max_extension, strict_crlf).map_err(E::from)? {
            PullOutcome::Data { data, .. } => Ok(Frame::Data(data)),
            PullOutcome::EndEmpty { .. } => Ok(Frame::End { trailers: &[] }),
            PullOutcome::Trailers(tstart) => Ok(Frame::End { trailers: decode_trailers(self, buf, tstart)? }),
        }
    }
    #[inline(always)]
    pub fn step_with<'a, E, T>(
        &mut self,
        buf: &'a [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
        mut decode_trailers: T,
    ) -> Result<Step<'a>, E>
    where
        E: From<BodyError> + PartialEq,
        T: FnMut(&mut Self, &'a [u8], usize) -> Result<&'a [u8], E>,
    {
        match self.next_outcome(buf, max_body, max_extension, strict_crlf) {
            Ok(PullOutcome::Data { data, consumed }) => Ok(Step::Data { data, consumed }),
            Ok(PullOutcome::EndEmpty { consumed }) => Ok(Step::End { trailers: &[], consumed }),
            Ok(PullOutcome::Trailers(tstart)) => match decode_trailers(self, buf, tstart) {
                Ok(trailers) => Ok(Step::End { trailers, consumed: self.advance }),
                Err(e) if e == E::from(BodyError::Incomplete) => Ok(Step::Incomplete { consumed: self.advance }),
                Err(e) => Err(e),
            },
            Err(BodyError::Incomplete) => Ok(Step::Incomplete { consumed: self.advance }),
            Err(e) => Err(E::from(e)),
        }
    }
    #[inline(always)]
    pub fn in_place_step_with<E, T>(
        &mut self,
        buf: &mut [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
        mut decode_trailers: T,
    ) -> Result<InPlaceStep, E>
    where
        E: From<BodyError> + PartialEq,
        T: FnMut(&mut Self, &[u8], usize) -> Result<usize, E>,
    {
        let mut read = 0usize;
        let mut written = 0usize;
        loop {
            match self.next_in_place_outcome(&buf[read..], max_body, max_extension, strict_crlf) {
                Ok(InPlaceOutcome::Data { data_start, data_len, consumed }) => {
                    let src_start = read + data_start;
                    if src_start != written {
                        buf.copy_within(src_start..src_start + data_len, written);
                    }
                    written += data_len;
                    read += consumed;
                }
                Ok(InPlaceOutcome::EndEmpty { trailer_pos, consumed }) => {
                    let tpos = read + trailer_pos;
                    read += consumed;
                    return Ok(InPlaceStep::End {
                        written,
                        consumed: read,
                        trailers_start: tpos,
                        trailers_end: tpos,
                    });
                }
                Ok(InPlaceOutcome::Trailers(tstart)) => match decode_trailers(self, &buf[read..], tstart) {
                    Ok(trailers_len) => {
                        let trailers_start = read + tstart;
                        let trailers_end = trailers_start + trailers_len;
                        read += self.advance;
                        return Ok(InPlaceStep::End {
                            written,
                            consumed: read,
                            trailers_start,
                            trailers_end,
                        });
                    }
                    Err(e) if e == E::from(BodyError::Incomplete) => {
                        read += self.advance;
                        return Ok(InPlaceStep::Incomplete { written, consumed: read });
                    }
                    Err(e) => return Err(e),
                },
                Err(BodyError::Incomplete) => {
                    read += self.advance;
                    return Ok(InPlaceStep::Incomplete { written, consumed: read });
                }
                Err(e) => return Err(E::from(e)),
            }
        }
    }
}

/// Index-based outcome of a single `ChunkedPullCore::next_in_place_outcome`
/// step, shared by [`InPlaceChunkedDecoder`] and
/// `marbhttp_body_secure::SecureInPlaceChunkedDecoder`.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InPlaceOutcome {
    Data { data_start: usize, data_len: usize, consumed: usize },
    EndEmpty { trailer_pos: usize, consumed: usize },
    Trailers(usize),
}
#[doc(hidden)]
#[macro_export]
macro_rules! _chunked_decoder_methods {
    ($err:ty $(, $depr:ident)?) => {
        /// Resets the decoder to the start of a new chunked message while preserving its config.
        #[inline(always)]
        pub fn reset(&mut self) { self.core.reset(); }
        #[inline(always)]
        pub fn total_decoded(&self) -> u64 { self.core.total }
        #[inline(always)]
        pub fn total_read(&self) -> u64 { self.core.read }
        #[inline(always)]
        pub fn is_done(&self) -> bool { self.core.is_done() }
        /// Validates transport EOF: returns `Ok(())` only when the chunked body
        /// (including its terminating blank line) has been completely decoded.
        #[inline(always)]
        pub fn finish_eof(&self) -> core::result::Result<(), $err> {
            if self.is_done() { Ok(()) } else { Err(<$err>::Incomplete) }
        }
        $(
            #[deprecated(since = "0.1.1", note = "use step() instead")]
            #[inline(always)]
            pub fn $depr(&self) -> usize { self.core.advance }
        )?
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_in_place_one_shot {
    ($(#[$doc:meta])* $fn_name:ident, $cfg:ty, $err:ty, $trailers_fn:path) => {
        $(#[$doc])*
        #[inline]
        pub fn $fn_name(buf: &mut [u8], config: &$cfg) -> core::result::Result<$crate::InPlaceDecoded, $err> {
            let on_trailers = |b: &[u8], pos: usize, total: u64| {
                $trailers_fn(b, pos, total, config).map(|d| (pos + d.trailers.len(), d.consumed))
            };
            if buf.len() < 102_400 {
                $crate::decode_chunked_in_place_driver::<false, $err, _>(
                    buf, config.max_body, config.max_extension, config.strict_crlf, on_trailers,
                )
            } else {
                $crate::decode_chunked_in_place_driver_checked::<$err, _>(
                    buf, config.max_body, config.max_extension, config.strict_crlf, on_trailers,
                )
            }
        }
    };
}

#[derive(Clone, Debug)]
pub struct ChunkedDecoder {
    config: BodyConfig,
    core: ChunkedPullCore,
}
impl ChunkedDecoder {
    #[inline(always)]
    pub fn new(config: BodyConfig) -> Self {
        ChunkedDecoder { config, core: ChunkedPullCore::new() }
    }
    _chunked_decoder_methods!(BodyError, last_advance);
    #[inline(never)]
    fn decode_trailers_slow<'a>(core: &mut ChunkedPullCore, config: &BodyConfig, buf: &'a [u8], tstart: usize) -> Result<&'a [u8], BodyError> {
        match scan_body_trailer_block(buf, tstart + core.trailer_cursor, core.trailer_count, config, usize::MAX)? {
            TrailerBlockOutcome::Done { trailers_end, consumed } => {
                core.finish_trailers(consumed)?;
                Ok(&buf[tstart..trailers_end])
            }
            TrailerBlockOutcome::Incomplete { p, count } => Err(core.save_trailer_incomplete(buf.len(), tstart, p, count)),
        }
    }
    #[inline(always)]
    fn step_core_with<'a>(core: &mut ChunkedPullCore, config: &BodyConfig, buf: &'a [u8]) -> Result<Step<'a>, BodyError> {
        core.step_with(buf, config.max_body, config.max_extension, config.strict_crlf, |c, b, tstart| Self::decode_trailers_slow(c, config, b, tstart))
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        let config = &self.config;
        self.core.next_frame_with(buf, config.max_body, config.max_extension, config.strict_crlf, |c, b, tstart| Self::decode_trailers_slow(c, config, b, tstart))
    }
    /// Explicit-advance pull decoding step. Returns `Step::Data`, `Step::End`,
    /// or `Step::Incomplete`, each carrying the exact `consumed` byte count to
    /// advance the input cursor by. Fatal protocol errors return `Err`.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, BodyError> {
        Self::step_core_with(&mut self.core, &self.config, buf)
    }
}
/// One step from [`InPlaceChunkedDecoder::step`] or
/// `marbhttp_body_secure::SecureInPlaceChunkedDecoder::step`.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InPlaceStep {
    /// More input bytes are needed. `written` decoded payload bytes were
    /// compacted into `&buf[..written]` and `consumed` input bytes were
    /// consumed from `buf` (`written <= consumed`).
    Incomplete { written: usize, consumed: usize },
    /// Decoding completed. `written` decoded payload bytes were compacted into
    /// `&buf[..written]`, `consumed` total input bytes were consumed from `buf`,
    /// the intact raw trailer block resides at `&buf[trailers_start..trailers_end]`,
    /// and any pipelined bytes at `&buf[consumed..]` remain untouched.
    End {
        written: usize,
        consumed: usize,
        trailers_start: usize,
        trailers_end: usize,
    },
}

/// Completion result of one-shot in-place chunked decoding
/// ([`decode_chunked_in_place`] or
/// `marbhttp_body_secure::decode_secure_chunked_in_place`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InPlaceDecoded {
    /// Length of the compacted decoded body at `&buf[..decoded_len]`.
    pub decoded_len: usize,
    /// Total input bytes consumed from `buf` (including chunk framing, trailers,
    /// and the final blank line). Pipelined trailing bytes start at `consumed`.
    pub consumed: usize,
    /// Start offset of the intact raw trailer block inside `buf`.
    pub trailers_start: usize,
    /// End offset of the intact raw trailer block inside `buf`.
    pub trailers_end: usize,
}
impl InPlaceDecoded {
    /// Returns the byte range of the intact raw trailer block in `buf`.
    #[inline(always)]
    pub const fn trailers_range(&self) -> core::ops::Range<usize> {
        self.trailers_start..self.trailers_end
    }
    /// Returns the compacted decoded body slice `&buf[..self.decoded_len]`.
    #[inline(always)]
    pub fn body<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[..self.decoded_len]
    }
    /// Returns the intact raw trailer block slice `&buf[self.trailers_start..self.trailers_end]`.
    #[inline(always)]
    pub fn trailers<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.trailers_start..self.trailers_end]
    }
    /// Returns any untouched pipelined bytes `&buf[self.consumed..]`.
    #[inline(always)]
    pub fn remaining<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.consumed..]
    }
}

/// Stateful, zero-allocation, `#![forbid(unsafe_code)]` in-place chunked
/// decoder.
///
/// Compacts decoded chunk payloads to the front of the caller's `&mut [u8]`
/// buffer using safe [`slice::copy_within`] while leaving any raw trailer
/// block (`&buf[trailers_start..trailers_end]`) and pipelined trailing bytes
/// (`&buf[consumed..]`) intact. Enforces all [`BodyConfig`] limits and
/// error-precedence rules identically to [`ChunkedDecoder`].
#[derive(Clone, Debug)]
pub struct InPlaceChunkedDecoder {
    config: BodyConfig,
    core: ChunkedPullCore,
}
impl InPlaceChunkedDecoder {
    #[inline(always)]
    pub fn new(config: BodyConfig) -> Self {
        InPlaceChunkedDecoder { config, core: ChunkedPullCore::new() }
    }
    _chunked_decoder_methods!(BodyError);
    /// Advances decoding across `buf`, compacting all available chunk payloads
    /// into `&buf[..written]` and returning exact `written` and `consumed` counts.
    #[inline]
    pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, BodyError> {
        let config = &self.config;
        self.core.in_place_step_with(buf, config.max_body, config.max_extension, config.strict_crlf, |core, slice, tstart| {
            ChunkedDecoder::decode_trailers_slow(core, config, slice, tstart).map(<[u8]>::len)
        })
    }
}

_define_in_place_one_shot!(
    /// One-shot in-place chunked decoder for a buffered `&mut [u8]` slice.
    ///
    /// Compacts chunk payloads into `&buf[..decoded_len]` via safe
    /// [`slice::copy_within`], validates framing and trailers against `config`,
    /// and keeps both the raw trailer block (`&buf[trailers_start..trailers_end]`)
    /// and any pipelined bytes (`&buf[consumed..]`) intact.
    decode_chunked_in_place,
    BodyConfig,
    BodyError,
    finish_buffered_trailers_with_slice
);

fn parse_cl(value: &[u8]) -> Option<u64> { marbhttp_header_secure::parse_content_length(value) }

#[inline]
fn framing_from_headers(
    buf: &[u8],
    headers: &[marbhttp_header::span::Header],
    version: u8,
    default_framing: Framing,
) -> Result<Framing, BodyError> {
    let mut cl: Option<u64> = None;
    let mut te = false;
    for h in headers {
        let nlen = h.name.len as usize;
        if nlen == 14 {
            let noff = h.name.off as usize;
            let name = &buf[noff..noff + 14];
            if is_content_length_14(name) {
                if cl.is_some() { return Err(BodyError::FramingConflict); }
                let voff = h.value.off as usize;
                let value = &buf[voff..voff + h.value.len as usize];
                cl = Some(parse_cl(value).ok_or(BodyError::MalformedContentLength)?);
            }
        } else if nlen == 17 {
            let noff = h.name.off as usize;
            let name = &buf[noff..noff + 17];
            if is_transfer_encoding_17(name) {
                if version == 0 || te { return Err(BodyError::FramingConflict); }
                te = true;
                let voff = h.value.off as usize;
                let value = &buf[voff..voff + h.value.len as usize];
                if !marbhttp_header_secure::te_chunked(value, false) { return Err(BodyError::FramingConflict); }
            }
        }
    }
    if te {
        if cl.is_some() { return Err(BodyError::FramingConflict); }
        return Ok(Framing::Chunked);
    }
    match cl { Some(n) => Ok(Framing::ContentLength(n)), None => Ok(default_framing) }
}

/// Framing from an already-parsed request, by scanning its
/// header spans (no re-parse, no re-search of raw bytes).
/// Duplicate Content-Length, CL + TE together, HTTP/1.0 with
/// Transfer-Encoding, and a TE that does not end in chunked
/// are FramingConflict: an ambiguous framing must not silently
/// pick one interpretation. This matches secure defaults;
/// secure mode additionally rejects more (see marbhttp-body-secure).
pub fn framing_from_request<const N: usize>(buf: &[u8], req: &RequestN<N>) -> Result<Framing, BodyError> {
    framing_from_headers(buf, &req.headers[..req.count], req.version, Framing::NoBody)
}

/// Framing from an already-parsed HTTP response per RFC 9112 section 6.3.
///
/// Precedence:
/// 1. Responses to `HEAD`, `2xx` responses to `CONNECT`, and `1xx`, `204`, or
///    `304` responses always yield [`Framing::NoBody`] (even if `Content-Length`
///    or `Transfer-Encoding` is present).
/// 2. Otherwise, duplicate `Content-Length`, `Content-Length` +
///    `Transfer-Encoding`, HTTP/1.0 `Transfer-Encoding`, or non-chunked
///    `Transfer-Encoding` yield [`BodyError::FramingConflict`].
/// 3. Otherwise, `Transfer-Encoding: chunked` yields [`Framing::Chunked`],
///    `Content-Length` yields [`Framing::ContentLength`], and absence of both
///    yields [`Framing::CloseDelimited`].
pub fn framing_from_response<const N: usize>(
    buf: &[u8],
    resp: &ResponseN<N>,
    method: RequestMethod,
) -> Result<Framing, BodyError> {
    if method == RequestMethod::Head
        || (method == RequestMethod::Connect && (200..300).contains(&resp.code))
        || (100..200).contains(&resp.code)
        || resp.code == 204
        || resp.code == 304
    {
        return Ok(Framing::NoBody);
    }
    framing_from_headers(buf, &resp.headers[..resp.count], resp.version, Framing::CloseDelimited)
}
/// Pull / lazy CL decoder: one slice per call, up to the
/// remaining length; `End` when exactly content_length bytes
/// have been delivered. Short buffers deliver what is available
/// (never a truncated body presented as complete: `End` only
/// fires at exactly content_length).
#[derive(Clone, Debug)]
pub struct ClDecoder { remaining: u64, total: u64, advance: usize }
impl ClDecoder {
    #[inline(always)]
    pub fn new(content_length: u64, config: BodyConfig) -> Result<Self, BodyError> {
        if content_length > config.max_body { return Err(BodyError::BodyTooLarge); }
        Ok(ClDecoder { remaining: content_length, total: 0, advance: 0 })
    }
    /// Resets the decoder for a new `Content-Length` message, enforcing
    /// `config.max_body`. On [`BodyError::BodyTooLarge`], clears all prior
    /// message counters so no stale bytes or counts leak.
    #[inline(always)]
    pub fn reset(&mut self, content_length: u64, config: BodyConfig) -> Result<(), BodyError> {
        self.remaining = 0;
        self.total = 0;
        self.advance = 0;
        if content_length > config.max_body {
            return Err(BodyError::BodyTooLarge);
        }
        self.remaining = content_length;
        Ok(())
    }
    #[inline(always)]
    pub fn remaining(&self) -> u64 { self.remaining }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 { self.total }
    #[inline(always)]
    pub fn is_done(&self) -> bool { self.remaining == 0 }
    /// Validates transport EOF: returns `Ok(())` only when all `content_length`
    /// bytes have been decoded, or `Err(BodyError::Incomplete)` on premature EOF.
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), BodyError> {
        if self.is_done() { Ok(()) } else { Err(BodyError::Incomplete) }
    }
    #[doc(hidden)]
    #[inline(always)]
    pub fn advance_len(&self) -> usize { self.advance }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize { self.advance }
    #[doc(hidden)]
    #[inline(always)]
    pub fn next_frame_inner<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        self.advance = 0;
        if self.remaining == 0 { return Ok(Frame::End { trailers: &[] }); }
        if buf.is_empty() { return Err(BodyError::Incomplete); }
        let take = match usize::try_from(self.remaining) {
            Ok(rem) => core::cmp::min(buf.len(), rem),
            Err(_) => buf.len(),
        };
        self.remaining -= take as u64;
        self.total += take as u64;
        self.advance = take;
        Ok(Frame::Data(&buf[..take]))
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        self.next_frame_inner(buf)
    }
    /// Explicit-advance pull decoding step. Returns `Step::Data`, `Step::End`,
    /// or `Step::Incomplete`, each carrying the exact `consumed` byte count to
    /// advance the input cursor by.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, BodyError> {
        match self.next_frame_inner(buf) {
            Ok(Frame::Data(data)) => Ok(Step::Data { data, consumed: self.advance }),
            Ok(Frame::End { trailers }) => Ok(Step::End { trailers, consumed: self.advance }),
            Err(BodyError::Incomplete) => Ok(Step::Incomplete { consumed: self.advance }),
            Err(e) => Err(e),
        }
    }
}
/// Zero-copy streaming decoder for close-delimited HTTP response bodies
/// ([`Framing::CloseDelimited`]).
///
/// Yields zero-copy [`Step::Data`] slices until the transport closes, enforces
/// `config.max_body` (`BodyError::BodyTooLarge`), and transitions to complete
/// when the caller invokes [`Self::finish_eof`].
#[derive(Clone, Debug)]
pub struct CloseDelimitedDecoder {
    max_body: u64,
    total: u64,
    done: bool,
}
impl CloseDelimitedDecoder {
    #[inline(always)]
    pub const fn new(config: BodyConfig) -> Self {
        CloseDelimitedDecoder {
            max_body: config.max_body,
            total: 0,
            done: false,
        }
    }
    /// Resets the decoder to the start of a new close-delimited body while
    /// preserving `max_body`.
    #[inline(always)]
    pub fn reset(&mut self) {
        self.total = 0;
        self.done = false;
    }
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 { self.total }
    #[inline(always)]
    pub const fn is_done(&self) -> bool { self.done }
    /// Marks transport EOF so the close-delimited body completes cleanly.
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), BodyError> {
        self.done = true;
        Ok(())
    }
    /// Explicit-advance pull decoding step. Yields `Step::Data` for non-empty
    /// input within `max_body`, `Step::Incomplete { consumed: 0 }` on empty
    /// input before EOF, and `Step::End { trailers: &[], consumed: 0 }` after
    /// [`Self::finish_eof`].
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, BodyError> {
        if self.done {
            return Ok(Step::End { trailers: &[], consumed: 0 });
        }
        if buf.is_empty() {
            return Ok(Step::Incomplete { consumed: 0 });
        }
        let len = buf.len() as u64;
        if len > self.max_body - self.total {
            return Err(BodyError::BodyTooLarge);
        }
        self.total += len;
        Ok(Step::Data { data: buf, consumed: buf.len() })
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_body_decoder {
    ($(#[$doc:meta])* $name:ident, $inner:ident, $framing:ident, $cfg:ty, $err:ty, $cl:ty, $cd:ty, $step_chunked:path) => {
        #[derive(Clone, Debug)]
        enum $inner {
            NoBody,
            ContentLength($cl),
            Chunked($crate::ChunkedPullCore),
            CloseDelimited($cd),
        }
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            config: $cfg,
            inner: $inner,
        }
        impl $name {
            /// Constructs a unified decoder for `framing` with limits from `config`.
            #[inline]
            pub fn new(framing: $framing, config: $cfg) -> core::result::Result<Self, $err> {
                let inner = match framing {
                    $framing::NoBody => $inner::NoBody,
                    $framing::ContentLength(len) => $inner::ContentLength(<$cl>::new(len, config)?),
                    $framing::Chunked => $inner::Chunked($crate::ChunkedPullCore::new()),
                    $framing::CloseDelimited => $inner::CloseDelimited(<$cd>::new(config)),
                };
                Ok(Self { config, inner })
            }
            #[inline(never)]
            fn step_chunked<'a>(
                core: &mut $crate::ChunkedPullCore,
                config: &$cfg,
                buf: &'a [u8],
            ) -> core::result::Result<$crate::Step<'a>, $err> {
                $step_chunked(core, config, buf)
            }
            /// Explicit-advance pull decoding step across any framing mode.
            #[inline]
            pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> {
                match &mut self.inner {
                    $inner::NoBody => Ok($crate::Step::End { trailers: &[], consumed: 0 }),
                    $inner::ContentLength(d) => d.step(buf),
                    $inner::Chunked(core) => Self::step_chunked(core, &self.config, buf),
                    $inner::CloseDelimited(d) => d.step(buf),
                }
            }
            /// Validates or finalizes transport EOF for the active framing mode.
            #[inline]
            pub fn finish_eof(&mut self) -> core::result::Result<(), $err> {
                match &mut self.inner {
                    $inner::NoBody => Ok(()),
                    $inner::ContentLength(d) => d.finish_eof(),
                    $inner::Chunked(core) => if core.is_done() { Ok(()) } else { Err(<$err>::Incomplete) },
                    $inner::CloseDelimited(d) => d.finish_eof(),
                }
            }
            /// Returns `true` when the active body is complete.
            #[inline]
            pub fn is_done(&self) -> bool {
                match &self.inner {
                    $inner::NoBody => true,
                    $inner::ContentLength(d) => d.is_done(),
                    $inner::Chunked(core) => core.is_done(),
                    $inner::CloseDelimited(d) => d.is_done(),
                }
            }
            /// Returns the total number of decoded payload bytes for the current message.
            #[inline]
            pub fn total_decoded(&self) -> u64 {
                match &self.inner {
                    $inner::NoBody => 0,
                    $inner::ContentLength(d) => d.total_decoded(),
                    $inner::Chunked(core) => core.total,
                    $inner::CloseDelimited(d) => d.total_decoded(),
                }
            }
            /// Returns the active framing mode for the current message.
            #[inline]
            pub fn framing(&self) -> $framing {
                match &self.inner {
                    $inner::NoBody => $framing::NoBody,
                    $inner::ContentLength(d) => $framing::ContentLength(d.total_decoded() + d.remaining()),
                    $inner::Chunked(_) => $framing::Chunked,
                    $inner::CloseDelimited(_) => $framing::CloseDelimited,
                }
            }
            /// Returns the stored config preserved across [`Self::reset`] calls.
            #[inline(always)]
            pub const fn config(&self) -> $cfg { self.config }
            /// Resets the decoder for the next message with `framing`, preserving [`Self::config`].
            /// On failure, clears prior message state to `NoBody` so no stale state leaks.
            #[inline]
            pub fn reset(&mut self, framing: $framing) -> core::result::Result<(), $err> {
                match (framing, &mut self.inner) {
                    ($framing::NoBody, _) => { self.inner = $inner::NoBody; Ok(()) }
                    ($framing::ContentLength(len), $inner::ContentLength(cl)) => {
                        if let Err(e) = cl.reset(len, self.config) { self.inner = $inner::NoBody; return Err(e); }
                        Ok(())
                    }
                    ($framing::ContentLength(len), _) => match <$cl>::new(len, self.config) {
                        Ok(cl) => { self.inner = $inner::ContentLength(cl); Ok(()) }
                        Err(e) => { self.inner = $inner::NoBody; Err(e) }
                    },
                    ($framing::Chunked, $inner::Chunked(core)) => { core.reset(); Ok(()) }
                    ($framing::Chunked, _) => { self.inner = $inner::Chunked($crate::ChunkedPullCore::new()); Ok(()) }
                    ($framing::CloseDelimited, $inner::CloseDelimited(cd)) => { cd.reset(); Ok(()) }
                    ($framing::CloseDelimited, _) => { self.inner = $inner::CloseDelimited(<$cd>::new(self.config)); Ok(()) }
                }
            }
        }
    };
}

_define_body_decoder!(
    /// Unified, stack-allocated streaming HTTP/1.1 body decoder supporting all four
    /// [`Framing`] modes (`NoBody`, `ContentLength`, `Chunked`, `CloseDelimited`)
    /// with config-preserving [`Self::reset`] for keep-alive connection reuse.
    BodyDecoder, BodyDecoderInner, Framing, BodyConfig, BodyError, ClDecoder, CloseDelimitedDecoder, ChunkedDecoder::step_core_with
);
impl BodyDecoder {
    /// Constructs a unified decoder directly from a parsed request head.
    #[inline]
    pub fn from_request<const N: usize>(buf: &[u8], req: &RequestN<N>, config: BodyConfig) -> Result<Self, BodyError> {
        Self::new(framing_from_request(buf, req)?, config)
    }
    /// Constructs a unified decoder directly from a parsed response head and request method per RFC 9112 section 6.3.
    #[inline]
    pub fn from_response<const N: usize>(buf: &[u8], resp: &ResponseN<N>, method: RequestMethod, config: BodyConfig) -> Result<Self, BodyError> {
        Self::new(framing_from_response(buf, resp, method)?, config)
    }
}

/// Prove a buffer holds a whole CL body without copying: the
/// buffered `decode_cl` above. This re-exported name exists so
/// callers that think in "is this buffer complete?" terms do not
/// have to drive the pull API.
pub use self::decode_cl as cl_slice;

#[cfg(test)]
mod tests {
    use super::*;
    fn cfg() -> BodyConfig { BodyConfig::default() }
    type ChunkedRun = (Vec<Vec<u8>>, usize, Vec<u8>);

    fn drive_chunked(wire: &[u8], c: BodyConfig, read_size: usize) -> Result<ChunkedRun, BodyError> {
        let mut d = ChunkedDecoder::new(c);
        let (mut cur, mut avail, mut frames) = (0, if read_size == 1 { 0 } else { read_size.min(wire.len()) }, Vec::new());
        loop {
            match d.step(&wire[cur..avail])? {
                Step::Data { data, consumed } => { frames.push(data.to_vec()); cur += consumed; avail = avail.max(cur); }
                Step::End { trailers, consumed } => {
                    cur += consumed;
                    assert!(d.is_done());
                    assert_eq!(d.total_read(), cur as u64);
                    return Ok((frames, cur, trailers.to_vec()));
                }
                Step::Incomplete { consumed } => {
                    cur += consumed;
                    avail = avail.max(cur);
                    if consumed == 0 {
                        if avail >= wire.len() { return Err(BodyError::Incomplete); }
                        avail = avail.saturating_add(read_size).min(wire.len());
                    }
                }
            }
        }
    }
    fn drive_in_place(wire: &[u8], c: BodyConfig, read_size: usize) -> (Vec<u8>, usize, Vec<u8>, Vec<u8>) {
        let mut d = InPlaceChunkedDecoder::new(c);
        let (mut work, mut body, mut src, mut total_c) = (Vec::new(), Vec::new(), 0, 0);
        loop {
            if src < wire.len() {
                let next = (src + read_size).min(wire.len());
                work.extend_from_slice(&wire[src..next]);
                src = next;
            }
            match d.step(&mut work).unwrap() {
                InPlaceStep::Incomplete { written, consumed } => {
                    assert!(written <= consumed);
                    body.extend_from_slice(&work[..written]);
                    work.drain(..consumed);
                    total_c += consumed;
                    assert!(!(src >= wire.len() && consumed == 0), "stalled read_size={read_size}");
                }
                InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                    assert!(written <= trailers_start && trailers_start <= trailers_end && trailers_end <= consumed);
                    body.extend_from_slice(&work[..written]);
                    let t = work[trailers_start..trailers_end].to_vec();
                    let rem = work[consumed..].to_vec();
                    total_c += consumed;
                    assert!(d.is_done());
                    assert_eq!(d.finish_eof(), Ok(()));
                    assert_eq!(d.step(&mut []).unwrap(), InPlaceStep::End { written: 0, consumed: 0, trailers_start: 0, trailers_end: 0 });
                    return (body, total_c, t, rem);
                }
            }
        }
    }
    fn drive_unified(d: &mut BodyDecoder, wire: &[u8], read_size: usize, call_eof: bool) -> Result<(Vec<u8>, usize, Vec<u8>), BodyError> {
        let (mut cur, mut avail, mut body) = (0, if read_size == 1 { 0 } else { read_size.min(wire.len()) }, Vec::new());
        loop {
            match d.step(&wire[cur..avail])? {
                Step::Data { data, consumed } => { body.extend_from_slice(data); cur += consumed; avail = avail.max(cur); }
                Step::End { trailers, consumed } => {
                    cur += consumed;
                    let t = trailers.to_vec();
                    assert!(d.is_done());
                    assert_eq!(d.total_decoded(), body.len() as u64);
                    assert_eq!(d.finish_eof(), Ok(()));
                    return Ok((body, cur, t));
                }
                Step::Incomplete { consumed } => {
                    cur += consumed;
                    if avail >= wire.len() {
                        if call_eof {
                            d.finish_eof()?;
                            assert!(d.is_done());
                            assert_eq!(d.step(b"")?, Step::End { trailers: &[], consumed: 0 });
                            assert_eq!(d.total_decoded(), body.len() as u64);
                            return Ok((body, cur, Vec::new()));
                        }
                        return Err(BodyError::Incomplete);
                    }
                    avail = (avail + read_size).min(wire.len());
                }
            }
        }
    }
    fn collect(buf: &[u8]) -> ChunkedRun { drive_chunked(buf, cfg(), usize::MAX).unwrap() }
    fn collect_bytewise(full: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let (f, n, t) = drive_chunked(full, cfg(), 1).unwrap();
        assert_eq!(n, full.len());
        (f, t)
    }
    fn assert_all_chunked_err(wire: &[u8], c: BodyConfig, expected: BodyError) {
        assert_eq!(decode_chunked_with(wire, &c, |_| {}).unwrap_err(), expected, "eager {:?}", wire);
        assert_eq!(decode_chunked_with_trailers(wire, &c, |_| {}).unwrap_err(), expected, "eager_trl {:?}", wire);
        assert_eq!(drive_chunked(wire, c, usize::MAX).unwrap_err(), expected, "pull_full {:?}", wire);
        assert_eq!(drive_chunked(wire, c, 1).unwrap_err(), expected, "pull_1b {:?}", wire);
        let mut ip = wire.to_vec();
        assert_eq!(decode_chunked_in_place(&mut ip, &c).unwrap_err(), expected, "in_place {:?}", wire);
        let mut ud = BodyDecoder::new(Framing::Chunked, c).unwrap();
        assert_eq!(drive_unified(&mut ud, wire, usize::MAX, false).unwrap_err(), expected, "unified {:?}", wire);
    }
    fn abusive_chunks_prefix(n: usize) -> Vec<u8> {
        let mut b = Vec::with_capacity(n * 1031);
        for _ in 0..n { b.extend_from_slice(b"1;"); b.extend_from_slice(&[b'e'; 1024]); b.extend_from_slice(b"\r\nX\r\n"); }
        b
    }
    fn abusive_chunks(n: usize) -> Vec<u8> { let mut b = abusive_chunks_prefix(n); b.extend_from_slice(b"0\r\n\r\n"); b }
    fn pad_trailer_line(val_len: usize) -> Vec<u8> {
        let mut l = b"X-Pad: ".to_vec();
        l.extend(core::iter::repeat_n(b'a', val_len));
        l.extend_from_slice(b"\r\n");
        l
    }

    #[test]
    fn cl_and_chunked_basics_and_errors() {
        let c = cfg();
        // decode_cl exact, short, pipelined, overlimit
        assert_eq!(decode_cl(b"hello world", 5, &c).unwrap(), b"hello");
        assert_eq!(decode_cl(b"hi", 5, &c).unwrap_err(), BodyError::Incomplete);
        assert_eq!(decode_cl(b"hello", 5, &c).unwrap(), b"hello");
        assert_eq!(decode_cl(b"hello", 5, &c.with_max_body(4)).unwrap_err(), BodyError::BodyTooLarge);

        // ClDecoder pull slices
        let mut d = ClDecoder::new(5, c).unwrap();
        assert!(!d.is_done() && d.total_decoded() == 0);
        assert_eq!(d.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        assert_eq!(d.total_decoded(), 3);
        assert!(!d.is_done());
        assert_eq!(d.step(b"loXX").unwrap(), Step::Data { data: b"lo", consumed: 2 });
        assert!(d.is_done() && d.total_decoded() == 5);
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Chunked simple, extensions/trailers, bytewise parity, split data
        assert_eq!(collect(b"5\r\nhello\r\n0\r\n\r\n"), (vec![b"hello".to_vec()], 15, vec![]));
        let (f, _, t) = collect(b"5;ext=1;foo\r\nhello\r\n3\r\nbye\r\n0\r\nX-Check: yes\r\n\r\n");
        assert_eq!((f, t), (vec![b"hello".to_vec(), b"bye".to_vec()], b"X-Check: yes\r\n".to_vec()));
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-T: v\r\n\r\n";
        let ((a, _, ta), (b, tb)) = (collect(full), collect_bytewise(full));
        assert_eq!((a.concat(), ta), (b"hellobye".to_vec(), tb));
        assert_eq!(b.concat(), b"hellobye");

        let mut d = ChunkedDecoder::new(c);
        assert_eq!(d.step(b"b\r\nhello").unwrap(), Step::Data { data: b"hello", consumed: 8 });
        assert_eq!(d.step(b" wor").unwrap(), Step::Data { data: b" wor", consumed: 4 });
        assert_eq!(d.step(b"ld\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"ld", consumed: 4 });
        assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        assert!(d.is_done());

        // Single-step and multi-step errors
        for &(inp, conf, exp) in &[
            (b"zz\r\n".as_slice(), c, BodyError::MalformedChunkSize),
            (b"12345678901234567\r\n", c, BodyError::ChunkSizeOverflow),
            (b"5\nhello\n0\n\n", c, BodyError::MalformedChunkSize),
            (b"5\rX\r\n", c, BodyError::MalformedChunkSize),
            (b"5;extlong\r\nhello\r\n0\r\n\r\n", c.with_max_extension(4), BodyError::MalformedChunkExtension),
            (b"0\r\nbadline\r\n\r\n", c, BodyError::MalformedTrailer),
            (b"64\r\n", c.with_max_body(10), BodyError::BodyTooLarge),
        ] {
            assert_eq!(ChunkedDecoder::new(conf).step(inp).unwrap_err(), exp, "{:?}", inp);
        }
        let mut d = ChunkedDecoder::new(c);
        assert!(matches!(d.step(b"5\r\nhello").unwrap(), Step::Data { data: b"hello", .. }));
        assert_eq!(d.step(b"XX\r\n").unwrap_err(), BodyError::MissingChunkTerminator);
        let mut d = ChunkedDecoder::new(c);
        assert!(matches!(d.step(b"5\r\nhello").unwrap(), Step::Data { data: b"hello", .. }));
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });

        // Short terminator first byte decides
        let mut d = ChunkedDecoder::new(c);
        assert!(matches!(d.step(b"3\r\nabcX").unwrap(), Step::Data { data: b"abc", .. }));
        assert_eq!(d.step(b"X").unwrap_err(), BodyError::MissingChunkTerminator);
        assert_eq!(decode_chunked_with(b"3\r\nabcX", &c, |_| {}).unwrap_err(), BodyError::MissingChunkTerminator);
        assert_eq!(decode_chunked_with(b"3\r\nabc\r", &c, |_| {}).unwrap_err(), BodyError::Incomplete);
        assert_eq!(decode_chunked_with(b"3\r\nabc", &c, |_| {}).unwrap_err(), BodyError::Incomplete);
    }

    #[test]
    fn chunk_size_parity_bws_and_hex_boundaries() {
        let (c, nonstrict) = (cfg(), BodyConfig::new().with_strict_crlf(false));
        for line in [b"5\r\n".as_slice(), b"a\r\n", b"FF\r\n", b"5;ext\r\n", b"0\r\n", b"5 ;ext\r\n", b"5 \r\n", b"5\t;e\r\n"] {
            let (sz, hdr) = parse_chunk_size_line(line, 0, &c).unwrap();
            match marbhttp_header::parse_chunk_size(line).unwrap() {
                marbhttp_header::Status::Complete((n, v)) => assert_eq!((n, v), (hdr, sz)),
                _ => panic!("strict not complete for {:?}", line),
            }
        }
        assert_eq!(collect(b"5 ;ext=1\r\nhello\r\n0\r\n\r\n").0, vec![b"hello".to_vec()]);
        assert_eq!(parse_chunk_size_line(b"5 ", 0, &c).unwrap_err(), BodyError::Incomplete);
        assert_eq!(parse_chunk_size_line(b"5 x\r\n", 0, &c).unwrap_err(), BodyError::MalformedChunkSize);
        let c4 = c.with_max_extension(4);
        assert_eq!(parse_chunk_size_line(b"5     \r\n", 0, &c4).unwrap_err(), BodyError::MalformedChunkSize);
        assert_eq!(parse_chunk_size_line(b"5    ;e\r\n", 0, &c4).unwrap(), (5, 9));

        for &(inp, sz, pos) in &[
            (b"0\r\n".as_slice(), 0u64, 3usize), (b"f\r\n", 0xf, 3), (b"40\r\n", 0x40, 4), (b"400\r\n", 0x400, 5),
            (b"1000\r\n", 0x1000, 6), (b"ffff\r\n", 0xffff, 6), (b"ffff\r\nXXXX", 0xffff, 6),
            (b"10000\r\n", 0x10000, 7), (b"40000\r\n", 0x40000, 7), (b"100000\r\n", 0x100000, 8), (b"1234567\r\n", 0x1234567, 9),
            (b"10000\r\nPAYLOAD", 0x10000, 7), (b"40000\r\nPAYLOAD", 0x40000, 7), (b"100000\r\nPAYLOAD", 0x100000, 8),
            (b"1234567\r\nPAYLOAD", 0x1234567, 9), (b"ffffffff\r\n", 0xffff_ffff, 10), (b"FFFFFFFF\r\nPAYLOAD", 0xffff_ffff, 10),
            (b"DeAdBeEf\r\nPAYLOAD", 0xdead_beef, 10), (b"100000000\r\n", 0x1_0000_0000, 11),
            (b"123456789abcdef\r\n", 0x0123_4567_89ab_cdef, 17), (b"ffffffffffffffff\r\n", u64::MAX, 18),
            (b"FFFFFFFFFFFFFFFF\r\n", u64::MAX, 18), (b"ffff;ext=1\r\n", 0xffff, 12), (b"10000;ext=1\r\nDATA", 0x10000, 13),
            (b"10000 \t;e\r\nDATA", 0x10000, 11), (b"10000000;e\r\n", 0x1000_0000, 12),
        ] {
            assert_eq!(parse_chunk_size_line(inp, 0, &c).unwrap(), (sz, pos), "{:?}", inp);
        }
        for &(inp, sz, pos) in &[(b"ffff\nDATA".as_slice(), 0xffffu64, 5usize), (b"10000\nDATA", 0x10000, 6), (b"ffffffff\nDATA", 0xffff_ffff, 9)] {
            assert_eq!(parse_chunk_size_line(inp, 0, &c).unwrap_err(), BodyError::MalformedChunkSize);
            assert_eq!(parse_chunk_size_line(inp, 0, &nonstrict).unwrap(), (sz, pos));
        }
        for &(inp, exp) in &[
            (b"10000000000000000\r\n".as_slice(), BodyError::ChunkSizeOverflow), (b"00000000000000001\r\n", BodyError::ChunkSizeOverflow),
            (b"", BodyError::Incomplete), (b"a", BodyError::Incomplete), (b"a\r", BodyError::Incomplete), (b"ffff\r", BodyError::Incomplete),
            (b"10000", BodyError::Incomplete), (b"10000\r", BodyError::Incomplete), (b"10000000", BodyError::Incomplete),
            (b"10000000\r", BodyError::Incomplete), (b"ffffffffffffffff", BodyError::Incomplete),
            (b"a\rX", BodyError::MalformedChunkSize), (b"ffff\rX", BodyError::MalformedChunkSize),
            (b"10000\rX123", BodyError::MalformedChunkSize), (b"ffffffff\rX", BodyError::MalformedChunkSize), (b"z123456789", BodyError::MalformedChunkSize),
        ] {
            assert_eq!(parse_chunk_size_line(inp, 0, &c).unwrap_err(), exp, "{:?}", inp);
        }
    }

    #[test]
    fn nonstrict_crlf_trailers_and_mixed_strict_rejection() {
        let (nonstrict, strict) = (BodyConfig::new().with_strict_crlf(false), cfg());
        let lf_all = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
        let mut frames = Vec::new();
        assert_eq!(decode_chunked_with(lf_all, &nonstrict, |s| frames.push(s.to_vec())).unwrap(), lf_all.len());
        assert_eq!(frames, vec![b"hello".to_vec()]);
        let dec = decode_chunked_with_trailers(lf_all, &nonstrict, |_| {}).unwrap();
        assert_eq!((dec.consumed, dec.trailers), (lf_all.len(), b"X-T: v\nX-U: w\n".as_slice()));
        let parsed: Vec<_> = TrailerIter::new(dec.trailers, nonstrict).map(Result::unwrap).collect();
        assert_eq!(parsed, vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]);
        let (pf, n, pt) = drive_chunked(lf_all, nonstrict, 1).unwrap();
        assert_eq!((pf.concat(), n, pt), (b"hello".to_vec(), lf_all.len(), b"X-T: v\nX-U: w\n".to_vec()));
        let mut ip_buf = lf_all.to_vec();
        let ip = decode_chunked_in_place(&mut ip_buf, &nonstrict).unwrap();
        assert_eq!((ip.body(&ip_buf), ip.trailers(&ip_buf)), (b"hello".as_slice(), b"X-T: v\nX-U: w\n".as_slice()));
        let mut seen = Vec::new();
        for_each_trailer_line(b"X-T: v\nX-U: w\n", &nonstrict, |a, b, c, d| seen.push((a, b, c, d))).unwrap();
        assert_eq!(seen, vec![(0, 3, 4, 2), (7, 3, 11, 2)]);

        for mixed in [b"5\r\nhello\r\n0\r\nX-T: v\n\r\n".as_slice(), b"5\r\nhello\r\n0\r\nX-T: v\r\n\n", b"5\r\nhello\r\n0\r\nX-T: v\n\n"] {
            assert_eq!(decode_chunked_with(mixed, &nonstrict, |_| {}).unwrap(), mixed.len());
            assert_all_chunked_err(mixed, strict, BodyError::MalformedTrailer);
        }
        assert_eq!(for_each_trailer_line(b"X-T: v\n", &strict, |_, _, _, _| {}).unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(TrailerIter::new(b"X-T: v\n", strict).next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
    }

    #[test]
    fn buffered_vs_pull_differential() {
        let lcg = |st: &mut u64| { *st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *st >> 33 };
        let mut st = 0x12345678u64;
        for _ in 0..300 {
            let mut full = Vec::new();
            for _ in 0..(lcg(&mut st) % 4) {
                let sz = (lcg(&mut st) % 13) as usize;
                full.extend_from_slice(if lcg(&mut st).is_multiple_of(2) { format!("{sz:X}") } else { format!("{sz:x}") }.as_bytes());
                full.extend_from_slice([b"".as_slice(), b";ext", b";a=b;c", b";\x01bad"][(lcg(&mut st) % 4) as usize]);
                full.extend_from_slice(b"\r\n");
                for i in 0..sz { full.push(b'a' + (i % 26) as u8); }
                full.extend_from_slice([b"\r\n".as_slice(), b"XX", b"\n", b"\r\n"][(lcg(&mut st) % 4) as usize]);
            }
            full.extend_from_slice(b"0\r\n");
            full.extend_from_slice([b"".as_slice(), b"X-T: v\r\n", b"badline\r\n"][(lcg(&mut st) % 3) as usize]);
            full.extend_from_slice(b"\r\n");
            let input = &full[..(lcg(&mut st) % (full.len() as u64 + 1)) as usize];
            let mut bf = Vec::new();
            let b = decode_chunked_with(input, &cfg(), |s| bf.push(s.to_vec())).map(|n| (bf, n));
            let p = drive_chunked(input, cfg(), usize::MAX).map(|(f, n, _)| (f, n));
            assert_eq!(b, p, "diff for {:?}", input);
        }
    }

    #[test]
    fn overhead_guard_incremental_trailers_and_pre_terminator_bounds() {
        let c = cfg();
        assert_eq!(drive_chunked(&abusive_chunks(150), c, usize::MAX).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(decode_chunked_with(&abusive_chunks(150), &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(collect(&abusive_chunks(90)).0.len(), 90);
        assert!(decode_chunked_with(&abusive_chunks(90), &c, |_| {}).is_ok());
        let mut legit = Vec::new();
        for _ in 0..10 { legit.extend_from_slice(b"100;"); legit.extend_from_slice(&[b'e'; 100]); legit.extend_from_slice(b"\r\n"); legit.extend_from_slice(&[b'd'; 256]); legit.extend_from_slice(b"\r\n"); }
        legit.extend_from_slice(b"0\r\n\r\n");
        assert!(decode_chunked_with(&legit, &c, |_| {}).is_ok() && collect(&legit).0.len() == 10);

        // Monotonic trailer_cursor and trailer_count
        let full = b"5\r\nhello\r\n0\r\nX-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n\r\n";
        let exp_t = b"X-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n";
        let (frames, trailers) = collect_bytewise(full);
        assert_eq!((frames.concat(), trailers), (b"hello".to_vec(), exp_t.to_vec()));
        let (mut d, mut cur, mut prev_tc, mut prev_tn) = (ChunkedDecoder::new(c), 0, 0, 0);
        for w in 1..=full.len() {
            if cur >= w { continue; }
            match d.step(&full[cur..w]).unwrap() {
                Step::Data { consumed, .. } => cur += consumed,
                Step::End { trailers: t, consumed } => { cur += consumed; assert_eq!((t, cur, d.total_read()), (exp_t.as_slice(), full.len(), full.len() as u64)); break; }
                Step::Incomplete { consumed } => {
                    cur += consumed;
                    if d.core.state == ChunkPullState::Trailers {
                        assert!(d.core.trailer_cursor >= prev_tc && d.core.trailer_count >= prev_tn);
                        prev_tc = d.core.trailer_cursor;
                        prev_tn = d.core.trailer_count;
                    }
                }
            }
        }
        assert_eq!((prev_tn, prev_tc), (3, exp_t.len()));

        // Incremental partial trailer overhead guard trips around line 25..=27
        let (mut buf, line, mut d, mut cur, mut tripped) = (b"0\r\n".to_vec(), pad_trailer_line(4000), ChunkedDecoder::new(c), 0, None);
        for i in 1..=35 {
            buf.extend_from_slice(&line);
            match d.step(&buf[cur..]) {
                Ok(Step::Incomplete { consumed }) => cur += consumed,
                Err(BodyError::OverheadTooLarge) => { tripped = Some(i); break; }
                other => panic!("unexpected at {i}: {other:?}"),
            }
        }
        assert!((25..=27).contains(&tripped.expect("must trip OverheadTooLarge")));
        assert_eq!(decode_chunked_with(&buf, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);

        // Incremental max_trailers = 2
        let mut d = ChunkedDecoder::new(c.with_max_trailers(2));
        let mut tb = b"0\r\nX-1: a\r\n".to_vec();
        let Step::Incomplete { consumed: mut cur } = d.step(&tb).unwrap() else { panic!() };
        tb.extend_from_slice(b"X-2: b\r\n");
        let Step::Incomplete { consumed } = d.step(&tb[cur..]).unwrap() else { panic!() };
        cur += consumed;
        tb.extend_from_slice(b"X-3: c\r\n");
        assert_eq!(d.step(&tb[cur..]).unwrap_err(), BodyError::MalformedTrailer);

        // Pre-terminator bounds before Incomplete (ext, BWS, trailer line, overhead ext, overhead trailer)
        for &(at, over, conf, err) in &[
            (b"5;12345678".as_slice(), b"5;123456789".as_slice(), c.with_max_extension(8), BodyError::MalformedChunkExtension),
            (b"5    ", b"5     ", c.with_max_extension(4), BodyError::MalformedChunkSize),
            (b"0\r\nX-A: 12345678901", b"0\r\nX-A: 123456789012", c.with_max_trailer_line(16), BodyError::MalformedTrailer),
        ] {
            assert_eq!(decode_chunked_with(at, &conf, |_| {}).unwrap_err(), BodyError::Incomplete);
            assert!(matches!(ChunkedDecoder::new(conf).step(at).unwrap(), Step::Incomplete { .. }));
            assert_eq!(decode_chunked_with(over, &conf, |_| {}).unwrap_err(), err);
            assert_eq!(ChunkedDecoder::new(conf).step(over).unwrap_err(), err);
        }
        let mut ob = abusive_chunks_prefix(99);
        ob.extend_from_slice(b"1;"); ob.extend_from_slice(&[b'e'; 500]);
        assert_eq!(decode_chunked_with(&ob, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(drive_chunked(&ob, c, usize::MAX).unwrap_err(), BodyError::OverheadTooLarge);
        let mut tbuf = b"0\r\n".to_vec();
        for _ in 0..25 { tbuf.extend_from_slice(&line); }
        tbuf.extend_from_slice(b"X-Last: "); tbuf.extend_from_slice(&[b'b'; 2992]);
        assert_eq!(decode_chunked_with(&tbuf, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(ChunkedDecoder::new(c).step(&tbuf).unwrap_err(), BodyError::OverheadTooLarge);

        // OverheadTooLarge keeps is_done() == false on both zero-chunk and trailer paths
        let mut bz = abusive_chunks_prefix(99);
        bz.extend_from_slice(b"0;"); bz.extend_from_slice(&[b'e'; 499]); bz.extend_from_slice(b"\r\n\r\n");
        let (mut dz, mut pos) = (ChunkedDecoder::new(c), 0);
        let err = loop { match dz.step(&bz[pos..]) { Ok(Step::Data { consumed, .. }) => pos += consumed, Err(e) => break e, o => panic!("{o:?}") } };
        assert_eq!(err, BodyError::OverheadTooLarge);
        assert!(!dz.is_done());
        let mut bt = b"0\r\n".to_vec();
        for _ in 0..26 { bt.extend_from_slice(&line); }
        bt.extend_from_slice(b"\r\n");
        let mut dt = ChunkedDecoder::new(c);
        assert_eq!(dt.step(&bt).unwrap_err(), BodyError::OverheadTooLarge);
        assert!(!dt.is_done());
    }

    #[test]
    fn swar_line_end_and_trailer_step_alignments() {
        let (c, nonstrict) = (cfg(), BodyConfig::new().with_strict_crlf(false));
        for pad in 0..=24 {
            let mk = |suf: &[u8]| { let mut v = vec![b'x'; pad]; v.extend_from_slice(suf); v };
            assert_eq!(line_end(&mk(b"\r\ntrailing"), 0, true).unwrap(), Some(pad + 2));
            assert_eq!(line_end(&mk(b"\r\ntrailing"), 0, false).unwrap(), Some(pad + 2));
            assert_eq!(line_end(&mk(b"\ntrailing"), 0, true).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(line_end(&mk(b"\ntrailing"), 0, false).unwrap(), Some(pad + 1));
            assert_eq!(line_end(&mk(b"\rX"), 0, true).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(line_end(&mk(b"\rX"), 0, false).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(line_end(&mk(b"\r"), 0, true).unwrap(), None);
            assert_eq!(line_end(&mk(b""), 0, true).unwrap(), None);
        }
        for n in 1..=24 {
            for v in 0..=24 {
                let mut line = vec![b'N'; n];
                line.push(b':');
                line.extend(core::iter::repeat_n(b'v', v));
                line.extend_from_slice(b"\r\nNext: 1\r\n");
                let s = trailer_step(&line, 0, &c).unwrap().unwrap();
                assert_eq!((s.colon, s.eol, s.after), (n, n + 1 + v, n + 3 + v));
            }
        }
        for len in 1..=16 {
            let mut bad = vec![b'a'; len]; bad.extend_from_slice(b"\r\nX:1\r\n");
            assert_eq!(trailer_step(&bad, 0, &c).err(), Some(BodyError::MalformedTrailer));
        }
        assert_eq!(trailer_step(b":val\r\n", 0, &c).err(), Some(BodyError::MalformedTrailer));
        let s = trailer_step(b"X-T: a:b:c\r\n", 0, &c).unwrap().unwrap();
        assert_eq!((s.colon, s.eol, s.after), (3, 10, 12));
        let c8 = c.with_max_trailer_line(8);
        let s = trailer_step(b"X-A: 123\r\n", 0, &c8).unwrap().unwrap();
        assert_eq!((s.colon, s.eol, s.after), (3, 8, 10));
        assert!(trailer_step(b"X-A: 123\r", 0, &c8).unwrap().is_none());
        assert_eq!(trailer_step(b"X-A: 123\rX", 0, &c8).err(), Some(BodyError::MalformedTrailer));
        assert_eq!(trailer_step(b"X-A: 1234", 0, &c8).err(), Some(BodyError::MalformedTrailer));
        for trunc in [b":val\r".as_slice(), b":0123456789abcdef\r", b"nocolon\r", b"nocolon_long_line_over_8_bytes\r"] {
            assert!(trailer_step(trunc, 0, &c).unwrap().is_none());
        }
        let lf1 = trailer_step(b"X:1\nNext: 2\n", 0, &nonstrict).unwrap().unwrap();
        assert_eq!((lf1.colon, lf1.eol, lf1.after), (1, 3, 4));
        let lf2 = trailer_step(b"X-Multi-Word-Name: 0123456789abcdef0123456789abcdef\nNext: 2\n", 0, &nonstrict).unwrap().unwrap();
        assert_eq!((lf2.colon, lf2.eol, lf2.after), (17, 51, 52));
        let cr = trailer_step(b"X-Checksum-Sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n", 0, &c).unwrap().unwrap();
        assert_eq!((cr.colon, cr.eol, cr.after), (17, 83, 85));
    }

    #[test]
    fn framing_from_request_response_and_swar_names() {
        let parse_req = |raw: &[u8]| {
            let mut r = marbhttp_header::span::Request::default();
            marbhttp_header::span::parse_request(raw, &mut r).unwrap();
            framing_from_request(raw, &r)
        };
        for &(raw, exp) in &[
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\n\r\n".as_slice(), Ok(Framing::ContentLength(7))),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n", Err(BodyError::FramingConflict)),
            (b"POST /x HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", Err(BodyError::FramingConflict)),
            (b"POST /x HTTP/1.0\r\nContent-Length: 42\r\n\r\n", Ok(Framing::ContentLength(42))),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nAccept-Charset: utf-8\r\nIf-Modified-Since: Wed\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n", Ok(Framing::Chunked)),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nAccept-Charset: utf-8\r\ncOnTeNt-LeNgTh: 123\r\n\r\n", Ok(Framing::ContentLength(123))),
        ] {
            assert_eq!(parse_req(raw), exp);
        }
        assert!(is_content_length_14(b"Content-Length") && is_content_length_14(b"cOnTeNt-LeNgTh") && !is_content_length_14(b"content\rlength"));
        assert!(is_transfer_encoding_17(b"Transfer-Encoding") && is_transfer_encoding_17(b"tRaNsFeR-eNcOdInG") && !is_transfer_encoding_17(b"transfer\rencoding"));

        for &(m, exp) in &[(b"HEAD".as_slice(), RequestMethod::Head), (b"CONNECT", RequestMethod::Connect), (b"GET", RequestMethod::Other), (b"POST", RequestMethod::Other), (b"head", RequestMethod::Other), (b"connect", RequestMethod::Other)] {
            assert_eq!(RequestMethod::from_bytes(m), exp);
        }
        let parse_resp = |raw: &[u8], m: RequestMethod| {
            let mut r = marbhttp_header::span::Response::default();
            marbhttp_header::span::parse_response(raw, &mut r).unwrap();
            framing_from_response(raw, &r, m)
        };
        for &(raw, m, exp) in &[
            (b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n".as_slice(), RequestMethod::Other, Ok(Framing::NoBody)),
            (b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other, Ok(Framing::NoBody)),
            (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", RequestMethod::Other, Ok(Framing::NoBody)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", RequestMethod::Head, Ok(Framing::NoBody)),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Head, Ok(Framing::NoBody)),
            (b"HTTP/1.1 200 Connection Established\r\nContent-Length: 12\r\n\r\n", RequestMethod::Connect, Ok(Framing::NoBody)),
            (b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Connect, Ok(Framing::NoBody)),
            (b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 15\r\n\r\n", RequestMethod::Connect, Ok(Framing::ContentLength(15))),
            (b"HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Connect, Ok(Framing::Chunked)),
            (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", RequestMethod::Connect, Ok(Framing::CloseDelimited)),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other, Ok(Framing::Chunked)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", RequestMethod::Other, Ok(Framing::ContentLength(42))),
            (b"HTTP/1.1 200 OK\r\n\r\n", RequestMethod::Other, Ok(Framing::CloseDelimited)),
            (b"HTTP/1.0 200 OK\r\n\r\n", RequestMethod::Other, Ok(Framing::CloseDelimited)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", RequestMethod::Other, Err(BodyError::FramingConflict)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other, Err(BodyError::FramingConflict)),
            (b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other, Err(BodyError::FramingConflict)),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", RequestMethod::Other, Err(BodyError::FramingConflict)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n", RequestMethod::Other, Err(BodyError::MalformedContentLength)),
        ] {
            assert_eq!(parse_resp(raw, m), exp);
        }
    }

    #[test]
    fn errors_config_builders_and_internal_frame_derives() {
        fn check<E: core::error::Error>(err: E) {
            let msg = format!("{err}");
            assert!(!msg.is_empty() && msg != format!("{err:?}"));
        }
        for e in [
            BodyError::Incomplete, BodyError::MalformedChunkSize, BodyError::ChunkSizeOverflow,
            BodyError::MalformedChunkExtension, BodyError::MissingChunkTerminator, BodyError::MalformedTrailer,
            BodyError::BodyTooLarge, BodyError::MalformedContentLength, BodyError::FramingConflict, BodyError::OverheadTooLarge,
        ] { check(e); }
        for e in [CrlfError::Incomplete, CrlfError::Invalid] { check(e); }

        const BUILT: BodyConfig = BodyConfig::new().with_max_body(4096).with_max_extension(128).with_strict_crlf(false).with_max_trailers(8).with_max_trailer_line(512);
        assert_eq!(BodyConfig::new(), BodyConfig::default());
        assert_eq!(BUILT, BodyConfig { max_body: 4096, max_extension: 128, strict_crlf: false, max_trailers: 8, max_trailer_line: 512 });

        // Test Clone/Debug derives and non-deprecated frame internals without lint suppressions.
        let c = cfg();
        let mut cl = ClDecoder::new(5, c).unwrap();
        assert!(!format!("{:?}", cl.clone()).is_empty());
        assert_eq!(cl.next_frame_inner(b"hel").unwrap(), Frame::Data(b"hel"));
        assert_eq!((cl.advance_len(), cl.total_decoded()), (3, 3));

        let mut ch = ChunkedDecoder::new(c);
        assert!(!format!("{:?}", ch.clone()).is_empty());
        let ch_cfg = &ch.config;
        assert_eq!(ch.core.next_frame_with(b"5\r\nhello\r\n0\r\n\r\n", ch_cfg.max_body, ch_cfg.max_extension, ch_cfg.strict_crlf, |core, b, t| ChunkedDecoder::decode_trailers_slow(core, ch_cfg, b, t)).unwrap(), Frame::Data(b"hello"));
        assert_eq!(ch.core.advance, 10);
        // BodyDecoder deduplicates BodyConfig instead of embedding a second copy inside Chunked.
        assert!(core::mem::size_of::<BodyDecoder>() <= core::mem::size_of::<BodyConfig>() + core::mem::size_of::<ChunkedPullCore>() + 8);
        assert!(core::mem::size_of::<BodyDecoder>() < 136);

        let ts = TrailerStep { after: 10, eol: 8, colon: 3 };
        assert!(!format!("{:?}", ts.clone()).is_empty());
    }

    #[test]
    fn streaming_cl_chunked_split_buffers_and_speculative_crlf() {
        let c = cfg();
        assert_eq!(ClDecoder::new(5, c.with_max_body(4)).err(), Some(BodyError::BodyTooLarge));
        assert_eq!(ClDecoder::new(0, c).unwrap().step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });
        let wire = b"hello worldNEXT";
        let (mut d, mut cur, mut win, mut out) = (ClDecoder::new(11, c).unwrap(), 0, 0, Vec::new());
        loop {
            match d.step(&wire[cur..win]).unwrap() {
                Step::Data { data, consumed } => { assert_eq!(consumed, data.len()); out.extend_from_slice(data); cur += consumed; win = win.max(cur); }
                Step::End { trailers, consumed } => { assert!(trailers.is_empty() && consumed == 0); break; }
                Step::Incomplete { consumed } => { assert_eq!(consumed, 0); win += 1; }
            }
        }
        assert_eq!((out.as_slice(), cur, &wire[cur..]), (b"hello world".as_slice(), 11, b"NEXT".as_slice()));

        // Bytewise chunked with pipelined bytes, Incomplete with consumed=3, errors, non-strict LF
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n";
        let mut piped = full.to_vec(); piped.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        let (f, n, t) = drive_chunked(&piped, c, 1).unwrap();
        assert_eq!((f.concat(), n, t), (b"hellobye".to_vec(), full.len(), b"X-One: 1\r\nX-Two: 2\r\n".to_vec()));
        let mut d = ChunkedDecoder::new(c);
        assert_eq!(d.step(b"5\r\n").unwrap(), Step::Incomplete { consumed: 3 });
        assert_eq!(d.step(b"hello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 7 });
        assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        for &(bad, err) in &[(b"zz\r\n".as_slice(), BodyError::MalformedChunkSize), (b"5\r\nhelloXX", BodyError::MissingChunkTerminator), (b"0\r\nbadline\r\n\r\n", BodyError::MalformedTrailer), (b"5\r\nhello", BodyError::Incomplete)] {
            assert_eq!(drive_chunked(bad, c, 1).unwrap_err(), err);
        }
        let (f2, n2, t2) = drive_chunked(b"5\nhello\n0\nX-T: v\n\n", c.with_strict_crlf(false), 1).unwrap();
        assert_eq!((f2.concat(), n2, t2), (b"hello".to_vec(), 18, b"X-T: v\n".to_vec()));

        // 64B and 1024B split windows
        let (mut sw, mut se) = (Vec::new(), Vec::new());
        for i in 0..8usize {
            sw.extend_from_slice(if i == 0 { b"40;ext=1\r\n".as_slice() } else { b"40\r\n" });
            let p: Vec<u8> = (0..64).map(|j| b'a' + ((j + i) % 26) as u8).collect();
            sw.extend_from_slice(&p); se.extend_from_slice(&p); sw.extend_from_slice(b"\r\n");
        }
        sw.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");
        let (sf, sn, st) = drive_chunked(&sw, c, 64).unwrap();
        assert_eq!((sf.concat(), sn, st), (se, sw.len(), b"X-Check: ok\r\n".to_vec()));
        let (mut lw, mut le) = (Vec::new(), Vec::new());
        for i in 0..16usize {
            lw.extend_from_slice(b"400\r\n");
            let p: Vec<u8> = (0..1024).map(|j| b'A' + ((j + i) % 26) as u8).collect();
            lw.extend_from_slice(&p); le.extend_from_slice(&p); lw.extend_from_slice(b"\r\n");
        }
        lw.extend_from_slice(b"0\r\n\r\n");
        let (lf, ln, lt) = drive_chunked(&lw, c, 1024).unwrap();
        assert_eq!((lf.concat(), ln, lt.is_empty()), (le, lw.len(), true));

        // Split DataCrlf, speculative CRLF, non-strict LF, invalid terminator, and +2 overhead trigger
        let mut d = ChunkedDecoder::new(c);
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"llo\r").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(d.step(b"\r").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"\r\n3\r\nbye\r\n").unwrap(), Step::Data { data: b"bye", consumed: 10 });
        assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        let abusive = abusive_chunks(150);
        for w in [64, 1024] { assert_eq!(drive_chunked(&abusive, c, w).unwrap_err(), BodyError::OverheadTooLarge); }

        let mut ds = ChunkedDecoder::new(c);
        assert_eq!(ds.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(ds.step(b"llo\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"llo", consumed: 5 });
        assert_eq!(ds.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        let mut dlf = ChunkedDecoder::new(c.with_strict_crlf(false));
        assert_eq!(dlf.step(b"5\nhe").unwrap(), Step::Data { data: b"he", consumed: 4 });
        assert_eq!(dlf.step(b"llo\n0\n\n").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(dlf.step(b"\n0\n\n").unwrap(), Step::End { trailers: &[], consumed: 4 });
        let mut db = ChunkedDecoder::new(c);
        assert_eq!(db.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(db.step(b"lloXX").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(db.step(b"XX").unwrap_err(), BodyError::MissingChunkTerminator);

        let (mut dov, ovp, mut pos) = (ChunkedDecoder::new(c), abusive_chunks_prefix(99), 0);
        while pos < ovp.len() { let Step::Data { consumed, .. } = dov.step(&ovp[pos..]).unwrap() else { panic!() }; pos += consumed; }
        let mut part1 = b"2;".to_vec(); part1.extend_from_slice(&[b'e'; 425]); part1.extend_from_slice(b"\r\nA");
        assert_eq!(dov.step(&part1).unwrap(), Step::Data { data: b"A", consumed: 430 });
        assert_eq!(dov.step(b"B\r\n").unwrap_err(), BodyError::OverheadTooLarge);
    }

    #[test]
    fn decode_chunked_with_trailers_and_trailer_iter() {
        let c = cfg();
        let mut out = Vec::new();
        let r0 = decode_chunked_with_trailers(b"5\r\nhello\r\n0\r\n\r\nNEXT", &c, |s| out.extend_from_slice(s)).unwrap();
        assert_eq!((out.as_slice(), r0.consumed, r0.trailers.is_empty()), (b"hello".as_slice(), 15, true));
        assert!(TrailerIter::new(r0.trailers, c).next().is_none());

        let wire = b"5\r\nhello\r\n3\r\nbye\r\n0\r\ngrpc-status: \t 0 \t \r\nX-Digest:   sha256=abc def\t \r\nX-Empty:\t \r\n\r\nPIPE";
        let mut slices = Vec::new();
        let res = decode_chunked_with_trailers(wire, &c, |s| slices.push(s)).unwrap();
        assert_eq!((slices, res.consumed, &wire[res.consumed..]), (vec![b"hello".as_slice(), b"bye"], wire.len() - 4, b"PIPE".as_slice()));
        let exp = vec![Trailer { name: b"grpc-status", value: b"0" }, Trailer { name: b"X-Digest", value: b"sha256=abc def" }, Trailer { name: b"X-Empty", value: b"" }];
        assert_eq!(TrailerIter::new(res.trailers, c).collect::<Result<Vec<_>, _>>().unwrap(), exp);
        let (pf, pn, pt) = drive_chunked(wire, c, 7).unwrap();
        assert_eq!((pf.concat(), pn, pt.as_slice()), (b"hellobye".to_vec(), res.consumed, res.trailers));

        let mut it = TrailerIter::new(b"X-A: 1\r\nX-B: 2\r\n", c.with_max_trailers(1));
        assert_eq!(it.next().unwrap().unwrap(), Trailer { name: b"X-A", value: b"1" });
        assert_eq!(it.next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
        assert!(it.next().is_none());
        for &(raw, conf) in &[(b"X-A: 123\r\n".as_slice(), c.with_max_trailer_line(6)), (b"nocolon\r\n", c), (b":empty\r\n", c), (b"X-A: trunc", c)] {
            assert_eq!(TrailerIter::new(raw, conf).next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
        }
        let ns = c.with_strict_crlf(false);
        let rlf = decode_chunked_with_trailers(b"0\nX-T:  val \n\n", &ns, |_| {}).unwrap();
        assert_eq!((rlf.consumed, TrailerIter::new(rlf.trailers, ns).collect::<Result<Vec<_>, _>>().unwrap()), (14, vec![Trailer { name: b"X-T", value: b"val" }]));

        let mut big = b"20000\r\n".to_vec();
        big.extend(core::iter::repeat_n(b'a', 0x20000));
        big.extend_from_slice(b"\r\n0\r\nX-Big:  ok \r\n\r\n");
        let mut bl = 0;
        let br = decode_chunked_with_trailers(&big, &c, |s| bl += s.len()).unwrap();
        assert_eq!((bl, br.consumed, TrailerIter::new(br.trailers, c).collect::<Result<Vec<_>, _>>().unwrap()), (0x20000, big.len(), vec![Trailer { name: b"X-Big", value: b"ok" }]));
        assert_eq!(decode_chunked_with_trailers(&abusive_chunks(150), &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
    }

    #[test]
    fn in_place_chunked_decoder_one_shot_streaming_and_parity() {
        let c = cfg();
        let wire = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Sig: abc\r\n\r\nPIPELINED";
        let mut buf = wire.to_vec();
        let dec = decode_chunked_in_place(&mut buf, &c).unwrap();
        assert_eq!((dec.body(&buf), dec.trailers(&buf), dec.remaining(&buf), dec.consumed, &buf[dec.trailers_range()]),
            (b"hellobye".as_slice(), b"X-Sig: abc\r\n".as_slice(), b"PIPELINED".as_slice(), wire.len() - 9, b"X-Sig: abc\r\n".as_slice()));
        let mut zb = b"0\r\n\r\nNEXT".to_vec();
        let zd = decode_chunked_in_place(&mut zb, &c).unwrap();
        assert_eq!((zd.body(&zb), zd.trailers(&zb), zd.remaining(&zb), zd.consumed), (b"".as_slice(), b"".as_slice(), b"NEXT".as_slice(), 5));

        for rs in [1usize, 3, 7, 16, wire.len()] {
            let (body, consumed, trailers, rem) = drive_in_place(wire, c, rs);
            assert_eq!((body.as_slice(), consumed, trailers.as_slice()), (b"hellobye".as_slice(), wire.len() - 9, b"X-Sig: abc\r\n".as_slice()));
            assert!(wire[consumed..].starts_with(&rem));
        }
        for &inp in &[b"".as_slice(), b"zz\r\n", b"12345678901234567\r\n", b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n", b"5\r\nhelloXX", b"5\r\nhel", b"5\nhello\n0\n\n", b"0\r\nbadline\r\n\r\n", b"0\r\nX-T: v\r\n"] {
            let mut copy = inp.to_vec();
            assert_eq!(decode_chunked_in_place(&mut copy, &c).unwrap_err(), drive_chunked(inp, c, usize::MAX).unwrap_err(), "{:?}", inp);
        }
        assert_eq!(decode_chunked_in_place(&mut b"5\r\nhello\r\n0\r\n\r\n".to_vec(), &c.with_max_body(4)).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(decode_chunked_in_place(&mut abusive_chunks(150), &c).unwrap_err(), BodyError::OverheadTooLarge);
    }

    #[test]
    fn close_delimited_finish_eof_and_concrete_resets() {
        let c = BodyConfig::new().with_max_body(16);
        // CloseDelimitedDecoder + reset
        let mut cd = CloseDelimitedDecoder::new(BodyConfig::new().with_max_body(8));
        assert!(!cd.is_done() && cd.total_decoded() == 0);
        assert_eq!(cd.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(cd.step(b"hello").unwrap(), Step::Data { data: b"hello", consumed: 5 });
        assert_eq!(cd.step(b"1234").unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(cd.step(b"123").unwrap(), Step::Data { data: b"123", consumed: 3 });
        assert!(!cd.is_done() && cd.total_decoded() == 8 && cd.finish_eof() == Ok(()) && cd.is_done());
        assert_eq!(cd.step(b"ignored").unwrap(), Step::End { trailers: &[], consumed: 0 });
        cd.reset();
        assert!(!cd.is_done() && cd.total_decoded() == 0);
        assert_eq!(cd.step(b"12345678").unwrap(), Step::Data { data: b"12345678", consumed: 8 });
        assert_eq!(cd.step(b"9").unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(cd.finish_eof(), Ok(()));

        // ClDecoder finish_eof + reset
        assert_eq!(ClDecoder::new(0, c).unwrap().finish_eof(), Ok(()));
        let mut cl = ClDecoder::new(5, c).unwrap();
        assert_eq!(cl.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(cl.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        assert_eq!(cl.finish_eof(), Err(BodyError::Incomplete));
        cl.reset(4, c).unwrap();
        assert_eq!((cl.remaining(), cl.total_decoded(), cl.is_done()), (4, 0, false));
        assert_eq!(cl.step(b"testEXTRA").unwrap(), Step::Data { data: b"test", consumed: 4 });
        assert_eq!(cl.finish_eof(), Ok(()));
        assert_eq!(cl.reset(17, c).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!((cl.remaining(), cl.total_decoded(), cl.is_done()), (0, 0, true));
        assert_eq!(cl.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });
        cl.reset(2, c).unwrap();
        assert_eq!(cl.step(b"ok").unwrap(), Step::Data { data: b"ok", consumed: 2 });

        // ChunkedDecoder finish_eof + reset
        let mut ch = ChunkedDecoder::new(c);
        assert_eq!(ch.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(ch.step(b"5\r\nhello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 10 });
        assert_eq!(ch.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(ch.step(b"0\r\nX-A: 1\r\n").unwrap(), Step::Incomplete { consumed: 3 });
        ch.reset();
        assert!((!ch.is_done(), ch.total_decoded(), ch.total_read()) == (true, 0, 0));
        assert_eq!(ch.step(b"11\r\n").unwrap_err(), BodyError::BodyTooLarge);
        ch.reset();
        assert_eq!(ch.step(b"3\r\nfoo\r\n").unwrap(), Step::Data { data: b"foo", consumed: 8 });
        assert_eq!(ch.step(b"0\r\nX-B: 2\r\n\r\n").unwrap(), Step::End { trailers: b"X-B: 2\r\n", consumed: 13 });
        assert_eq!(ch.finish_eof(), Ok(()));
        ch.reset();
        assert_eq!(ch.step(b"2\r\nhi\r\n").unwrap(), Step::Data { data: b"hi", consumed: 7 });
        assert_eq!(ch.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });

        // InPlaceChunkedDecoder finish_eof + reset
        let mut ip = InPlaceChunkedDecoder::new(c);
        assert_eq!(ip.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(ip.step(&mut b"5\r\nhello\r\n".to_vec()).unwrap(), InPlaceStep::Incomplete { written: 5, consumed: 10 });
        assert_eq!(ip.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(ip.step(&mut b"0\r\n\r\n".to_vec()).unwrap(), InPlaceStep::End { written: 0, consumed: 5, trailers_start: 3, trailers_end: 3 });
        assert_eq!(ip.finish_eof(), Ok(()));
        ip.reset();
        assert_eq!(ip.step(&mut b"5\r\nhelloXX".to_vec()).unwrap_err(), BodyError::MissingChunkTerminator);
        ip.reset();
        assert!((!ip.is_done(), ip.total_decoded(), ip.total_read()) == (true, 0, 0));
        assert_eq!(ip.step(&mut b"11\r\n".to_vec()).unwrap_err(), BodyError::BodyTooLarge);
        ip.reset();
        let mut good = b"4\r\ntest\r\n0\r\nX-T: v\r\n\r\n".to_vec();
        assert_eq!(ip.step(&mut good).unwrap(), InPlaceStep::End { written: 4, consumed: good.len(), trailers_start: 12, trailers_end: 20 });
        assert_eq!((&good[..4], &good[12..20], ip.finish_eof()), (b"test".as_slice(), b"X-T: v\r\n".as_slice(), Ok(())));
    }

    #[test]
    fn body_decoder_parity_constructors_and_all_16_resets() {
        let c = BodyConfig::new().with_max_body(1024);
        let mut nb = BodyDecoder::new(Framing::NoBody, c).unwrap();
        assert_eq!((nb.framing(), nb.config(), nb.is_done(), nb.total_decoded(), nb.finish_eof()), (Framing::NoBody, c, true, 0, Ok(())));
        assert_eq!(nb.step(b"PIPELINED").unwrap(), Step::End { trailers: &[], consumed: 0 });

        let (cl_wire, ch_wire, cd_wire) = (b"hello worldPIPELINED", b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: ok\r\n\r\nNEXT", b"stream-to-eof");
        for rs in [1, 3, 7, cl_wire.len()] {
            let mut ud = BodyDecoder::new(Framing::ContentLength(11), c).unwrap();
            assert_eq!(drive_unified(&mut ud, cl_wire, rs, false).unwrap(), (b"hello world".to_vec(), 11, vec![]));
            assert_eq!(ud.framing(), Framing::ContentLength(11));
        }
        for rs in [1, 2, 5, 13, ch_wire.len()] {
            let mut ud = BodyDecoder::new(Framing::Chunked, c).unwrap();
            let (rf, rn, rt) = drive_chunked(ch_wire, c, rs).unwrap();
            assert_eq!(drive_unified(&mut ud, ch_wire, rs, false).unwrap(), (rf.concat(), rn, rt));
        }
        for rs in [1, 4, cd_wire.len()] {
            let mut ud = BodyDecoder::new(Framing::CloseDelimited, c).unwrap();
            assert_eq!(drive_unified(&mut ud, cd_wire, rs, true).unwrap(), (cd_wire.to_vec(), cd_wire.len(), vec![]));
        }

        // from_request & from_response + BodyTooLarge
        let (req_raw, tiny) = (b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello", BodyConfig::new().with_max_body(4));
        let mut req = marbhttp_header::span::Request::default();
        let hl = marbhttp_header::span::parse_request(req_raw, &mut req).unwrap();
        let mut d_req = BodyDecoder::from_request(req_raw, &req, c).unwrap();
        assert_eq!(d_req.framing(), Framing::ContentLength(5));
        assert_eq!(drive_unified(&mut d_req, &req_raw[hl..], 5, false).unwrap().0, b"hello");
        assert_eq!(BodyDecoder::new(Framing::ContentLength(5), tiny).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(BodyDecoder::from_request(req_raw, &req, tiny).unwrap_err(), BodyError::BodyTooLarge);

        let resp_raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let mut resp = marbhttp_header::span::Response::default();
        let rhl = marbhttp_header::span::parse_response(resp_raw, &mut resp).unwrap();
        let mut d_resp = BodyDecoder::from_response(resp_raw, &resp, RequestMethod::Other, c).unwrap();
        assert_eq!(d_resp.framing(), Framing::Chunked);
        assert_eq!(drive_unified(&mut d_resp, &resp_raw[rhl..], 4, false).unwrap().0, b"abc");
        let d_head = BodyDecoder::from_response(resp_raw, &resp, RequestMethod::Head, c).unwrap();
        assert!(d_head.framing() == Framing::NoBody && d_head.is_done());
        let resp_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let mut resp2 = marbhttp_header::span::Response::default();
        marbhttp_header::span::parse_response(resp_cl, &mut resp2).unwrap();
        assert_eq!(BodyDecoder::from_response(resp_cl, &resp2, RequestMethod::Other, tiny).unwrap_err(), BodyError::BodyTooLarge);

        // All 16 (from -> to) reset transitions + error recovery
        let cr = BodyConfig::new().with_max_body(32).with_max_extension(8);
        let modes = [Framing::NoBody, Framing::ContentLength(5), Framing::Chunked, Framing::CloseDelimited];
        let run_mode = |d: &mut BodyDecoder, f: Framing| {
            assert_eq!((d.framing(), d.config(), d.total_decoded()), (f, cr, 0));
            match f {
                Framing::NoBody => { assert!(d.is_done()); assert_eq!(d.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 }); assert_eq!(d.finish_eof(), Ok(())); }
                Framing::ContentLength(5) => assert_eq!(drive_unified(d, b"helloNEXT", 2, false).unwrap(), (b"hello".to_vec(), 5, vec![])),
                Framing::Chunked => assert_eq!(drive_unified(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nNEXT", 3, false).unwrap(), (b"abc".to_vec(), 21, b"X-T: 1\r\n".to_vec())),
                Framing::CloseDelimited => assert_eq!(drive_unified(d, b"closebody", 4, true).unwrap(), (b"closebody".to_vec(), 9, vec![])),
                _ => unreachable!(),
            }
        };
        for &from in &modes { for &to in &modes { let mut d = BodyDecoder::new(from, cr).unwrap(); run_mode(&mut d, from); d.reset(to).unwrap(); run_mode(&mut d, to); } }

        let mut d = BodyDecoder::new(Framing::Chunked, cr).unwrap();
        assert_eq!(d.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(d.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(d.step(b"lloXX").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(d.step(b"XX").unwrap_err(), BodyError::MissingChunkTerminator);
        assert_eq!(d.reset(Framing::ContentLength(33)).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!((d.framing(), d.total_decoded(), d.is_done(), d.config(), d.finish_eof()), (Framing::NoBody, 0, true, cr, Ok(())));
        assert_eq!(d.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });
        d.reset(Framing::ContentLength(10)).unwrap();
        assert_eq!(d.step(b"1234").unwrap(), Step::Data { data: b"1234", consumed: 4 });
        assert_eq!(d.reset(Framing::ContentLength(100)).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!((d.framing(), d.total_decoded(), d.is_done()), (Framing::NoBody, 0, true));
        assert_eq!(d.step(b"567890").unwrap(), Step::End { trailers: &[], consumed: 0 });
        d.reset(Framing::Chunked).unwrap();
        assert_eq!(drive_unified(&mut d, b"4\r\ngood\r\n0\r\nX-Ok: yes\r\n\r\n", 5, false).unwrap(), (b"good".to_vec(), 25, b"X-Ok: yes\r\n".to_vec()));
    }

    #[test]
    fn partial_trailer_overhead_dos_all_paths() {
        let c = cfg();
        let mut partial_single = abusive_chunks_prefix(99);
        partial_single.extend_from_slice(b"0\r\nX-Partial: "); partial_single.extend_from_slice(&[b'p'; 600]);
        let p6000 = pad_trailer_line(6000);
        let mut partial_multi = b"0\r\n".to_vec();
        for _ in 0..17 { partial_multi.extend_from_slice(&p6000); }
        partial_multi.extend_from_slice(b"X-Tail: "); partial_multi.extend_from_slice(&[b't'; 400]);
        let mut no_blank = b"0\r\n".to_vec();
        for _ in 0..18 { no_blank.extend_from_slice(&p6000); }

        for case in [&partial_single, &partial_multi, &no_blank] {
            assert!(case.len() >= 102_400);
            assert_eq!(decode_chunked_with(case, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
            assert_eq!(decode_chunked_with_trailers(case, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
            let (mut pull, mut cur) = (ChunkedDecoder::new(c), 0);
            let err = loop { match pull.step(&case[cur..]) { Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => { assert!(consumed > 0); cur += consumed; } Err(e) => break e, Ok(Step::End { .. }) => panic!() } };
            assert_eq!(err, BodyError::OverheadTooLarge);
            assert!(!pull.is_done());
            let mut ip = InPlaceChunkedDecoder::new(c);
            assert_eq!(ip.step(&mut case.clone()).unwrap_err(), BodyError::OverheadTooLarge);
            assert!(!ip.is_done());
            assert_eq!(decode_chunked_in_place(&mut case.clone(), &c).unwrap_err(), BodyError::OverheadTooLarge);
            let (mut ud, mut uc) = (BodyDecoder::new(Framing::Chunked, c).unwrap(), 0);
            let uerr = loop { match ud.step(&case[uc..]) { Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => uc += consumed, Err(e) => break e, Ok(Step::End { .. }) => panic!() } };
            assert_eq!(uerr, BodyError::OverheadTooLarge);
            assert!(!ud.is_done());
        }
        assert_all_chunked_err(b"0\r\nX-1: a\r\nX-2: b\r\nX-3: partial", c.with_max_trailers(2), BodyError::MalformedTrailer);
    }

    #[test]
    fn chunk_extensions_5_to_8_digit_sizes_prime_windows_and_cwe444() {
        let c = cfg();
        // Valid chunk extensions + boundary + control chars
        for &(wire, exp) in &[
            (b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(), b"hello".as_slice()), (b"5;ext=val\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5;ext=\"a;b\"\r\nhello\r\n0\r\n\r\n", b"hello"), (b"5;a=1;b=2;flag\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5 ;ext=1\r\nhello\r\n0\r\n\r\n", b"hello"), (b"5\t;ext=\tval\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"3;e1=v1\r\nabc\r\n0;final=yes\r\n\r\n", b"abc"),
        ] {
            let mut out = Vec::new();
            assert_eq!(decode_chunked_with(wire, &c, |s| out.extend_from_slice(s)).unwrap(), wire.len());
            assert_eq!(out, exp);
            let (pf, n, _) = drive_chunked(wire, c, 3).unwrap();
            assert_eq!((pf.concat(), n), (exp.to_vec(), wire.len()));
            let mut ip = wire.to_vec();
            let d = decode_chunked_in_place(&mut ip, &c).unwrap();
            assert_eq!((d.body(&ip), d.consumed), (exp, wire.len()));
        }
        let b8 = c.with_max_extension(8);
        assert_eq!(decode_chunked_with(b"1;12345678\r\nx\r\n0\r\n\r\n", &b8, |_| {}).unwrap(), 20);
        for bad in [b"1;123456789\r\nx\r\n0\r\n\r\n".as_slice(), b"1;123456789"] {
            assert_all_chunked_err(bad, b8, BodyError::MalformedChunkExtension);
        }
        for bad in [b"1;a\x00b\r\nx\r\n0\r\n\r\n".as_slice(), b"1;a\x01b\r\nx\r\n0\r\n\r\n", b"1;a\x1fb\r\nx\r\n0\r\n\r\n", b"1;a\x7fb\r\nx\r\n0\r\n\r\n"] {
            assert_all_chunked_err(bad, c, BodyError::MalformedChunkExtension);
        }

        // 5-8 digit streaming chunk sizes
        let c4m = BodyConfig::new().with_max_body(4 * 1024 * 1024);
        for &(hex, sz, win) in &[(b"10000".as_slice(), 0x10000usize, 4096usize), (b"40000", 0x40000, 16384), (b"100000", 0x100000, 65536), (b"0010000", 0x10000, 7919), (b"00010000", 0x10000, 13107)] {
            let payload: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
            let mut wire = Vec::with_capacity(hex.len() + sz + 18);
            wire.extend_from_slice(hex); wire.extend_from_slice(b"\r\n"); wire.extend_from_slice(&payload); wire.extend_from_slice(b"\r\n0\r\nX-Sz: ok\r\n\r\n");
            let mut eo = Vec::with_capacity(sz);
            let dec = decode_chunked_with_trailers(&wire, &c4m, |s| eo.extend_from_slice(s)).unwrap();
            assert_eq!((dec.consumed, dec.trailers, eo), (wire.len(), b"X-Sz: ok\r\n".as_slice(), payload.clone()));
            let (pf, n, pt) = drive_chunked(&wire, c4m, win).unwrap();
            assert_eq!((n, pt.as_slice(), pf.concat()), (wire.len(), b"X-Sz: ok\r\n".as_slice(), payload.clone()));
            let mut ip = wire.clone();
            let ipr = decode_chunked_in_place(&mut ip, &c4m).unwrap();
            assert_eq!((ipr.consumed, ipr.body(&ip), ipr.trailers(&ip)), (wire.len(), payload.as_slice(), b"X-Sz: ok\r\n".as_slice()));
        }

        // Prime & small split windows across all 5 decoders
        let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
        let (exp_ch, exp_n, exp_t) = (b"hello0123456789abcdef!".as_slice(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".as_slice());
        let (cl_w, cl_len, cd_w) = (b"0123456789abcdefghijklmnopqrstuvwxyzTRAILING", 36u64, b"close-delimited-streaming-payload-0123456789");
        for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
            let (pf, n, pt) = drive_chunked(ch_w, c, win).unwrap();
            assert_eq!((pf.concat().as_slice(), n, pt.as_slice()), (exp_ch, exp_n, exp_t));
            let (ib, in_, it, _) = drive_in_place(ch_w, c, win);
            assert_eq!((ib.as_slice(), in_, it.as_slice()), (exp_ch, exp_n, exp_t));
            let (mut cl, mut co, mut p) = (ClDecoder::new(cl_len, c).unwrap(), Vec::new(), 0);
            loop { match cl.step(&cl_w[p..(p + win).min(cl_w.len())]).unwrap() { Step::Data { data, consumed } => { co.extend_from_slice(data); p += consumed; } Step::End { consumed, .. } => { p += consumed; break; } Step::Incomplete { consumed } => p += consumed } }
            assert_eq!((co.as_slice(), p, cl.finish_eof()), (&cl_w[..36], 36, Ok(())));
            let (mut cd, mut cdo, mut cp) = (CloseDelimitedDecoder::new(c), Vec::new(), 0);
            while cp < cd_w.len() { let Step::Data { data, consumed } = cd.step(&cd_w[cp..(cp + win).min(cd_w.len())]).unwrap() else { panic!() }; cdo.extend_from_slice(data); cp += consumed; }
            assert_eq!((cd.finish_eof(), cd.step(b"").unwrap(), cdo.as_slice()), (Ok(()), Step::End { trailers: &[], consumed: 0 }, cd_w.as_slice()));
            assert_eq!(drive_unified(&mut BodyDecoder::new(Framing::Chunked, c).unwrap(), ch_w, win, false).unwrap(), (exp_ch.to_vec(), exp_n, exp_t.to_vec()));
            assert_eq!(drive_unified(&mut BodyDecoder::new(Framing::ContentLength(cl_len), c).unwrap(), cl_w, win, false).unwrap(), (cl_w[..36].to_vec(), 36, vec![]));
            assert_eq!(drive_unified(&mut BodyDecoder::new(Framing::CloseDelimited, c).unwrap(), cd_w, win, true).unwrap(), (cd_w.to_vec(), cd_w.len(), vec![]));
        }

        // CWE-444 chunked desync/smuggling boundaries across all 6 entry points
        for &(wire, expected) in &[
            (b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), BodyError::MalformedChunkSize), (b"-0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"-1\r\na\r\n0\r\n\r\n", BodyError::MalformedChunkSize), (b"+5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"+0\r\n\r\n", BodyError::MalformedChunkSize), (b" 5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"\t5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize), (b" 0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"0x5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize), (b"0X5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"\r\n", BodyError::MalformedChunkSize), (b";ext\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"10000000000000000\r\n", BodyError::ChunkSizeOverflow), (b"00000000000000001\r\n", BodyError::ChunkSizeOverflow),
            (b"00000000000000000\r\n", BodyError::ChunkSizeOverflow), (b"ffffffffffffffff0\r\n", BodyError::ChunkSizeOverflow),
            (b"5\r\nhello0\r\n\r\n", BodyError::MissingChunkTerminator), (b"5\r\nhello\n0\r\n\r\n", BodyError::MissingChunkTerminator),
            (b"5\r\nhello\rX0\r\n\r\n", BodyError::MissingChunkTerminator),
        ] {
            assert_all_chunked_err(wire, c, expected);
        }
        // One-shot vs streaming in-place parity across >= 100 KiB checked driver, non-strict LF, trailers, and pipelined bytes.
        let mut big = Vec::with_capacity(110_000);
        let mut big_exp = Vec::with_capacity(106_496);
        for i in 0..104usize {
            big.extend_from_slice(b"400\r\n");
            let b = [b'a' + (i % 26) as u8; 1024];
            big.extend_from_slice(&b);
            big_exp.extend_from_slice(&b);
            big.extend_from_slice(b"\r\n");
        }
        big.extend_from_slice(b"0\r\nX-Big: ok\r\n\r\nPIPE");
        assert!(big.len() >= 102_400);
        let mut big_ip = big.clone();
        let big_res = decode_chunked_in_place(&mut big_ip, &c).unwrap();
        assert_eq!((big_res.body(&big_ip), big_res.trailers(&big_ip), big_res.remaining(&big_ip)), (big_exp.as_slice(), b"X-Big: ok\r\n".as_slice(), b"PIPE".as_slice()));
        let (sb, sn, st, srem) = drive_in_place(&big, c, 4096);
        assert_eq!((sb, sn, st, srem), (big_exp, big_res.consumed, b"X-Big: ok\r\n".to_vec(), b"PIPE".to_vec()));
        let mut lf_empty = b"0\r\n\nPIPE".to_vec();
        let lf_res = decode_chunked_in_place(&mut lf_empty, &c.with_strict_crlf(false)).unwrap();
        assert_eq!((lf_res.decoded_len, lf_res.consumed, lf_res.trailers(&lf_empty), lf_res.remaining(&lf_empty)), (0, 4, b"".as_slice(), b"PIPE".as_slice()));
        // 9-16 hex-digit split-boundary parity through ChunkedPullCore slow continuation.
        let w9 = b"000000005\r\nhello\r\n0000000000000003\r\nbye\r\n0\r\n\r\n";
        assert_eq!(drive_chunked(w9, c, 3).unwrap().0.concat(), b"hellobye");
    }

    #[test]
    fn shared_trailer_scanner_overhead_boundaries_and_precedence() {
        let c = cfg();
        // 1. Below 102_400 bytes: valid and malformed trailers work normally.
        let small_ok = b"5\r\nhello\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\n";
        let res = decode_chunked_with_trailers(small_ok, &c, |_| {}).unwrap();
        assert_eq!((res.consumed, res.trailers), (small_ok.len(), b"X-A: 1\r\nX-B: 2\r\n".as_slice()));
        assert_eq!(decode_chunked_with(b"5\r\nhello\r\n0\r\nbadline\r\n\r\n", &c, |_| {}).unwrap_err(), BodyError::MalformedTrailer);

        // 2. Buffer >= 102_400 due to pipelined trailing bytes, but consumed < overhead_limit -> succeeds.
        let mut piped_big = small_ok.to_vec();
        piped_big.resize(110_000, b'P');
        assert!(piped_big.len() >= 102_400 && overhead_exceeded(piped_big.len() as u64, 5));
        let pres = decode_chunked_with_trailers(&piped_big, &c, |_| {}).unwrap();
        assert_eq!((pres.consumed, pres.trailers), (small_ok.len(), b"X-A: 1\r\nX-B: 2\r\n".as_slice()));
        assert_eq!(decode_chunked_with(&piped_big, &c, |_| {}).unwrap(), small_ok.len());
        let mut piped_ip = piped_big.clone();
        let pip = decode_chunked_in_place(&mut piped_ip, &c).unwrap();
        assert_eq!((pip.consumed, pip.body(&piped_ip), pip.trailers(&piped_ip)), (small_ok.len(), b"hello".as_slice(), b"X-A: 1\r\nX-B: 2\r\n".as_slice()));

        // 3. OverheadTooLarge on a trailer line beats a later MalformedTrailer line (total = 0 -> limit = 102_400).
        let p6000 = pad_trailer_line(6000);
        let mut ov_then_bad = b"0\r\n".to_vec();
        for _ in 0..18 { ov_then_bad.extend_from_slice(&p6000); } // 3 + 108_000 >= 102_400
        ov_then_bad.extend_from_slice(b"badline-no-colon\r\n\r\n");
        assert_eq!(decode_chunked_with(&ov_then_bad, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(decode_chunked_with_trailers(&ov_then_bad, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(decode_chunked_in_place(&mut ov_then_bad.clone(), &c).unwrap_err(), BodyError::OverheadTooLarge);

        // 4. Crossing overhead_limit on the final blank CRLF returns OverheadTooLarge.
        let mut exact_crlf = b"0\r\n".to_vec();
        for _ in 0..17 { exact_crlf.extend_from_slice(&p6000); } // 3 + 17 * 6009 = 102_156
        exact_crlf.extend_from_slice(&pad_trailer_line(102_399 - exact_crlf.len() - 9));
        assert_eq!(exact_crlf.len(), 102_399);
        exact_crlf.extend_from_slice(b"\r\n"); // consumed = 102_401 >= 102_400
        assert_eq!(decode_chunked_with(&exact_crlf, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(decode_chunked_with_trailers(&exact_crlf, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(decode_chunked_in_place(&mut exact_crlf.clone(), &c).unwrap_err(), BodyError::OverheadTooLarge);

        // 5. Ratio branch of overhead_limit: total = 34_133 -> min_by_sub = 136_533, min_by_ratio = 136_536.
        //    consumed = 136_535 must succeed; consumed = 136_536 must fail with OverheadTooLarge.
        let build_ratio_case = |target_len: usize| -> Vec<u8> {
            let mut v = format!("{:x}\r\n", 34_133usize).into_bytes();
            v.resize(v.len() + 34_133, b'a');
            v.extend_from_slice(b"\r\n0\r\n");
            while v.len() + p6000.len() + 11 <= target_len { v.extend_from_slice(&p6000); }
            let rem = target_len - 2 - v.len();
            v.extend_from_slice(&pad_trailer_line(rem - 9));
            v.extend_from_slice(b"\r\n");
            assert_eq!(v.len(), target_len);
            v
        };
        let under_ratio = build_ratio_case(136_535);
        assert!(!overhead_exceeded(136_535, 34_133));
        assert_eq!(decode_chunked_with(&under_ratio, &c, |_| {}).unwrap(), 136_535);
        let at_ratio = build_ratio_case(136_536);
        assert!(overhead_exceeded(136_536, 34_133));
        assert_eq!(decode_chunked_with(&at_ratio, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(decode_chunked_with_trailers(&at_ratio, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);

        // 6. Multi-chunk incomplete trailer resumption preserves trailer_cursor and trailer_count.
        let mut pull = ChunkedDecoder::new(c.with_max_trailers(2));
        assert_eq!(pull.step(b"0\r\nX-1: a\r\nX-2: ").unwrap(), Step::Incomplete { consumed: 3 });
        assert_eq!(pull.step(b"X-1: a\r\nX-2: b\r\n\r\n").unwrap(), Step::End { trailers: b"X-1: a\r\nX-2: b\r\n", consumed: 18 });
        let mut pull_over = ChunkedDecoder::new(c.with_max_trailers(2));
        assert_eq!(pull_over.step(b"0\r\nX-1: a\r\nX-2: ").unwrap(), Step::Incomplete { consumed: 3 });
        assert_eq!(pull_over.step(b"X-1: a\r\nX-2: b\r\nX-3: c\r\n\r\n").unwrap_err(), BodyError::MalformedTrailer);
        let mut ip_over = InPlaceChunkedDecoder::new(c.with_max_trailers(2));
        assert_eq!(ip_over.step(&mut b"0\r\nX-1: a\r\nX-2: ".to_vec()).unwrap(), InPlaceStep::Incomplete { written: 0, consumed: 3 });
        assert_eq!(ip_over.step(&mut b"X-1: a\r\nX-2: b\r\nX-3: c\r\n\r\n".to_vec()).unwrap_err(), BodyError::MalformedTrailer);
    }
}
