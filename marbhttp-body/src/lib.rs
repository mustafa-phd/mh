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

/// SWAR 8-byte scan for the first `\r` (0x0D) or `\n` (0x0A) byte in `s`,
/// and (when `FIND_COLON` is true) the first `:` byte preceding it.
/// Returns `(eol_pos, colon_pos)` with `usize::MAX` for any unfound position.
/// Uses only safe Rust (`#![forbid(unsafe_code)]`).
#[inline(always)]
fn scan_eol_and_colon<const FIND_COLON: bool>(s: &[u8]) -> (usize, usize) {
    let mut off = 0usize;
    let mut colon_pos = usize::MAX;
    let (chunks, rem) = s.as_chunks::<8>();
    let mut idx = 0usize;
    if FIND_COLON {
        // Phase 1: scan 8-byte words for ':', '\r', or '\n' to find colon before EOL.
        while idx < chunks.len() {
            let w = u64::from_le_bytes(chunks[idx]);
            let xcr = w ^ SWAR_CR;
            let xlf = w ^ SWAR_LF;
            let eol_hit = (xcr.wrapping_sub(SWAR_LO) & !xcr & SWAR_HI)
                | (xlf.wrapping_sub(SWAR_LO) & !xlf & SWAR_HI);
            let xcol = w ^ SWAR_COLON;
            let col_hit = xcol.wrapping_sub(SWAR_LO) & !xcol & SWAR_HI;
            if (col_hit | eol_hit) != 0 {
                if col_hit != 0 && (eol_hit == 0 || col_hit.trailing_zeros() < eol_hit.trailing_zeros()) {
                    colon_pos = off + (col_hit.trailing_zeros() >> 3) as usize;
                }
                if eol_hit != 0 {
                    return (off + (eol_hit.trailing_zeros() >> 3) as usize, colon_pos);
                }
                off += 8;
                idx += 1;
                break;
            }
            off += 8;
            idx += 1;
        }
    }
    // Phase 2 (or sole phase when !FIND_COLON): EOL-only SWAR loop.
    for chunk in &chunks[idx..] {
        let w = u64::from_le_bytes(*chunk);
        let xcr = w ^ SWAR_CR;
        let xlf = w ^ SWAR_LF;
        let eol_hit = (xcr.wrapping_sub(SWAR_LO) & !xcr & SWAR_HI)
            | (xlf.wrapping_sub(SWAR_LO) & !xlf & SWAR_HI);
        if eol_hit != 0 {
            return (off + (eol_hit.trailing_zeros() >> 3) as usize, colon_pos);
        }
        off += 8;
    }
    for &b in rem {
        if b == b'\r' || b == b'\n' {
            return (off, colon_pos);
        }
        if FIND_COLON && colon_pos == usize::MAX && b == b':' {
            colon_pos = off;
        }
        off += 1;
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

/// Prefix-preserving cold continuation for `parse_chunk_size_slice`: resumes
/// from `1 <= i <= 16` already-parsed hex digits without re-scanning `s[..i]`.
#[cold]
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
    // Fast path for 1-4 hex digits (0..=65535) followed immediately by \r\n.
    // Single bounds check (`s.len() >= 5`) covers `0\r\n\r\n` and eliminates per-byte bounds checks.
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
        // Compact inline fast path for 5-8 hex digits (64 KiB..=4 GiB) when s.len() >= 10.
        let mut size = (v3 << 4) | (d4 as u64);
        if s.len() >= 10 {
            for i in 5..9 {
                let b = s[i];
                let d = HEX_LUT[b as usize];
                if d == 0xFF {
                    if b == b'\r' && s[i + 1] == b'\n' {
                        return Ok((size, &s[i + 2..]));
                    }
                    return parse_chunk_size_after_hex(s, i, size, max_extension, strict_crlf);
                }
                size = (size << 4) | (d as u64);
            }
            return parse_chunk_size_continue(s, 9, size, max_extension, strict_crlf);
        }
        return parse_chunk_size_continue(s, 5, size, max_extension, strict_crlf);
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

/// Zero-allocation iterator over a raw HTTP trailer block (such as
/// [`DecodedChunked::trailers`] or [`Step::End::trailers`]).
///
/// Enforces [`BodyConfig`] limits (`max_trailers`, `max_trailer_line`,
/// `strict_crlf`) and trims leading and trailing `SP`/`HTAB` (OWS) from each
/// trailer value. For secure policy validation (framing headers, underscores,
/// `tchar`, control-free values), use `marbhttp_body_secure::SecureTrailerIter`.
#[derive(Clone, Debug)]
pub struct TrailerIter<'a> {
    raw: &'a [u8],
    pos: usize,
    count: usize,
    config: BodyConfig,
    done: bool,
}
impl<'a> TrailerIter<'a> {
    /// Creates a new syntax-level trailer iterator over `raw`.
    #[inline(always)]
    pub const fn new(raw: &'a [u8], config: BodyConfig) -> Self {
        TrailerIter {
            raw,
            pos: 0,
            count: 0,
            config,
            done: false,
        }
    }
}
impl<'a> Iterator for TrailerIter<'a> {
    type Item = Result<Trailer<'a>, BodyError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.raw.len() {
            self.done = true;
            return None;
        }
        let step = match trailer_step(self.raw, self.pos, &self.config) {
            Ok(Some(step)) => step,
            Ok(None) => {
                self.done = true;
                return Some(Err(BodyError::MalformedTrailer));
            }
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        self.count += 1;
        if self.count > self.config.max_trailers {
            self.done = true;
            return Some(Err(BodyError::MalformedTrailer));
        }
        let name = &self.raw[self.pos..self.pos + step.colon];
        let value = trim_ows(&self.raw[self.pos + step.colon + 1..step.eol]);
        self.pos = step.after;
        Some(Ok(Trailer { name, value }))
    }
}
impl core::iter::FusedIterator for TrailerIter<'_> {}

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

#[cold]
#[inline(never)]
fn finish_buffered_trailers_with_slice<'a>(buf: &'a [u8], pos: usize, total: u64, config: &BodyConfig) -> Result<DecodedChunked<'a>, BodyError> {
    match scan_trailer_block(buf, pos, 0, config.strict_crlf, |p, next_count| {
        if next_count > config.max_trailers { return Err(BodyError::MalformedTrailer); }
        match trailer_step(buf, p, config)? {
            Some(step) => {
                if overhead_exceeded(step.after as u64, total) { return Err(BodyError::OverheadTooLarge); }
                Ok(Some(step.after))
            }
            None => Ok(None),
        }
    })? {
        TrailerBlockOutcome::Done { trailers_end, consumed } => {
            if overhead_exceeded(consumed as u64, total) { return Err(BodyError::OverheadTooLarge); }
            Ok(DecodedChunked { consumed, trailers: &buf[pos..trailers_end] })
        }
        TrailerBlockOutcome::Incomplete { .. } => {
            Err(if overhead_exceeded(buf.len() as u64, total) { BodyError::OverheadTooLarge } else { BodyError::Incomplete })
        }
    }
}

#[cold]
#[inline(never)]
fn finish_buffered_trailers(buf: &[u8], pos: usize, total: u64, config: &BodyConfig) -> Result<usize, BodyError> {
    finish_buffered_trailers_with_slice(buf, pos, total, config).map(|d| d.consumed)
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
#[cold]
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

/// Monomorphized generic buffered chunked decoding driver shared by
/// `decode_chunked_with` and `marbhttp-body-secure::decode_secure_chunked_with`.
///
/// Calls `on_data` once per zero-copy chunk data slice. When the `0`-size
/// terminal chunk is reached and is not immediately followed by `\r\n`,
/// invokes `on_trailers(buf, trailer_start, total_decoded)` to handle trailers
/// and the final blank line. Byte-order error precedence is preserved: chunk
/// size, extension, `max_body`, and chunk terminator errors always surface
/// before `on_trailers` is called.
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
    if buf.len() < 102_400 {
        decode_chunked_driver_parts::<false, usize, E, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            on_data,
            |end| end,
            on_trailers,
        )
    } else {
        decode_chunked_driver_parts_checked::<usize, E, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            on_data,
            |end| end,
            on_trailers,
        )
    }
}

/// Buffered chunked decode: calls `f` once per chunk-data
/// slice (zero-copy), returns total consumed (chunk framing +
/// data + trailers + final CRLF). A short buffer anywhere is
/// Incomplete; nothing is delivered twice.
#[inline]
pub fn decode_chunked_with<F: FnMut(&[u8])>(buf: &[u8], config: &BodyConfig, f: F) -> Result<usize, BodyError> {
    if buf.len() < 102_400 {
        decode_chunked_driver_parts::<false, usize, BodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| end,
            |b, pos, total| finish_buffered_trailers(b, pos, total, config),
        )
    } else {
        decode_chunked_driver_parts_checked::<usize, BodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| end,
            |b, pos, total| finish_buffered_trailers(b, pos, total, config),
        )
    }
}

/// Buffered chunked decode returning both the total `consumed` byte count and
/// the raw `trailers` block slice (excluding the final blank line).
///
/// Calls `f` once per zero-copy chunk-data slice. Pass the returned
/// [`DecodedChunked::trailers`] slice into [`TrailerIter::new`] to iterate
/// OWS-trimmed `(name, value)` pairs without allocation.
#[inline]
pub fn decode_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(
    buf: &'a [u8],
    config: &BodyConfig,
    f: F,
) -> Result<DecodedChunked<'a>, BodyError> {
    if buf.len() < 102_400 {
        decode_chunked_driver_parts::<false, DecodedChunked<'a>, BodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| DecodedChunked { consumed: end, trailers: &[] },
            |b, pos, total| finish_buffered_trailers_with_slice(b, pos, total, config),
        )
    } else {
        decode_chunked_driver_parts_checked::<DecodedChunked<'a>, BodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| DecodedChunked { consumed: end, trailers: &[] },
            |b, pos, total| finish_buffered_trailers_with_slice(b, pos, total, config),
        )
    }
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
    Data(&'a [u8]),
    EndEmpty,
    Trailers(usize),
}
/// Shared chunked pull state machine core used by `ChunkedDecoder` and
/// `marbhttp-body-secure::SecureChunkedDecoder`. Keeps all split-buffer
/// streaming fast paths and speculative inline `\r\n` consumption inlined
/// while delegating trailer decoding to the caller's cold handler.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct ChunkedPullCore {
    pub config: BodyConfig,
    pub state: ChunkPullState,
    pub remaining: u64,
    pub total: u64,
    pub advance: usize,
    pub read: u64,
    pub trailer_cursor: usize,
    pub trailer_count: usize,
}
impl ChunkedPullCore {
    #[inline(always)]
    pub fn new(config: BodyConfig) -> Self {
        ChunkedPullCore {
            config,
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
    pub fn commit_advance(&mut self, adv: usize) -> Result<(), BodyError> {
        self.advance = adv;
        let new_read = self.read + adv as u64;
        self.read = new_read;
        if new_read >= 102_400 && overhead_exceeded_slow(new_read, self.total) {
            return Err(BodyError::OverheadTooLarge);
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn finish_zero_chunk<'a>(&mut self, buf: &'a [u8], after_hdr: &'a [u8]) -> Result<PullOutcome<'a>, BodyError> {
        let hdr = buf.len() - after_hdr.len();
        self.trailer_cursor = 0;
        self.trailer_count = 0;
        if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
            self.commit_advance(hdr + 2)?;
            self.state = ChunkPullState::Done;
            return Ok(PullOutcome::EndEmpty);
        }
        self.state = ChunkPullState::Trailers;
        Ok(PullOutcome::Trailers(hdr))
    }
    #[cold]
    #[inline(never)]
    fn handle_done<'a>(&mut self) -> Result<PullOutcome<'a>, BodyError> {
        self.advance = 0;
        Ok(PullOutcome::EndEmpty)
    }
    #[inline(always)]
    fn handle_data<'a>(&mut self, buf: &'a [u8]) -> Result<(&'a [u8], usize), BodyError> {
        let avail = buf.len();
        if avail == 0 {
            self.advance = 0;
            return Err(BodyError::Incomplete);
        }
        let take = match usize::try_from(self.remaining) {
            Ok(rem) => core::cmp::min(avail, rem),
            Err(_) => avail,
        };
        self.remaining -= take as u64;
        self.total += take as u64;
        let adv = if self.remaining == 0 {
            let after = &buf[take..];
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
        Ok((&buf[..take], adv))
    }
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
            Ok(()) => BodyError::Incomplete,
            Err(e) => e,
        }
    }
    #[cold]
    #[inline(never)]
    fn consume_data_crlf_slow<'a>(&mut self, buf: &'a [u8]) -> Result<&'a [u8], BodyError> {
        let rest = match consume_crlf(buf, self.config.strict_crlf) {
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
        Ok(rest)
    }
    #[inline(always)]
    fn decode_size_and_chunk<'a>(&mut self, buf: &'a [u8], rem: &'a [u8]) -> Result<PullOutcome<'a>, BodyError> {
        let (size, after_hdr) = match parse_chunk_size_slice(rem, self.config.max_extension, self.config.strict_crlf) {
            Ok(v) => v,
            Err(BodyError::Incomplete) => {
                let pos = buf.len() - rem.len();
                return Err(self.handle_size_incomplete(pos, rem.len()));
            }
            Err(e) => return Err(e),
        };
        if size > self.config.max_body - self.total { return Err(BodyError::BodyTooLarge); }
        if size == 0 {
            return self.finish_zero_chunk(buf, after_hdr);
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
            let hdr = buf.len() - after_hdr.len();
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
        self.commit_advance(adv)?;
        Ok(PullOutcome::Data(data))
    }
    #[inline(always)]
    pub fn next_outcome<'a>(&mut self, buf: &'a [u8]) -> Result<PullOutcome<'a>, BodyError> {
        let rem = match self.state {
            ChunkPullState::Size => buf,
            ChunkPullState::Data => {
                let (data, adv) = self.handle_data(buf)?;
                self.commit_advance(adv)?;
                return Ok(PullOutcome::Data(data));
            }
            ChunkPullState::DataCrlf => self.consume_data_crlf_slow(buf)?,
            ChunkPullState::Trailers => return Ok(PullOutcome::Trailers(0)),
            ChunkPullState::Done => return self.handle_done(),
        };
        self.decode_size_and_chunk(buf, rem)
    }
    /// Index-based pull step used by in-place decoders so callers can compact
    /// `&mut [u8]` via safe `slice::copy_within` without holding an immutable
    /// borrow into `buf`.
    #[doc(hidden)]
    #[inline]
    pub fn next_in_place_outcome(&mut self, buf: &[u8]) -> Result<InPlaceOutcome, BodyError> {
        let rem = match self.state {
            ChunkPullState::Size => buf,
            ChunkPullState::Data => {
                let (data, adv) = self.handle_data(buf)?;
                let len = data.len();
                self.commit_advance(adv)?;
                return Ok(InPlaceOutcome::Data { data_start: 0, data_len: len });
            }
            ChunkPullState::DataCrlf => self.consume_data_crlf_slow(buf)?,
            ChunkPullState::Trailers => return Ok(InPlaceOutcome::Trailers(0)),
            ChunkPullState::Done => {
                self.advance = 0;
                return Ok(InPlaceOutcome::EndEmpty { trailer_pos: 0 });
            }
        };
        let (size, after_hdr) = match parse_chunk_size_slice(rem, self.config.max_extension, self.config.strict_crlf) {
            Ok(v) => v,
            Err(BodyError::Incomplete) => {
                let pos = buf.len() - rem.len();
                return Err(self.handle_size_incomplete(pos, rem.len()));
            }
            Err(e) => return Err(e),
        };
        if size > self.config.max_body - self.total {
            return Err(BodyError::BodyTooLarge);
        }
        let hdr = buf.len() - after_hdr.len();
        if size == 0 {
            self.trailer_cursor = 0;
            self.trailer_count = 0;
            if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
                self.commit_advance(hdr + 2)?;
                self.state = ChunkPullState::Done;
                return Ok(InPlaceOutcome::EndEmpty { trailer_pos: hdr });
            }
            self.state = ChunkPullState::Trailers;
            return Ok(InPlaceOutcome::Trailers(hdr));
        }
        let (data_len, adv) = if size > after_hdr.len() as u64 {
            let avail = after_hdr.len();
            if avail == 0 {
                return Err(self.handle_empty_after_hdr_slow(buf.len(), size));
            }
            self.remaining = size - avail as u64;
            self.state = ChunkPullState::Data;
            self.total += avail as u64;
            (avail, buf.len())
        } else {
            let rem_sz = size as usize;
            let after_data = &after_hdr[rem_sz..];
            let adv = if after_data.len() >= 2 && after_data[0] == b'\r' && after_data[1] == b'\n' {
                hdr + rem_sz + 2
            } else {
                self.remaining = 0;
                self.state = ChunkPullState::DataCrlf;
                hdr + rem_sz
            };
            self.total += rem_sz as u64;
            (rem_sz, adv)
        };
        self.commit_advance(adv)?;
        Ok(InPlaceOutcome::Data { data_start: hdr, data_len })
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
    pub fn next_frame_with<'a, E, T>(&mut self, buf: &'a [u8], mut decode_trailers: T) -> Result<Frame<'a>, E>
    where
        E: From<BodyError>,
        T: FnMut(&mut Self, &'a [u8], usize) -> Result<&'a [u8], E>,
    {
        match self.next_outcome(buf).map_err(E::from)? {
            PullOutcome::Data(data) => Ok(Frame::Data(data)),
            PullOutcome::EndEmpty => Ok(Frame::End { trailers: &[] }),
            PullOutcome::Trailers(tstart) => Ok(Frame::End { trailers: decode_trailers(self, buf, tstart)? }),
        }
    }
    #[inline(always)]
    pub fn step_with<'a, E, T>(&mut self, buf: &'a [u8], mut decode_trailers: T) -> Result<Step<'a>, E>
    where
        E: From<BodyError> + PartialEq,
        T: FnMut(&mut Self, &'a [u8], usize) -> Result<&'a [u8], E>,
    {
        match self.next_outcome(buf) {
            Ok(PullOutcome::Data(data)) => Ok(Step::Data { data, consumed: self.advance }),
            Ok(PullOutcome::EndEmpty) => Ok(Step::End { trailers: &[], consumed: self.advance }),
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
    pub fn in_place_step_with<E, T>(&mut self, buf: &mut [u8], mut decode_trailers: T) -> Result<InPlaceStep, E>
    where
        E: From<BodyError> + PartialEq,
        T: FnMut(&mut Self, &[u8], usize) -> Result<usize, E>,
    {
        let mut read = 0usize;
        let mut written = 0usize;
        loop {
            match self.next_in_place_outcome(&buf[read..]) {
                Ok(InPlaceOutcome::Data { data_start, data_len }) => {
                    let src_start = read + data_start;
                    if src_start != written {
                        buf.copy_within(src_start..src_start + data_len, written);
                    }
                    written += data_len;
                    read += self.advance;
                }
                Ok(InPlaceOutcome::EndEmpty { trailer_pos }) => {
                    let tpos = read + trailer_pos;
                    read += self.advance;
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
    Data { data_start: usize, data_len: usize },
    EndEmpty { trailer_pos: usize },
    Trailers(usize),
}
#[derive(Clone, Debug)]
pub struct ChunkedDecoder {
    core: ChunkedPullCore,
}
impl ChunkedDecoder {
    #[inline(always)]
    pub fn new(config: BodyConfig) -> Self {
        ChunkedDecoder { core: ChunkedPullCore::new(config) }
    }
    /// Resets the decoder to the start of a new chunked message while
    /// preserving its [`BodyConfig`].
    #[inline(always)]
    pub fn reset(&mut self) {
        self.core.reset();
    }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 { self.core.total }
    #[inline(always)]
    pub fn total_read(&self) -> u64 { self.core.read }
    #[inline(always)]
    pub fn is_done(&self) -> bool { self.core.is_done() }
    /// Validates transport EOF: returns `Ok(())` only when the chunked body
    /// (including its terminating blank line) has been completely decoded, or
    /// `Err(BodyError::Incomplete)` on premature EOF.
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), BodyError> {
        if self.is_done() { Ok(()) } else { Err(BodyError::Incomplete) }
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize { self.core.advance }
    #[inline(always)]
    fn save_trailer_incomplete(core: &mut ChunkedPullCore, buf_len: usize, tstart: usize, p: usize, count: usize) -> BodyError {
        core.trailer_cursor = p - tstart;
        core.trailer_count = count;
        core.advance = tstart;
        core.read += tstart as u64;
        if overhead_exceeded(core.read.saturating_add((buf_len - tstart) as u64), core.total) {
            return BodyError::OverheadTooLarge;
        }
        BodyError::Incomplete
    }
    #[cold]
    #[inline(never)]
    fn decode_trailers_slow<'a>(core: &mut ChunkedPullCore, buf: &'a [u8], tstart: usize) -> Result<&'a [u8], BodyError> {
        let config = core.config;
        match scan_trailer_block(buf, tstart + core.trailer_cursor, core.trailer_count, config.strict_crlf, |p, next_count| {
            if next_count > config.max_trailers { return Err(BodyError::MalformedTrailer); }
            match trailer_step(buf, p, &config)? {
                Some(step) => Ok(Some(step.after)),
                None => Ok(None),
            }
        })? {
            TrailerBlockOutcome::Done { trailers_end, consumed } => {
                core.finish_trailers(consumed)?;
                Ok(&buf[tstart..trailers_end])
            }
            TrailerBlockOutcome::Incomplete { p, count } => Err(Self::save_trailer_incomplete(core, buf.len(), tstart, p, count)),
        }
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        self.core.next_frame_with(buf, Self::decode_trailers_slow)
    }
    /// Explicit-advance pull decoding step. Returns `Step::Data`, `Step::End`,
    /// or `Step::Incomplete`, each carrying the exact `consumed` byte count to
    /// advance the input cursor by. Fatal protocol errors return `Err`.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, BodyError> {
        self.core.step_with(buf, Self::decode_trailers_slow)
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
    core: ChunkedPullCore,
}
impl InPlaceChunkedDecoder {
    #[inline(always)]
    pub fn new(config: BodyConfig) -> Self {
        InPlaceChunkedDecoder { core: ChunkedPullCore::new(config) }
    }
    /// Resets the decoder to the start of a new chunked message while
    /// preserving its [`BodyConfig`].
    #[inline(always)]
    pub fn reset(&mut self) {
        self.core.reset();
    }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 { self.core.total }
    #[inline(always)]
    pub fn total_read(&self) -> u64 { self.core.read }
    #[inline(always)]
    pub fn is_done(&self) -> bool { self.core.is_done() }
    /// Validates transport EOF: returns `Ok(())` only when decoding is
    /// complete, or `Err(BodyError::Incomplete)` on premature EOF.
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), BodyError> {
        if self.is_done() { Ok(()) } else { Err(BodyError::Incomplete) }
    }
    /// Advances decoding across `buf`, compacting all available chunk payloads
    /// into `&buf[..written]` and returning exact `written` and `consumed`
    /// counts.
    #[inline]
    pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, BodyError> {
        self.core.in_place_step_with(buf, |core, slice, tstart| {
            ChunkedDecoder::decode_trailers_slow(core, slice, tstart).map(<[u8]>::len)
        })
    }
}

/// One-shot in-place chunked decoder for a buffered `&mut [u8]` slice.
///
/// Compacts chunk payloads into `&buf[..decoded_len]` via safe
/// [`slice::copy_within`], validates framing and trailers against `config`,
/// and keeps both the raw trailer block (`&buf[trailers_start..trailers_end]`)
/// and any pipelined bytes (`&buf[consumed..]`) intact.
#[inline]
pub fn decode_chunked_in_place(buf: &mut [u8], config: &BodyConfig) -> Result<InPlaceDecoded, BodyError> {
    let mut decoder = InPlaceChunkedDecoder::new(*config);
    match decoder.step(buf)? {
        InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok(InPlaceDecoded {
            decoded_len: written,
            consumed,
            trailers_start,
            trailers_end,
        }),
        InPlaceStep::Incomplete { .. } => Err(BodyError::Incomplete),
    }
}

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

#[derive(Clone, Debug)]
enum BodyDecoderInner {
    NoBody,
    ContentLength(ClDecoder),
    Chunked(ChunkedDecoder),
    CloseDelimited(CloseDelimitedDecoder),
}

/// Unified, stack-allocated streaming HTTP/1.1 body decoder supporting all four
/// [`Framing`] modes (`NoBody`, `ContentLength`, `Chunked`, `CloseDelimited`)
/// with config-preserving [`Self::reset`] for keep-alive connection reuse.
#[derive(Clone, Debug)]
pub struct BodyDecoder {
    config: BodyConfig,
    inner: BodyDecoderInner,
}
impl BodyDecoder {
    /// Constructs a unified decoder for `framing` with limits from `config`.
    /// Rejects `Framing::ContentLength(n)` when `n > config.max_body` with
    /// [`BodyError::BodyTooLarge`].
    #[inline]
    pub fn new(framing: Framing, config: BodyConfig) -> Result<Self, BodyError> {
        let inner = match framing {
            Framing::NoBody => BodyDecoderInner::NoBody,
            Framing::ContentLength(len) => BodyDecoderInner::ContentLength(ClDecoder::new(len, config)?),
            Framing::Chunked => BodyDecoderInner::Chunked(ChunkedDecoder::new(config)),
            Framing::CloseDelimited => BodyDecoderInner::CloseDelimited(CloseDelimitedDecoder::new(config)),
        };
        Ok(BodyDecoder { config, inner })
    }
    /// Constructs a unified decoder directly from a parsed request head.
    #[inline]
    pub fn from_request<const N: usize>(
        buf: &[u8],
        req: &RequestN<N>,
        config: BodyConfig,
    ) -> Result<Self, BodyError> {
        let framing = framing_from_request(buf, req)?;
        Self::new(framing, config)
    }
    /// Constructs a unified decoder directly from a parsed response head and
    /// request method per RFC 9112 section 6.3.
    #[inline]
    pub fn from_response<const N: usize>(
        buf: &[u8],
        resp: &ResponseN<N>,
        method: RequestMethod,
        config: BodyConfig,
    ) -> Result<Self, BodyError> {
        let framing = framing_from_response(buf, resp, method)?;
        Self::new(framing, config)
    }
    /// Explicit-advance pull decoding step across any framing mode.
    #[inline]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, BodyError> {
        match &mut self.inner {
            BodyDecoderInner::NoBody => Ok(Step::End { trailers: &[], consumed: 0 }),
            BodyDecoderInner::ContentLength(d) => d.step(buf),
            BodyDecoderInner::Chunked(d) => d.step(buf),
            BodyDecoderInner::CloseDelimited(d) => d.step(buf),
        }
    }
    /// Validates or finalizes transport EOF for the active framing mode.
    #[inline]
    pub fn finish_eof(&mut self) -> Result<(), BodyError> {
        match &mut self.inner {
            BodyDecoderInner::NoBody => Ok(()),
            BodyDecoderInner::ContentLength(d) => d.finish_eof(),
            BodyDecoderInner::Chunked(d) => d.finish_eof(),
            BodyDecoderInner::CloseDelimited(d) => d.finish_eof(),
        }
    }
    /// Returns `true` when the active body is complete.
    #[inline]
    pub fn is_done(&self) -> bool {
        match &self.inner {
            BodyDecoderInner::NoBody => true,
            BodyDecoderInner::ContentLength(d) => d.is_done(),
            BodyDecoderInner::Chunked(d) => d.is_done(),
            BodyDecoderInner::CloseDelimited(d) => d.is_done(),
        }
    }
    /// Returns the total number of decoded payload bytes for the current
    /// message.
    #[inline]
    pub fn total_decoded(&self) -> u64 {
        match &self.inner {
            BodyDecoderInner::NoBody => 0,
            BodyDecoderInner::ContentLength(d) => d.total_decoded(),
            BodyDecoderInner::Chunked(d) => d.total_decoded(),
            BodyDecoderInner::CloseDelimited(d) => d.total_decoded(),
        }
    }
    /// Returns the active [`Framing`] mode for the current message.
    #[inline]
    pub fn framing(&self) -> Framing {
        match &self.inner {
            BodyDecoderInner::NoBody => Framing::NoBody,
            BodyDecoderInner::ContentLength(d) => Framing::ContentLength(d.total_decoded() + d.remaining()),
            BodyDecoderInner::Chunked(_) => Framing::Chunked,
            BodyDecoderInner::CloseDelimited(_) => Framing::CloseDelimited,
        }
    }
    /// Returns the stored [`BodyConfig`] preserved across [`Self::reset`] calls.
    #[inline(always)]
    pub const fn config(&self) -> BodyConfig {
        self.config
    }
    /// Resets the decoder for the next message with `framing`, preserving
    /// [`Self::config`]. On failure (such as [`BodyError::BodyTooLarge`]),
    /// clears prior message state to [`Framing::NoBody`] so no stale bytes or
    /// counters leak.
    #[inline]
    pub fn reset(&mut self, framing: Framing) -> Result<(), BodyError> {
        match (framing, &mut self.inner) {
            (Framing::NoBody, _) => {
                self.inner = BodyDecoderInner::NoBody;
                Ok(())
            }
            (Framing::ContentLength(len), BodyDecoderInner::ContentLength(cl)) => {
                if let Err(e) = cl.reset(len, self.config) {
                    self.inner = BodyDecoderInner::NoBody;
                    return Err(e);
                }
                Ok(())
            }
            (Framing::ContentLength(len), _) => match ClDecoder::new(len, self.config) {
                Ok(cl) => {
                    self.inner = BodyDecoderInner::ContentLength(cl);
                    Ok(())
                }
                Err(e) => {
                    self.inner = BodyDecoderInner::NoBody;
                    Err(e)
                }
            },
            (Framing::Chunked, BodyDecoderInner::Chunked(ch)) => {
                ch.reset();
                Ok(())
            }
            (Framing::Chunked, _) => {
                self.inner = BodyDecoderInner::Chunked(ChunkedDecoder::new(self.config));
                Ok(())
            }
            (Framing::CloseDelimited, BodyDecoderInner::CloseDelimited(cd)) => {
                cd.reset();
                Ok(())
            }
            (Framing::CloseDelimited, _) => {
                self.inner = BodyDecoderInner::CloseDelimited(CloseDelimitedDecoder::new(self.config));
                Ok(())
            }
        }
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
        let mut cursor = 0usize;
        let mut avail = if read_size == 1 { 0 } else { read_size.min(wire.len()) };
        let mut frames = Vec::new();
        loop {
            match d.step(&wire[cursor..avail])? {
                Step::Data { data, consumed } => {
                    frames.push(data.to_vec());
                    cursor += consumed;
                    if avail < cursor { avail = cursor; }
                }
                Step::End { trailers, consumed } => {
                    cursor += consumed;
                    assert!(d.is_done());
                    assert_eq!(d.total_read(), cursor as u64);
                    return Ok((frames, cursor, trailers.to_vec()));
                }
                Step::Incomplete { consumed } => {
                    cursor += consumed;
                    if avail < cursor { avail = cursor; }
                    if consumed == 0 {
                        if avail >= wire.len() { return Err(BodyError::Incomplete); }
                        avail = avail.saturating_add(read_size).min(wire.len());
                    }
                }
            }
        }
    }
    fn collect(buf: &[u8]) -> (Vec<Vec<u8>>, usize, Vec<u8>) {
        drive_chunked(buf, cfg(), usize::MAX).unwrap()
    }
    fn collect_bytewise(full: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let (frames, cursor, trailers) = drive_chunked(full, cfg(), 1).unwrap();
        assert_eq!(cursor, full.len());
        (frames, trailers)
    }
    #[test]
    fn cl_exact_and_short_and_overlimit() { let c = cfg(); assert_eq!(decode_cl(b"hello world", 5, &c).unwrap(), b"hello"); assert_eq!(decode_cl(b"hi", 5, &c).unwrap_err(), BodyError::Incomplete); assert_eq!(decode_cl(b"hello", 5, &c).unwrap(), b"hello"); let mut small = cfg(); small.max_body = 4; assert_eq!(decode_cl(b"hello", 5, &small).unwrap_err(), BodyError::BodyTooLarge); }
    #[test]
    fn cl_pull_slices() {
        let c = cfg();
        let mut d = ClDecoder::new(5, c).unwrap();
        assert!(!d.is_done());
        assert_eq!(d.total_decoded(), 0);
        assert_eq!(d.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        assert_eq!(d.total_decoded(), 3);
        assert!(!d.is_done());
        assert_eq!(d.step(b"loXX").unwrap(), Step::Data { data: b"lo", consumed: 2 });
        assert_eq!(d.total_decoded(), 5);
        assert!(d.is_done());
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });
    }
    #[test]
    fn chunked_simple() { let (f, n, t) = collect(b"5\r\nhello\r\n0\r\n\r\n"); assert_eq!(f, vec![b"hello".to_vec()]); assert_eq!(n, 15); assert!(t.is_empty()); }
    #[test]
    fn chunked_extensions_and_trailers() { let (f, _, t) = collect(b"5;ext=1;foo\r\nhello\r\n3\r\nbye\r\n0\r\nX-Check: yes\r\n\r\n"); assert_eq!(f, vec![b"hello".to_vec(), b"bye".to_vec()]); assert_eq!(t, b"X-Check: yes\r\n"); }
    #[test]
    fn chunked_bytewise_matches_buffered() { let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-T: v\r\n\r\n"; let (a, _, ta) = collect(full); let (b, tb) = collect_bytewise(full); let ca: Vec<u8> = a.concat(); let cb: Vec<u8> = b.concat(); assert_eq!(ca, cb); assert_eq!(ca, b"hellobye"); assert_eq!(ta, tb); }
    #[test]
    fn chunked_errors() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"zz\r\n").unwrap_err(), BodyError::MalformedChunkSize); let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"12345678901234567\r\n").unwrap_err(), BodyError::ChunkSizeOverflow); let mut d = ChunkedDecoder::new(c); assert!(matches!(d.step(b"5\r\nhello").unwrap(), Step::Data { data: b"hello", .. })); assert_eq!(d.step(b"XX\r\n").unwrap_err(), BodyError::MissingChunkTerminator); let mut d = ChunkedDecoder::new(c); assert!(matches!(d.step(b"5\r\nhello").unwrap(), Step::Data { data: b"hello", .. })); assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 }); }
    #[test]
    fn chunked_lf_only_rejected_strict() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"5\nhello\n0\n\n").unwrap_err(), BodyError::MalformedChunkSize); }
    #[test]
    fn chunked_bare_cr_rejected() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"5\rX\r\n").unwrap_err(), BodyError::MalformedChunkSize); }
    #[test]
    fn chunked_extension_too_long() { let mut c = cfg(); c.max_extension = 4; let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"5;extlong\r\nhello\r\n0\r\n\r\n").unwrap_err(), BodyError::MalformedChunkExtension); }
    #[test]
    fn chunked_trailer_no_colon() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"0\r\nbadline\r\n\r\n").unwrap_err(), BodyError::MalformedTrailer); }
    #[test]
    fn chunked_declared_over_max_body() { let mut c = cfg(); c.max_body = 10; let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"64\r\n").unwrap_err(), BodyError::BodyTooLarge); }
    #[test]
    fn chunked_split_data_across_buffers() { let c = cfg(); let mut d = ChunkedDecoder::new(c); assert_eq!(d.step(b"b\r\nhello").unwrap(), Step::Data { data: b"hello", consumed: 8 }); assert_eq!(d.step(b" wor").unwrap(), Step::Data { data: b" wor", consumed: 4 }); assert_eq!(d.step(b"ld\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"ld", consumed: 4 }); assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 }); assert!(d.is_done()); }
    #[test]
    fn framing_from_request_scans_spans() { let mut out = marbhttp_header::span::Request::default(); let buf = b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\n\r\n"; marbhttp_header::span::parse_request(buf, &mut out).unwrap(); assert_eq!(framing_from_request(buf, &out).unwrap(), Framing::ContentLength(7)); let mut out2 = marbhttp_header::span::Request::default(); let buf2 = b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n"; marbhttp_header::span::parse_request(buf2, &mut out2).unwrap(); assert_eq!(framing_from_request(buf2, &out2).unwrap_err(), BodyError::FramingConflict); }
    #[test]
    fn chunk_size_line_parity_with_strict() { for line in [b"5\r\n".as_slice(), b"a\r\n", b"FF\r\n", b"5;ext\r\n", b"0\r\n", b"5 ;ext\r\n", b"5 \r\n", b"5\t;e\r\n"] { let (size, hdr) = parse_chunk_size_line(line, 0, &cfg()).unwrap(); let strict = marbhttp_header::parse_chunk_size(line).unwrap(); match strict { marbhttp_header::Status::Complete((n, v)) => { assert_eq!(n, hdr); assert_eq!(v, size); }, _ => panic!("strict not complete for {:?}", line) } } }
    fn abusive_chunks_prefix(n: usize) -> Vec<u8> {
        let mut b = Vec::with_capacity(n * 1031);
        for _ in 0..n {
            b.extend_from_slice(b"1;");
            b.extend_from_slice(&[b'e'; 1024]);
            b.extend_from_slice(b"\r\nX\r\n");
        }
        b
    }
    fn abusive_chunks(n: usize) -> Vec<u8> {
        let mut b = abusive_chunks_prefix(n);
        b.extend_from_slice(b"0\r\n\r\n");
        b
    }
    fn pad_trailer_line() -> Vec<u8> {
        let mut l = b"X-Pad: ".to_vec();
        l.extend_from_slice(&[b'a'; 4000]);
        l.extend_from_slice(b"\r\n");
        l
    }
    #[test]
    fn chunked_overhead_guard_trips_and_legitimate_passes() {
        assert_eq!(drive_chunked(&abusive_chunks(150), cfg(), usize::MAX).unwrap_err(), BodyError::OverheadTooLarge);
        let (f, _, _) = collect(&abusive_chunks(90));
        assert_eq!(f.len(), 90);
        assert_eq!(decode_chunked_with(&abusive_chunks(150), &cfg(), |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert!(decode_chunked_with(&abusive_chunks(90), &cfg(), |_| {}).is_ok());
        let mut legit = Vec::new();
        for _ in 0..10 { legit.extend_from_slice(b"100;"); legit.extend_from_slice(&[b'e'; 100]); legit.extend_from_slice(b"\r\n"); legit.extend_from_slice(&[b'd'; 256]); legit.extend_from_slice(b"\r\n"); }
        legit.extend_from_slice(b"0\r\n\r\n");
        assert!(decode_chunked_with(&legit, &cfg(), |_| {}).is_ok());
        assert_eq!(collect(&legit).0.len(), 10);
    }
    #[test]
    fn chunk_size_bws_accepted_and_bounded() {
        assert_eq!(parse_chunk_size_line(b"5 ;ext=1\r\n", 0, &cfg()).unwrap(), (5, 10));
        assert_eq!(parse_chunk_size_line(b"5 \r\n", 0, &cfg()).unwrap(), (5, 4));
        assert_eq!(parse_chunk_size_line(b"5\t;e\r\n", 0, &cfg()).unwrap(), (5, 6));
        let (f, _, _) = collect(b"5 ;ext=1\r\nhello\r\n0\r\n\r\n");
        assert_eq!(f, vec![b"hello".to_vec()]);
        assert_eq!(parse_chunk_size_line(b"5 ", 0, &cfg()).unwrap_err(), BodyError::Incomplete);
        assert_eq!(parse_chunk_size_line(b"5 x\r\n", 0, &cfg()).unwrap_err(), BodyError::MalformedChunkSize);
        let mut c = cfg(); c.max_extension = 4;
        assert_eq!(parse_chunk_size_line(b"5     \r\n", 0, &c).unwrap_err(), BodyError::MalformedChunkSize);
        assert_eq!(parse_chunk_size_line(b"5    ;e\r\n", 0, &c).unwrap(), (5, 9));
    }
    #[test]
    fn short_terminator_first_byte_decides() {
        let mut d = ChunkedDecoder::new(cfg());
        assert!(matches!(d.step(b"3\r\nabcX").unwrap(), Step::Data { data: b"abc", .. }));
        assert!(matches!(d.step(b"X").unwrap_err(), BodyError::MissingChunkTerminator));
        assert_eq!(decode_chunked_with(b"3\r\nabcX", &cfg(), |_| {}).unwrap_err(), BodyError::MissingChunkTerminator);
        assert_eq!(decode_chunked_with(b"3\r\nabc\r", &cfg(), |_| {}).unwrap_err(), BodyError::Incomplete);
        assert_eq!(decode_chunked_with(b"3\r\nabc", &cfg(), |_| {}).unwrap_err(), BodyError::Incomplete);
    }
    #[test]
    fn nonstrict_crlf_trailers_accepted() {
        let nonstrict = BodyConfig::new().with_strict_crlf(false);
        let strict = BodyConfig::default();

        // Bare-LF trailers and bare-LF final blank line accepted in non-strict mode.
        let lf_all = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
        let mut frames = Vec::new();
        assert_eq!(decode_chunked_with(lf_all, &nonstrict, |s| frames.push(s.to_vec())).unwrap(), lf_all.len());
        assert_eq!(frames, vec![b"hello".to_vec()]);
        let decoded = decode_chunked_with_trailers(lf_all, &nonstrict, |_| {}).unwrap();
        assert_eq!(decoded.consumed, lf_all.len());
        assert_eq!(decoded.trailers, b"X-T: v\nX-U: w\n");
        let parsed: Vec<_> = TrailerIter::new(decoded.trailers, nonstrict).map(Result::unwrap).collect();
        assert_eq!(parsed, vec![
            Trailer { name: b"X-T", value: b"v" },
            Trailer { name: b"X-U", value: b"w" },
        ]);
        let (pframes, pos, ptrailers) = drive_chunked(lf_all, nonstrict, 1).unwrap();
        assert_eq!(pos, lf_all.len());
        assert_eq!(pframes.concat(), b"hello");
        assert_eq!(ptrailers, b"X-T: v\nX-U: w\n");
        let mut ip_buf = lf_all.to_vec();
        let ip = decode_chunked_in_place(&mut ip_buf, &nonstrict).unwrap();
        assert_eq!(ip.body(&ip_buf), b"hello");
        assert_eq!(ip.trailers(&ip_buf), b"X-T: v\nX-U: w\n");
        let mut seen = Vec::new();
        for_each_trailer_line(b"X-T: v\nX-U: w\n", &nonstrict, |no, nl, vo, vl| seen.push((no, nl, vo, vl))).unwrap();
        assert_eq!(seen, vec![(0, 3, 4, 2), (7, 3, 11, 2)]);

        // Mixed CRLF chunks with bare-LF trailer line or bare-LF final terminator:
        // accepted in non-strict mode, rejected in strict mode (CWE-444 / CWE-113).
        for mixed in [
            b"5\r\nhello\r\n0\r\nX-T: v\n\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\nX-T: v\r\n\n".as_slice(),
            b"5\r\nhello\r\n0\r\nX-T: v\n\n".as_slice(),
        ] {
            assert_eq!(decode_chunked_with(mixed, &nonstrict, |_| {}).unwrap(), mixed.len());
            assert_eq!(decode_chunked_with(mixed, &strict, |_| {}).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(decode_chunked_with_trailers(mixed, &strict, |_| {}).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(drive_chunked(mixed, strict, usize::MAX).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(drive_chunked(mixed, strict, 1).unwrap_err(), BodyError::MalformedTrailer);
            let mut m = mixed.to_vec();
            assert_eq!(decode_chunked_in_place(&mut m, &strict).unwrap_err(), BodyError::MalformedTrailer);
        }
        assert_eq!(for_each_trailer_line(b"X-T: v\n", &strict, |_, _, _, _| {}).unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(TrailerIter::new(b"X-T: v\n", strict).next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
    }
    fn lcg(state: &mut u64) -> u64 { *state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); *state >> 33 }
    fn gen_chunked(state: &mut u64, trailers: bool) -> Vec<u8> {
        let mut v = Vec::new();
        for _ in 0..(lcg(state) % 4) {
            let size = (lcg(state) % 13) as usize;
            let sz = if lcg(state).is_multiple_of(2) { format!("{:X}", size) } else { format!("{:x}", size) };
            v.extend_from_slice(sz.as_bytes());
            match lcg(state) % 4 { 0 => {}, 1 => v.extend_from_slice(b";ext"), 2 => v.extend_from_slice(b";a=b;c"), _ => v.extend_from_slice(b";\x01bad") }
            v.extend_from_slice(b"\r\n");
            for i in 0..size { v.push(b'a' + ((i % 26) as u8)); }
            match lcg(state) % 4 { 0 => v.extend_from_slice(b"\r\n"), 1 => v.extend_from_slice(b"XX"), 2 => v.extend_from_slice(b"\n"), _ => v.extend_from_slice(b"\r\n") }
        }
        v.extend_from_slice(b"0\r\n");
        if trailers { match lcg(state) % 3 { 0 => {}, 1 => v.extend_from_slice(b"X-T: v\r\n"), _ => v.extend_from_slice(b"badline\r\n") } }
        v.extend_from_slice(b"\r\n");
        v
    }
    fn buffered_all(buf: &[u8]) -> Result<(Vec<Vec<u8>>, usize), BodyError> { let mut frames = Vec::new(); match decode_chunked_with(buf, &cfg(), |s| frames.push(s.to_vec())) { Ok(n) => Ok((frames, n)), Err(e) => Err(e) } }
    fn pull_all(buf: &[u8]) -> Result<(Vec<Vec<u8>>, usize), BodyError> {
        let (frames, pos, _) = drive_chunked(buf, cfg(), usize::MAX)?;
        Ok((frames, pos))
    }
    #[test]
    fn buffered_vs_pull_differential() {
        let mut st = 0x12345678u64;
        for _ in 0..300 {
            let full = gen_chunked(&mut st, true);
            let cut = (lcg(&mut st) % (full.len() as u64 + 1)) as usize;
            let input = &full[..cut];
            let b = buffered_all(input);
            let p = pull_all(input);
            match (b, p) {
                (Ok((bf, bn)), Ok((pf, pn))) => { assert_eq!(bf, pf, "frames differ for {:?}", input); assert_eq!(bn, pn, "consumed differs for {:?}", input); }
                (Err(be), Err(pe)) => assert_eq!(be, pe, "error differs for {:?}", input),
                (b, p) => panic!("verdict differs for {:?}: buffered {:?} pull {:?}", input, b.map(|_| ()), p.map(|_| ())),
            }
        }
    }
    #[test]
    fn chunked_incremental_trailers_bytewise_and_cursor() {
        let full = b"5\r\nhello\r\n0\r\nX-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n\r\n";
        let (frames, trailers) = collect_bytewise(full);
        assert_eq!(frames.concat(), b"hello");
        assert_eq!(trailers, b"X-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n");

        // Verify trailer_cursor and trailer_count advance monotonically without rescanning.
        let mut d = ChunkedDecoder::new(cfg());
        let mut cursor = 0usize;
        let mut prev_tcursor = 0usize;
        let mut prev_tcount = 0usize;
        for window in 1..=full.len() {
            if cursor >= window { continue; }
            match d.step(&full[cursor..window]) {
                Ok(Step::Data { consumed, .. }) => { cursor += consumed; }
                Ok(Step::End { trailers: t, consumed }) => {
                    cursor += consumed;
                    assert_eq!(t, b"X-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n");
                    assert_eq!(cursor, full.len());
                    assert_eq!(d.total_read(), full.len() as u64);
                    break;
                }
                Ok(Step::Incomplete { consumed }) => {
                    cursor += consumed;
                    if d.core.state == ChunkPullState::Trailers {
                        assert!(d.core.trailer_cursor >= prev_tcursor);
                        assert!(d.core.trailer_count >= prev_tcount);
                        prev_tcursor = d.core.trailer_cursor;
                        prev_tcount = d.core.trailer_count;
                    }
                }
                Err(e) => panic!("unexpected error: {:?}", e),
            }
        }
        assert_eq!(prev_tcount, 3);
        assert_eq!(prev_tcursor, b"X-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n".len());
    }
    #[test]
    fn chunked_incremental_trailer_overhead_guard_trips_on_partial_reads() {
        // Build 30 trailer lines of ~4000 bytes each (~120 KiB > 100 KiB overhead threshold)
        // with NO final blank CRLF yet, and feed line-by-line to ChunkedDecoder.
        let mut c = cfg();
        c.max_trailers = 64;
        c.max_trailer_line = 8192;
        let mut buf = b"0\r\n".to_vec();
        let line = pad_trailer_line();
        let mut d = ChunkedDecoder::new(c);
        let mut cursor = 0usize;
        let mut tripped_at_line = None;
        for i in 1..=35 {
            buf.extend_from_slice(&line);
            match d.step(&buf[cursor..]) {
                Ok(Step::Incomplete { consumed }) => {
                    cursor += consumed;
                }
                Err(BodyError::OverheadTooLarge) => {
                    tripped_at_line = Some(i);
                    break;
                }
                other => panic!("unexpected result at line {}: {:?}", i, other),
            }
        }
        // Should trip right around 102_400 / 4009 ~= 26 lines, well before final CRLF.
        let n = tripped_at_line.expect("OverheadTooLarge must trigger on partial trailer reads");
        assert!((25..=27).contains(&n), "tripped at unexpected line {}", n);
        // Buffered decoder must also reject the same incomplete oversized trailer block.
        assert_eq!(decode_chunked_with(&buf, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
    }
    #[test]
    fn chunked_incremental_max_trailers_enforced() {
        let mut c = cfg();
        c.max_trailers = 2;
        let mut d = ChunkedDecoder::new(c);
        let mut buf = b"0\r\nX-1: a\r\n".to_vec();
        let Step::Incomplete { consumed } = d.step(&buf).unwrap() else { panic!("expected Incomplete"); };
        let mut cursor = consumed;
        buf.extend_from_slice(b"X-2: b\r\n");
        let Step::Incomplete { consumed } = d.step(&buf[cursor..]).unwrap() else { panic!("expected Incomplete"); };
        cursor += consumed;
        buf.extend_from_slice(b"X-3: c\r\n");
        assert_eq!(d.step(&buf[cursor..]).unwrap_err(), BodyError::MalformedTrailer);
    }
    #[test]
    fn parse_chunk_size_hex_boundaries_and_overflow() {
        let c = cfg();
        let nonstrict = BodyConfig::new().with_strict_crlf(false);
        // 1..=16 hex digits, covering both short (< 10B) and padded (>= 10B) buffers.
        let valid_cases: &[(&[u8], u64, usize)] = &[
            (b"0\r\n", 0, 3),
            (b"f\r\n", 0xf, 3),
            (b"40\r\n", 0x40, 4),
            (b"400\r\n", 0x400, 5),
            (b"1000\r\n", 0x1000, 6),
            (b"ffff\r\n", 0xffff, 6),
            (b"ffff\r\nXXXX", 0xffff, 6),
            // 5..=8 hex digits: short buffers (len < 10)
            (b"10000\r\n", 0x10000, 7),
            (b"40000\r\n", 0x40000, 7),
            (b"100000\r\n", 0x100000, 8),
            (b"1234567\r\n", 0x1234567, 9),
            // 5..=8 hex digits: padded buffers (len >= 10, inline fast path)
            (b"10000\r\nPAYLOAD", 0x10000, 7),
            (b"40000\r\nPAYLOAD", 0x40000, 7),
            (b"100000\r\nPAYLOAD", 0x100000, 8),
            (b"1234567\r\nPAYLOAD", 0x1234567, 9),
            (b"ffffffff\r\n", 0xffff_ffff, 10),
            (b"FFFFFFFF\r\nPAYLOAD", 0xffff_ffff, 10),
            (b"DeAdBeEf\r\nPAYLOAD", 0xdead_beef, 10),
            // 9..=16 hex digits: prefix-preserving cold continuation
            (b"100000000\r\n", 0x1_0000_0000, 11),
            (b"123456789abcdef\r\n", 0x0123_4567_89ab_cdef, 17),
            (b"ffffffffffffffff\r\n", u64::MAX, 18),
            (b"FFFFFFFFFFFFFFFF\r\n", u64::MAX, 18),
            // Extensions and BWS on 4..=8 digit sizes
            (b"ffff;ext=1\r\n", 0xffff, 12),
            (b"10000;ext=1\r\nDATA", 0x10000, 13),
            (b"10000 \t;e\r\nDATA", 0x10000, 11),
            (b"10000000;e\r\n", 0x1000_0000, 12),
        ];
        for &(input, exp_size, exp_pos) in valid_cases {
            assert_eq!(parse_chunk_size_line(input, 0, &c).unwrap(), (exp_size, exp_pos), "{:?}", input);
        }
        // Non-strict LF on 4..=8 digit sizes.
        for &(input, exp_size, exp_pos) in &[
            (b"ffff\nDATA".as_slice(), 0xffffu64, 5usize),
            (b"10000\nDATA", 0x10000, 6),
            (b"ffffffff\nDATA", 0xffff_ffff, 9),
        ] {
            assert_eq!(parse_chunk_size_line(input, 0, &c).unwrap_err(), BodyError::MalformedChunkSize, "strict {:?}", input);
            assert_eq!(parse_chunk_size_line(input, 0, &nonstrict).unwrap(), (exp_size, exp_pos), "nonstrict {:?}", input);
        }
        // Overflow, incomplete, and malformed cases across short/padded boundaries.
        let err_cases: &[(&[u8], BodyError)] = &[
            (b"10000000000000000\r\n", BodyError::ChunkSizeOverflow),
            (b"00000000000000001\r\n", BodyError::ChunkSizeOverflow),
            (b"", BodyError::Incomplete),
            (b"a", BodyError::Incomplete),
            (b"a\r", BodyError::Incomplete),
            (b"ffff\r", BodyError::Incomplete),
            (b"10000", BodyError::Incomplete),
            (b"10000\r", BodyError::Incomplete),
            (b"10000000", BodyError::Incomplete),
            (b"10000000\r", BodyError::Incomplete),
            (b"ffffffffffffffff", BodyError::Incomplete),
            (b"a\rX", BodyError::MalformedChunkSize),
            (b"ffff\rX", BodyError::MalformedChunkSize),
            (b"10000\rX123", BodyError::MalformedChunkSize),
            (b"ffffffff\rX", BodyError::MalformedChunkSize),
            (b"z123456789", BodyError::MalformedChunkSize),
        ];
        for &(input, expected) in err_cases {
            assert_eq!(parse_chunk_size_line(input, 0, &c).unwrap_err(), expected, "{:?}", input);
        }
    }
    #[test]
    fn swar_line_end_all_alignments() {
        for pad in 0..=24 {
            let mut crlf = vec![b'x'; pad];
            crlf.extend_from_slice(b"\r\ntrailing");
            assert_eq!(line_end(&crlf, 0, true).unwrap(), Some(pad + 2));
            assert_eq!(line_end(&crlf, 0, false).unwrap(), Some(pad + 2));

            let mut lf = vec![b'x'; pad];
            lf.extend_from_slice(b"\ntrailing");
            assert_eq!(line_end(&lf, 0, true).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(line_end(&lf, 0, false).unwrap(), Some(pad + 1));

            let mut bare_cr = vec![b'x'; pad];
            bare_cr.extend_from_slice(b"\rX");
            assert_eq!(line_end(&bare_cr, 0, true).unwrap_err(), BodyError::MalformedTrailer);
            assert_eq!(line_end(&bare_cr, 0, false).unwrap_err(), BodyError::MalformedTrailer);

            let mut eof_cr = vec![b'x'; pad];
            eof_cr.push(b'\r');
            assert_eq!(line_end(&eof_cr, 0, true).unwrap(), None);

            let no_eol = vec![b'x'; pad];
            assert_eq!(line_end(&no_eol, 0, true).unwrap(), None);
        }
    }
    #[test]
    fn framing_from_request_rejects_http10_transfer_encoding_and_matches_swar() {
        // HTTP/1.0 + Transfer-Encoding: chunked must be rejected (RFC 9112 / secure parity).
        let mut req10_te = marbhttp_header::span::Request::default();
        let buf10_te = b"POST /x HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        marbhttp_header::span::parse_request(buf10_te, &mut req10_te).unwrap();
        assert_eq!(req10_te.version, 0);
        assert_eq!(framing_from_request(buf10_te, &req10_te).unwrap_err(), BodyError::FramingConflict);

        // HTTP/1.0 + Content-Length remains valid.
        let mut req10_cl = marbhttp_header::span::Request::default();
        let buf10_cl = b"POST /x HTTP/1.0\r\nContent-Length: 42\r\n\r\n";
        marbhttp_header::span::parse_request(buf10_cl, &mut req10_cl).unwrap();
        assert_eq!(framing_from_request(buf10_cl, &req10_cl).unwrap(), Framing::ContentLength(42));

        // HTTP/1.1 + mixed-case Transfer-Encoding with decoy 14-byte & 17-byte headers.
        let mut req11_te = marbhttp_header::span::Request::default();
        let buf11_te = b"POST /x HTTP/1.1\r\nHost: a.com\r\nAccept-Charset: utf-8\r\nIf-Modified-Since: Wed\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n";
        marbhttp_header::span::parse_request(buf11_te, &mut req11_te).unwrap();
        assert_eq!(framing_from_request(buf11_te, &req11_te).unwrap(), Framing::Chunked);

        // HTTP/1.1 + mixed-case Content-Length with decoy headers.
        let mut req11_cl = marbhttp_header::span::Request::default();
        let buf11_cl = b"POST /x HTTP/1.1\r\nHost: a.com\r\nAccept-Charset: utf-8\r\ncOnTeNt-LeNgTh: 123\r\n\r\n";
        marbhttp_header::span::parse_request(buf11_cl, &mut req11_cl).unwrap();
        assert_eq!(framing_from_request(buf11_cl, &req11_cl).unwrap(), Framing::ContentLength(123));

        // Exact hyphen lane check: '\r' (0x0D | 0x20 == 0x2D == '-') must not match '-'.
        assert!(is_content_length_14(b"Content-Length"));
        assert!(is_content_length_14(b"cOnTeNt-LeNgTh"));
        assert!(!is_content_length_14(b"content\rlength"));
        assert!(is_transfer_encoding_17(b"Transfer-Encoding"));
        assert!(is_transfer_encoding_17(b"tRaNsFeR-eNcOdInG"));
        assert!(!is_transfer_encoding_17(b"transfer\rencoding"));
    }
    #[test]
    fn pre_terminator_bounds_enforced_before_incomplete() {
        // 1. Unterminated oversized chunk extension.
        let mut c = cfg();
        c.max_extension = 8;
        let at_limit = b"5;12345678";
        let over_limit = b"5;123456789";
        assert_eq!(parse_chunk_size_line(at_limit, 0, &c).unwrap_err(), BodyError::Incomplete);
        assert_eq!(decode_chunked_with(at_limit, &c, |_| {}).unwrap_err(), BodyError::Incomplete);
        assert!(matches!(ChunkedDecoder::new(c).step(at_limit).unwrap(), Step::Incomplete { .. }));
        assert_eq!(parse_chunk_size_line(over_limit, 0, &c).unwrap_err(), BodyError::MalformedChunkExtension);
        assert_eq!(decode_chunked_with(over_limit, &c, |_| {}).unwrap_err(), BodyError::MalformedChunkExtension);
        assert_eq!(ChunkedDecoder::new(c).step(over_limit).unwrap_err(), BodyError::MalformedChunkExtension);

        // 2. Unterminated oversized chunk-size BWS.
        c.max_extension = 4;
        let bws_at = b"5    ";
        let bws_over = b"5     ";
        assert_eq!(parse_chunk_size_line(bws_at, 0, &c).unwrap_err(), BodyError::Incomplete);
        assert_eq!(decode_chunked_with(bws_at, &c, |_| {}).unwrap_err(), BodyError::Incomplete);
        assert!(matches!(ChunkedDecoder::new(c).step(bws_at).unwrap(), Step::Incomplete { .. }));
        assert_eq!(parse_chunk_size_line(bws_over, 0, &c).unwrap_err(), BodyError::MalformedChunkSize);
        assert_eq!(decode_chunked_with(bws_over, &c, |_| {}).unwrap_err(), BodyError::MalformedChunkSize);
        assert_eq!(ChunkedDecoder::new(c).step(bws_over).unwrap_err(), BodyError::MalformedChunkSize);

        // 3. Unterminated oversized trailer line.
        let mut ct = cfg();
        ct.max_trailer_line = 16;
        let tr_at = b"0\r\nX-A: 12345678901"; // 16 bytes after "0\r\n"
        let tr_over = b"0\r\nX-A: 123456789012"; // 17 bytes after "0\r\n"
        assert!(trailer_step(tr_at, 3, &ct).unwrap().is_none());
        assert_eq!(decode_chunked_with(tr_at, &ct, |_| {}).unwrap_err(), BodyError::Incomplete);
        assert!(matches!(ChunkedDecoder::new(ct).step(tr_at).unwrap(), Step::Incomplete { .. }));
        assert_eq!(trailer_step(tr_over, 3, &ct).err(), Some(BodyError::MalformedTrailer));
        assert_eq!(decode_chunked_with(tr_over, &ct, |_| {}).unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(ChunkedDecoder::new(ct).step(tr_over).unwrap_err(), BodyError::MalformedTrailer);

        // 4. Unterminated chunk extension pushing overhead over 100 KiB.
        let co = cfg();
        let mut buf = abusive_chunks_prefix(99);
        // Add an unterminated extension of 500 bytes (<= max_extension=1024) -> total 102,571 >= 102,400.
        buf.extend_from_slice(b"1;");
        buf.extend_from_slice(&[b'e'; 500]);
        assert_eq!(decode_chunked_with(&buf, &co, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(drive_chunked(&buf, co, usize::MAX).unwrap_err(), BodyError::OverheadTooLarge);

        // 5. Unterminated trailer line pushing overhead over 100 KiB.
        let mut tbuf = b"0\r\n".to_vec();
        let tline = pad_trailer_line();
        // 25 lines * 4009 + 3 = 100,228 bytes (< 102,400).
        for _ in 0..25 {
            tbuf.extend_from_slice(&tline);
        }
        // Add an unterminated trailer line of 3000 bytes (<= max_trailer_line=8192) -> 103,228 >= 102,400.
        tbuf.extend_from_slice(b"X-Last: ");
        tbuf.extend_from_slice(&[b'b'; 2992]);
        assert_eq!(decode_chunked_with(&tbuf, &co, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(ChunkedDecoder::new(co).step(&tbuf).unwrap_err(), BodyError::OverheadTooLarge);
    }
    #[test]
    fn swar_trailer_step_all_alignments_and_edge_cases() {
        let c = cfg();
        // Colon at every alignment 1..=24 and value length 0..=24.
        for name_len in 1..=24 {
            for val_len in 0..=24 {
                let mut line = vec![b'N'; name_len];
                line.push(b':');
                line.extend(core::iter::repeat_n(b'v', val_len));
                line.extend_from_slice(b"\r\nNext: 1\r\n");
                let step = trailer_step(&line, 0, &c).unwrap().unwrap();
                assert_eq!(step.colon, name_len);
                assert_eq!(step.eol, name_len + 1 + val_len);
                assert_eq!(step.after, name_len + 1 + val_len + 2);
            }
        }
        // Colon on NEXT line in the same 8-byte word after EOL must NOT satisfy current line.
        for len in 1..=16 {
            let mut bad = vec![b'a'; len];
            bad.extend_from_slice(b"\r\nX:1\r\n");
            assert_eq!(trailer_step(&bad, 0, &c).err(), Some(BodyError::MalformedTrailer));
        }
        // Leading colon rejected.
        assert_eq!(trailer_step(b":val\r\n", 0, &c).err(), Some(BodyError::MalformedTrailer));
        // Multiple colons: first colon wins.
        let step = trailer_step(b"X-T: a:b:c\r\n", 0, &c).unwrap().unwrap();
        assert_eq!(step.colon, 3);
        assert_eq!(step.eol, 10);
        assert_eq!(step.after, 12);
        // Exact max_trailer_line boundary with CRLF, trailing CR, bare CR, and over-limit.
        let mut csmall = cfg();
        csmall.max_trailer_line = 8;
        let exact = b"X-A: 123\r\n";
        let s = trailer_step(exact, 0, &csmall).unwrap().unwrap();
        assert_eq!((s.colon, s.eol, s.after), (3, 8, 10));
        assert!(trailer_step(b"X-A: 123\r", 0, &csmall).unwrap().is_none());
        assert_eq!(trailer_step(b"X-A: 123\rX", 0, &csmall).err(), Some(BodyError::MalformedTrailer));
        assert_eq!(trailer_step(b"X-A: 1234", 0, &csmall).err(), Some(BodyError::MalformedTrailer));

        // Truncated leading-colon and colon-free lines ending in '\r' return Ok(None) (Incomplete).
        assert!(trailer_step(b":val\r", 0, &c).unwrap().is_none());
        assert!(trailer_step(b":0123456789abcdef\r", 0, &c).unwrap().is_none());
        assert!(trailer_step(b"nocolon\r", 0, &c).unwrap().is_none());
        assert!(trailer_step(b"nocolon_long_line_over_8_bytes\r", 0, &c).unwrap().is_none());

        // Non-strict LF endings across single-word and multi-word trailer lines.
        let nonstrict = BodyConfig::new().with_strict_crlf(false);
        let lf_short = trailer_step(b"X:1\nNext: 2\n", 0, &nonstrict).unwrap().unwrap();
        assert_eq!((lf_short.colon, lf_short.eol, lf_short.after), (1, 3, 4));
        let lf_long = trailer_step(b"X-Multi-Word-Name: 0123456789abcdef0123456789abcdef\nNext: 2\n", 0, &nonstrict).unwrap().unwrap();
        assert_eq!((lf_long.colon, lf_long.eol, lf_long.after), (17, 51, 52));
        // Multi-word trailer value with CRLF.
        let crlf_long = trailer_step(b"X-Checksum-Sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n", 0, &c).unwrap().unwrap();
        assert_eq!((crlf_long.colon, crlf_long.eol, crlf_long.after), (17, 83, 85));
    }
    #[test]
    fn error_display_and_core_error() {
        fn check<E: core::error::Error>(err: E) {
            let msg = format!("{err}");
            assert!(!msg.is_empty());
            assert_ne!(msg, format!("{err:?}"), "Display must be human-readable");
        }
        for err in [
            BodyError::Incomplete, BodyError::MalformedChunkSize, BodyError::ChunkSizeOverflow,
            BodyError::MalformedChunkExtension, BodyError::MissingChunkTerminator, BodyError::MalformedTrailer,
            BodyError::BodyTooLarge, BodyError::MalformedContentLength, BodyError::FramingConflict,
            BodyError::OverheadTooLarge,
        ] {
            check(err);
        }
        for err in [CrlfError::Incomplete, CrlfError::Invalid] {
            check(err);
        }
    }
    #[test]
    fn chunked_overhead_too_large_keeps_is_done_false() {
        let c = cfg();
        // 1. Zero-chunk fast path triggering OverheadTooLarge on the terminal "0;ext\r\n\r\n".
        let mut buf_zero = abusive_chunks_prefix(99);
        buf_zero.extend_from_slice(b"0;");
        buf_zero.extend_from_slice(&[b'e'; 499]);
        buf_zero.extend_from_slice(b"\r\n\r\n");

        let mut d_zero = ChunkedDecoder::new(c);
        let mut pos = 0usize;
        let err = loop {
            match d_zero.step(&buf_zero[pos..]) {
                Ok(Step::Data { consumed, .. }) => pos += consumed,
                Ok(Step::End { .. }) => panic!("expected OverheadTooLarge on zero-chunk fast path"),
                Ok(Step::Incomplete { .. }) => panic!("unexpected Incomplete"),
                Err(e) => break e,
            }
        };
        assert_eq!(err, BodyError::OverheadTooLarge);
        assert!(!d_zero.is_done(), "is_done() must be false after fatal OverheadTooLarge in finish_zero_chunk");

        // 2. Trailer termination path triggering OverheadTooLarge on final blank CRLF.
        let mut buf_trailer = b"0\r\n".to_vec();
        let tline = pad_trailer_line();
        for _ in 0..26 {
            buf_trailer.extend_from_slice(&tline);
        }
        buf_trailer.extend_from_slice(b"\r\n");

        let mut d_trailer = ChunkedDecoder::new(c);
        assert_eq!(d_trailer.step(&buf_trailer).unwrap_err(), BodyError::OverheadTooLarge);
        assert!(!d_trailer.is_done(), "is_done() must be false after fatal OverheadTooLarge in decode_trailers_slow");
    }
    #[test]
    #[allow(deprecated)]
    fn deprecated_next_frame_and_derives_work() {
        let c = cfg();
        let mut cl = ClDecoder::new(5, c).unwrap();
        let cl_clone = cl.clone();
        assert!(!format!("{cl_clone:?}").is_empty());
        assert_eq!(cl.next_frame(b"hel").unwrap(), Frame::Data(b"hel"));
        assert_eq!(cl.last_advance(), 3);
        assert_eq!(cl.total_decoded(), 3);

        let mut ch = ChunkedDecoder::new(c);
        let ch_clone = ch.clone();
        assert!(!format!("{ch_clone:?}").is_empty());
        assert_eq!(ch.next_frame(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), Frame::Data(b"hello"));
        assert_eq!(ch.last_advance(), 10);

        let ts = TrailerStep { after: 10, eol: 8, colon: 3 };
        let ts_clone = ts.clone();
        assert!(!format!("{ts_clone:?}").is_empty());
    }
    #[test]
    fn body_config_const_builders() {
        const BUILT: BodyConfig = BodyConfig::new()
            .with_max_body(4096)
            .with_max_extension(128)
            .with_strict_crlf(false)
            .with_max_trailers(8)
            .with_max_trailer_line(512);
        assert_eq!(BodyConfig::new(), BodyConfig::default());
        assert_eq!(
            BUILT,
            BodyConfig {
                max_body: 4096,
                max_extension: 128,
                strict_crlf: false,
                max_trailers: 8,
                max_trailer_line: 512,
            }
        );
    }
    #[test]
    fn cl_decoder_step_bytewise_and_limits() {
        let small = BodyConfig::new().with_max_body(4);
        assert_eq!(ClDecoder::new(5, small).err(), Some(BodyError::BodyTooLarge));

        // Zero-length CL immediately returns End with consumed = 0.
        let mut d0 = ClDecoder::new(0, BodyConfig::new()).unwrap();
        assert_eq!(d0.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Byte-by-byte streaming with empty reads interleaved and pipelined bytes untouched.
        let payload = b"hello world";
        let mut wire = payload.to_vec();
        wire.extend_from_slice(b"NEXT");
        let mut d = ClDecoder::new(payload.len() as u64, BodyConfig::new()).unwrap();
        let mut cursor = 0usize;
        let mut window = 0usize;
        let mut out = Vec::new();
        loop {
            match d.step(&wire[cursor..window]).unwrap() {
                Step::Data { data, consumed } => {
                    assert_eq!(consumed, data.len());
                    out.extend_from_slice(data);
                    cursor += consumed;
                    if window < cursor { window = cursor; }
                }
                Step::End { trailers, consumed } => {
                    assert!(trailers.is_empty());
                    assert_eq!(consumed, 0);
                    break;
                }
                Step::Incomplete { consumed } => {
                    assert_eq!(consumed, 0);
                    window += 1;
                }
            }
        }
        assert_eq!(out, payload);
        assert_eq!(cursor, payload.len());
        assert_eq!(&wire[cursor..], b"NEXT");
    }
    #[test]
    fn chunked_decoder_step_bytewise_and_errors() {
        let step_bytewise = |full: &[u8], c: BodyConfig| -> Result<(Vec<u8>, usize, Vec<u8>), BodyError> {
            let (frames, cursor, trailers) = drive_chunked(full, c, 1)?;
            Ok((frames.concat(), cursor, trailers))
        };

        // Standard chunked body with extensions, multiple chunks, trailers, and pipelined trailing bytes.
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n";
        let mut piped = full.to_vec();
        piped.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        let (body, consumed, trailers) = step_bytewise(&piped, BodyConfig::new()).unwrap();
        assert_eq!(body, b"hellobye");
        assert_eq!(consumed, full.len());
        assert_eq!(trailers, b"X-One: 1\r\nX-Two: 2\r\n");

        // Verify Incomplete carries non-zero consumed when a size line is absorbed before data arrives,
        // and handle_data speculatively consumes "\r\n" when already buffered.
        let mut d = ChunkedDecoder::new(BodyConfig::new());
        assert_eq!(d.step(b"5\r\n").unwrap(), Step::Incomplete { consumed: 3 });
        assert_eq!(d.step(b"hello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 7 });
        assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });

        // Fatal errors surface via Err(...) with `?`.
        assert_eq!(step_bytewise(b"zz\r\n", BodyConfig::new()).unwrap_err(), BodyError::MalformedChunkSize);
        assert_eq!(step_bytewise(b"5\r\nhelloXX", BodyConfig::new()).unwrap_err(), BodyError::MissingChunkTerminator);
        assert_eq!(step_bytewise(b"0\r\nbadline\r\n\r\n", BodyConfig::new()).unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(step_bytewise(b"5\r\nhello", BodyConfig::new()).unwrap_err(), BodyError::Incomplete);

        // Non-strict CRLF via const builder.
        let nonstrict = BodyConfig::new().with_strict_crlf(false);
        let (b2, n2, t2) = step_bytewise(b"5\nhello\n0\nX-T: v\n\n", nonstrict).unwrap();
        assert_eq!(b2, b"hello");
        assert_eq!(n2, 18);
        assert_eq!(t2, b"X-T: v\n");
    }
    #[test]
    fn chunked_decoder_split_buffer_64_and_1024_and_edge_cases() {
        let run_split = |wire: &[u8], c: BodyConfig, read_size: usize| -> Result<(Vec<u8>, usize, Vec<u8>), BodyError> {
            let (frames, cursor, trailers) = drive_chunked(wire, c, read_size)?;
            Ok((frames.concat(), cursor, trailers))
        };

        // Build multi-chunk payloads matching 64B and 1024B split-window streaming.
        let mut small_wire = Vec::new();
        let mut small_expected = Vec::new();
        for c in 0..8usize {
            let hdr = if c == 0 { "40;ext=1\r\n" } else { "40\r\n" };
            small_wire.extend_from_slice(hdr.as_bytes());
            let payload: Vec<u8> = (0..64).map(|i| b'a' + ((i + c) % 26) as u8).collect();
            small_wire.extend_from_slice(&payload);
            small_expected.extend_from_slice(&payload);
            small_wire.extend_from_slice(b"\r\n");
        }
        small_wire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");
        let (sb, sn, st) = run_split(&small_wire, BodyConfig::new(), 64).unwrap();
        assert_eq!(sb, small_expected);
        assert_eq!(sn, small_wire.len());
        assert_eq!(st, b"X-Check: ok\r\n");

        let mut large_wire = Vec::new();
        let mut large_expected = Vec::new();
        for c in 0..16usize {
            large_wire.extend_from_slice(b"400\r\n");
            let payload: Vec<u8> = (0..1024).map(|i| b'A' + ((i + c) % 26) as u8).collect();
            large_wire.extend_from_slice(&payload);
            large_expected.extend_from_slice(&payload);
            large_wire.extend_from_slice(b"\r\n");
        }
        large_wire.extend_from_slice(b"0\r\n\r\n");
        let (lb, ln, lt) = run_split(&large_wire, BodyConfig::new(), 1024).unwrap();
        assert_eq!(lb, large_expected);
        assert_eq!(ln, large_wire.len());
        assert!(lt.is_empty());

        // Split DataCrlf (`\r` and `\n` in separate reads) + empty reads interleaved.
        let mut d = ChunkedDecoder::new(BodyConfig::new());
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"llo\r").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(d.step(b"\r").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"\r\n3\r\nbye\r\n").unwrap(), Step::Data { data: b"bye", consumed: 10 });
        assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // OverheadTooLarge during split-buffer streaming.
        let abusive = abusive_chunks(150);
        assert_eq!(run_split(&abusive, BodyConfig::new(), 64).unwrap_err(), BodyError::OverheadTooLarge);
        assert_eq!(run_split(&abusive, BodyConfig::new(), 1024).unwrap_err(), BodyError::OverheadTooLarge);

        // Speculative CRLF in handle_data: immediate "\r\n", split "\r"+"\n", non-strict lone "\n",
        // invalid terminators after split data, and OverheadTooLarge on speculative CRLF advance.
        let mut d_spec = ChunkedDecoder::new(BodyConfig::new());
        assert_eq!(d_spec.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(d_spec.step(b"llo\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"llo", consumed: 5 });
        assert_eq!(d_spec.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });

        let mut d_lf = ChunkedDecoder::new(BodyConfig::new().with_strict_crlf(false));
        assert_eq!(d_lf.step(b"5\nhe").unwrap(), Step::Data { data: b"he", consumed: 4 });
        assert_eq!(d_lf.step(b"llo\n0\n\n").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(d_lf.step(b"\n0\n\n").unwrap(), Step::End { trailers: &[], consumed: 4 });

        let mut d_bad = ChunkedDecoder::new(BodyConfig::new());
        assert_eq!(d_bad.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(d_bad.step(b"lloXX").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(d_bad.step(b"XX").unwrap_err(), BodyError::MissingChunkTerminator);

        // OverheadTooLarge triggered specifically by the +2 speculative CRLF advance in handle_data.
        let mut d_ov = ChunkedDecoder::new(BodyConfig::new());
        let ov_prefix = abusive_chunks_prefix(99);
        let mut pos = 0;
        while pos < ov_prefix.len() {
            match d_ov.step(&ov_prefix[pos..]).unwrap() {
                Step::Data { consumed, .. } => pos += consumed,
                other => panic!("unexpected step: {other:?}"),
            }
        }
        // 99 chunks * 1031 = 102,069 bytes, 99 decoded -> overhead = 101,970.
        // Add 429 framing bytes ("2;" + 425 'e' + "\r\n") + 1 data byte 'A' -> overhead = 102,399 (< 102,400).
        let mut part1 = b"2;".to_vec();
        part1.extend_from_slice(&[b'e'; 425]);
        part1.extend_from_slice(b"\r\nA");
        assert_eq!(d_ov.step(&part1).unwrap(), Step::Data { data: b"A", consumed: 430 });
        // Second byte 'B' + speculative "\r\n" advances 3 bytes (+2 overhead) -> overhead = 102,401 >= 102,400.
        assert_eq!(d_ov.step(b"B\r\n").unwrap_err(), BodyError::OverheadTooLarge);
    }

    #[test]
    fn decode_chunked_with_trailers_and_trailer_iter() {
        let c = cfg();
        // 1. No trailers: exact consumed, empty trailers slice, empty iterator.
        let mut out = Vec::new();
        let res = decode_chunked_with_trailers(b"5\r\nhello\r\n0\r\n\r\nNEXT", &c, |s| out.extend_from_slice(s)).unwrap();
        assert_eq!(out, b"hello");
        assert_eq!(res.consumed, 15);
        assert!(res.trailers.is_empty());
        assert!(TrailerIter::new(res.trailers, c).next().is_none());

        // 2. Multiple trailers with SP/HTAB OWS trimming and internal whitespace preserved.
        let wire = b"5\r\nhello\r\n3\r\nbye\r\n0\r\ngrpc-status: \t 0 \t \r\nX-Digest:   sha256=abc def\t \r\nX-Empty:\t \r\n\r\nPIPE";
        let mut slices: Vec<&[u8]> = Vec::new();
        let res = decode_chunked_with_trailers(wire, &c, |s| slices.push(s)).unwrap();
        assert_eq!(slices, vec![b"hello".as_slice(), b"bye".as_slice()]);
        assert_eq!(res.consumed, wire.len() - 4);
        assert_eq!(&wire[res.consumed..], b"PIPE");
        let parsed: Vec<Trailer<'_>> = TrailerIter::new(res.trailers, c).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(
            parsed,
            vec![
                Trailer { name: b"grpc-status", value: b"0" },
                Trailer { name: b"X-Digest", value: b"sha256=abc def" },
                Trailer { name: b"X-Empty", value: b"" },
            ]
        );

        // 3. Parity with pull ChunkedDecoder::step trailers.
        let (frames, consumed, pull_trailers) = drive_chunked(wire, c, 7).unwrap();
        assert_eq!(frames.concat(), b"hellobye");
        assert_eq!(consumed, res.consumed);
        assert_eq!(pull_trailers, res.trailers);
        let pull_parsed: Vec<Trailer<'_>> = TrailerIter::new(&pull_trailers, c).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(pull_parsed, parsed);

        // 4. TrailerIter limits, malformed lines, and fused behavior.
        let lim_count = BodyConfig::new().with_max_trailers(1);
        let mut it = TrailerIter::new(b"X-A: 1\r\nX-B: 2\r\n", lim_count);
        assert_eq!(it.next().unwrap().unwrap(), Trailer { name: b"X-A", value: b"1" });
        assert_eq!(it.next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
        assert!(it.next().is_none(), "TrailerIter must be fused after error");

        let lim_line = BodyConfig::new().with_max_trailer_line(6);
        assert_eq!(TrailerIter::new(b"X-A: 123\r\n", lim_line).next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(TrailerIter::new(b"nocolon\r\n", c).next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(TrailerIter::new(b":empty\r\n", c).next().unwrap().unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(TrailerIter::new(b"X-A: trunc", c).next().unwrap().unwrap_err(), BodyError::MalformedTrailer);

        // 5. Non-strict LF trailers.
        let nonstrict = BodyConfig::new().with_strict_crlf(false);
        let res_lf = decode_chunked_with_trailers(b"0\nX-T:  val \n\n", &nonstrict, |_| {}).unwrap();
        assert_eq!(res_lf.consumed, 14);
        assert_eq!(
            TrailerIter::new(res_lf.trailers, nonstrict).collect::<Result<Vec<_>, _>>().unwrap(),
            vec![Trailer { name: b"X-T", value: b"val" }]
        );

        // 6. >= 100 KiB buffer exercises CHECK_OVERHEAD = true path.
        let mut big = Vec::new();
        big.extend_from_slice(b"20000\r\n");
        big.extend(core::iter::repeat_n(b'a', 0x20000));
        big.extend_from_slice(b"\r\n0\r\nX-Big:  ok \r\n\r\n");
        let mut big_len = 0usize;
        let big_res = decode_chunked_with_trailers(&big, &c, |s| big_len += s.len()).unwrap();
        assert_eq!(big_len, 0x20000);
        assert_eq!(big_res.consumed, big.len());
        assert_eq!(
            TrailerIter::new(big_res.trailers, c).collect::<Result<Vec<_>, _>>().unwrap(),
            vec![Trailer { name: b"X-Big", value: b"ok" }]
        );
        assert_eq!(decode_chunked_with_trailers(&abusive_chunks(150), &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
    }

    #[test]
    fn in_place_chunked_decoder_one_shot_streaming_and_parity() {
        let c = cfg();
        // 1. One-shot with multi-chunk, extension, trailers, and pipelined trailing bytes.
        let wire = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Sig: abc\r\n\r\nPIPELINED";
        let mut buf = wire.to_vec();
        let dec = decode_chunked_in_place(&mut buf, &c).unwrap();
        assert_eq!(dec.body(&buf), b"hellobye");
        assert_eq!(dec.trailers(&buf), b"X-Sig: abc\r\n");
        assert_eq!(dec.remaining(&buf), b"PIPELINED");
        assert_eq!(dec.consumed, wire.len() - 9);
        assert_eq!(&buf[dec.trailers_range()], b"X-Sig: abc\r\n");

        // 2. Zero-length body with no trailers and pipelined bytes.
        let mut zbuf = b"0\r\n\r\nNEXT".to_vec();
        let zdec = decode_chunked_in_place(&mut zbuf, &c).unwrap();
        assert_eq!(zdec.body(&zbuf), b"");
        assert_eq!(zdec.trailers(&zbuf), b"");
        assert_eq!(zdec.remaining(&zbuf), b"NEXT");
        assert_eq!(zdec.consumed, 5);

        // 3. Streaming byte-by-byte and 7-byte splits match one-shot and ChunkedDecoder.
        for read_size in [1usize, 3, 7, 16, wire.len()] {
            let mut dec = InPlaceChunkedDecoder::new(c);
            let mut work = Vec::new();
            let mut body = Vec::new();
            let mut src_pos = 0usize;
            let mut total_consumed = 0usize;
            let trailers = loop {
                if src_pos < wire.len() {
                    let next = (src_pos + read_size).min(wire.len());
                    work.extend_from_slice(&wire[src_pos..next]);
                    src_pos = next;
                }
                match dec.step(&mut work).unwrap() {
                    InPlaceStep::Incomplete { written, consumed } => {
                        assert!(written <= consumed);
                        body.extend_from_slice(&work[..written]);
                        work.drain(..consumed);
                        total_consumed += consumed;
                        if src_pos >= wire.len() && consumed == 0 {
                            panic!("unexpected Incomplete at EOF for read_size={read_size}");
                        }
                    }
                    InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                        assert!(written <= trailers_start);
                        assert!(trailers_start <= trailers_end);
                        assert!(trailers_end <= consumed);
                        body.extend_from_slice(&work[..written]);
                        let t = work[trailers_start..trailers_end].to_vec();
                        let rem = work[consumed..].to_vec();
                        total_consumed += consumed;
                        assert_eq!(rem, &wire[total_consumed..src_pos]);
                        assert!(dec.is_done());
                        assert!(dec.finish_eof().is_ok());
                        // Calling step again after Done returns empty End.
                        assert_eq!(
                            dec.step(&mut []).unwrap(),
                            InPlaceStep::End { written: 0, consumed: 0, trailers_start: 0, trailers_end: 0 }
                        );
                        break t;
                    }
                }
            };
            assert_eq!(body, b"hellobye", "read_size={read_size}");
            assert_eq!(trailers, b"X-Sig: abc\r\n", "read_size={read_size}");
            assert_eq!(total_consumed, wire.len() - 9, "read_size={read_size}");
        }

        // 4. Error parity with ChunkedDecoder on invalid inputs.
        let invalid_cases: &[&[u8]] = &[
            b"",
            b"zz\r\n",
            b"12345678901234567\r\n",
            b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n",
            b"5\r\nhelloXX",
            b"5\r\nhel",
            b"5\nhello\n0\n\n",
            b"0\r\nbadline\r\n\r\n",
            b"0\r\nX-T: v\r\n",
        ];
        for &inp in invalid_cases {
            let pull_err = drive_chunked(inp, c, usize::MAX).unwrap_err();
            let mut copy = inp.to_vec();
            let ip_err = decode_chunked_in_place(&mut copy, &c).unwrap_err();
            assert_eq!(ip_err, pull_err, "error mismatch for {:?}", inp);
        }
        let small_cfg = BodyConfig::new().with_max_body(4);
        let mut over_buf = b"5\r\nhello\r\n0\r\n\r\n".to_vec();
        assert_eq!(decode_chunked_in_place(&mut over_buf, &small_cfg).unwrap_err(), BodyError::BodyTooLarge);
        let mut abusive = abusive_chunks(150);
        assert_eq!(decode_chunked_in_place(&mut abusive, &c).unwrap_err(), BodyError::OverheadTooLarge);
    }

    #[test]
    fn request_method_and_framing_from_response_rfc9112() {
        assert_eq!(RequestMethod::from_bytes(b"HEAD"), RequestMethod::Head);
        assert_eq!(RequestMethod::from_bytes(b"CONNECT"), RequestMethod::Connect);
        assert_eq!(RequestMethod::from_bytes(b"GET"), RequestMethod::Other);
        assert_eq!(RequestMethod::from_bytes(b"POST"), RequestMethod::Other);
        assert_eq!(RequestMethod::from_bytes(b"head"), RequestMethod::Other);
        assert_eq!(RequestMethod::from_bytes(b"connect"), RequestMethod::Other);

        let parse_and_frame = |raw: &[u8], method: RequestMethod| -> Result<Framing, BodyError> {
            let mut resp = marbhttp_header::span::Response::default();
            marbhttp_header::span::parse_response(raw, &mut resp).unwrap();
            framing_from_response(raw, &resp, method)
        };

        // 1xx, 204, 304 always NoBody even with CL or TE.
        assert_eq!(parse_and_frame(b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n", RequestMethod::Other), Ok(Framing::NoBody));
        assert_eq!(parse_and_frame(b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other), Ok(Framing::NoBody));
        assert_eq!(parse_and_frame(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", RequestMethod::Other), Ok(Framing::NoBody));

        // HEAD always NoBody even on 200 with CL or TE.
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", RequestMethod::Head), Ok(Framing::NoBody));
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Head), Ok(Framing::NoBody));

        // CONNECT 2xx is NoBody; non-2xx CONNECT follows normal framing rules.
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 Connection Established\r\nContent-Length: 12\r\n\r\n", RequestMethod::Connect), Ok(Framing::NoBody));
        assert_eq!(parse_and_frame(b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Connect), Ok(Framing::NoBody));
        assert_eq!(parse_and_frame(b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 15\r\n\r\n", RequestMethod::Connect), Ok(Framing::ContentLength(15)));
        assert_eq!(parse_and_frame(b"HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Connect), Ok(Framing::Chunked));
        assert_eq!(parse_and_frame(b"HTTP/1.1 502 Bad Gateway\r\n\r\n", RequestMethod::Connect), Ok(Framing::CloseDelimited));

        // Normal 200 responses: TE, CL, CloseDelimited.
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other), Ok(Framing::Chunked));
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", RequestMethod::Other), Ok(Framing::ContentLength(42)));
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\n\r\n", RequestMethod::Other), Ok(Framing::CloseDelimited));
        assert_eq!(parse_and_frame(b"HTTP/1.0 200 OK\r\n\r\n", RequestMethod::Other), Ok(Framing::CloseDelimited));

        // Conflicts & malformed CL.
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", RequestMethod::Other), Err(BodyError::FramingConflict));
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other), Err(BodyError::FramingConflict));
        assert_eq!(parse_and_frame(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", RequestMethod::Other), Err(BodyError::FramingConflict));
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", RequestMethod::Other), Err(BodyError::FramingConflict));
        assert_eq!(parse_and_frame(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n", RequestMethod::Other), Err(BodyError::MalformedContentLength));
    }

    #[test]
    fn close_delimited_decoder_and_finish_eof_checks() {
        let mut cd = CloseDelimitedDecoder::new(BodyConfig::new().with_max_body(8));
        assert!(!cd.is_done());
        assert_eq!(cd.total_decoded(), 0);
        assert_eq!(cd.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(cd.step(b"hello").unwrap(), Step::Data { data: b"hello", consumed: 5 });
        assert_eq!(cd.total_decoded(), 5);
        assert_eq!(cd.step(b"1234").unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(cd.step(b"123").unwrap(), Step::Data { data: b"123", consumed: 3 });
        assert_eq!(cd.total_decoded(), 8);
        assert!(!cd.is_done());
        assert_eq!(cd.finish_eof(), Ok(()));
        assert!(cd.is_done());
        assert_eq!(cd.step(b"ignored").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // ClDecoder finish_eof.
        let mut cl = ClDecoder::new(5, cfg()).unwrap();
        assert_eq!(cl.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(cl.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        assert_eq!(cl.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(cl.step(b"lo").unwrap(), Step::Data { data: b"lo", consumed: 2 });
        assert_eq!(cl.finish_eof(), Ok(()));
        let cl0 = ClDecoder::new(0, cfg()).unwrap();
        assert_eq!(cl0.finish_eof(), Ok(()));

        // ChunkedDecoder finish_eof.
        let mut ch = ChunkedDecoder::new(cfg());
        assert_eq!(ch.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(ch.step(b"5\r\nhello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 10 });
        assert_eq!(ch.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(ch.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        assert_eq!(ch.finish_eof(), Ok(()));

        // InPlaceChunkedDecoder finish_eof.
        let mut ip = InPlaceChunkedDecoder::new(cfg());
        assert_eq!(ip.finish_eof(), Err(BodyError::Incomplete));
        let mut b1 = b"5\r\nhello\r\n".to_vec();
        assert_eq!(ip.step(&mut b1).unwrap(), InPlaceStep::Incomplete { written: 5, consumed: 10 });
        assert_eq!(ip.finish_eof(), Err(BodyError::Incomplete));
        let mut b2 = b"0\r\n\r\n".to_vec();
        assert_eq!(ip.step(&mut b2).unwrap(), InPlaceStep::End { written: 0, consumed: 5, trailers_start: 3, trailers_end: 3 });
        assert_eq!(ip.finish_eof(), Ok(()));
    }

    fn drive_unified(
        d: &mut BodyDecoder,
        wire: &[u8],
        read_size: usize,
        call_eof: bool,
    ) -> Result<(Vec<u8>, usize, Vec<u8>), BodyError> {
        let mut cursor = 0usize;
        let mut avail = if read_size == 1 { 0 } else { read_size.min(wire.len()) };
        let mut body = Vec::new();
        loop {
            match d.step(&wire[cursor..avail])? {
                Step::Data { data, consumed } => {
                    body.extend_from_slice(data);
                    cursor += consumed;
                    if avail < cursor { avail = cursor; }
                }
                Step::End { trailers, consumed } => {
                    cursor += consumed;
                    let t = trailers.to_vec();
                    assert!(d.is_done());
                    assert_eq!(d.total_decoded(), body.len() as u64);
                    assert_eq!(d.finish_eof(), Ok(()));
                    return Ok((body, cursor, t));
                }
                Step::Incomplete { consumed } => {
                    cursor += consumed;
                    if avail >= wire.len() {
                        if call_eof {
                            d.finish_eof()?;
                            assert!(d.is_done());
                            assert_eq!(d.step(b"")?, Step::End { trailers: &[], consumed: 0 });
                            assert_eq!(d.total_decoded(), body.len() as u64);
                            return Ok((body, cursor, Vec::new()));
                        }
                        return Err(BodyError::Incomplete);
                    }
                    avail = (avail + read_size).min(wire.len());
                }
            }
        }
    }

    #[test]
    fn body_decoder_parity_and_constructors() {
        let c = BodyConfig::new().with_max_body(1024);

        // 1. NoBody semantics.
        let mut nb = BodyDecoder::new(Framing::NoBody, c).unwrap();
        assert_eq!(nb.framing(), Framing::NoBody);
        assert_eq!(nb.config(), c);
        assert!(nb.is_done());
        assert_eq!(nb.total_decoded(), 0);
        assert_eq!(nb.finish_eof(), Ok(()));
        assert_eq!(nb.step(b"PIPELINED").unwrap(), Step::End { trailers: &[], consumed: 0 });
        assert_eq!(nb.total_decoded(), 0);

        // 2. ContentLength parity across full, byte-by-byte, and split streams.
        let cl_wire = b"hello worldPIPELINED";
        for read_size in [1usize, 3, 7, cl_wire.len()] {
            let mut ud = BodyDecoder::new(Framing::ContentLength(11), c).unwrap();
            assert_eq!(ud.framing(), Framing::ContentLength(11));
            assert!(!ud.is_done());
            let (body, consumed, trailers) = drive_unified(&mut ud, cl_wire, read_size, false).unwrap();
            assert_eq!(body, b"hello world");
            assert_eq!(consumed, 11);
            assert!(trailers.is_empty());
            assert_eq!(ud.framing(), Framing::ContentLength(11));

            let mut cl = ClDecoder::new(11, c).unwrap();
            let mut cur = 0usize;
            let mut cl_body = Vec::new();
            while cur < 11 {
                let end = (cur + read_size).min(cl_wire.len());
                if let Step::Data { data, consumed } = cl.step(&cl_wire[cur..end]).unwrap() {
                    cl_body.extend_from_slice(data);
                    cur += consumed;
                }
            }
            assert_eq!(cl_body, body);
            assert_eq!(cur, consumed);
        }

        // 3. Chunked parity across full, byte-by-byte, and split-chunk streams.
        let ch_wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: ok\r\n\r\nNEXT";
        for read_size in [1usize, 2, 5, 13, ch_wire.len()] {
            let mut ud = BodyDecoder::new(Framing::Chunked, c).unwrap();
            assert_eq!(ud.framing(), Framing::Chunked);
            let (body, consumed, trailers) = drive_unified(&mut ud, ch_wire, read_size, false).unwrap();
            let (ref_frames, ref_consumed, ref_trailers) = drive_chunked(ch_wire, c, read_size).unwrap();
            let ref_body: Vec<u8> = ref_frames.into_iter().flatten().collect();
            assert_eq!(body, ref_body, "read_size={read_size}");
            assert_eq!(consumed, ref_consumed, "read_size={read_size}");
            assert_eq!(trailers, ref_trailers, "read_size={read_size}");
        }

        // 4. CloseDelimited parity across full, byte-by-byte, and split streams.
        let cd_wire = b"stream-to-eof";
        for read_size in [1usize, 4, cd_wire.len()] {
            let mut ud = BodyDecoder::new(Framing::CloseDelimited, c).unwrap();
            assert_eq!(ud.framing(), Framing::CloseDelimited);
            assert!(!ud.is_done());
            let (body, consumed, trailers) = drive_unified(&mut ud, cd_wire, read_size, true).unwrap();
            assert_eq!(body, cd_wire);
            assert_eq!(consumed, cd_wire.len());
            assert!(trailers.is_empty());
        }

        // 5. from_request & from_response constructors + BodyTooLarge rejection.
        let req_raw = b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
        let mut req = marbhttp_header::span::Request::default();
        let head_len = marbhttp_header::span::parse_request(req_raw, &mut req).unwrap();
        let mut d_req = BodyDecoder::from_request(req_raw, &req, c).unwrap();
        assert_eq!(d_req.framing(), Framing::ContentLength(5));
        let (body, _, _) = drive_unified(&mut d_req, &req_raw[head_len..], 5, false).unwrap();
        assert_eq!(body, b"hello");

        let tiny = BodyConfig::new().with_max_body(4);
        assert_eq!(BodyDecoder::new(Framing::ContentLength(5), tiny).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(BodyDecoder::from_request(req_raw, &req, tiny).unwrap_err(), BodyError::BodyTooLarge);

        let resp_raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let mut resp = marbhttp_header::span::Response::default();
        let rhead = marbhttp_header::span::parse_response(resp_raw, &mut resp).unwrap();
        let mut d_resp = BodyDecoder::from_response(resp_raw, &resp, RequestMethod::Other, c).unwrap();
        assert_eq!(d_resp.framing(), Framing::Chunked);
        let (rbody, _, _) = drive_unified(&mut d_resp, &resp_raw[rhead..], 4, false).unwrap();
        assert_eq!(rbody, b"abc");

        let d_head = BodyDecoder::from_response(resp_raw, &resp, RequestMethod::Head, c).unwrap();
        assert_eq!(d_head.framing(), Framing::NoBody);
        assert!(d_head.is_done());

        let resp_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let mut resp2 = marbhttp_header::span::Response::default();
        marbhttp_header::span::parse_response(resp_cl, &mut resp2).unwrap();
        assert_eq!(BodyDecoder::from_response(resp_cl, &resp2, RequestMethod::Other, tiny).unwrap_err(), BodyError::BodyTooLarge);
    }

    #[test]
    fn body_decoder_all_16_reset_transitions_and_error_recovery() {
        let c = BodyConfig::new().with_max_body(32).with_max_extension(8);
        let modes = [
            Framing::NoBody,
            Framing::ContentLength(5),
            Framing::Chunked,
            Framing::CloseDelimited,
        ];
        let run_mode = |d: &mut BodyDecoder, framing: Framing| {
            assert_eq!(d.framing(), framing);
            assert_eq!(d.config(), c);
            assert_eq!(d.total_decoded(), 0);
            match framing {
                Framing::NoBody => {
                    assert!(d.is_done());
                    assert_eq!(d.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });
                    assert_eq!(d.finish_eof(), Ok(()));
                }
                Framing::ContentLength(5) => {
                    assert!(!d.is_done());
                    let (body, consumed, trailers) = drive_unified(d, b"helloNEXT", 2, false).unwrap();
                    assert_eq!(body, b"hello");
                    assert_eq!(consumed, 5);
                    assert!(trailers.is_empty());
                }
                Framing::Chunked => {
                    assert!(!d.is_done());
                    let (body, consumed, trailers) = drive_unified(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nNEXT", 3, false).unwrap();
                    assert_eq!(body, b"abc");
                    assert_eq!(consumed, 21);
                    assert_eq!(trailers, b"X-T: 1\r\n");
                }
                Framing::CloseDelimited => {
                    assert!(!d.is_done());
                    let (body, consumed, _) = drive_unified(d, b"closebody", 4, true).unwrap();
                    assert_eq!(body, b"closebody");
                    assert_eq!(consumed, 9);
                }
                _ => unreachable!(),
            }
        };

        // Exercise all 16 (from -> to) framing transitions.
        for &from in &modes {
            for &to in &modes {
                let mut d = BodyDecoder::new(from, c).unwrap();
                run_mode(&mut d, from);
                d.reset(to).unwrap();
                run_mode(&mut d, to);
            }
        }

        // Recovery after mid-stream chunked error, trailers, premature EOF, and failed reset.
        let mut d = BodyDecoder::new(Framing::Chunked, c).unwrap();
        assert_eq!(d.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(d.finish_eof(), Err(BodyError::Incomplete));
        assert_eq!(d.step(b"lloXX").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(d.step(b"XX").unwrap_err(), BodyError::MissingChunkTerminator);

        // Failed reset(ContentLength > max_body) must wipe prior Chunked state cleanly.
        assert_eq!(d.reset(Framing::ContentLength(33)).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(d.framing(), Framing::NoBody);
        assert_eq!(d.total_decoded(), 0);
        assert!(d.is_done());
        assert_eq!(d.config(), c);
        assert_eq!(d.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });
        assert_eq!(d.finish_eof(), Ok(()));

        // Also test failed reset from ContentLength -> ContentLength (same-variant path).
        d.reset(Framing::ContentLength(10)).unwrap();
        assert_eq!(d.step(b"1234").unwrap(), Step::Data { data: b"1234", consumed: 4 });
        assert_eq!(d.total_decoded(), 4);
        assert_eq!(d.reset(Framing::ContentLength(100)).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(d.framing(), Framing::NoBody);
        assert_eq!(d.total_decoded(), 0);
        assert!(d.is_done());
        assert_eq!(d.step(b"567890").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Clean recovery after failed reset.
        d.reset(Framing::Chunked).unwrap();
        let (body, _, trailers) = drive_unified(&mut d, b"4\r\ngood\r\n0\r\nX-Ok: yes\r\n\r\n", 5, false).unwrap();
        assert_eq!(body, b"good");
        assert_eq!(trailers, b"X-Ok: yes\r\n");
    }

    #[test]
    fn concrete_decoders_reset_behavior() {
        let c = BodyConfig::new().with_max_body(16);

        // 1. ClDecoder::reset (layout preserved, normal reuse, error recovery, failed reset).
        let mut cl = ClDecoder::new(5, c).unwrap();
        assert_eq!(cl.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        assert_eq!(cl.finish_eof(), Err(BodyError::Incomplete));
        cl.reset(4, c).unwrap();
        assert_eq!(cl.remaining(), 4);
        assert_eq!(cl.total_decoded(), 0);
        assert!(!cl.is_done());
        assert_eq!(cl.step(b"testEXTRA").unwrap(), Step::Data { data: b"test", consumed: 4 });
        assert_eq!(cl.finish_eof(), Ok(()));
        assert_eq!(cl.reset(17, c).unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(cl.remaining(), 0);
        assert_eq!(cl.total_decoded(), 0);
        assert!(cl.is_done());
        assert_eq!(cl.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });
        cl.reset(2, c).unwrap();
        assert_eq!(cl.step(b"ok").unwrap(), Step::Data { data: b"ok", consumed: 2 });

        // 2. ChunkedDecoder::reset (normal with trailers, mid-trailer incomplete, error recovery, config preserved).
        let mut ch = ChunkedDecoder::new(c);
        assert_eq!(ch.step(b"5\r\nhello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 10 });
        assert_eq!(ch.step(b"0\r\nX-A: 1\r\n").unwrap(), Step::Incomplete { consumed: 3 });
        ch.reset();
        assert!(!ch.is_done());
        assert_eq!(ch.total_decoded(), 0);
        assert_eq!(ch.total_read(), 0);
        // Preserves max_body = 16 after reset.
        assert_eq!(ch.step(b"11\r\n").unwrap_err(), BodyError::BodyTooLarge);
        ch.reset();
        assert_eq!(ch.step(b"3\r\nfoo\r\n").unwrap(), Step::Data { data: b"foo", consumed: 8 });
        assert_eq!(ch.step(b"0\r\nX-B: 2\r\n\r\n").unwrap(), Step::End { trailers: b"X-B: 2\r\n", consumed: 13 });
        assert_eq!(ch.finish_eof(), Ok(()));
        ch.reset();
        assert_eq!(ch.step(b"2\r\nhi\r\n").unwrap(), Step::Data { data: b"hi", consumed: 7 });
        assert_eq!(ch.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });

        // 3. CloseDelimitedDecoder::reset (after EOF and after BodyTooLarge, preserves max_body).
        let mut cd = CloseDelimitedDecoder::new(BodyConfig::new().with_max_body(6));
        assert_eq!(cd.step(b"abcd").unwrap(), Step::Data { data: b"abcd", consumed: 4 });
        assert_eq!(cd.step(b"efg").unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(cd.finish_eof(), Ok(()));
        assert!(cd.is_done());
        cd.reset();
        assert!(!cd.is_done());
        assert_eq!(cd.total_decoded(), 0);
        assert_eq!(cd.step(b"123456").unwrap(), Step::Data { data: b"123456", consumed: 6 });
        assert_eq!(cd.step(b"7").unwrap_err(), BodyError::BodyTooLarge);
        assert_eq!(cd.finish_eof(), Ok(()));

        // 4. InPlaceChunkedDecoder::reset (normal with trailers, error recovery, config preserved).
        let mut ip = InPlaceChunkedDecoder::new(c);
        let mut bad = b"5\r\nhelloXX".to_vec();
        assert_eq!(ip.step(&mut bad).unwrap_err(), BodyError::MissingChunkTerminator);
        ip.reset();
        assert!(!ip.is_done());
        assert_eq!(ip.total_decoded(), 0);
        assert_eq!(ip.total_read(), 0);
        let mut over = b"11\r\n".to_vec();
        assert_eq!(ip.step(&mut over).unwrap_err(), BodyError::BodyTooLarge);
        ip.reset();
        let mut good = b"4\r\ntest\r\n0\r\nX-T: v\r\n\r\n".to_vec();
        assert_eq!(
            ip.step(&mut good).unwrap(),
            InPlaceStep::End { written: 4, consumed: good.len(), trailers_start: 12, trailers_end: 20 }
        );
        assert_eq!(&good[..4], b"test");
        assert_eq!(&good[12..20], b"X-T: v\r\n");
        assert_eq!(ip.finish_eof(), Ok(()));
    }

    #[test]
    fn partial_trailer_overhead_dos_all_paths() {
        let c = cfg();
        // 1. Overhead prefix (~102,000B) + "0\r\n" + single UNTERMINATED partial trailer
        //    pushing total seen >= 102,400B (trailer_cursor stays 0).
        let mut partial_single = abusive_chunks_prefix(99);
        partial_single.extend_from_slice(b"0\r\nX-Partial: ");
        partial_single.extend_from_slice(&[b'p'; 600]);
        assert!(partial_single.len() >= 102_400);

        // 2. Complete trailer lines (~102,000B) + UNTERMINATED partial trailer line.
        let mut partial_multi = b"0\r\n".to_vec();
        for _ in 0..17 {
            partial_multi.extend_from_slice(b"X-Pad: ");
            partial_multi.extend_from_slice(&[b'v'; 6000]);
            partial_multi.extend_from_slice(b"\r\n");
        }
        partial_multi.extend_from_slice(b"X-Tail: ");
        partial_multi.extend_from_slice(&[b't'; 400]);
        assert!(partial_multi.len() >= 102_400);

        // 3. Complete trailer lines >= 102,400B with NO final blank CRLF.
        let mut no_blank = b"0\r\n".to_vec();
        for _ in 0..18 {
            no_blank.extend_from_slice(b"X-Pad: ");
            no_blank.extend_from_slice(&[b'v'; 6000]);
            no_blank.extend_from_slice(b"\r\n");
        }
        assert!(no_blank.len() >= 102_400);

        for case in [&partial_single, &partial_multi, &no_blank] {
            assert_eq!(decode_chunked_with(case, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
            assert_eq!(decode_chunked_with_trailers(case, &c, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
            let mut pull = ChunkedDecoder::new(c);
            let mut cursor = 0usize;
            let err = loop {
                match pull.step(&case[cursor..]) {
                    Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                        assert!(consumed > 0, "must make progress before OverheadTooLarge");
                        cursor += consumed;
                    }
                    Ok(Step::End { .. }) => panic!("unexpected End on partial oversized trailers"),
                    Err(e) => break e,
                }
            };
            assert_eq!(err, BodyError::OverheadTooLarge);
            assert!(!pull.is_done());

            let mut ip_buf = case.clone();
            let mut ip = InPlaceChunkedDecoder::new(c);
            assert_eq!(ip.step(&mut ip_buf).unwrap_err(), BodyError::OverheadTooLarge);
            assert!(!ip.is_done());

            let mut ip_one = case.clone();
            assert_eq!(decode_chunked_in_place(&mut ip_one, &c).unwrap_err(), BodyError::OverheadTooLarge);

            let mut unified = BodyDecoder::new(Framing::Chunked, c).unwrap();
            let mut ucursor = 0usize;
            let uerr = loop {
                match unified.step(&case[ucursor..]) {
                    Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => ucursor += consumed,
                    Ok(Step::End { .. }) => panic!("unexpected End on unified partial oversized trailers"),
                    Err(e) => break e,
                }
            };
            assert_eq!(uerr, BodyError::OverheadTooLarge);
            assert!(!unified.is_done());
        }

        // Unterminated (max_trailers + 1)-th trailer line fails immediately with MalformedTrailer.
        let lim = BodyConfig::new().with_max_trailers(2);
        let over_count = b"0\r\nX-1: a\r\nX-2: b\r\nX-3: partial";
        assert_eq!(decode_chunked_with(over_count, &lim, |_| {}).unwrap_err(), BodyError::MalformedTrailer);
        assert_eq!(drive_chunked(over_count, lim, usize::MAX).unwrap_err(), BodyError::MalformedTrailer);
        let mut ov_ip = over_count.to_vec();
        assert_eq!(decode_chunked_in_place(&mut ov_ip, &lim).unwrap_err(), BodyError::MalformedTrailer);
    }

    #[test]
    fn chunk_extensions_valid_and_boundary() {
        let c = cfg();
        let valid_cases: &[(&[u8], &[u8])] = &[
            (b"5;ext\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5;ext=val\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5;ext=\"a;b\"\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5;a=1;b=2;flag\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5 ;ext=1\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5\t;ext=\tval\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"3;e1=v1\r\nabc\r\n0;final=yes\r\n\r\n", b"abc"),
        ];
        for (wire, expected) in valid_cases {
            let mut eager_out = Vec::new();
            assert_eq!(decode_chunked_with(wire, &c, |s| eager_out.extend_from_slice(s)).unwrap(), wire.len());
            assert_eq!(eager_out, *expected);
            let (pf, n, _) = drive_chunked(wire, c, 3).unwrap();
            assert_eq!(n, wire.len());
            assert_eq!(pf.concat(), *expected);
            let mut ip = wire.to_vec();
            let d = decode_chunked_in_place(&mut ip, &c).unwrap();
            assert_eq!(d.body(&ip), *expected);
            assert_eq!(d.consumed, wire.len());
        }

        // Exact max_extension boundary passes; max_extension + 1 fails (complete and unterminated).
        let bound = BodyConfig::new().with_max_extension(8);
        assert_eq!(decode_chunked_with(b"1;12345678\r\nx\r\n0\r\n\r\n", &bound, |_| {}).unwrap(), 20);
        assert_eq!(decode_chunked_with(b"1;123456789\r\nx\r\n0\r\n\r\n", &bound, |_| {}).unwrap_err(), BodyError::MalformedChunkExtension);
        assert_eq!(decode_chunked_with(b"1;123456789", &bound, |_| {}).unwrap_err(), BodyError::MalformedChunkExtension);
        assert_eq!(drive_chunked(b"1;123456789", bound, 2).unwrap_err(), BodyError::MalformedChunkExtension);
        // Control chars and DEL inside extension are rejected.
        for bad_ext in [
            b"1;a\x00b\r\nx\r\n0\r\n\r\n".as_slice(),
            b"1;a\x01b\r\nx\r\n0\r\n\r\n".as_slice(),
            b"1;a\x1fb\r\nx\r\n0\r\n\r\n".as_slice(),
            b"1;a\x7fb\r\nx\r\n0\r\n\r\n".as_slice(),
        ] {
            assert_eq!(decode_chunked_with(bad_ext, &c, |_| {}).unwrap_err(), BodyError::MalformedChunkExtension);
            assert_eq!(drive_chunked(bad_ext, c, usize::MAX).unwrap_err(), BodyError::MalformedChunkExtension);
            let mut ip = bad_ext.to_vec();
            assert_eq!(decode_chunked_in_place(&mut ip, &c).unwrap_err(), BodyError::MalformedChunkExtension);
        }
    }

    #[test]
    fn streaming_5_to_8_digit_chunk_sizes() {
        let c = BodyConfig::new().with_max_body(4 * 1024 * 1024);
        let cases: &[(&[u8], usize, usize)] = &[
            (b"10000", 0x10000, 4096),
            (b"40000", 0x40000, 16384),
            (b"100000", 0x100000, 65536),
            (b"0010000", 0x10000, 7919),
            (b"00010000", 0x10000, 13107),
        ];
        for &(hex, sz, read_win) in cases {
            let mut wire = Vec::with_capacity(hex.len() + sz + 16);
            wire.extend_from_slice(hex);
            wire.extend_from_slice(b"\r\n");
            let payload: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
            wire.extend_from_slice(&payload);
            wire.extend_from_slice(b"\r\n0\r\nX-Sz: ok\r\n\r\n");

            let mut eager_out = Vec::with_capacity(sz);
            let dec = decode_chunked_with_trailers(&wire, &c, |s| eager_out.extend_from_slice(s)).unwrap();
            assert_eq!(dec.consumed, wire.len());
            assert_eq!(dec.trailers, b"X-Sz: ok\r\n");
            assert_eq!(eager_out, payload);

            let (pf, n, pt) = drive_chunked(&wire, c, read_win).unwrap();
            assert_eq!(n, wire.len());
            assert_eq!(pt, b"X-Sz: ok\r\n");
            assert_eq!(pf.concat(), payload);

            let mut ip = wire.clone();
            let ip_res = decode_chunked_in_place(&mut ip, &c).unwrap();
            assert_eq!(ip_res.consumed, wire.len());
            assert_eq!(ip_res.body(&ip), payload.as_slice());
            assert_eq!(ip_res.trailers(&ip), b"X-Sz: ok\r\n");
        }
    }

    #[test]
    fn split_buffer_prime_and_small_windows_all_decoders() {
        let c = cfg();
        let windows = [1usize, 2, 3, 5, 7, 11, 13, 17, 31];
        let chunked_wire = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
        let expected_chunked = b"hello0123456789abcdef!";
        let expected_consumed = chunked_wire.len() - 5;
        let expected_trailers = b"X-One: 1\r\nX-Two: two\r\n";

        let cl_wire = b"0123456789abcdefghijklmnopqrstuvwxyzTRAILING";
        let cl_len = 36u64;
        let close_wire = b"close-delimited-streaming-payload-0123456789";

        for win in windows {
            // 1. ChunkedDecoder
            let (pf, n, pt) = drive_chunked(chunked_wire, c, win).unwrap();
            assert_eq!(pf.concat(), expected_chunked, "ChunkedDecoder win={win}");
            assert_eq!(n, expected_consumed, "ChunkedDecoder consumed win={win}");
            assert_eq!(pt, expected_trailers, "ChunkedDecoder trailers win={win}");

            // 2. InPlaceChunkedDecoder streaming with rolling window
            let mut ip = InPlaceChunkedDecoder::new(c);
            let mut work = Vec::new();
            let mut out = Vec::new();
            let mut fed = 0usize;
            let mut got_trailers = Vec::new();
            let mut total_consumed = 0usize;
            loop {
                if fed < chunked_wire.len() {
                    let take = (chunked_wire.len() - fed).min(win);
                    work.extend_from_slice(&chunked_wire[fed..fed + take]);
                    fed += take;
                }
                match ip.step(&mut work).unwrap() {
                    InPlaceStep::Incomplete { written, consumed } => {
                        out.extend_from_slice(&work[..written]);
                        work.drain(..consumed);
                        total_consumed += consumed;
                    }
                    InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                        out.extend_from_slice(&work[..written]);
                        got_trailers.extend_from_slice(&work[trailers_start..trailers_end]);
                        total_consumed += consumed;
                        break;
                    }
                }
            }
            assert_eq!(out, expected_chunked, "InPlaceChunkedDecoder win={win}");
            assert_eq!(total_consumed, expected_consumed, "InPlaceChunkedDecoder consumed win={win}");
            assert_eq!(got_trailers, expected_trailers, "InPlaceChunkedDecoder trailers win={win}");

            // 3. ClDecoder
            let mut cl = ClDecoder::new(cl_len, c).unwrap();
            let mut cl_out = Vec::new();
            let mut pos = 0usize;
            loop {
                let end = (pos + win).min(cl_wire.len());
                match cl.step(&cl_wire[pos..end]).unwrap() {
                    Step::Data { data, consumed } => { cl_out.extend_from_slice(data); pos += consumed; }
                    Step::End { trailers, consumed } => { assert!(trailers.is_empty()); pos += consumed; break; }
                    Step::Incomplete { consumed } => { pos += consumed; }
                }
            }
            assert_eq!(cl_out, &cl_wire[..cl_len as usize], "ClDecoder win={win}");
            assert_eq!(pos, cl_len as usize, "ClDecoder pos win={win}");
            assert_eq!(cl.finish_eof(), Ok(()));

            // 4. CloseDelimitedDecoder
            let mut cd = CloseDelimitedDecoder::new(c);
            let mut cd_out = Vec::new();
            let mut cpos = 0usize;
            while cpos < close_wire.len() {
                let end = (cpos + win).min(close_wire.len());
                match cd.step(&close_wire[cpos..end]).unwrap() {
                    Step::Data { data, consumed } => { cd_out.extend_from_slice(data); cpos += consumed; }
                    other => panic!("unexpected CloseDelimited step: {other:?}"),
                }
            }
            assert_eq!(cd.finish_eof(), Ok(()));
            assert_eq!(cd.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });
            assert_eq!(cd_out, close_wire, "CloseDelimitedDecoder win={win}");

            // 5. Unified BodyDecoder across Chunked, ContentLength, CloseDelimited
            let mut u_ch = BodyDecoder::new(Framing::Chunked, c).unwrap();
            let (ub, un, ut) = drive_unified(&mut u_ch, chunked_wire, win, false).unwrap();
            assert_eq!(ub, expected_chunked);
            assert_eq!(un, expected_consumed);
            assert_eq!(ut, expected_trailers);

            let mut u_cl = BodyDecoder::new(Framing::ContentLength(cl_len), c).unwrap();
            let (ub, un, ut) = drive_unified(&mut u_cl, cl_wire, win, false).unwrap();
            assert_eq!(ub, &cl_wire[..cl_len as usize]);
            assert_eq!(un, cl_len as usize);
            assert!(ut.is_empty());

            let mut u_cd = BodyDecoder::new(Framing::CloseDelimited, c).unwrap();
            let (ub, un, ut) = drive_unified(&mut u_cd, close_wire, win, true).unwrap();
            assert_eq!(ub, close_wire);
            assert_eq!(un, close_wire.len());
            assert!(ut.is_empty());
        }
    }

    #[test]
    fn cwe444_chunked_desync_smuggling_boundaries() {
        let c = cfg();
        let cases: &[(&[u8], BodyError)] = &[
            // Negative / signed chunk sizes
            (b"-5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"-0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"-1\r\na\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            // Leading '+' sign
            (b"+5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"+0\r\n\r\n", BodyError::MalformedChunkSize),
            // Leading whitespace (SP / HTAB)
            (b" 5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"\t5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b" 0\r\n\r\n", BodyError::MalformedChunkSize),
            // 0x hex prefix
            (b"0x5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            (b"0X5\r\nhello\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            // Empty chunk size
            (b"\r\n", BodyError::MalformedChunkSize),
            (b";ext\r\n0\r\n\r\n", BodyError::MalformedChunkSize),
            // 17-hex-digit overflow boundaries
            (b"10000000000000000\r\n", BodyError::ChunkSizeOverflow),
            (b"00000000000000001\r\n", BodyError::ChunkSizeOverflow),
            (b"00000000000000000\r\n", BodyError::ChunkSizeOverflow),
            (b"ffffffffffffffff0\r\n", BodyError::ChunkSizeOverflow),
            // Missing or malformed CRLF after chunk data
            (b"5\r\nhello0\r\n\r\n", BodyError::MissingChunkTerminator),
            (b"5\r\nhello\n0\r\n\r\n", BodyError::MissingChunkTerminator),
            (b"5\r\nhello\rX0\r\n\r\n", BodyError::MissingChunkTerminator),
        ];
        for &(wire, expected) in cases {
            assert_eq!(decode_chunked_with(wire, &c, |_| {}).unwrap_err(), expected, "eager {:?}", wire);
            assert_eq!(decode_chunked_with_trailers(wire, &c, |_| {}).unwrap_err(), expected, "eager_trailers {:?}", wire);
            assert_eq!(drive_chunked(wire, c, usize::MAX).unwrap_err(), expected, "pull_full {:?}", wire);
            assert_eq!(drive_chunked(wire, c, 1).unwrap_err(), expected, "pull_1b {:?}", wire);
            let mut ip = wire.to_vec();
            assert_eq!(decode_chunked_in_place(&mut ip, &c).unwrap_err(), expected, "in_place {:?}", wire);
            let mut ud = BodyDecoder::new(Framing::Chunked, c).unwrap();
            assert_eq!(drive_unified(&mut ud, wire, usize::MAX, false).unwrap_err(), expected, "unified {:?}", wire);
        }
    }
}
