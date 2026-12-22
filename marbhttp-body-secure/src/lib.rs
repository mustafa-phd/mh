//! marbhttp-body-secure: secure body decoding for marbhttp-header ONLY.
//! Takes a SecureOutcome (from marbhttp-header-secure) plus the
//! original buffer and decodes the body the outcome frames.
//! Tight coupling is the point: no header re-parse, no
//! CL/TE/Host re-search, zero-copy slices into the caller's
//! buffer. The chunk syntax loop lives in marbhttp-body and is
//! shared by dependency, not forked: this crate adds secure
//! checks on top (max_body, extension limits, strict CRLF,
//! terminator, trailer validation, trailer framing rejection,
//! EOF mismatch verdicts). Secure logic lives ONLY here.
//! Secure body decoding supports both eager buffered decoding
//! (`decode_secure_cl` / `decode_secure_chunked_with`) and
//! zero-copy streaming/pull decoding (`SecureClDecoder` /
//! `SecureChunkedDecoder`).
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
pub use marbhttp_body::{Frame, Step};
use marbhttp_body::{BodyError, CrlfError, consume_crlf, decode_chunked_driver, overhead_exceeded, parse_chunk_size_line};
use marbhttp_header_secure::{NameKind, SecureOutcome, SecureResponseOutcome, Span, TE_TOKEN_CHARS, classify_name, normalized_eq_security, stripped_eq_security, value_control_free};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBodyError { Incomplete, BodyTooLarge, MalformedChunkSize, ChunkSizeOverflow, MalformedChunkExtension, MissingChunkTerminator, MalformedTrailer, TrailerFramingHeader, TrailerUnderscore, TrailerMalformedName, TrailerMalformedValue, FramingConflict, MalformedContentLength, OverheadTooLarge }
impl core::fmt::Display for SecureBodyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SecureBodyError::Incomplete => "incomplete HTTP body",
            SecureBodyError::BodyTooLarge => "body exceeds configured maximum size",
            SecureBodyError::MalformedChunkSize => "malformed chunk size",
            SecureBodyError::ChunkSizeOverflow => "chunk size overflow",
            SecureBodyError::MalformedChunkExtension => "malformed chunk extension",
            SecureBodyError::MissingChunkTerminator => "missing chunk terminator",
            SecureBodyError::MalformedTrailer => "malformed trailer",
            SecureBodyError::TrailerFramingHeader => "forbidden framing header in trailer",
            SecureBodyError::TrailerUnderscore => "underscore not allowed in trailer name",
            SecureBodyError::TrailerMalformedName => "malformed trailer header name",
            SecureBodyError::TrailerMalformedValue => "malformed trailer header value",
            SecureBodyError::FramingConflict => "conflicting HTTP body framing headers",
            SecureBodyError::MalformedContentLength => "malformed Content-Length header",
            SecureBodyError::OverheadTooLarge => "chunked framing overhead exceeds limit",
        })
    }
}
impl core::error::Error for SecureBodyError {}
impl From<BodyError> for SecureBodyError {
    #[inline]
    fn from(e: BodyError) -> Self { match e { BodyError::Incomplete => SecureBodyError::Incomplete, BodyError::MalformedChunkSize => SecureBodyError::MalformedChunkSize, BodyError::ChunkSizeOverflow => SecureBodyError::ChunkSizeOverflow, BodyError::MalformedChunkExtension => SecureBodyError::MalformedChunkExtension, BodyError::MissingChunkTerminator => SecureBodyError::MissingChunkTerminator, BodyError::MalformedTrailer => SecureBodyError::MalformedTrailer, BodyError::BodyTooLarge => SecureBodyError::BodyTooLarge, BodyError::MalformedContentLength => SecureBodyError::MalformedContentLength, BodyError::FramingConflict => SecureBodyError::FramingConflict, BodyError::OverheadTooLarge => SecureBodyError::OverheadTooLarge } }
}
/// Secure body config. Defaults mirror the body defaults
/// plus secure head's underscore policy: max_body 16 MiB
/// (heads default 64 KiB, bodies legitimately exceed heads;
/// 16 MiB bounds decode work while fitting typical API
/// bodies), max_extension 1024 (reject longer, never silently
/// truncate), strict CRLF on, underscores in trailer names
/// rejected, at most 64 trailer lines of at most 8192 bytes.
/// Nothing here is unlimited. Prefer constructing via
/// [`SecureBodyConfig::new()`] and `with_*` builder methods
/// rather than exhaustive struct literals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureBodyConfig { pub max_body: u64, pub max_extension: usize, pub strict_crlf: bool, pub strict_no_underscores: bool, pub max_trailers: usize, pub max_trailer_line: usize }
impl SecureBodyConfig {
    /// Creates a `SecureBodyConfig` with the default secure-by-default limits.
    #[inline(always)]
    pub const fn new() -> Self {
        SecureBodyConfig {
            max_body: 16 * 1024 * 1024,
            max_extension: 1024,
            strict_crlf: true,
            strict_no_underscores: true,
            max_trailers: 64,
            max_trailer_line: 8192,
        }
    }
    /// Sets the maximum decoded body length in bytes.
    #[inline(always)]
    pub const fn with_max_body(mut self, max_body: u64) -> Self {
        self.max_body = max_body;
        self
    }
    /// Sets the maximum chunk extension (and BWS) length in bytes.
    #[inline(always)]
    pub const fn with_max_extension(mut self, max_extension: usize) -> Self {
        self.max_extension = max_extension;
        self
    }
    /// Enables or disables strict CRLF line ending enforcement.
    #[inline(always)]
    pub const fn with_strict_crlf(mut self, strict_crlf: bool) -> Self {
        self.strict_crlf = strict_crlf;
        self
    }
    /// Enables or disables rejecting underscores in non-framing trailer names.
    #[inline(always)]
    pub const fn with_strict_no_underscores(mut self, strict_no_underscores: bool) -> Self {
        self.strict_no_underscores = strict_no_underscores;
        self
    }
    /// Sets the maximum number of trailer lines allowed.
    #[inline(always)]
    pub const fn with_max_trailers(mut self, max_trailers: usize) -> Self {
        self.max_trailers = max_trailers;
        self
    }
    /// Sets the maximum length in bytes of a single trailer line.
    #[inline(always)]
    pub const fn with_max_trailer_line(mut self, max_trailer_line: usize) -> Self {
        self.max_trailer_line = max_trailer_line;
        self
    }
    #[inline(always)]
    const fn to_body_config(self) -> marbhttp_body::BodyConfig {
        marbhttp_body::BodyConfig {
            max_body: self.max_body,
            max_extension: self.max_extension,
            strict_crlf: self.strict_crlf,
            max_trailers: self.max_trailers,
            max_trailer_line: self.max_trailer_line,
        }
    }
}
impl Default for SecureBodyConfig {
    #[inline(always)]
    fn default() -> Self { Self::new() }
}
/// Body framing decided from a secure head outcome. NOT
/// generic: it takes marbhttp-header-secure types directly, because
/// a valid outcome already passed secure head validation
/// (duplicate CL/TE/Host, CL+TE, TE policy all rejected
/// there). The FramingConflict arm exists only for
/// hand-built outcomes that bypass the head validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureFraming { NoBody, ContentLength(u64), Chunked, CloseDelimited }
#[inline]
pub fn framing_from_secure_outcome(o: &SecureOutcome) -> Result<SecureFraming, SecureBodyError> {
    if o.is_chunked { if o.content_length.is_some() { return Err(SecureBodyError::FramingConflict); } return Ok(SecureFraming::Chunked); }
    if let Some(n) = o.content_length { return Ok(SecureFraming::ContentLength(n)); }
    Ok(SecureFraming::NoBody)
}
/// Response framing per RFC 9112 section 6.3: 1xx, 204 and
/// 304 never have a body (status wins over any CL/chunked
/// metadata); otherwise chunked, else CL, else the body runs
/// to close. CL+TE together is a conflict.
#[inline]
pub fn framing_from_secure_response(content_length: Option<u64>, is_chunked: bool, status: u16) -> Result<SecureFraming, SecureBodyError> {
    if (100..200).contains(&status) || status == 204 || status == 304 { return Ok(SecureFraming::NoBody); }
    if is_chunked { if content_length.is_some() { return Err(SecureBodyError::FramingConflict); } return Ok(SecureFraming::Chunked); }
    if let Some(n) = content_length { return Ok(SecureFraming::ContentLength(n)); }
    Ok(SecureFraming::CloseDelimited)
}
/// Response framing decided directly from a [`SecureResponseOutcome`],
/// enforcing RFC 9112 section 6.3 status precedence (`1xx`, `204`, and
/// `304` yield `SecureFraming::NoBody`; otherwise `Chunked`,
/// `ContentLength`, or `CloseDelimited`). Matches
/// [`framing_from_secure_response`].
#[inline]
pub fn framing_from_secure_response_outcome(o: &SecureResponseOutcome) -> Result<SecureFraming, SecureBodyError> {
    framing_from_secure_response(o.content_length, o.is_chunked, o.code)
}
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_CR: u64 = 0x0D0D_0D0D_0D0D_0D0D;
const SWAR_LF: u64 = 0x0A0A_0A0A_0A0A_0A0A;
const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;
const SWAR_HYPHEN: u64 = 0x2D2D_2D2D_2D2D_2D2D;
const SWAR_0X60: u64 = 0x6060_6060_6060_6060;

/// Returns a bitmask with bit 7 set in each byte lane of `w`
/// that equals the repeated byte in `splat`.
#[inline(always)]
fn swar_byte_mask(w: u64, splat: u64) -> u64 {
    let z = w ^ splat;
    z.wrapping_sub(SWAR_LO) & !z & SWAR_HI
}

/// True when every byte of `w` is in `[A-Za-z0-9-]`, which is
/// guaranteed to be a valid RFC 9110 tchar.
#[inline(always)]
fn swar_alnum_hyphen(w: u64) -> bool {
    if (w & SWAR_HI) != 0 {
        return false;
    }
    let f = w | 0x2020_2020_2020_2020;
    let alpha = (f.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !f.wrapping_add(0x0505_0505_0505_0505)) & SWAR_HI;
    let digit = (w.wrapping_add(0x5050_5050_5050_5050) & !w.wrapping_add(0x4646_4646_4646_4646)) & SWAR_HI;
    let hyphen = swar_byte_mask(w, SWAR_HYPHEN);
    (alpha | digit | hyphen) == SWAR_HI
}

/// Fast SWAR-accelerated RFC 9110 tchar validation for trailer names.
#[inline]
fn name_is_valid_tchar(name: &[u8]) -> bool {
    let (chunks, rem) = name.as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_le_bytes(*chunk);
        if !swar_alnum_hyphen(w) {
            for &b in chunk {
                if !TE_TOKEN_CHARS[b as usize] {
                    return false;
                }
            }
        }
    }
    for &b in rem {
        if !TE_TOKEN_CHARS[b as usize] {
            return false;
        }
    }
    true
}

/// Cold check for underscore-obscured framing trailer names
/// under both downstream models (`_` -> `-` normalisation and
/// `_` stripping). Only invoked when `classify_name` already
/// found an `_` in the trailer name.
#[cold]
fn is_obscured_framing_trailer(name: &[u8]) -> bool {
    for t in [b"content-length".as_slice(), b"transfer-encoding".as_slice(), b"host".as_slice()] {
        if normalized_eq_security(name, t) || stripped_eq_security(name, t) { return true; }
    }
    false
}
/// Single-pass bounded SWAR scan and validation of one trailer line
/// starting at `pos` in `buf`. Simultaneously locates the line
/// ending (`\r`/`\n`), first colon (`:`), and checks for
/// non-printable/control bytes in 8-byte words. Returns
/// `Ok(Some(after))` on a valid line, `Ok(None)` if the line is
/// incomplete (no CRLF/LF seen within the available buffer while
/// still within `max_trailer_line`), or `Err(...)` immediately on
/// any syntax or security violation (including lines exceeding
/// `max_trailer_line` even before a line ending is seen).
#[inline]
fn scan_and_validate_trailer_line(buf: &[u8], pos: usize, count: usize, config: &SecureBodyConfig) -> Result<Option<usize>, SecureBodyError> {
    if count > config.max_trailers { return Err(SecureBodyError::MalformedTrailer); }
    let len = buf.len();
    let max_eol = pos.saturating_add(config.max_trailer_line);
    let scan_end = if len < max_eol { len } else { max_eol };
    let mut i = pos;
    let mut colon: Option<usize> = None;
    let mut bad_ctrl: u64 = 0;
    let (chunks, _) = buf[pos..scan_end].as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_le_bytes(*chunk);
        let crlf = swar_byte_mask(w, SWAR_CR) | swar_byte_mask(w, SWAR_LF);
        if crlf != 0 {
            break;
        }
        if colon.is_none() {
            let cm = swar_byte_mask(w, SWAR_COLON);
            if cm != 0 {
                colon = Some((i - pos) + (cm.trailing_zeros() >> 3) as usize);
            }
        }
        bad_ctrl |= w | w.wrapping_add(SWAR_LO) | !w.wrapping_add(SWAR_0X60);
        i += 8;
    }
    let mut tail_ctrl_suspect = false;
    while i < scan_end {
        let b = buf[i];
        if b == b'\r' || b == b'\n' { break; }
        if colon.is_none() && b == b':' { colon = Some(i - pos); }
        if !(0x20..=0x7E).contains(&b) { tail_ctrl_suspect = true; }
        i += 1;
    }
    if i >= len { return Ok(None); }
    let eol = i;
    let after = if buf[i] == b'\r' || buf[i] == b'\n' {
        match consume_crlf(&buf[i..], config.strict_crlf) {
            Ok(rest) => len - rest.len(),
            Err(CrlfError::Incomplete) => return Ok(None),
            Err(CrlfError::Invalid) => return Err(SecureBodyError::MalformedTrailer),
        }
    } else {
        // Reached `pos + max_trailer_line` and byte at `i` is not CR/LF:
        // line length is guaranteed > `max_trailer_line`.
        return Err(SecureBodyError::MalformedTrailer);
    };
    let line = &buf[pos..eol];
    let colon = colon.ok_or(SecureBodyError::MalformedTrailer)?;
    if colon == 0 { return Err(SecureBodyError::MalformedTrailer); }
    if colon > 256 { return Err(SecureBodyError::TrailerMalformedName); }
    let name = &line[..colon];
    let value = &line[colon + 1..];
    // Fast SWAR classification + underscore detection in a single pass.
    // Pass `&buf[pos..]` with `off: 0` so `classify_name` can use its
    // 16-byte unaligned load fast path without `u32` offset overflow.
    let (has_underscore, kind) = classify_name(&buf[pos..], Span { off: 0, len: colon as u32 });
    if matches!(kind, NameKind::ContentLength | NameKind::TransferEncoding | NameKind::Host) {
        return Err(SecureBodyError::TrailerFramingHeader);
    }
    if has_underscore {
        // Checked BEFORE the underscore rule so an obscured framing name
        // is a framing rejection even in lenient (underscore-allowed) mode.
        if is_obscured_framing_trailer(name) { return Err(SecureBodyError::TrailerFramingHeader); }
        if config.strict_no_underscores { return Err(SecureBodyError::TrailerUnderscore); }
    }
    if !name_is_valid_tchar(name) { return Err(SecureBodyError::TrailerMalformedName); }
    if ((bad_ctrl & SWAR_HI) != 0 || tail_ctrl_suspect) && !value_control_free(value) {
        return Err(SecureBodyError::TrailerMalformedValue);
    }
    Ok(Some(after))
}
/// Validate a raw trailer block (the End frame's trailers
/// slice: each line keeps its own CRLF) with secure header
/// rules. Per line: colon with non-empty name
/// (else MalformedTrailer), line within max_trailer_line and
/// at most max_trailers lines (else MalformedTrailer),
/// framing names rejected (TrailerFramingHeader, both
/// underscore models), '_' rejected when strict
/// (TrailerUnderscore), every name byte tchar
/// (TrailerMalformedName), value control-free
/// (TrailerMalformedValue). A continuation line (leading
/// SP/TAB) fails tchar, so obs-fold is rejected, not
/// unfolded. Duplicate non-framing trailer names are
/// ALLOWED per RFC 9110 section 7.1.2, which forbids only
/// framing/routing/request-modifier/auth headers in
/// trailers; a duplicate framing name is already rejected
/// at its first occurrence.
pub fn validate_trailers(raw: &[u8], config: &SecureBodyConfig) -> Result<(), SecureBodyError> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < raw.len() {
        count += 1;
        pos = scan_and_validate_trailer_line(raw, pos, count, config)?.ok_or(SecureBodyError::MalformedTrailer)?;
    }
    Ok(())
}
/// Eager secure CL body: exactly content_length bytes, short
/// buffer is Incomplete (never a truncated body), over
/// max_body is BodyTooLarge before any byte is returned.
#[inline]
pub fn decode_secure_cl<'a>(buf: &'a [u8], content_length: u64, config: &SecureBodyConfig) -> Result<&'a [u8], SecureBodyError> {
    if content_length > config.max_body { return Err(SecureBodyError::BodyTooLarge); }
    let n = usize::try_from(content_length).map_err(|_| SecureBodyError::BodyTooLarge)?;
    if buf.len() < n { return Err(SecureBodyError::Incomplete); }
    Ok(&buf[..n])
}
/// Cold path for non-empty trailers (or non-CRLF trailer block
/// terminator) after the `0\r\n` last chunk. Single-pass bounded
/// scan that enforces `max_trailers` and `max_trailer_line` on
/// the fly without pre-scanning.
#[cold]
#[inline(never)]
fn decode_trailers_slow(buf: &[u8], mut p: usize, config: &SecureBodyConfig, total_decoded: u64) -> Result<usize, SecureBodyError> {
    let len = buf.len();
    let mut count = 0usize;
    loop {
        if p >= len { return Err(SecureBodyError::Incomplete); }
        let b = buf[p];
        if b == b'\r' || b == b'\n' {
            return match consume_crlf(&buf[p..], config.strict_crlf) {
                Ok(rest) => {
                    let end = len - rest.len();
                    if end >= 102_400 && overhead_exceeded(end as u64, total_decoded) {
                        return Err(SecureBodyError::OverheadTooLarge);
                    }
                    Ok(end)
                }
                Err(CrlfError::Incomplete) => Err(SecureBodyError::Incomplete),
                Err(CrlfError::Invalid) => Err(SecureBodyError::MalformedTrailer),
            };
        }
        count += 1;
        p = scan_and_validate_trailer_line(buf, p, count, config)?.ok_or(SecureBodyError::Incomplete)?;
        if p >= 102_400 && overhead_exceeded(p as u64, total_decoded) { return Err(SecureBodyError::OverheadTooLarge); }
    }
}
/// Eager secure chunked decode: calls `f` once per chunk-data
/// slice, validates trailers at the last chunk, returns total
/// consumed. Trailer errors surface only after all data
/// frames are valid; a chunk-size/extension/terminator error
/// surfaces before any trailer is examined (precedence:
/// errors in byte order win).
#[inline]
pub fn decode_secure_chunked_with<F: FnMut(&[u8])>(buf: &[u8], config: &SecureBodyConfig, f: F) -> Result<usize, SecureBodyError> {
    let body_cfg = config.to_body_config();
    decode_chunked_driver(buf, &body_cfg, f, |b, pos, total| {
        decode_trailers_slow(b, pos, config, total)
    })
}

/// Zero-copy streaming / pull secure Content-Length decoder.
/// Enforces `max_body` up front in `new()`, delivers zero-copy
/// `Frame::Data` slices up to `remaining`, and yields
/// `Frame::End { trailers: &[] }` only when exactly
/// `content_length` bytes have been delivered. Short buffers
/// yield available data or `Incomplete` (never a truncated body
/// presented as complete); pipelined trailing bytes are left
/// untouched.
#[derive(Clone, Debug)]
pub struct SecureClDecoder {
    remaining: u64,
    total: u64,
    advance: usize,
}
impl SecureClDecoder {
    #[inline(always)]
    pub fn new(content_length: u64, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        if content_length > config.max_body {
            return Err(SecureBodyError::BodyTooLarge);
        }
        Ok(SecureClDecoder { remaining: content_length, total: 0, advance: 0 })
    }
    #[inline(always)]
    pub fn remaining(&self) -> u64 { self.remaining }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 { self.total }
    #[inline(always)]
    pub fn is_done(&self) -> bool { self.remaining == 0 }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize { self.advance }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> {
        self.advance = 0;
        if self.remaining == 0 {
            return Ok(Frame::End { trailers: &[] });
        }
        if buf.is_empty() {
            return Err(SecureBodyError::Incomplete);
        }
        let take = match usize::try_from(self.remaining) {
            Ok(rem) => core::cmp::min(buf.len(), rem),
            Err(_) => buf.len(),
        };
        self.remaining -= take as u64;
        self.total += take as u64;
        self.advance = take;
        Ok(Frame::Data(&buf[..take]))
    }
    /// Explicit-advance pull decoding step. Returns `Step::Data`, `Step::End`,
    /// or `Step::Incomplete`, each carrying the exact `consumed` byte count to
    /// advance the input cursor by.
    #[inline(always)]
    #[allow(deprecated)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        match self.next_frame(buf) {
            Ok(Frame::Data(data)) => Ok(Step::Data { data, consumed: self.advance }),
            Ok(Frame::End { trailers }) => Ok(Step::End { trailers, consumed: self.advance }),
            Err(SecureBodyError::Incomplete) => Ok(Step::Incomplete { consumed: self.advance }),
            Err(e) => Err(e),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecureChunkState { Size, Data, DataCrlf, Trailers, Done }

/// Zero-copy streaming / pull secure chunked decoder, matching
/// `marbhttp_body::ChunkedDecoder`'s buffer contract while
/// enforcing all `SecureBodyConfig` invariants incrementally:
/// strict CRLF, 16-digit chunk size overflow, `max_body` at the
/// size line, `max_extension`, `max_trailers`,
/// `max_trailer_line`, `overhead_exceeded`, O(N) incremental
/// trailer cursor, and SWAR framing/underscore/tchar/control
/// trailer validation.
///
/// Buffer contract: pass the unconsumed suffix `&buf[cursor..]`
/// to [`Self::step()`] on every call and advance
/// `cursor += consumed` for every non-fatal [`Step`]
/// (`Step::Data`, `Step::End`, and `Step::Incomplete`). Fatal
/// protocol and trailer policy errors return `Err`. During
/// `Trailers`, `Step::Incomplete { consumed }` holds the cursor
/// at the start of the trailer block until
/// `Step::End { trailers, consumed }` is returned zero-copy,
/// while `trailer_cursor` advances monotonically so validated
/// trailer lines are never re-scanned.
#[derive(Clone, Debug)]
pub struct SecureChunkedDecoder {
    config: SecureBodyConfig,
    state: SecureChunkState,
    remaining: u64,
    total: u64,
    advance: usize,
    read: u64,
    trailer_cursor: usize,
    trailer_count: usize,
}
impl SecureChunkedDecoder {
    #[inline(always)]
    pub fn new(config: SecureBodyConfig) -> Self {
        SecureChunkedDecoder {
            config,
            state: SecureChunkState::Size,
            remaining: 0,
            total: 0,
            advance: 0,
            read: 0,
            trailer_cursor: 0,
            trailer_count: 0,
        }
    }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 { self.total }
    #[inline(always)]
    pub fn total_read(&self) -> u64 { self.read }
    #[inline(always)]
    pub fn is_done(&self) -> bool { self.state == SecureChunkState::Done }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize { self.advance }

    #[inline(always)]
    fn save_trailer_incomplete(&mut self, tstart: usize, p: usize, count: usize) -> SecureBodyError {
        self.trailer_cursor = p - tstart;
        self.trailer_count = count;
        self.advance = tstart;
        self.read += tstart as u64;
        if overhead_exceeded(self.read + self.trailer_cursor as u64, self.total) {
            return SecureBodyError::OverheadTooLarge;
        }
        SecureBodyError::Incomplete
    }

    #[cold]
    #[inline(never)]
    fn decode_trailers_slow<'a>(&mut self, buf: &'a [u8], tstart: usize) -> Result<Frame<'a>, SecureBodyError> {
        let mut p = tstart.saturating_add(self.trailer_cursor);
        let mut count = self.trailer_count;
        loop {
            if p >= buf.len() {
                return Err(self.save_trailer_incomplete(tstart, p, count));
            }
            let b = buf[p];
            if b == b'\r' || b == b'\n' {
                return match consume_crlf(&buf[p..], self.config.strict_crlf) {
                    Ok(rest) => {
                        let adv = buf.len() - rest.len();
                        self.advance = adv;
                        self.read += adv as u64;
                        self.trailer_cursor = 0;
                        self.trailer_count = 0;
                        if overhead_exceeded(self.read, self.total) {
                            return Err(SecureBodyError::OverheadTooLarge);
                        }
                        self.state = SecureChunkState::Done;
                        Ok(Frame::End { trailers: &buf[tstart..p] })
                    }
                    Err(CrlfError::Incomplete) => Err(self.save_trailer_incomplete(tstart, p, count)),
                    Err(CrlfError::Invalid) => Err(SecureBodyError::MalformedTrailer),
                };
            }
            match scan_and_validate_trailer_line(buf, p, count + 1, &self.config)? {
                Some(after) => {
                    count += 1;
                    p = after;
                    if overhead_exceeded(self.read + p as u64, self.total) {
                        return Err(SecureBodyError::OverheadTooLarge);
                    }
                }
                None => return Err(self.save_trailer_incomplete(tstart, p, count)),
            }
        }
    }

    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> {
        let mut pos = 0usize;
        if self.state == SecureChunkState::DataCrlf {
            pos = match consume_crlf(buf, self.config.strict_crlf) {
                Ok(rest) => buf.len() - rest.len(),
                Err(CrlfError::Incomplete) => {
                    self.advance = 0;
                    if overhead_exceeded(self.read, self.total) {
                        return Err(SecureBodyError::OverheadTooLarge);
                    }
                    return Err(SecureBodyError::Incomplete);
                }
                Err(CrlfError::Invalid) => return Err(SecureBodyError::MissingChunkTerminator),
            };
            self.state = SecureChunkState::Size;
        }
        if self.state == SecureChunkState::Size {
            let body_cfg = self.config.to_body_config();
            let (size, after_hdr_pos) = match parse_chunk_size_line(buf, pos, &body_cfg) {
                Ok(v) => v,
                Err(BodyError::Incomplete) => {
                    self.advance = pos;
                    self.read += pos as u64;
                    if overhead_exceeded(self.read, self.total) {
                        return Err(SecureBodyError::OverheadTooLarge);
                    }
                    return Err(SecureBodyError::Incomplete);
                }
                Err(e) => return Err(SecureBodyError::from(e)),
            };
            if size > self.config.max_body - self.total {
                return Err(SecureBodyError::BodyTooLarge);
            }
            pos = after_hdr_pos;
            let after_hdr = &buf[pos..];
            if size == 0 {
                self.trailer_cursor = 0;
                self.trailer_count = 0;
                if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
                    let adv = pos + 2;
                    self.advance = adv;
                    self.read += adv as u64;
                    if overhead_exceeded(self.read, self.total) {
                        return Err(SecureBodyError::OverheadTooLarge);
                    }
                    self.state = SecureChunkState::Done;
                    return Ok(Frame::End { trailers: &[] });
                }
                self.state = SecureChunkState::Trailers;
                return self.decode_trailers_slow(buf, pos);
            }
            let avail = after_hdr.len();
            if avail == 0 {
                self.remaining = size;
                self.state = SecureChunkState::Data;
                self.advance = pos;
                self.read += pos as u64;
                if overhead_exceeded(self.read, self.total) {
                    return Err(SecureBodyError::OverheadTooLarge);
                }
                return Err(SecureBodyError::Incomplete);
            }
            let take = match usize::try_from(size) {
                Ok(rem_sz) if avail >= rem_sz => {
                    self.remaining = 0;
                    self.state = SecureChunkState::DataCrlf;
                    rem_sz
                }
                _ => {
                    self.remaining = size - avail as u64;
                    self.state = SecureChunkState::Data;
                    avail
                }
            };
            let end = pos + take;
            self.total += take as u64;
            self.advance = end;
            self.read += end as u64;
            if overhead_exceeded(self.read, self.total) {
                return Err(SecureBodyError::OverheadTooLarge);
            }
            return Ok(Frame::Data(&buf[pos..end]));
        }
        match self.state {
            SecureChunkState::Data => {
                let avail = buf.len();
                if avail == 0 {
                    self.advance = 0;
                    if overhead_exceeded(self.read, self.total) {
                        return Err(SecureBodyError::OverheadTooLarge);
                    }
                    return Err(SecureBodyError::Incomplete);
                }
                let take = match usize::try_from(self.remaining) {
                    Ok(rem) => core::cmp::min(avail, rem),
                    Err(_) => avail,
                };
                self.remaining -= take as u64;
                self.total += take as u64;
                if self.remaining == 0 {
                    self.state = SecureChunkState::DataCrlf;
                }
                self.advance = take;
                self.read += take as u64;
                if overhead_exceeded(self.read, self.total) {
                    return Err(SecureBodyError::OverheadTooLarge);
                }
                Ok(Frame::Data(&buf[..take]))
            }
            SecureChunkState::Trailers => self.decode_trailers_slow(buf, 0),
            SecureChunkState::Done => {
                self.advance = 0;
                if overhead_exceeded(self.read, self.total) {
                    return Err(SecureBodyError::OverheadTooLarge);
                }
                Ok(Frame::End { trailers: &[] })
            }
            SecureChunkState::Size | SecureChunkState::DataCrlf => unreachable!(),
        }
    }
    /// Explicit-advance pull decoding step. Returns `Step::Data`, `Step::End`,
    /// or `Step::Incomplete`, each carrying the exact `consumed` byte count to
    /// advance the input cursor by. Fatal protocol and trailer policy errors
    /// return `Err`.
    #[inline(always)]
    #[allow(deprecated)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        match self.next_frame(buf) {
            Ok(Frame::Data(data)) => Ok(Step::Data { data, consumed: self.advance }),
            Ok(Frame::End { trailers }) => Ok(Step::End { trailers, consumed: self.advance }),
            Err(SecureBodyError::Incomplete) => Ok(Step::Incomplete { consumed: self.advance }),
            Err(e) => Err(e),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn cfg() -> SecureBodyConfig { SecureBodyConfig::default() }
    fn eager(buf: &[u8]) -> Result<Vec<Vec<u8>>, SecureBodyError> {
        let mut out = Vec::new();
        decode_secure_chunked_with(buf, &cfg(), |s| out.push(s.to_vec()))?;
        Ok(out)
    }
    #[test]
    fn secure_cl_exact_short_overlimit() { let c = cfg(); assert_eq!(decode_secure_cl(b"hello", 5, &c).unwrap(), b"hello"); assert_eq!(decode_secure_cl(b"hi", 5, &c).unwrap_err(), SecureBodyError::Incomplete); let mut small = cfg(); small.max_body = 4; assert_eq!(decode_secure_cl(b"hello", 5, &small).unwrap_err(), SecureBodyError::BodyTooLarge); }
    #[test]
    fn trailer_cl_rejected() { assert_eq!(eager(b"0\r\nContent-Length: 5\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_te_rejected() { assert_eq!(eager(b"0\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_host_rejected() { assert_eq!(eager(b"0\r\nHost: evil.com\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_obscured_framing_rejected_both_models() { assert_eq!(eager(b"0\r\nContent_Length: 5\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); assert_eq!(eager(b"0\r\nH_ost: evil.com\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); assert_eq!(eager(b"0\r\n_Host: evil.com\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader); let mut lenient = cfg(); lenient.strict_no_underscores = false; let mut out = Vec::new(); assert_eq!(decode_secure_chunked_with(b"0\r\nContent_Length: 5\r\n\r\n", &lenient, |s| out.push(s.to_vec())).unwrap_err(), SecureBodyError::TrailerFramingHeader); }
    #[test]
    fn trailer_underscore_strict_vs_lenient() { assert_eq!(eager(b"0\r\nX_Custom: v\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore); let mut lenient = cfg(); lenient.strict_no_underscores = false; assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &lenient, |_| {}).is_ok()); }
    #[test]
    fn trailer_tchar_and_value_control() { assert_eq!(eager(b"0\r\nBad;Name: v\r\n\r\n").unwrap_err(), SecureBodyError::TrailerMalformedName); assert_eq!(eager(b"0\r\nX-T: va\x01l\r\n\r\n").unwrap_err(), SecureBodyError::TrailerMalformedValue); }
    #[test]
    fn trailer_folding_rejected() { assert_eq!(eager(b"0\r\n X-T: v\r\n\r\n").unwrap_err(), SecureBodyError::TrailerMalformedName); }
    #[test]
    fn trailer_duplicate_nonframing_allowed() { assert!(eager(b"0\r\nX-T: a\r\nX-T: b\r\n\r\n").is_ok()); }
    #[test]
    fn precedence_extension_beats_trailer() { assert_eq!(eager(b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n").unwrap_err(), SecureBodyError::MalformedChunkExtension); }
    #[test]
    fn precedence_overlimit_beats_trailer() { let mut c = cfg(); c.max_body = 4; assert_eq!(decode_secure_chunked_with(b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", &c, |_| {}).unwrap_err(), SecureBodyError::BodyTooLarge); }
    #[test]
    fn secure_chunked_overflow_and_strict_crlf() { assert_eq!(eager(b"12345678901234567\r\n").unwrap_err(), SecureBodyError::ChunkSizeOverflow); assert_eq!(eager(b"5\nhello\n0\n\n").unwrap_err(), SecureBodyError::MalformedChunkSize); }
    #[test]
    fn secure_chunked_overhead_guard() {
        fn abusive(n: usize) -> Vec<u8> { let mut b = Vec::new(); for _ in 0..n { b.extend_from_slice(b"1;"); b.extend_from_slice(&[b'e'; 1024]); b.extend_from_slice(b"\r\nX\r\n"); } b.extend_from_slice(b"0\r\n\r\n"); b }
        assert_eq!(decode_secure_chunked_with(&abusive(150), &cfg(), |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert!(decode_secure_chunked_with(&abusive(90), &cfg(), |_| {}).is_ok());
    }
    #[test]
    fn framing_from_outcome() { let mut o = SecureOutcome { consumed: 0, method: marbhttp_header_secure::Span { off: 0, len: 0 }, path: marbhttp_header_secure::Span { off: 0, len: 0 }, version: 1, header_count: 0, content_length: None, is_chunked: false, host: None, upgrade: None, h2c_upgrade: false }; assert_eq!(framing_from_secure_outcome(&o).unwrap(), SecureFraming::NoBody); o.content_length = Some(7); assert_eq!(framing_from_secure_outcome(&o).unwrap(), SecureFraming::ContentLength(7)); o.is_chunked = true; assert_eq!(framing_from_secure_outcome(&o).unwrap_err(), SecureBodyError::FramingConflict); }
    #[test]
    fn framing_response_status_wins() { assert_eq!(framing_from_secure_response(Some(5), false, 204).unwrap(), SecureFraming::NoBody); assert_eq!(framing_from_secure_response(Some(5), false, 304).unwrap(), SecureFraming::NoBody); assert_eq!(framing_from_secure_response(None, false, 200).unwrap(), SecureFraming::CloseDelimited); assert_eq!(framing_from_secure_response(None, true, 200).unwrap(), SecureFraming::Chunked); assert_eq!(framing_from_secure_response(Some(5), true, 200).unwrap_err(), SecureBodyError::FramingConflict); }
    #[test]
    fn nonstrict_crlf_trailers_accepted() {
        let mut c = cfg(); c.strict_crlf = false;
        assert!(validate_trailers(b"X-T: v\r\n", &c).is_ok());
        let mut out = Vec::new();
        assert_eq!(decode_secure_chunked_with(b"5\r\nhello\r\n0\r\nX-T: v\r\n\r\n", &c, |s| out.push(s.to_vec())).unwrap(), 23);
        assert_eq!(out, vec![b"hello".to_vec()]);
    }
    #[test]
    fn span_vs_secure_trailer_free_differential() {
        let inputs: &[&[u8]] = &[
            b"5\r\nhello\r\n0\r\n\r\n", b"a;ext=1\r\n0123456789\r\n0\r\n\r\n", b"FF\r\n", b"5\r\nhelloXX", b"5\nhello\n0\n\n",
            b"12345678901234567\r\n", b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n", b"5\r\nhello\r\n0\r\n", b"5\r\nhello\r", b"5\r\nhel",
            b"5\r\nhello\r\n3\r\nbye\r\n0\r\n\r\n", b"0\r\n\r\n", b"", b"zz\r\n", b"3\r\nabcX", b"3\r\nabc\r",
        ];
        for input in inputs {
            let mut ff = Vec::new();
            let plain = marbhttp_body::decode_chunked_with(input, &cfg().to_body_config(), |s| ff.push(s.to_vec()));
            let mut sf = Vec::new();
            let secure = decode_secure_chunked_with(input, &cfg(), |s| sf.push(s.to_vec()));
            match (plain, secure) {
                (Ok(fn_), Ok(sn)) => { assert_eq!(ff, sf, "frames differ for {:?}", input); assert_eq!(fn_, sn, "consumed differs for {:?}", input); }
                (Err(fe), Err(se)) => assert_eq!(SecureBodyError::from(fe), se, "error differs for {:?}", input),
                (f, s) => panic!("verdict differs for {:?}: plain {:?} secure {:?}", input, f.map(|_| ()), s.map(|_| ())),
            }
        }
    }
    #[test]
    fn trailer_max_line_and_count_bounded_on_the_fly() {
        let mut c = cfg();
        c.max_trailer_line = 8;
        c.max_trailers = 2;
        // Exact max_trailer_line (8 bytes: "X-T: 123") and exact max_trailers (2).
        assert!(decode_secure_chunked_with(b"0\r\nX-T: 123\r\nX-U: 456\r\n\r\n", &c, |_| {}).is_ok());
        // 9-byte trailer line exceeds max_trailer_line even when complete.
        assert_eq!(decode_secure_chunked_with(b"0\r\nX-T: 1234\r\n\r\n", &c, |_| {}).unwrap_err(), SecureBodyError::MalformedTrailer);
        // 9-byte unterminated trailer line rejected immediately (bounded scan, no Incomplete).
        assert_eq!(decode_secure_chunked_with(b"0\r\nX-T: 1234567890", &c, |_| {}).unwrap_err(), SecureBodyError::MalformedTrailer);
        // 8-byte unterminated trailer line is still Incomplete (could end with CRLF next).
        assert_eq!(decode_secure_chunked_with(b"0\r\nX-T: 123", &c, |_| {}).unwrap_err(), SecureBodyError::Incomplete);
        // Exceeding max_trailers rejected immediately even before final blank line.
        assert_eq!(decode_secure_chunked_with(b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", &c, |_| {}).unwrap_err(), SecureBodyError::MalformedTrailer);
    }
    #[test]
    fn trailer_swar_framing_and_same_length_nonframing() {
        // Case variations of framing headers must all be rejected.
        for bad in [b"0\r\nCONTENT-LENGTH: 0\r\n\r\n".as_slice(), b"0\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n", b"0\r\nhOsT: a\r\n\r\n"] {
            assert_eq!(eager(bad).unwrap_err(), SecureBodyError::TrailerFramingHeader, "should reject {:?}", bad);
        }
        // Same-length non-framing headers (4, 7, 10, 14, 17 bytes) must be accepted.
        for ok in [b"0\r\nX-Ok: 1\r\n\r\n".as_slice(), b"0\r\nUpgrade: h2\r\n\r\n", b"0\r\nConnection: close\r\n\r\n", b"0\r\nHTTP2-Settings: x\r\n\r\n", b"0\r\nX-Transfer-Encode: 1\r\n\r\n"] {
            assert!(eager(ok).is_ok(), "should accept {:?}", ok);
        }
    }
    #[test]
    fn chunk_size_digit_lengths_extensions_and_pipelining() {
        // 16-digit hex size (with leading zeros) succeeds; 17-digit overflows.
        let mut out = Vec::new();
        let consumed = decode_secure_chunked_with(b"0000000000000005\r\nhello\r\n0\r\n\r\nEXTRA", &cfg(), |s| out.push(s.to_vec())).unwrap();
        assert_eq!(out, vec![b"hello".to_vec()]);
        assert_eq!(consumed, 30);
        assert_eq!(eager(b"00000000000000005\r\nhello\r\n0\r\n\r\n").unwrap_err(), SecureBodyError::ChunkSizeOverflow);
        // 4-digit and 5-digit hex sizes (0x0003 and 0x00003).
        assert_eq!(eager(b"0003\r\nabc\r\n00002\r\nde\r\n0\r\n\r\n").unwrap(), vec![b"abc".to_vec(), b"de".to_vec()]);
        // Extension boundary: exact max_extension passes, max_extension + 1 fails even if unterminated.
        let mut c = cfg();
        c.max_extension = 4;
        assert!(decode_secure_chunked_with(b"1;abcd\r\nx\r\n0\r\n\r\n", &c, |_| {}).is_ok());
        assert_eq!(decode_secure_chunked_with(b"1;abcde\r\nx\r\n0\r\n\r\n", &c, |_| {}).unwrap_err(), SecureBodyError::MalformedChunkExtension);
        assert_eq!(decode_secure_chunked_with(b"1;abcdef", &c, |_| {}).unwrap_err(), SecureBodyError::MalformedChunkExtension);
        // Zero-length CL and pipelined CL.
        assert_eq!(decode_secure_cl(b"", 0, &cfg()).unwrap(), b"");
        assert_eq!(decode_secure_cl(b"helloEXTRA", 5, &cfg()).unwrap(), b"hello");
    }

    fn pull_full(buf: &[u8], c: SecureBodyConfig) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        let mut d = SecureChunkedDecoder::new(c);
        let mut pos = 0usize;
        let mut body = Vec::new();
        loop {
            match d.step(&buf[pos..])? {
                Step::Data { data: s, consumed } => { pos += consumed; body.extend_from_slice(s); }
                Step::End { trailers, consumed } => {
                    pos += consumed;
                    let t = trailers.to_vec();
                    assert!(d.is_done());
                    assert_eq!(d.total_decoded(), body.len() as u64);
                    assert_eq!(d.total_read(), pos as u64);
                    return Ok((body, pos, t));
                }
                Step::Incomplete { .. } => return Err(SecureBodyError::Incomplete),
            }
        }
    }

    fn pull_bytewise(full: &[u8], c: SecureBodyConfig) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        let mut d = SecureChunkedDecoder::new(c);
        let mut cursor = 0usize;
        let mut window = 0usize;
        let mut body = Vec::new();
        loop {
            match d.step(&full[cursor..window])? {
                Step::Data { data: s, consumed } => {
                    cursor += consumed;
                    if window < cursor { window = cursor; }
                    body.extend_from_slice(s);
                }
                Step::End { trailers, consumed } => {
                    cursor += consumed;
                    let t = trailers.to_vec();
                    assert!(d.is_done());
                    assert_eq!(d.total_decoded(), body.len() as u64);
                    assert_eq!(d.total_read(), cursor as u64);
                    return Ok((body, cursor, t));
                }
                Step::Incomplete { consumed } => {
                    cursor += consumed;
                    if window < cursor { window = cursor; }
                    if consumed == 0 {
                        if window >= full.len() { return Err(SecureBodyError::Incomplete); }
                        window += 1;
                    }
                }
            }
        }
    }

    #[test]
    fn secure_cl_decoder_streaming_trickle_and_limits() {
        let c = cfg();
        // Over max_body rejected immediately in new().
        let mut small = c;
        small.max_body = 4;
        assert_eq!(SecureClDecoder::new(5, small).err(), Some(SecureBodyError::BodyTooLarge));

        // Zero-length CL is immediately done and yields End.
        let mut d0 = SecureClDecoder::new(0, c).unwrap();
        assert!(d0.is_done());
        assert_eq!(d0.remaining(), 0);
        assert_eq!(d0.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Split & pipelined delivery.
        let mut d = SecureClDecoder::new(5, c).unwrap();
        assert!(!d.is_done());
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"he").unwrap(), Step::Data { data: b"he", consumed: 2 });
        assert_eq!(d.remaining(), 3);
        assert_eq!(d.total_decoded(), 2);
        assert_eq!(d.step(b"lloEXTRA").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert!(d.is_done());
        assert_eq!(d.total_decoded(), 5);
        assert_eq!(d.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });
        // Repeated End is idempotent.
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Byte-at-a-time trickle.
        let payload = b"0123456789";
        let mut dt = SecureClDecoder::new(payload.len() as u64, c).unwrap();
        let mut out = Vec::new();
        for &b in payload {
            match dt.step(core::slice::from_ref(&b)).unwrap() {
                Step::Data { data: s, consumed } => { assert_eq!(consumed, 1); out.extend_from_slice(s); }
                Step::End { .. } | Step::Incomplete { .. } => panic!("unexpected step"),
            }
        }
        assert_eq!(dt.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });
        assert_eq!(out, payload);
    }

    #[test]
    fn secure_chunked_decoder_trickle_and_partial_trailers() {
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n\r\n";
        let (b1, n1, t1) = pull_full(full, cfg()).unwrap();
        let (b2, n2, t2) = pull_bytewise(full, cfg()).unwrap();
        assert_eq!(b1, b"hellobye");
        assert_eq!(b2, b1);
        assert_eq!(n1, full.len());
        assert_eq!(n2, full.len());
        assert_eq!(t1, b"X-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n");
        assert_eq!(t2, t1);

        // Pipelined bytes after final CRLF are untouched.
        let mut piped = full.to_vec();
        piped.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        let (bp, np, tp) = pull_bytewise(&piped, cfg()).unwrap();
        assert_eq!(bp, b"hellobye");
        assert_eq!(np, full.len());
        assert_eq!(tp, t1);
    }

    #[test]
    fn secure_chunked_decoder_framing_and_policy_trailers() {
        // Exact, case-varied, and underscore-obscured framing trailers rejected incrementally.
        for bad in [
            b"0\r\nContent-Length: 5\r\n\r\n".as_slice(),
            b"0\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"0\r\nHost: evil.com\r\n\r\n",
            b"0\r\nCONTENT-LENGTH: 0\r\n\r\n",
            b"0\r\nContent_Length: 5\r\n\r\n",
            b"0\r\nH_ost: evil.com\r\n\r\n",
            b"0\r\nX-Ok: 1\r\nTransfer_Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(pull_full(bad, cfg()).unwrap_err(), SecureBodyError::TrailerFramingHeader);
            assert_eq!(pull_bytewise(bad, cfg()).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        }
        // Obscured framing trailer still rejected in lenient underscore mode.
        let mut lenient = cfg();
        lenient.strict_no_underscores = false;
        assert_eq!(pull_bytewise(b"0\r\nContent_Length: 5\r\n\r\n", lenient).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        // Non-framing underscore trailer rejected in strict, accepted in lenient.
        assert_eq!(pull_bytewise(b"0\r\nX_Custom: v\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerUnderscore);
        assert!(pull_bytewise(b"0\r\nX_Custom: v\r\n\r\n", lenient).is_ok());
        // Obs-fold and invalid tchar rejected.
        assert_eq!(pull_bytewise(b"0\r\n X-Fold: v\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedName);
        assert_eq!(pull_bytewise(b"0\r\nBad;Name: v\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedName);
        // Control bytes in value rejected; TAB and obs-text allowed.
        assert_eq!(pull_bytewise(b"0\r\nX-V: bad\x01val\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedValue);
        assert_eq!(pull_bytewise(b"0\r\nX-V: bad\x7fval\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedValue);
        assert!(pull_bytewise(b"0\r\nX-V: ok\tval\x80\xff\r\n\r\n", cfg()).is_ok());
    }

    #[test]
    fn secure_chunked_decoder_limits_and_overhead() {
        // max_trailer_line and max_trailers enforced incrementally even before CRLF.
        let mut c = cfg();
        c.max_trailer_line = 12;
        c.max_trailers = 2;
        assert!(pull_bytewise(b"0\r\nX-A: 1234567\r\nX-B: 1234567\r\n\r\n", c).is_ok());
        assert_eq!(pull_bytewise(b"0\r\nX-A: 12345678", c).unwrap_err(), SecureBodyError::MalformedTrailer);
        assert_eq!(pull_bytewise(b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", c).unwrap_err(), SecureBodyError::MalformedTrailer);

        // max_body enforced at size line before waiting for data.
        let mut c_body = cfg();
        c_body.max_body = 4;
        let mut d = SecureChunkedDecoder::new(c_body);
        assert_eq!(d.step(b"5\r\n").unwrap_err(), SecureBodyError::BodyTooLarge);

        // max_extension enforced immediately.
        let mut c_ext = cfg();
        c_ext.max_extension = 4;
        assert_eq!(pull_bytewise(b"1;abcde\r\nx\r\n0\r\n\r\n", c_ext).unwrap_err(), SecureBodyError::MalformedChunkExtension);

        // ChunkSizeOverflow and strict CRLF.
        assert_eq!(pull_bytewise(b"12345678901234567\r\n", cfg()).unwrap_err(), SecureBodyError::ChunkSizeOverflow);
        assert_eq!(pull_bytewise(b"5\nhello\n0\n\n", cfg()).unwrap_err(), SecureBodyError::MalformedChunkSize);
        let mut nonstrict = cfg();
        nonstrict.strict_crlf = false;
        let (b, _, t) = pull_bytewise(b"5\nhello\n0\nX-T: v\n\n", nonstrict).unwrap();
        assert_eq!(b, b"hello");
        assert_eq!(t, b"X-T: v\n");

        // OverheadTooLarge via excessive extensions (both full and bytewise).
        let mut ext_abuse = Vec::new();
        for _ in 0..150 {
            ext_abuse.extend_from_slice(b"1;");
            ext_abuse.extend_from_slice(&[b'e'; 1024]);
            ext_abuse.extend_from_slice(b"\r\nX\r\n");
        }
        ext_abuse.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(pull_full(&ext_abuse, cfg()).unwrap_err(), SecureBodyError::OverheadTooLarge);

        // OverheadTooLarge via excessive trailers (>100 KiB trailers on 0-byte body).
        let mut trailer_abuse = b"0\r\n".to_vec();
        for _ in 0..20 {
            trailer_abuse.extend_from_slice(b"X-Pad: ");
            trailer_abuse.extend_from_slice(&[b'v'; 6000]);
            trailer_abuse.extend_from_slice(b"\r\n");
        }
        trailer_abuse.extend_from_slice(b"\r\n");
        assert_eq!(decode_secure_chunked_with(&trailer_abuse, &cfg(), |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert_eq!(pull_full(&trailer_abuse, cfg()).unwrap_err(), SecureBodyError::OverheadTooLarge);
    }

    #[test]
    fn secure_chunked_overhead_too_large_keeps_is_done_false() {
        let c = cfg();
        // 1. Zero-chunk fast path triggering OverheadTooLarge on terminal "0;ext\r\n\r\n".
        let mut buf_zero = Vec::new();
        for _ in 0..99 {
            buf_zero.extend_from_slice(b"1;");
            buf_zero.extend_from_slice(&[b'e'; 1024]);
            buf_zero.extend_from_slice(b"\r\nX\r\n");
        }
        buf_zero.extend_from_slice(b"0;");
        buf_zero.extend_from_slice(&[b'e'; 499]);
        buf_zero.extend_from_slice(b"\r\n\r\n");

        let mut d_zero = SecureChunkedDecoder::new(c);
        let mut pos = 0usize;
        let err = loop {
            match d_zero.step(&buf_zero[pos..]) {
                Ok(Step::Data { consumed, .. }) => pos += consumed,
                Ok(Step::End { .. }) => panic!("expected OverheadTooLarge on zero-chunk fast path"),
                Ok(Step::Incomplete { .. }) => panic!("unexpected Incomplete"),
                Err(e) => break e,
            }
        };
        assert_eq!(err, SecureBodyError::OverheadTooLarge);
        assert!(!d_zero.is_done(), "is_done() must be false after fatal OverheadTooLarge in zero-chunk fast path");

        // 2. Trailer termination path triggering OverheadTooLarge on final blank CRLF.
        // Build 17 lines * 6009 + 3 = 102,156 bytes (< 102,400), then a short 244-byte line
        // or final CRLF that pushes read >= 102,400 right at the blank line.
        let mut buf_trailer = b"0\r\n".to_vec();
        for _ in 0..17 {
            buf_trailer.extend_from_slice(b"X-Pad: ");
            buf_trailer.extend_from_slice(&[b'v'; 6000]);
            buf_trailer.extend_from_slice(b"\r\n");
        }
        // 102,156 + 243 = 102,399 (< 102,400 after trailer line), + 2 for "\r\n" = 102,401 >= 102,400.
        buf_trailer.extend_from_slice(b"X-End: ");
        buf_trailer.extend_from_slice(&[b'v'; 234]);
        buf_trailer.extend_from_slice(b"\r\n\r\n");

        let mut d_trailer = SecureChunkedDecoder::new(c);
        assert_eq!(d_trailer.step(&buf_trailer).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert!(!d_trailer.is_done(), "is_done() must be false after fatal OverheadTooLarge in decode_trailers_slow");
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_secure_next_frame_and_derives_work() {
        let c = cfg();
        let mut cl = SecureClDecoder::new(5, c).unwrap();
        let cl_clone = cl.clone();
        assert!(!format!("{cl_clone:?}").is_empty());
        assert_eq!(cl.next_frame(b"hel").unwrap(), Frame::Data(b"hel"));
        assert_eq!(cl.last_advance(), 3);

        let mut ch = SecureChunkedDecoder::new(c);
        let ch_clone = ch.clone();
        assert!(!format!("{ch_clone:?}").is_empty());
        assert_eq!(ch.next_frame(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), Frame::Data(b"hello"));
        assert_eq!(ch.last_advance(), 8);
    }

    #[test]
    fn secure_chunked_decoder_differential_parity_with_eager() {
        let corpus: &[&[u8]] = &[
            b"5\r\nhello\r\n0\r\n\r\n",
            b"a;ext=1\r\n0123456789\r\n0\r\nX-Sig: abcdef0123456789\r\n\r\n",
            b"0\r\n\r\n",
            b"0\r\nX-A: 1\r\nX-B: 2\r\n\r\n",
            b"0\r\nContent-Length: 5\r\n\r\n",
            b"0\r\nContent_Length: 5\r\n\r\n",
            b"0\r\nX_Under: 1\r\n\r\n",
            b"0\r\nBad Name: 1\r\n\r\n",
            b"0\r\nX-Ctrl: a\x02b\r\n\r\n",
            b"0\r\nno-colon\r\n\r\n",
            b"0\r\n:empty-name\r\n\r\n",
            b"0\r\nX-T: v\rX\r\n",
            b"5\r\nhelloXX",
            b"5\nhello\n0\n\n",
            b"12345678901234567\r\n",
            b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n",
            b"5\r\nhello\r\n0\r\n",
            b"5\r\nhello\r",
            b"5\r\nhel",
            b"",
            b"zz\r\n",
            b"0000000000000005\r\nhello\r\n0\r\n\r\n",
        ];
        let c = cfg();
        for &input in corpus {
            let mut eager_body = Vec::new();
            let eager_res = decode_secure_chunked_with(input, &c, |s| eager_body.extend_from_slice(s));
            let pull_res = pull_full(input, c);
            let trickle_res = pull_bytewise(input, c);
            match (&eager_res, &pull_res, &trickle_res) {
                (Ok(en), Ok((pb, pn, _)), Ok((tb, tn, _))) => {
                    assert_eq!(*en, *pn, "consumed mismatch (full) for {:?}", input);
                    assert_eq!(*en, *tn, "consumed mismatch (trickle) for {:?}", input);
                    assert_eq!(eager_body, *pb, "body mismatch (full) for {:?}", input);
                    assert_eq!(eager_body, *tb, "body mismatch (trickle) for {:?}", input);
                }
                (Err(ee), Err(pe), Err(te)) => {
                    assert_eq!(ee, pe, "error mismatch (full) for {:?}", input);
                    assert_eq!(ee, te, "error mismatch (trickle) for {:?}", input);
                }
                _ => panic!("verdict mismatch for {:?}: eager={:?} pull={:?} trickle={:?}", input, eager_res, pull_res, trickle_res),
            }
        }
    }

    #[test]
    fn swar_trailer_all_byte_lanes_and_long_lines() {
        let c = cfg();
        // Colon across every lane 0..=15 and CRLF across every lane 0..=15.
        for name_len in 1..=20 {
            for val_len in 0..=24 {
                let mut raw = vec![b'X'; name_len];
                raw.push(b':');
                raw.extend(core::iter::repeat_n(b'v', val_len));
                raw.extend_from_slice(b"\r\n");
                assert!(validate_trailers(&raw, &c).is_ok(), "name_len={} val_len={}", name_len, val_len);
            }
        }
        // Control byte (0x01) and DEL (0x7F) detected at every offset 0..=17 in value.
        for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
            for pos in 0..=17 {
                let mut raw = b"X-Swar-Test: ".to_vec();
                let mut val = vec![b'a'; 18];
                val[pos] = ctrl;
                raw.extend_from_slice(&val);
                raw.extend_from_slice(b"\r\n");
                assert_eq!(validate_trailers(&raw, &c).unwrap_err(), SecureBodyError::TrailerMalformedValue, "ctrl={:#x} pos={}", ctrl, pos);
            }
        }
        // TAB (0x09) and obs-text (0x80, 0xFF) allowed at every offset 0..=17 in value.
        for ok_b in [0x09u8, 0x80, 0xFE, 0xFF] {
            for pos in 0..=17 {
                let mut raw = b"X-Swar-Test: ".to_vec();
                let mut val = vec![b'a'; 18];
                val[pos] = ok_b;
                raw.extend_from_slice(&val);
                raw.extend_from_slice(b"\r\n");
                assert!(validate_trailers(&raw, &c).is_ok(), "ok_b={:#x} pos={}", ok_b, pos);
            }
        }
        // Special valid tchars (non-alnum-hyphen) in long name (> 8 bytes) pass SWAR fallback.
        assert!(validate_trailers(b"X-Custom.Token!#$%&'*+^`|~: long-value-0123456789abcdef0123456789abcdef\r\n", &c).is_ok());
        // Name length boundary: 256 passes, 257 fails with TrailerMalformedName.
        let mut n256 = vec![b'a'; 256];
        n256.extend_from_slice(b": ok\r\n");
        assert!(validate_trailers(&n256, &c).is_ok());
        let mut n257 = vec![b'a'; 257];
        n257.extend_from_slice(b": ok\r\n");
        assert_eq!(validate_trailers(&n257, &c).unwrap_err(), SecureBodyError::TrailerMalformedName);
    }

    #[test]
    fn secure_body_error_display_and_core_error() {
        fn assert_core_error<E: core::error::Error>(_: &E) {}
        let variants = [
            SecureBodyError::Incomplete,
            SecureBodyError::BodyTooLarge,
            SecureBodyError::MalformedChunkSize,
            SecureBodyError::ChunkSizeOverflow,
            SecureBodyError::MalformedChunkExtension,
            SecureBodyError::MissingChunkTerminator,
            SecureBodyError::MalformedTrailer,
            SecureBodyError::TrailerFramingHeader,
            SecureBodyError::TrailerUnderscore,
            SecureBodyError::TrailerMalformedName,
            SecureBodyError::TrailerMalformedValue,
            SecureBodyError::FramingConflict,
            SecureBodyError::MalformedContentLength,
            SecureBodyError::OverheadTooLarge,
        ];
        for err in variants {
            assert_core_error(&err);
            let msg = format!("{err}");
            let dbg = format!("{err:?}");
            assert!(!msg.is_empty());
            assert_ne!(msg, dbg, "Display must be human-readable, not raw Debug");
        }
    }

    #[test]
    fn secure_body_config_const_builders() {
        const BUILT: SecureBodyConfig = SecureBodyConfig::new()
            .with_max_body(8192)
            .with_max_extension(256)
            .with_strict_crlf(false)
            .with_strict_no_underscores(false)
            .with_max_trailers(16)
            .with_max_trailer_line(1024);
        assert_eq!(SecureBodyConfig::new(), SecureBodyConfig::default());
        assert_eq!(
            BUILT,
            SecureBodyConfig {
                max_body: 8192,
                max_extension: 256,
                strict_crlf: false,
                strict_no_underscores: false,
                max_trailers: 16,
                max_trailer_line: 1024,
            }
        );
    }

    #[test]
    fn secure_cl_decoder_step_bytewise_and_limits() {
        let small = SecureBodyConfig::new().with_max_body(4);
        assert_eq!(SecureClDecoder::new(5, small).err(), Some(SecureBodyError::BodyTooLarge));

        let mut d0 = SecureClDecoder::new(0, SecureBodyConfig::new()).unwrap();
        assert_eq!(d0.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });

        let payload = b"secure-cl";
        let mut wire = payload.to_vec();
        wire.extend_from_slice(b"TAIL");
        let mut d = SecureClDecoder::new(payload.len() as u64, SecureBodyConfig::new()).unwrap();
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
                    assert!(d.is_done());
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
        assert_eq!(&wire[cursor..], b"TAIL");
    }

    #[test]
    fn secure_chunked_decoder_step_bytewise_and_policy() {
        fn step_bytewise(full: &[u8], c: SecureBodyConfig) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
            let mut d = SecureChunkedDecoder::new(c);
            let mut cursor = 0usize;
            let mut window = 0usize;
            let mut body = Vec::new();
            loop {
                match d.step(&full[cursor..window])? {
                    Step::Data { data, consumed } => {
                        body.extend_from_slice(data);
                        cursor += consumed;
                        if window < cursor { window = cursor; }
                    }
                    Step::End { trailers, consumed } => {
                        cursor += consumed;
                        assert!(d.is_done());
                        assert_eq!(d.total_decoded(), body.len() as u64);
                        assert_eq!(d.total_read(), cursor as u64);
                        return Ok((body, cursor, trailers.to_vec()));
                    }
                    Step::Incomplete { consumed } => {
                        cursor += consumed;
                        if window < cursor { window = cursor; }
                        if consumed == 0 {
                            if window >= full.len() { return Err(SecureBodyError::Incomplete); }
                            window += 1;
                        }
                    }
                }
            }
        }

        // Valid chunked body with extensions, multiple chunks, valid trailers, and pipelined bytes.
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Sig: abc\r\nX-Check: ok\r\n\r\n";
        let mut piped = full.to_vec();
        piped.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        let (body, consumed, trailers) = step_bytewise(&piped, SecureBodyConfig::new()).unwrap();
        assert_eq!(body, b"hellobye");
        assert_eq!(consumed, full.len());
        assert_eq!(trailers, b"X-Sig: abc\r\nX-Check: ok\r\n");

        // Incomplete with non-zero consumed after chunk-size line.
        let mut d = SecureChunkedDecoder::new(SecureBodyConfig::new());
        assert_eq!(d.step(b"5\r\n").unwrap(), Step::Incomplete { consumed: 3 });
        assert_eq!(d.step(b"hello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 5 });
        assert_eq!(d.step(b"\r\n0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 7 });

        // Trailer security policy enforced automatically before Step::End.
        assert_eq!(
            step_bytewise(b"0\r\nContent-Length: 5\r\n\r\n", SecureBodyConfig::new()).unwrap_err(),
            SecureBodyError::TrailerFramingHeader
        );
        assert_eq!(
            step_bytewise(b"0\r\nX_Custom: v\r\n\r\n", SecureBodyConfig::new()).unwrap_err(),
            SecureBodyError::TrailerUnderscore
        );
        let lenient = SecureBodyConfig::new().with_strict_no_underscores(false);
        assert!(step_bytewise(b"0\r\nX_Custom: v\r\n\r\n", lenient).is_ok());
        assert_eq!(
            step_bytewise(b"0\r\nContent_Length: 5\r\n\r\n", lenient).unwrap_err(),
            SecureBodyError::TrailerFramingHeader
        );

        // Byte-order error precedence: chunk framing errors beat trailer errors.
        assert_eq!(
            step_bytewise(b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", SecureBodyConfig::new()).unwrap_err(),
            SecureBodyError::MalformedChunkExtension
        );
        let small = SecureBodyConfig::new().with_max_body(4);
        assert_eq!(
            step_bytewise(b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", small).unwrap_err(),
            SecureBodyError::BodyTooLarge
        );
    }

    #[test]
    fn framing_from_secure_response_outcome_matches_framing_from_secure_response() {
        let statuses = [100u16, 101, 103, 199, 200, 201, 204, 206, 301, 304, 400, 404, 500];
        let cl_opts = [None, Some(0), Some(42)];
        let chunked_opts = [false, true];
        for status in statuses {
            for cl in cl_opts {
                for is_chunked in chunked_opts {
                    let outcome = SecureResponseOutcome {
                        consumed: 32,
                        version: 1,
                        code: status,
                        reason: Span { off: 13, len: 2 },
                        header_count: 1,
                        content_length: cl,
                        is_chunked,
                        upgrade: None,
                        h2c_upgrade: false,
                    };
                    assert_eq!(
                        framing_from_secure_response_outcome(&outcome),
                        framing_from_secure_response(cl, is_chunked, status),
                        "status={status} cl={cl:?} chunked={is_chunked}"
                    );
                }
            }
        }
        // Spot-check explicit RFC 9112 §6.3 precedence cases.
        let mk = |code, content_length, is_chunked| SecureResponseOutcome {
            consumed: 32,
            version: 1,
            code,
            reason: Span { off: 13, len: 2 },
            header_count: 1,
            content_length,
            is_chunked,
            upgrade: None,
            h2c_upgrade: false,
        };
        assert_eq!(framing_from_secure_response_outcome(&mk(100, Some(10), false)), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_outcome(&mk(204, None, true)), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_outcome(&mk(304, Some(10), true)), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_outcome(&mk(200, None, true)), Ok(SecureFraming::Chunked));
        assert_eq!(framing_from_secure_response_outcome(&mk(200, Some(128), false)), Ok(SecureFraming::ContentLength(128)));
        assert_eq!(framing_from_secure_response_outcome(&mk(200, None, false)), Ok(SecureFraming::CloseDelimited));
        assert_eq!(framing_from_secure_response_outcome(&mk(200, Some(10), true)), Err(SecureBodyError::FramingConflict));
    }
}
