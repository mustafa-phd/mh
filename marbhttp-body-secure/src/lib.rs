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
pub use marbhttp_body::{DecodedChunked, Frame, InPlaceDecoded, InPlaceStep, RequestMethod, Step, Trailer};
use marbhttp_body::{BodyError, ChunkedPullCore, ClDecoder, CloseDelimitedDecoder, CrlfError, TrailerBlockOutcome, consume_crlf, decode_cl, overhead_exceeded, overhead_exceeded_slow, scan_trailer_block, trim_ows};
use marbhttp_header_secure::_swar::{NAME_HOST, is_content_length_14, is_transfer_encoding_17, word_has_mask};
use marbhttp_header_secure::{SecureOutcome, SecureResponseOutcome, TE_TOKEN_CHARS, normalized_eq_security, stripped_eq_security, value_control_free};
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
    marbhttp_body::_body_config_setters!(
        /// Sets the maximum decoded body length in bytes.
        with_max_body(max_body: u64),
        /// Sets the maximum chunk extension (and BWS) length in bytes.
        with_max_extension(max_extension: usize),
        /// Enables or disables strict CRLF line ending enforcement.
        with_strict_crlf(strict_crlf: bool),
        /// Enables or disables rejecting underscores in non-framing trailer names.
        with_strict_no_underscores(strict_no_underscores: bool),
        /// Sets the maximum number of trailer lines allowed.
        with_max_trailers(max_trailers: usize),
        /// Sets the maximum length in bytes of a single trailer line.
        with_max_trailer_line(max_trailer_line: usize),
    );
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
/// Response framing per RFC 9112 section 6.3 including request method context:
/// `HEAD` responses and `2xx` responses to `CONNECT` always yield
/// [`SecureFraming::NoBody`] (even if `Content-Length` or `Transfer-Encoding`
/// is present); non-`2xx` `CONNECT` responses and all other methods follow
/// [`framing_from_secure_response`].
#[inline]
pub fn framing_from_secure_response_for_method(
    content_length: Option<u64>,
    is_chunked: bool,
    status: u16,
    method: RequestMethod,
) -> Result<SecureFraming, SecureBodyError> {
    if method == RequestMethod::Head
        || (method == RequestMethod::Connect && (200..300).contains(&status))
    {
        return Ok(SecureFraming::NoBody);
    }
    framing_from_secure_response(content_length, is_chunked, status)
}
/// Response framing decided directly from a [`SecureResponseOutcome`] and
/// [`RequestMethod`], enforcing RFC 9112 section 6.3 method and status
/// precedence. Matches [`framing_from_secure_response_for_method`].
#[inline]
pub fn framing_from_secure_response_outcome_for_method(
    o: &SecureResponseOutcome,
    method: RequestMethod,
) -> Result<SecureFraming, SecureBodyError> {
    framing_from_secure_response_for_method(o.content_length, o.is_chunked, o.code, method)
}
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_0X60: u64 = 0x6060_6060_6060_6060;

/// Cold out-of-line wrapper around `value_control_free` so suspect value
/// bytes never bloat the hot trailer scanner.
#[cold]
#[inline(never)]
fn value_control_free_slow(value: &[u8]) -> bool {
    value_control_free(value)
}

/// Cold scalar tail scan for `\r`/`\n` and suspect control bytes in the final
/// `< 8` value bytes when Phase 2 reaches the end of 8-byte chunks.
#[cold]
#[inline(never)]
fn scan_value_tail_slow(s: &[u8], mut off: usize, scan_end: usize) -> (usize, bool) {
    let mut suspect = false;
    while off < scan_end {
        let b = s[off];
        if b == b'\r' || b == b'\n' {
            return (off, suspect);
        }
        if !(0x20..=0x7E).contains(&b) {
            suspect = true;
        }
        off += 1;
    }
    (usize::MAX, suspect)
}

/// Returns a 0x80-per-lane mask for every byte in `w` NOT in `[A-Za-z0-9-]`.
/// Masks out high bits before arithmetic so non-ASCII bytes never carry across lanes.
#[inline(always)]
fn swar_non_alnum_hyphen_mask(w: u64) -> u64 {
    let lo = w & !SWAR_HI;
    let f = lo | 0x2020_2020_2020_2020;
    let alpha = (f.wrapping_add(0x1f1f_1f1f_1f1f_1f1f) & !f.wrapping_add(0x0505_0505_0505_0505)) & SWAR_HI;
    let digit = (lo.wrapping_add(0x5050_5050_5050_5050) & !lo.wrapping_add(0x4646_4646_4646_4646)) & SWAR_HI;
    let hyphen = word_has_mask(w, b'-');
    (w | !(alpha | digit | hyphen)) & SWAR_HI
}

/// Cold scalar fallback for trailer lines that hit non-`[A-Za-z0-9-]` name
/// bytes, missing/leading colons, >256-byte names, `< 8`-byte remaining buffer
/// tails, non-CRLF line endings, or `max_trailer_line` boundaries. Preserves
/// exact `SecureBodyError` precedence.
#[cold]
#[inline(never)]
fn scan_and_validate_trailer_line_slow(
    s: &[u8],
    config: &SecureBodyConfig,
    out_colon: &mut usize,
    out_eol: &mut usize,
) -> Result<usize, SecureBodyError> {
    let len = s.len();
    let scan_end = len.min(config.max_trailer_line);
    let mut i = 0usize;
    let mut colon_pos = usize::MAX;
    while i < scan_end {
        let b = s[i];
        if b == b'\r' || b == b'\n' {
            break;
        }
        if colon_pos == usize::MAX && b == b':' {
            colon_pos = i;
        }
        i += 1;
    }
    if i >= len {
        return Err(SecureBodyError::Incomplete);
    }
    let eol = i;
    let consumed = if s[i] == b'\r' || s[i] == b'\n' {
        match consume_crlf(&s[i..], config.strict_crlf) {
            Ok(rest) => len - rest.len(),
            Err(CrlfError::Incomplete) => return Err(SecureBodyError::Incomplete),
            Err(CrlfError::Invalid) => return Err(SecureBodyError::MalformedTrailer),
        }
    } else {
        return Err(SecureBodyError::MalformedTrailer);
    };
    if colon_pos == usize::MAX || colon_pos == 0 {
        return Err(SecureBodyError::MalformedTrailer);
    }
    if colon_pos > 256 {
        return Err(SecureBodyError::TrailerMalformedName);
    }
    validate_trailer_name_slow(&s[..colon_pos], config)?;
    if !value_control_free(&s[colon_pos + 1..eol]) {
        return Err(SecureBodyError::TrailerMalformedValue);
    }
    *out_colon = colon_pos;
    *out_eol = eol;
    Ok(consumed)
}

/// Cold check for underscore-obscured framing trailer names
/// under both downstream models (`_` -> `-` normalisation and
/// `_` stripping).
#[cold]
fn is_obscured_framing_trailer(name: &[u8]) -> bool {
    for t in [b"content-length".as_slice(), b"transfer-encoding".as_slice(), b"host".as_slice()] {
        if normalized_eq_security(name, t) || stripped_eq_security(name, t) { return true; }
    }
    false
}

/// Cold validation path for trailer names longer than 16 bytes or
/// containing bytes outside `[A-Za-z0-9-]`. Preserves exact
/// `SecureBodyError` precedence:
/// `TrailerFramingHeader` > `TrailerUnderscore` > `TrailerMalformedName`.
#[cold]
#[inline(never)]
fn validate_trailer_name_slow(name: &[u8], config: &SecureBodyConfig) -> Result<(), SecureBodyError> {
    let nlen = name.len();
    if (nlen == 4 && name.eq_ignore_ascii_case(b"host"))
        || (nlen == 14 && name.eq_ignore_ascii_case(b"content-length"))
        || (nlen == 17 && name.eq_ignore_ascii_case(b"transfer-encoding"))
    {
        return Err(SecureBodyError::TrailerFramingHeader);
    }
    let mut has_underscore = false;
    let mut bad_tchar = false;
    for &b in name {
        if b == b'_' {
            has_underscore = true;
        } else if !TE_TOKEN_CHARS[b as usize] {
            bad_tchar = true;
        }
    }
    if has_underscore {
        // Checked BEFORE the underscore rule so an obscured framing name
        // is a framing rejection even in lenient (underscore-allowed) mode.
        if is_obscured_framing_trailer(name) {
            return Err(SecureBodyError::TrailerFramingHeader);
        }
        if config.strict_no_underscores {
            return Err(SecureBodyError::TrailerUnderscore);
        }
    }
    if bad_tchar {
        return Err(SecureBodyError::TrailerMalformedName);
    }
    Ok(())
}

/// Single-pass bounded 8-byte SWAR scan and validation of one trailer line
/// starting at the beginning of `s`:
/// 1. Phase 1 scans 8-byte words via `swar_non_alnum_hyphen_mask`, reusing the
///    loaded word and non-alnum-hyphen mask directly to locate `:` and validate
///    all preceding name bytes in one step.
/// 2. Phase 2 scans remaining value words in one tight 8-byte SWAR loop to
///    locate `CR`/`LF` and flag suspect control bytes.
///
/// Returns `Ok(consumed)` in registers (writing `out_colon`/`out_eol` only when
/// `NEED_PARTS` is true).
#[inline(always)]
fn scan_and_validate_trailer_line_inner<const NEED_PARTS: bool>(
    s: &[u8],
    count: usize,
    config: &SecureBodyConfig,
    out_colon: &mut usize,
    out_eol: &mut usize,
) -> Result<usize, SecureBodyError> {
    if count > config.max_trailers { return Err(SecureBodyError::MalformedTrailer); }
    let scan_end = s.len().min(config.max_trailer_line);
    let (chunks, _) = s[..scan_end].as_chunks::<8>();

    // Phase 1: name-scan 8-byte SWAR loop. Every word with `bad == 0` is all
    // `[A-Za-z0-9-]` (guaranteed free of ':', '\r', '\n', and '_').
    let mut idx = 0usize;
    let mut w = 0u64;
    let mut bad = 0u64;
    while idx < chunks.len() {
        w = u64::from_le_bytes(chunks[idx]);
        bad = swar_non_alnum_hyphen_mask(w);
        if bad != 0 {
            break;
        }
        idx += 1;
    }
    if idx >= chunks.len() {
        return scan_and_validate_trailer_line_slow(s, config, out_colon, out_eol);
    }

    // The first non-alnum-hyphen byte in `w` must be ':' on the fast path;
    // all preceding bytes in `w` and `chunks[..idx]` are already validated.
    let col_in_w = (bad.trailing_zeros() >> 3) as usize;
    if ((w >> (col_in_w * 8)) as u8) != b':' {
        return scan_and_validate_trailer_line_slow(s, config, out_colon, out_eol);
    }
    let colon = idx * 8 + col_in_w;
    if colon == 0 || colon > 256 {
        return scan_and_validate_trailer_line_slow(s, config, out_colon, out_eol);
    }

    // Check value bytes in the colon word and transition to single-pass Phase 2 if EOL not yet seen.
    let mut bad_ctrl: u64 = 0;
    let crlf = word_has_mask(w, b'\r') | word_has_mask(w, b'\n');
    let eol = if crlf != 0 {
        let eol_in_w = (crlf.trailing_zeros() >> 3) as usize;
        if eol_in_w > col_in_w + 1 {
            let ctrl = (w | w.wrapping_add(SWAR_LO) | !w.wrapping_add(SWAR_0X60)) & SWAR_HI;
            let val_mask = ((1u64 << (eol_in_w * 8)) - 1) & !((1u64 << ((col_in_w + 1) * 8)) - 1);
            bad_ctrl = ctrl & val_mask;
        }
        idx * 8 + eol_in_w
    } else {
        if col_in_w < 7 {
            let ctrl = (w | w.wrapping_add(SWAR_LO) | !w.wrapping_add(SWAR_0X60)) & SWAR_HI;
            let after_col_mask = !((1u64 << ((col_in_w + 1) * 8)) - 1);
            bad_ctrl = ctrl & after_col_mask;
        }
        // Phase 2: single-pass 8-byte SWAR loop to pinpoint EOL and suspect bytes.
        let mut off = (idx + 1) * 8;
        let mut found = usize::MAX;
        for chunk in &chunks[idx + 1..] {
            let vw = u64::from_le_bytes(*chunk);
            let ctrl = (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI;
            if ctrl != 0 {
                let vcrlf = word_has_mask(vw, b'\r') | word_has_mask(vw, b'\n');
                if vcrlf != 0 {
                    let eol_in_w = (vcrlf.trailing_zeros() >> 3) as usize;
                    if eol_in_w > 0 {
                        let prefix_mask = (1u64 << (eol_in_w * 8)) - 1;
                        bad_ctrl |= ctrl & prefix_mask;
                    }
                    found = off + eol_in_w;
                    break;
                }
                bad_ctrl |= ctrl;
            }
            off += 8;
        }
        if found == usize::MAX {
            let (tail_eol, tail_ctrl) = scan_value_tail_slow(s, off, scan_end);
            if tail_ctrl {
                bad_ctrl |= 1;
            }
            if tail_eol == usize::MAX {
                if scan_end >= s.len() {
                    return Err(SecureBodyError::Incomplete);
                }
                return scan_and_validate_trailer_line_slow(s, config, out_colon, out_eol);
            }
            found = tail_eol;
        }
        found
    };

    if eol + 1 >= s.len() || s[eol] != b'\r' || s[eol + 1] != b'\n' {
        return scan_and_validate_trailer_line_slow(s, config, out_colon, out_eol);
    }

    // All bytes of `name` are already verified `[A-Za-z0-9-]` and `1..=256` bytes.
    let name = &s[..colon];
    let is_framing = match colon {
        4 => {
            let nw = u32::from_le_bytes(name.try_into().unwrap()) as u64;
            (nw | 0x0000_0000_2020_2020) == NAME_HOST
        }
        14 => is_content_length_14(name),
        17 => is_transfer_encoding_17(name),
        _ => false,
    };
    if is_framing {
        return Err(SecureBodyError::TrailerFramingHeader);
    }
    if bad_ctrl != 0 && !value_control_free_slow(&s[colon + 1..eol]) {
        return Err(SecureBodyError::TrailerMalformedValue);
    }
    if NEED_PARTS {
        *out_colon = colon;
        *out_eol = eol;
    }
    Ok(eol + 2)
}

#[inline]
fn scan_and_validate_trailer_line(s: &[u8], count: usize, config: &SecureBodyConfig) -> Result<usize, SecureBodyError> {
    let (mut colon, mut eol) = (0usize, 0usize);
    scan_and_validate_trailer_line_inner::<false>(s, count, config, &mut colon, &mut eol)
}

marbhttp_body::_define_trailer_iter!(
    /// Zero-allocation iterator over a raw HTTP trailer block (such as
    /// [`DecodedChunked::trailers`] or [`Step::End::trailers`]) with full
    /// [`SecureBodyConfig`] validation.
    SecureTrailerIter,
    SecureBodyConfig,
    SecureBodyError,
    |raw, pos, count, config| {
        let line = &raw[pos..];
        let (mut colon, mut eol) = (0usize, 0usize);
        let consumed = match scan_and_validate_trailer_line_inner::<true>(line, count + 1, config, &mut colon, &mut eol) {
            Ok(c) => c,
            Err(SecureBodyError::Incomplete) => return Err(SecureBodyError::MalformedTrailer),
            Err(e) => return Err(e),
        };
        Ok((&line[..colon], trim_ows(&line[colon + 1..eol]), pos + consumed))
    }
);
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
        pos += match scan_and_validate_trailer_line(&raw[pos..], count, config) {
            Ok(consumed) => consumed,
            Err(SecureBodyError::Incomplete) => return Err(SecureBodyError::MalformedTrailer),
            Err(e) => return Err(e),
        };
    }
    Ok(())
}
/// Eager secure CL body: exactly content_length bytes, short
/// buffer is Incomplete (never a truncated body), over
/// max_body is BodyTooLarge before any byte is returned.
#[inline]
pub fn decode_secure_cl<'a>(buf: &'a [u8], content_length: u64, config: &SecureBodyConfig) -> Result<&'a [u8], SecureBodyError> {
    decode_cl(buf, content_length, &config.to_body_config()).map_err(SecureBodyError::from)
}
#[inline(always)]
fn decode_trailers_with_slice_inner<'a, const CHECK_OVERHEAD: bool>(
    buf: &'a [u8],
    pos: usize,
    total_decoded: u64,
    config: &SecureBodyConfig,
) -> Result<DecodedChunked<'a>, SecureBodyError> {
    match scan_trailer_block(buf, pos, 0, config.strict_crlf, |p, next_count| {
        match scan_and_validate_trailer_line(&buf[p..], next_count, config) {
            Ok(consumed) => {
                let next_p = p + consumed;
                if CHECK_OVERHEAD && overhead_exceeded(next_p as u64, total_decoded) {
                    return Err(SecureBodyError::OverheadTooLarge);
                }
                Ok(Some(next_p))
            }
            Err(SecureBodyError::Incomplete) => Ok(None),
            Err(e) => Err(e),
        }
    })? {
        TrailerBlockOutcome::Done { trailers_end, consumed } => {
            if CHECK_OVERHEAD && overhead_exceeded(consumed as u64, total_decoded) {
                return Err(SecureBodyError::OverheadTooLarge);
            }
            Ok(DecodedChunked { consumed, trailers: &buf[pos..trailers_end] })
        }
        TrailerBlockOutcome::Incomplete { .. } => {
            if CHECK_OVERHEAD && overhead_exceeded(buf.len() as u64, total_decoded) {
                Err(SecureBodyError::OverheadTooLarge)
            } else {
                Err(SecureBodyError::Incomplete)
            }
        }
    }
}

/// Cold path for non-empty trailers (or non-CRLF trailer block
/// terminator) after the `0\r\n` last chunk. Single-pass bounded
/// scan that enforces `max_trailers` and `max_trailer_line` on
/// the fly without pre-scanning.
#[cold]
#[inline(never)]
fn decode_trailers_with_slice_slow<'a>(buf: &'a [u8], pos: usize, total_decoded: u64, config: &SecureBodyConfig) -> Result<DecodedChunked<'a>, SecureBodyError> {
    if buf.len() < 102_400 {
        decode_trailers_with_slice_inner::<false>(buf, pos, total_decoded, config)
    } else {
        decode_trailers_with_slice_inner::<true>(buf, pos, total_decoded, config)
    }
}
/// Eager secure chunked decode: calls `f` once per chunk-data
/// slice, validates trailers at the last chunk, returns total consumed.
#[inline]
pub fn decode_secure_chunked_with<F: FnMut(&[u8])>(buf: &[u8], config: &SecureBodyConfig, f: F) -> Result<usize, SecureBodyError> {
    marbhttp_body::_decode_chunked_dispatch!(
        buf, config.max_body, config.max_extension, config.strict_crlf, f, |end| end,
        |b, pos, total| decode_trailers_with_slice_slow(b, pos, total, config).map(|d| d.consumed)
    )
}
/// Eager secure chunked decode returning both the total `consumed` byte count
/// and the validated raw `trailers` block slice (excluding the final blank line).
#[inline]
pub fn decode_secure_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(
    buf: &'a [u8],
    config: &SecureBodyConfig,
    f: F,
) -> Result<DecodedChunked<'a>, SecureBodyError> {
    marbhttp_body::_decode_chunked_dispatch!(
        buf, config.max_body, config.max_extension, config.strict_crlf, f,
        |end| DecodedChunked { consumed: end, trailers: &[] },
        |b, pos, total| decode_trailers_with_slice_slow(b, pos, total, config)
    )
}

/// Zero-copy streaming / pull secure Content-Length decoder.
#[derive(Clone, Debug)]
pub struct SecureClDecoder { inner: ClDecoder }
impl SecureClDecoder {
    #[inline(always)]
    pub fn new(content_length: u64, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        Ok(Self { inner: ClDecoder::new(content_length, config.to_body_config()).map_err(SecureBodyError::from)? })
    }
    #[inline(always)]
    pub fn reset(&mut self, content_length: u64, config: SecureBodyConfig) -> Result<(), SecureBodyError> {
        self.inner.reset(content_length, config.to_body_config()).map_err(SecureBodyError::from)
    }
    #[inline(always)] pub fn remaining(&self) -> u64 { self.inner.remaining() }
    #[inline(always)] pub fn total_decoded(&self) -> u64 { self.inner.total_decoded() }
    #[inline(always)] pub fn is_done(&self) -> bool { self.inner.is_done() }
    #[inline(always)] pub fn finish_eof(&self) -> Result<(), SecureBodyError> { self.inner.finish_eof().map_err(SecureBodyError::from) }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)] pub fn last_advance(&self) -> usize { self.inner.advance_len() }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)] pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> { self.inner.next_frame_inner(buf).map_err(SecureBodyError::from) }
    #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> { self.inner.step(buf).map_err(SecureBodyError::from) }
}

/// Zero-copy streaming decoder for close-delimited secure HTTP response bodies
/// ([`SecureFraming::CloseDelimited`]).
#[derive(Clone, Debug)]
pub struct SecureCloseDelimitedDecoder { inner: CloseDelimitedDecoder }
impl SecureCloseDelimitedDecoder {
    #[inline(always)] pub const fn new(config: SecureBodyConfig) -> Self { Self { inner: CloseDelimitedDecoder::new(config.to_body_config()) } }
    #[inline(always)] pub fn reset(&mut self) { self.inner.reset(); }
    #[inline(always)] pub const fn total_decoded(&self) -> u64 { self.inner.total_decoded() }
    #[inline(always)] pub const fn is_done(&self) -> bool { self.inner.is_done() }
    #[inline(always)] pub fn finish_eof(&mut self) -> Result<(), SecureBodyError> { self.inner.finish_eof().map_err(SecureBodyError::from) }
    #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> { self.inner.step(buf).map_err(SecureBodyError::from) }
}

/// Zero-copy streaming / pull secure chunked decoder, matching
/// `marbhttp_body::ChunkedDecoder`'s buffer contract while
/// enforcing all `SecureBodyConfig` invariants incrementally.
#[derive(Clone, Debug)]
pub struct SecureChunkedDecoder {
    config: SecureBodyConfig,
    core: ChunkedPullCore,
}
impl SecureChunkedDecoder {
    #[inline(always)]
    pub fn new(config: SecureBodyConfig) -> Self {
        Self { config, core: ChunkedPullCore::new() }
    }
    marbhttp_body::_chunked_decoder_methods!(SecureBodyError, last_advance);

    #[cold]
    #[inline(never)]
    fn decode_trailers_slow<'a>(config: &SecureBodyConfig, core: &mut ChunkedPullCore, buf: &'a [u8], tstart: usize) -> Result<&'a [u8], SecureBodyError> {
        let (core_read, core_total) = (core.read, core.total);
        match scan_trailer_block(buf, tstart.saturating_add(core.trailer_cursor), core.trailer_count, config.strict_crlf, |p, next_count| {
            match scan_and_validate_trailer_line(&buf[p..], next_count, config) {
                Ok(consumed) => {
                    let next_p = p + consumed;
                    let seen = core_read + next_p as u64;
                    if seen >= 102_400 && overhead_exceeded_slow(seen, core_total) {
                        return Err(SecureBodyError::OverheadTooLarge);
                    }
                    Ok(Some(next_p))
                }
                Err(SecureBodyError::Incomplete) => Ok(None),
                Err(e) => Err(e),
            }
        })? {
            TrailerBlockOutcome::Done { trailers_end, consumed } => {
                core.finish_trailers(consumed).map_err(SecureBodyError::from)?;
                Ok(&buf[tstart..trailers_end])
            }
            TrailerBlockOutcome::Incomplete { p, count } => Err(SecureBodyError::from(core.save_trailer_incomplete(buf.len(), tstart, p, count))),
        }
    }

    #[inline(always)]
    fn step_core_with<'a>(core: &mut ChunkedPullCore, config: &SecureBodyConfig, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        core.step_with(buf, config.max_body, config.max_extension, config.strict_crlf, |c, b, tstart| Self::decode_trailers_slow(config, c, b, tstart))
    }

    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> {
        let config = &self.config;
        self.core.next_frame_with(buf, config.max_body, config.max_extension, config.strict_crlf, |c, b, tstart| Self::decode_trailers_slow(config, c, b, tstart))
    }
    /// Explicit-advance pull decoding step.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        Self::step_core_with(&mut self.core, &self.config, buf)
    }
}

/// Stateful, zero-allocation, `#![forbid(unsafe_code)]` in-place secure chunked decoder.
#[derive(Clone, Debug)]
pub struct SecureInPlaceChunkedDecoder {
    config: SecureBodyConfig,
    core: ChunkedPullCore,
}
impl SecureInPlaceChunkedDecoder {
    #[inline(always)]
    pub fn new(config: SecureBodyConfig) -> Self {
        Self { config, core: ChunkedPullCore::new() }
    }
    marbhttp_body::_chunked_decoder_methods!(SecureBodyError);
    /// Advances decoding across `buf`, compacting all available chunk payloads into `&buf[..written]`.
    #[inline]
    pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, SecureBodyError> {
        let config = &self.config;
        self.core.in_place_step_with(buf, config.max_body, config.max_extension, config.strict_crlf, |core, slice, tstart| {
            SecureChunkedDecoder::decode_trailers_slow(config, core, slice, tstart).map(<[u8]>::len)
        })
    }
}

marbhttp_body::_define_in_place_one_shot!(
    /// One-shot in-place secure chunked decoder for a buffered `&mut [u8]` slice.
    decode_secure_chunked_in_place,
    SecureBodyConfig,
    SecureBodyError,
    decode_trailers_with_slice_slow
);

marbhttp_body::_define_body_decoder!(
    /// Unified, stack-allocated streaming secure HTTP/1.1 body decoder supporting
    /// all four [`SecureFraming`] modes (`NoBody`, `ContentLength`, `Chunked`,
    /// `CloseDelimited`) with config-preserving [`Self::reset`] for keep-alive
    /// connection reuse.
    SecureBodyDecoder, SecureBodyDecoderInner, SecureFraming, SecureBodyConfig, SecureBodyError, SecureClDecoder, SecureCloseDelimitedDecoder, SecureChunkedDecoder::step_core_with
);
impl SecureBodyDecoder {
    /// Constructs a unified secure decoder directly from a [`SecureOutcome`].
    #[inline]
    pub fn from_secure_outcome(outcome: &SecureOutcome, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        Self::new(framing_from_secure_outcome(outcome)?, config)
    }
    /// Constructs a unified secure decoder directly from a [`SecureResponseOutcome`].
    #[inline]
    pub fn from_secure_response_outcome(outcome: &SecureResponseOutcome, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        Self::new(framing_from_secure_response_outcome(outcome)?, config)
    }
    /// Constructs a unified secure decoder directly from a [`SecureResponseOutcome`] and [`RequestMethod`] per RFC 9112 section 6.3.
    #[inline]
    pub fn from_secure_response_outcome_for_method(outcome: &SecureResponseOutcome, method: RequestMethod, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        Self::new(framing_from_secure_response_outcome_for_method(outcome, method)?, config)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use marbhttp_header_secure::Span;
    fn cfg() -> SecureBodyConfig { SecureBodyConfig::default() }
    fn eager(buf: &[u8]) -> Result<Vec<Vec<u8>>, SecureBodyError> {
        let mut out = Vec::new();
        decode_secure_chunked_with(buf, &cfg(), |s| out.push(s.to_vec()))?;
        Ok(out)
    }
    fn abusive_chunks_prefix(n: usize) -> Vec<u8> {
        let mut b = Vec::with_capacity(n * 1031);
        for _ in 0..n { b.extend_from_slice(b"1;"); b.extend_from_slice(&[b'e'; 1024]); b.extend_from_slice(b"\r\nX\r\n"); }
        b
    }
    fn abusive_chunks(n: usize) -> Vec<u8> { let mut b = abusive_chunks_prefix(n); b.extend_from_slice(b"0\r\n\r\n"); b }
    fn mk_resp_outcome(code: u16, content_length: Option<u64>, is_chunked: bool) -> SecureResponseOutcome {
        SecureResponseOutcome { consumed: 32, version: 1, code, reason: Span { off: 13, len: 2 }, header_count: 1, content_length, is_chunked, upgrade: None, h2c_upgrade: false }
    }
    fn mk_req_outcome(content_length: Option<u64>, is_chunked: bool) -> SecureOutcome {
        SecureOutcome { consumed: 0, method: Span { off: 0, len: 0 }, path: Span { off: 0, len: 0 }, version: 1, header_count: 0, content_length, is_chunked, host: None, upgrade: None, h2c_upgrade: false }
    }
    fn drive_secure_chunked(wire: &[u8], c: SecureBodyConfig, read_size: usize) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        let (mut d, mut cursor, mut body) = (SecureChunkedDecoder::new(c), 0usize, Vec::new());
        let mut avail = if read_size == 1 { 0 } else { read_size.min(wire.len()) };
        loop {
            match d.step(&wire[cursor..avail])? {
                Step::Data { data, consumed } => { cursor += consumed; if avail < cursor { avail = cursor; } body.extend_from_slice(data); }
                Step::End { trailers, consumed } => {
                    cursor += consumed;
                    let t = trailers.to_vec();
                    assert!(d.is_done());
                    assert_eq!((d.total_decoded(), d.total_read()), (body.len() as u64, cursor as u64));
                    return Ok((body, cursor, t));
                }
                Step::Incomplete { consumed } => {
                    cursor += consumed;
                    if avail < cursor { avail = cursor; }
                    if consumed == 0 {
                        if avail >= wire.len() { return Err(SecureBodyError::Incomplete); }
                        avail = avail.saturating_add(read_size).min(wire.len());
                    }
                }
            }
        }
    }
    fn pull_full(buf: &[u8], c: SecureBodyConfig) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> { drive_secure_chunked(buf, c, usize::MAX) }
    fn pull_bytewise(full: &[u8], c: SecureBodyConfig) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> { drive_secure_chunked(full, c, 1) }
    fn drive_in_place(wire: &[u8], c: SecureBodyConfig, read_size: usize) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        let (mut d, mut work, mut body, mut src, mut consumed_all) = (SecureInPlaceChunkedDecoder::new(c), Vec::new(), Vec::new(), 0usize, 0usize);
        loop {
            if src < wire.len() { let next = (src + read_size).min(wire.len()); work.extend_from_slice(&wire[src..next]); src = next; }
            match d.step(&mut work)? {
                InPlaceStep::Incomplete { written, consumed } => {
                    assert!(written <= consumed);
                    body.extend_from_slice(&work[..written]);
                    work.drain(..consumed);
                    consumed_all += consumed;
                }
                InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                    assert!(written <= trailers_start && trailers_start <= trailers_end && trailers_end <= consumed);
                    body.extend_from_slice(&work[..written]);
                    let t = work[trailers_start..trailers_end].to_vec();
                    consumed_all += consumed;
                    assert!(d.is_done());
                    assert_eq!(d.finish_eof(), Ok(()));
                    return Ok((body, consumed_all, t));
                }
            }
        }
    }
    fn drive_secure_unified(d: &mut SecureBodyDecoder, wire: &[u8], read_size: usize, call_eof: bool) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        let (mut cursor, mut body) = (0usize, Vec::new());
        let mut avail = if read_size == 1 { 0 } else { read_size.min(wire.len()) };
        loop {
            match d.step(&wire[cursor..avail])? {
                Step::Data { data, consumed } => { body.extend_from_slice(data); cursor += consumed; if avail < cursor { avail = cursor; } }
                Step::End { trailers, consumed } => {
                    cursor += consumed;
                    let t = trailers.to_vec();
                    assert!(d.is_done());
                    assert_eq!((d.total_decoded(), d.finish_eof()), (body.len() as u64, Ok(())));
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
                        return Err(SecureBodyError::Incomplete);
                    }
                    avail = (avail + read_size).min(wire.len());
                }
            }
        }
    }
    fn padded_trailers(lines: usize, val_len: usize, tail: &[u8]) -> Vec<u8> {
        let mut b = b"0\r\n".to_vec();
        for _ in 0..lines { b.extend_from_slice(b"X-Pad: "); b.extend_from_slice(&vec![b'v'; val_len]); b.extend_from_slice(b"\r\n"); }
        b.extend_from_slice(tail);
        b
    }

    #[test]
    fn secure_cl_chunked_policy_precedence_and_bounds() {
        let c = cfg();
        assert_eq!(decode_secure_cl(b"hello", 5, &c).unwrap(), b"hello");
        assert_eq!(decode_secure_cl(b"hi", 5, &c).unwrap_err(), SecureBodyError::Incomplete);
        assert_eq!(decode_secure_cl(b"hello", 5, &SecureBodyConfig::new().with_max_body(4)).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(decode_secure_cl(b"", 0, &c).unwrap(), b"");
        assert_eq!(decode_secure_cl(b"helloEXTRA", 5, &c).unwrap(), b"hello");

        for &(wire, expected) in &[
            (b"0\r\nContent-Length: 5\r\n\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nHost: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nCONTENT-LENGTH: 0\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nhOsT: a\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nContent_Length: 5\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nH_ost: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\n_Host: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nX_Custom: v\r\n\r\n", SecureBodyError::TrailerUnderscore),
            (b"0\r\nBad;Name: v\r\n\r\n", SecureBodyError::TrailerMalformedName),
            (b"0\r\n X-T: v\r\n\r\n", SecureBodyError::TrailerMalformedName),
            (b"0\r\nX-T: va\x01l\r\n\r\n", SecureBodyError::TrailerMalformedValue),
            (b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", SecureBodyError::MalformedChunkExtension),
            (b"12345678901234567\r\n", SecureBodyError::ChunkSizeOverflow),
            (b"00000000000000005\r\nhello\r\n0\r\n\r\n", SecureBodyError::ChunkSizeOverflow),
            (b"5\nhello\n0\n\n", SecureBodyError::MalformedChunkSize),
        ] {
            assert_eq!(eager(wire).unwrap_err(), expected, "{wire:?}");
        }
        let lenient = SecureBodyConfig::new().with_strict_no_underscores(false);
        assert_eq!(decode_secure_chunked_with(b"0\r\nContent_Length: 5\r\n\r\n", &lenient, |_| {}).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &lenient, |_| {}).is_ok());
        assert_eq!(decode_secure_chunked_with(b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", &SecureBodyConfig::new().with_max_body(4), |_| {}).unwrap_err(), SecureBodyError::BodyTooLarge);
        for ok in [
            b"0\r\nX-T: a\r\nX-T: b\r\n\r\n".as_slice(), b"0\r\nX-Ok: 1\r\n\r\n", b"0\r\nUpgrade: h2\r\n\r\n",
            b"0\r\nConnection: close\r\n\r\n", b"0\r\nHTTP2-Settings: x\r\n\r\n", b"0\r\nX-Transfer-Encode: 1\r\n\r\n",
        ] {
            assert!(eager(ok).is_ok(), "{ok:?}");
        }
        assert_eq!(decode_secure_chunked_with(&abusive_chunks(150), &c, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert!(decode_secure_chunked_with(&abusive_chunks(90), &c, |_| {}).is_ok());

        // 16-digit hex size, 4..=8-digit fast path, max_extension & max_trailer_line/max_trailers on-the-fly bounds.
        let mut out = Vec::new();
        assert_eq!(decode_secure_chunked_with(b"0000000000000005\r\nhello\r\n0\r\n\r\nEXTRA", &c, |s| out.push(s.to_vec())).unwrap(), 30);
        assert_eq!(out, vec![b"hello".to_vec()]);
        assert_eq!(eager(b"0003\r\nabc\r\n00002\r\nde\r\n000001\r\nf\r\n00000001\r\ng\r\n0\r\n\r\n").unwrap(), vec![b"abc".to_vec(), b"de".to_vec(), b"f".to_vec(), b"g".to_vec()]);
        let ext4 = SecureBodyConfig::new().with_max_extension(4);
        assert!(decode_secure_chunked_with(b"1;abcd\r\nx\r\n0\r\n\r\n", &ext4, |_| {}).is_ok());
        for bad in [b"1;abcde\r\nx\r\n0\r\n\r\n".as_slice(), b"1;abcdef"] {
            assert_eq!(decode_secure_chunked_with(bad, &ext4, |_| {}).unwrap_err(), SecureBodyError::MalformedChunkExtension);
        }
        let lim = SecureBodyConfig::new().with_max_trailer_line(8).with_max_trailers(2);
        assert!(decode_secure_chunked_with(b"0\r\nX-T: 123\r\nX-U: 456\r\n\r\n", &lim, |_| {}).is_ok());
        for &(wire, err) in &[
            (b"0\r\nX-T: 1234\r\n\r\n".as_slice(), SecureBodyError::MalformedTrailer),
            (b"0\r\nX-T: 1234567890", SecureBodyError::MalformedTrailer),
            (b"0\r\nX-T: 123", SecureBodyError::Incomplete),
            (b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", SecureBodyError::MalformedTrailer),
        ] {
            assert_eq!(decode_secure_chunked_with(wire, &lim, |_| {}).unwrap_err(), err);
        }
    }

    #[test]
    fn framing_outcomes_response_methods_and_differential_parity() {
        let mut o = mk_req_outcome(None, false);
        assert_eq!(framing_from_secure_outcome(&o), Ok(SecureFraming::NoBody));
        o.content_length = Some(7);
        assert_eq!(framing_from_secure_outcome(&o), Ok(SecureFraming::ContentLength(7)));
        o.is_chunked = true;
        assert_eq!(framing_from_secure_outcome(&o), Err(SecureBodyError::FramingConflict));
        o.content_length = None;
        assert_eq!(framing_from_secure_outcome(&o), Ok(SecureFraming::Chunked));
        let mut d = SecureBodyDecoder::from_secure_outcome(&o, cfg()).unwrap();
        assert_eq!(d.framing(), SecureFraming::Chunked);
        assert_eq!(drive_secure_unified(&mut d, b"4\r\ntest\r\n0\r\nX-Ok: 1\r\n\r\n", 3, false).unwrap(), (b"test".to_vec(), 23, b"X-Ok: 1\r\n".to_vec()));

        for status in [100u16, 101, 103, 199, 200, 201, 204, 206, 301, 304, 400, 404, 500] {
            for cl in [None, Some(0), Some(42)] {
                for is_chunked in [false, true] {
                    assert_eq!(framing_from_secure_response_outcome(&mk_resp_outcome(status, cl, is_chunked)), framing_from_secure_response(cl, is_chunked, status));
                }
            }
        }
        for &(code, cl, chunked, method, expected) in &[
            (100u16, Some(10u64), false, RequestMethod::Other, Ok(SecureFraming::NoBody)),
            (204, Some(5), false, RequestMethod::Other, Ok(SecureFraming::NoBody)),
            (304, Some(10), true, RequestMethod::Other, Ok(SecureFraming::NoBody)),
            (200, None, true, RequestMethod::Other, Ok(SecureFraming::Chunked)),
            (200, Some(128), false, RequestMethod::Other, Ok(SecureFraming::ContentLength(128))),
            (200, None, false, RequestMethod::Other, Ok(SecureFraming::CloseDelimited)),
            (200, Some(10), true, RequestMethod::Other, Err(SecureBodyError::FramingConflict)),
            (200, Some(100), false, RequestMethod::Head, Ok(SecureFraming::NoBody)),
            (200, None, true, RequestMethod::Head, Ok(SecureFraming::NoBody)),
            (200, Some(100), true, RequestMethod::Head, Ok(SecureFraming::NoBody)),
            (200, Some(10), false, RequestMethod::Connect, Ok(SecureFraming::NoBody)),
            (204, None, true, RequestMethod::Connect, Ok(SecureFraming::NoBody)),
            (299, Some(5), false, RequestMethod::Connect, Ok(SecureFraming::NoBody)),
            (407, Some(15), false, RequestMethod::Connect, Ok(SecureFraming::ContentLength(15))),
            (502, None, true, RequestMethod::Connect, Ok(SecureFraming::Chunked)),
            (502, None, false, RequestMethod::Connect, Ok(SecureFraming::CloseDelimited)),
            (101, Some(5), false, RequestMethod::Other, Ok(SecureFraming::NoBody)),
        ] {
            assert_eq!(framing_from_secure_response_for_method(cl, chunked, code, method), expected);
            assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(code, cl, chunked), method), expected);
        }

        // Plain vs secure trailer-free differential parity.
        let c = cfg();
        for input in [
            b"5\r\nhello\r\n0\r\n\r\n".as_slice(), b"a;ext=1\r\n0123456789\r\n0\r\n\r\n", b"FF\r\n", b"5\r\nhelloXX",
            b"5\nhello\n0\n\n", b"12345678901234567\r\n", b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n", b"5\r\nhello\r\n0\r\n",
            b"5\r\nhello\r", b"5\r\nhel", b"5\r\nhello\r\n3\r\nbye\r\n0\r\n\r\n", b"0\r\n\r\n", b"", b"zz\r\n", b"3\r\nabcX", b"3\r\nabc\r",
        ] {
            let (mut ff, mut sf) = (Vec::new(), Vec::new());
            let plain = marbhttp_body::decode_chunked_with(input, &c.to_body_config(), |s| ff.push(s.to_vec())).map_err(SecureBodyError::from);
            let secure = decode_secure_chunked_with(input, &c, |s| sf.push(s.to_vec()));
            assert_eq!(plain, secure, "{input:?}");
            if plain.is_ok() { assert_eq!(ff, sf, "{input:?}"); }
        }

        // Eager vs pull_full vs pull_bytewise differential parity.
        for &input in &[
            b"5\r\nhello\r\n0\r\n\r\n".as_slice(), b"a;ext=1\r\n0123456789\r\n0\r\nX-Sig: abcdef0123456789\r\n\r\n",
            b"0\r\n\r\n", b"0\r\nX-A: 1\r\nX-B: 2\r\n\r\n", b"0\r\nContent-Length: 5\r\n\r\n", b"0\r\nContent_Length: 5\r\n\r\n",
            b"0\r\nX_Under: 1\r\n\r\n", b"0\r\nBad Name: 1\r\n\r\n", b"0\r\nX-Ctrl: a\x02b\r\n\r\n", b"0\r\nno-colon\r\n\r\n",
            b"0\r\n:empty-name\r\n\r\n", b"0\r\nX-T: v\rX\r\n", b"5\r\nhelloXX", b"5\nhello\n0\n\n", b"12345678901234567\r\n",
            b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n", b"5\r\nhello\r\n0\r\n", b"5\r\nhello\r", b"5\r\nhel", b"", b"zz\r\n",
            b"0000000000000005\r\nhello\r\n0\r\n\r\n",
        ] {
            let mut eager_body = Vec::new();
            let er = decode_secure_chunked_with(input, &c, |s| eager_body.extend_from_slice(s));
            let pr = pull_full(input, c);
            let tr = pull_bytewise(input, c);
            match (&er, &pr, &tr) {
                (Ok(en), Ok((pb, pn, _)), Ok((tb, tn, _))) => { assert_eq!((*en, *en), (*pn, *tn)); assert_eq!((&eager_body, &eager_body), (pb, tb)); }
                (Err(ee), Err(pe), Err(te)) => assert_eq!((ee, ee), (pe, te), "{input:?}"),
                _ => panic!("verdict mismatch for {input:?}: {er:?} / {pr:?} / {tr:?}"),
            }
        }
    }

    #[test]
    fn nonstrict_crlf_trailers_and_mixed_strict_rejection() {
        let (nonstrict, strict) = (SecureBodyConfig::new().with_strict_crlf(false), cfg());
        let lf_all = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
        assert!(validate_trailers(b"X-T: v\nX-U: w\n", &nonstrict).is_ok());
        let mut out = Vec::new();
        assert_eq!(decode_secure_chunked_with(lf_all, &nonstrict, |s| out.push(s.to_vec())).unwrap(), lf_all.len());
        assert_eq!(out, vec![b"hello".to_vec()]);
        let dec = decode_secure_chunked_with_trailers(lf_all, &nonstrict, |_| {}).unwrap();
        assert_eq!((dec.consumed, dec.trailers), (lf_all.len(), b"X-T: v\nX-U: w\n".as_slice()));
        assert_eq!(SecureTrailerIter::new(dec.trailers, nonstrict).map(Result::unwrap).collect::<Vec<_>>(), vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]);
        assert_eq!(pull_bytewise(lf_all, nonstrict).unwrap(), (b"hello".to_vec(), lf_all.len(), b"X-T: v\nX-U: w\n".to_vec()));
        let mut ip_buf = lf_all.to_vec();
        let ip = decode_secure_chunked_in_place(&mut ip_buf, &nonstrict).unwrap();
        assert_eq!((ip.body(&ip_buf), ip.trailers(&ip_buf)), (b"hello".as_slice(), b"X-T: v\nX-U: w\n".as_slice()));

        for mixed in [b"5\r\nhello\r\n0\r\nX-T: v\n\r\n".as_slice(), b"5\r\nhello\r\n0\r\nX-T: v\r\n\n", b"5\r\nhello\r\n0\r\nX-T: v\n\n"] {
            assert_eq!(decode_secure_chunked_with(mixed, &nonstrict, |_| {}).unwrap(), mixed.len());
            assert_eq!(decode_secure_chunked_with(mixed, &strict, |_| {}).unwrap_err(), SecureBodyError::MalformedTrailer);
            assert_eq!(decode_secure_chunked_with_trailers(mixed, &strict, |_| {}).unwrap_err(), SecureBodyError::MalformedTrailer);
            assert_eq!(pull_full(mixed, strict).unwrap_err(), SecureBodyError::MalformedTrailer);
            assert_eq!(pull_bytewise(mixed, strict).unwrap_err(), SecureBodyError::MalformedTrailer);
            let mut m = mixed.to_vec();
            assert_eq!(decode_secure_chunked_in_place(&mut m, &strict).unwrap_err(), SecureBodyError::MalformedTrailer);
        }
        assert_eq!(validate_trailers(b"X-T: v\n", &strict).unwrap_err(), SecureBodyError::MalformedTrailer);
        assert_eq!(SecureTrailerIter::new(b"X-T: v\n", strict).next().unwrap().unwrap_err(), SecureBodyError::MalformedTrailer);
    }

    #[test]
    fn streaming_cl_chunked_trickle_limits_and_speculative_crlf() {
        let c = cfg();
        assert_eq!(SecureClDecoder::new(5, SecureBodyConfig::new().with_max_body(4)).err(), Some(SecureBodyError::BodyTooLarge));
        let mut d0 = SecureClDecoder::new(0, c).unwrap();
        assert!(d0.is_done() && d0.remaining() == 0);
        assert_eq!(d0.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });
        let mut d = SecureClDecoder::new(5, c).unwrap();
        assert!(!d.is_done());
        assert_eq!(d.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d.step(b"he").unwrap(), Step::Data { data: b"he", consumed: 2 });
        assert_eq!((d.remaining(), d.total_decoded()), (3, 2));
        assert_eq!(d.step(b"lloEXTRA").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert!(d.is_done() && d.total_decoded() == 5);
        assert_eq!(d.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        let payload = b"secure-cl-0123456789";
        let mut wire = [payload.as_slice(), b"TAIL"].concat();
        let (mut dt, mut cur, mut win, mut out) = (SecureClDecoder::new(payload.len() as u64, c).unwrap(), 0usize, 0usize, Vec::new());
        loop {
            match dt.step(&wire[cur..win]).unwrap() {
                Step::Data { data, consumed } => { assert_eq!(consumed, data.len()); out.extend_from_slice(data); cur += consumed; if win < cur { win = cur; } }
                Step::End { trailers, consumed } => { assert!(trailers.is_empty() && consumed == 0 && dt.is_done()); break; }
                Step::Incomplete { consumed } => { assert_eq!(consumed, 0); win += 1; }
            }
        }
        assert_eq!((out.as_slice(), cur, &wire[cur..]), (payload.as_slice(), payload.len(), b"TAIL".as_slice()));

        // Chunked trickle, pipelining, policy, limits, speculative CRLF, and split windows.
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n\r\n";
        let exp_t = b"X-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n".to_vec();
        assert_eq!(pull_full(full, c).unwrap(), (b"hellobye".to_vec(), full.len(), exp_t.clone()));
        assert_eq!(pull_bytewise(full, c).unwrap(), (b"hellobye".to_vec(), full.len(), exp_t.clone()));
        assert_eq!(pull_bytewise(&[full.as_slice(), b"GET /next HTTP/1.1\r\n"].concat(), c).unwrap(), (b"hellobye".to_vec(), full.len(), exp_t));

        let mut ch = SecureChunkedDecoder::new(c);
        assert_eq!(ch.step(b"5\r\n").unwrap(), Step::Incomplete { consumed: 3 });
        assert_eq!(ch.step(b"hello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 7 });
        assert_eq!(ch.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        assert_eq!(ch.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        for &(bad, err) in &[
            (b"0\r\nContent-Length: 5\r\n\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nHost: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nCONTENT-LENGTH: 0\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nContent_Length: 5\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nH_ost: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nX-Ok: 1\r\nTransfer_Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nX_Custom: v\r\n\r\n", SecureBodyError::TrailerUnderscore),
            (b"0\r\n X-Fold: v\r\n\r\n", SecureBodyError::TrailerMalformedName),
            (b"0\r\nBad;Name: v\r\n\r\n", SecureBodyError::TrailerMalformedName),
            (b"0\r\nX-V: bad\x01val\r\n\r\n", SecureBodyError::TrailerMalformedValue),
            (b"0\r\nX-V: bad\x7fval\r\n\r\n", SecureBodyError::TrailerMalformedValue),
            (b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", SecureBodyError::MalformedChunkExtension),
            (b"12345678901234567\r\n", SecureBodyError::ChunkSizeOverflow),
            (b"5\nhello\n0\n\n", SecureBodyError::MalformedChunkSize),
        ] {
            assert_eq!(pull_full(bad, c).unwrap_err(), err, "{bad:?}");
            assert_eq!(pull_bytewise(bad, c).unwrap_err(), err, "{bad:?}");
        }
        let lenient = SecureBodyConfig::new().with_strict_no_underscores(false);
        assert_eq!(pull_bytewise(b"0\r\nContent_Length: 5\r\n\r\n", lenient).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert!(pull_bytewise(b"0\r\nX_Custom: v\r\n\r\n", lenient).is_ok());
        assert!(pull_bytewise(b"0\r\nX-V: ok\tval\x80\xff\r\n\r\n", c).is_ok());
        assert_eq!(pull_bytewise(b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", SecureBodyConfig::new().with_max_body(4)).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(SecureChunkedDecoder::new(SecureBodyConfig::new().with_max_body(4)).step(b"5\r\n").unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(pull_bytewise(b"1;abcde\r\nx\r\n0\r\n\r\n", SecureBodyConfig::new().with_max_extension(4)).unwrap_err(), SecureBodyError::MalformedChunkExtension);
        let lim = SecureBodyConfig::new().with_max_trailer_line(12).with_max_trailers(2);
        assert!(pull_bytewise(b"0\r\nX-A: 1234567\r\nX-B: 1234567\r\n\r\n", lim).is_ok());
        assert_eq!(pull_bytewise(b"0\r\nX-A: 12345678", lim).unwrap_err(), SecureBodyError::MalformedTrailer);
        assert_eq!(pull_bytewise(b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", lim).unwrap_err(), SecureBodyError::MalformedTrailer);
        let (b, _, t) = pull_bytewise(b"5\nhello\n0\nX-T: v\n\n", SecureBodyConfig::new().with_strict_crlf(false)).unwrap();
        assert_eq!((b.as_slice(), t.as_slice()), (b"hello".as_slice(), b"X-T: v\n".as_slice()));

        // Speculative CRLF + DataCrlf fallback cases.
        let mut d1 = SecureChunkedDecoder::new(c);
        assert_eq!(d1.step(b"5\r\nhello\r\n3\r\nbye\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"hello", consumed: 10 });
        assert_eq!(d1.step(b"3\r\nbye\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"bye", consumed: 8 });
        assert_eq!(d1.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        for first in [b"5\r\nhello".as_slice(), b"5\r\nhello\r"] {
            let mut dx = SecureChunkedDecoder::new(c);
            assert_eq!(dx.step(first).unwrap(), Step::Data { data: b"hello", consumed: 8 });
            assert_eq!(dx.step(b"\r").unwrap(), Step::Incomplete { consumed: 0 });
            assert_eq!(dx.step(b"\r\n0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 7 });
        }
        for (a, b_tail) in [(b"5\r\nhelloXX".as_slice(), b"XX".as_slice()), (b"5\r\nhello\n0\r\n\r\n", b"\n0\r\n\r\n")] {
            let mut dx = SecureChunkedDecoder::new(c);
            assert_eq!(dx.step(a).unwrap(), Step::Data { data: b"hello", consumed: 8 });
            assert_eq!(dx.step(b_tail).unwrap_err(), SecureBodyError::MissingChunkTerminator);
        }
        let mut d6 = SecureChunkedDecoder::new(SecureBodyConfig::new().with_strict_crlf(false));
        assert_eq!(d6.step(b"5\nhello\n0\n\n").unwrap(), Step::Data { data: b"hello", consumed: 7 });
        assert_eq!(d6.step(b"\n0\n\n").unwrap(), Step::End { trailers: &[], consumed: 4 });

        wire.clear();
        let mut expected = Vec::new();
        for idx in 0..8usize {
            wire.extend_from_slice(b"80\r\n");
            let chunk: Vec<u8> = (0..128).map(|i| b'a' + ((i + idx) % 26) as u8).collect();
            wire.extend_from_slice(&chunk);
            expected.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\nX-Checksum: sha256=deadbeef\r\nServer-Timing: app;dur=1.2\r\n\r\n");
        for read_size in [1, 7, 64, 1024] {
            let (b, n, t) = drive_secure_chunked(&wire, c, read_size).unwrap();
            assert_eq!((b, n, t), (expected.clone(), wire.len(), b"X-Checksum: sha256=deadbeef\r\nServer-Timing: app;dur=1.2\r\n".to_vec()));
        }
    }

    #[test]
    fn swar_trailer_alignments_error_precedence_and_handle_data_crlf() {
        let (strict, lenient) = (cfg(), SecureBodyConfig::new().with_strict_no_underscores(false));
        for nlen in 1..=20 {
            for vlen in 0..=24 {
                let mut raw = vec![b'X'; nlen];
                raw.push(b':');
                raw.extend(core::iter::repeat_n(b'v', vlen));
                raw.extend_from_slice(b"\r\n");
                assert!(validate_trailers(&raw, &strict).is_ok());
            }
        }
        for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
            for pos in 0..=17 {
                let mut val = vec![b'a'; 18];
                val[pos] = ctrl;
                let raw = [b"X-Swar-Test: ".as_slice(), &val, b"\r\n"].concat();
                assert_eq!(validate_trailers(&raw, &strict).unwrap_err(), SecureBodyError::TrailerMalformedValue);
            }
        }
        for ok_b in [0x09u8, 0x80, 0xFE, 0xFF] {
            for pos in 0..=17 {
                let mut val = vec![b'a'; 18];
                val[pos] = ok_b;
                let raw = [b"X-Swar-Test: ".as_slice(), &val, b"\r\n"].concat();
                assert!(validate_trailers(&raw, &strict).is_ok());
            }
        }
        for nlen in 1..=257usize {
            let mut raw = vec![b'X'; nlen];
            raw.extend_from_slice(b": v\r\n");
            let res = validate_trailers(&raw, &strict);
            if nlen <= 256 { assert!(res.is_ok()); } else { assert_eq!(res.unwrap_err(), SecureBodyError::TrailerMalformedName); }
        }
        for &(raw, conf, err) in &[
            (b"Host:\r\n".as_slice(), strict, SecureBodyError::TrailerFramingHeader),
            (b"HOST:\r\n", strict, SecureBodyError::TrailerFramingHeader),
            (b"Content-Length:\r\n", strict, SecureBodyError::TrailerFramingHeader),
            (b"Content-Length:\n", SecureBodyConfig::new().with_strict_crlf(false), SecureBodyError::TrailerFramingHeader),
            (b"Transfer-Encoding: x\r\n", strict, SecureBodyError::TrailerFramingHeader),
            (b"NoColon\r\nX-Ok: 1\r\n", strict, SecureBodyError::MalformedTrailer),
            (b"NoCo\r\nX-Ok: 1\r\n", strict, SecureBodyError::MalformedTrailer),
            (b"X-Ok: 1\r\nX-Bad: a\x01b\r\n", strict, SecureBodyError::TrailerMalformedValue),
        ] {
            assert_eq!(validate_trailers(raw, &conf).unwrap_err(), err, "{raw:?}");
        }
        for obscured in [b"Content_Length: 1\r\n".as_slice(), b"Transfer_Encoding: chunked\r\n", b"H_ost: a\r\n", b"_Host: a\r\n", b"Host_: a\r\n", b"Content-_Length: 1\r\n"] {
            assert_eq!(validate_trailers(obscured, &strict).unwrap_err(), SecureBodyError::TrailerFramingHeader);
            assert_eq!(validate_trailers(obscured, &lenient).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        }
        for both in [b"X_Bad;1: v\r\n".as_slice(), b"X_Bad_Name;1: v\r\n", b"X_Very_Long_Bad_Name;1: v\r\n"] {
            assert_eq!(validate_trailers(both, &strict).unwrap_err(), SecureBodyError::TrailerUnderscore);
            assert_eq!(validate_trailers(both, &lenient).unwrap_err(), SecureBodyError::TrailerMalformedName);
        }
        for ok in [b"X.1!: v\r\n".as_slice(), b"X-Foo.Bar~1: v\r\n", b"X-Long.Token!#$%&'*+^`|~: v\r\n"] { assert!(validate_trailers(ok, &strict).is_ok()); }
        for bad in [b"X\x80a: v\r\n".as_slice(), b"X-Long\xffName: v\r\n", b"X-Very-Long-Name-\x80-End: v\r\n"] {
            assert_eq!(validate_trailers(bad, &strict).unwrap_err(), SecureBodyError::TrailerMalformedName);
        }

        let long_ok = b"5\r\nhello\r\n0\r\nX-Amz-Checksum-Sha256: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\r\nX-Very-Long-Custom-Trailer-Name-32: value-ok\r\n\r\n";
        let long_t = b"X-Amz-Checksum-Sha256: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\r\nX-Very-Long-Custom-Trailer-Name-32: value-ok\r\n";
        assert_eq!(eager(long_ok).unwrap(), vec![b"hello".to_vec()]);
        for read_size in [1, 7, 17, 64, usize::MAX] {
            assert_eq!(drive_secure_chunked(long_ok, strict, read_size).unwrap(), (b"hello".to_vec(), long_ok.len(), long_t.to_vec()));
        }
        for te_bad in [b"0\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), b"0\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n"] {
            assert_eq!(eager(te_bad).unwrap_err(), SecureBodyError::TrailerFramingHeader);
            assert_eq!(pull_bytewise(te_bad, strict).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        }
        assert_eq!(eager(b"0\r\nBad;Name: val").unwrap_err(), SecureBodyError::Incomplete);
        assert_eq!(pull_full(b"0\r\nBad;Name: val", strict).unwrap_err(), SecureBodyError::Incomplete);
        assert_eq!(pull_full(b"0\r\nBad;Name: val\r", strict).unwrap_err(), SecureBodyError::Incomplete);

        // Speculative CRLF in handle_data (immediate, non-strict LF, invalid, and OverheadTooLarge).
        let mut sd = SecureChunkedDecoder::new(strict);
        assert_eq!(sd.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(sd.step(b"llo\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"llo", consumed: 5 });
        assert_eq!(sd.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        let mut sd_lf = SecureChunkedDecoder::new(SecureBodyConfig::new().with_strict_crlf(false));
        assert_eq!(sd_lf.step(b"5\nhe").unwrap(), Step::Data { data: b"he", consumed: 4 });
        assert_eq!(sd_lf.step(b"llo\n0\n\n").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(sd_lf.step(b"\n0\n\n").unwrap(), Step::End { trailers: &[], consumed: 4 });
        let mut sd_bad = SecureChunkedDecoder::new(strict);
        assert_eq!(sd_bad.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(sd_bad.step(b"lloXX").unwrap(), Step::Data { data: b"llo", consumed: 3 });
        assert_eq!(sd_bad.step(b"XX").unwrap_err(), SecureBodyError::MissingChunkTerminator);
        let (mut sd_ov, ov_prefix, mut pos) = (SecureChunkedDecoder::new(strict), abusive_chunks_prefix(99), 0);
        while pos < ov_prefix.len() { if let Step::Data { consumed, .. } = sd_ov.step(&ov_prefix[pos..]).unwrap() { pos += consumed; } else { panic!(); } }
        let part1 = [b"2;".as_slice(), &[b'e'; 425], b"\r\nA"].concat();
        assert_eq!(sd_ov.step(&part1).unwrap(), Step::Data { data: b"A", consumed: 430 });
        assert_eq!(sd_ov.step(b"B\r\n").unwrap_err(), SecureBodyError::OverheadTooLarge);
    }

    #[test]
    fn errors_config_builders_size_bounds_and_internal_frame_derives() {
        fn assert_core_error<E: core::error::Error>(_: &E) {}
        for err in [
            SecureBodyError::Incomplete, SecureBodyError::BodyTooLarge, SecureBodyError::MalformedChunkSize,
            SecureBodyError::ChunkSizeOverflow, SecureBodyError::MalformedChunkExtension, SecureBodyError::MissingChunkTerminator,
            SecureBodyError::MalformedTrailer, SecureBodyError::TrailerFramingHeader, SecureBodyError::TrailerUnderscore,
            SecureBodyError::TrailerMalformedName, SecureBodyError::TrailerMalformedValue, SecureBodyError::FramingConflict,
            SecureBodyError::MalformedContentLength, SecureBodyError::OverheadTooLarge,
        ] {
            assert_core_error(&err);
            let msg = format!("{err}");
            assert!(!msg.is_empty() && msg != format!("{err:?}"));
        }
        const BUILT: SecureBodyConfig = SecureBodyConfig::new().with_max_body(8192).with_max_extension(256).with_strict_crlf(false).with_strict_no_underscores(false).with_max_trailers(16).with_max_trailer_line(1024);
        assert_eq!(SecureBodyConfig::new(), SecureBodyConfig::default());
        assert_eq!(BUILT, SecureBodyConfig { max_body: 8192, max_extension: 256, strict_crlf: false, strict_no_underscores: false, max_trailers: 16, max_trailer_line: 1024 });
        assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104);
        assert!(core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104);

        // Clone/Debug derives and non-deprecated internal frame/advance helpers (no lint suppressions).
        let c = cfg();
        let mut cl = SecureClDecoder::new(5, c).unwrap();
        assert!(!format!("{:?}", cl.clone()).is_empty());
        assert_eq!(cl.inner.next_frame_inner(b"hel").unwrap(), Frame::Data(b"hel"));
        assert_eq!(cl.inner.advance_len(), 3);
        let mut ch = SecureChunkedDecoder::new(c);
        assert!(!format!("{:?}", ch.clone()).is_empty());
        let ch_cfg = &ch.config;
        assert_eq!(ch.core.next_frame_with(b"5\r\nhello\r\n0\r\n\r\n", ch_cfg.max_body, ch_cfg.max_extension, ch_cfg.strict_crlf, |core, b, t| SecureChunkedDecoder::decode_trailers_slow(ch_cfg, core, b, t)).unwrap(), Frame::Data(b"hello"));
        assert_eq!(ch.core.advance, 10);
        // SecureBodyDecoder deduplicates SecureBodyConfig instead of embedding a second copy inside Chunked.
        assert!(core::mem::size_of::<SecureBodyDecoder>() <= core::mem::size_of::<SecureBodyConfig>() + core::mem::size_of::<ChunkedPullCore>() + 8);
        assert!(core::mem::size_of::<SecureBodyDecoder>() < 144);
    }

    #[test]
    fn overhead_guard_is_done_false_and_partial_trailer_dos_all_paths() {
        let (sc, bc) = (cfg(), cfg().to_body_config());
        assert_eq!(pull_full(&abusive_chunks(150), sc).unwrap_err(), SecureBodyError::OverheadTooLarge);
        let trailer_abuse = padded_trailers(20, 6000, b"\r\n");
        assert_eq!(decode_secure_chunked_with(&trailer_abuse, &sc, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert_eq!(pull_full(&trailer_abuse, sc).unwrap_err(), SecureBodyError::OverheadTooLarge);

        // Zero-chunk fast path & trailer blank-line path keep is_done() == false on OverheadTooLarge.
        let buf_zero = [abusive_chunks_prefix(99).as_slice(), b"0;", &[b'e'; 499], b"\r\n\r\n"].concat();
        let (mut d_zero, mut pos) = (SecureChunkedDecoder::new(sc), 0usize);
        let err = loop { match d_zero.step(&buf_zero[pos..]) { Ok(Step::Data { consumed, .. }) => pos += consumed, Err(e) => break e, other => panic!("{other:?}") } };
        assert_eq!(err, SecureBodyError::OverheadTooLarge);
        assert!(!d_zero.is_done());

        let buf_trl = padded_trailers(17, 6000, &[b"X-End: ".as_slice(), &[b'v'; 234], b"\r\n\r\n"].concat());
        let mut d_trl = SecureChunkedDecoder::new(sc);
        assert_eq!(d_trl.step(&buf_trl).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert!(!d_trl.is_done());

        // PR #57 partial-trailer OverheadTooLarge DoS parity across all paths.
        let partial_single = [abusive_chunks_prefix(99).as_slice(), b"0\r\nX-Partial: ", &[b'p'; 600]].concat();
        let partial_multi = padded_trailers(17, 6000, &[b"X-Tail: ".as_slice(), &[b't'; 400]].concat());
        let no_blank = padded_trailers(18, 6000, b"");
        for case in [&partial_single, &partial_multi, &no_blank] {
            assert!(case.len() >= 102_400);
            assert_eq!(marbhttp_body::decode_chunked_with(case, &bc, |_| {}).unwrap_err(), BodyError::OverheadTooLarge);
            assert_eq!(decode_secure_chunked_with(case, &sc, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
            assert_eq!(decode_secure_chunked_with_trailers(case, &sc, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
            let (mut pull, mut cur) = (SecureChunkedDecoder::new(sc), 0usize);
            let err = loop { match pull.step(&case[cur..]) { Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => { assert!(consumed > 0); cur += consumed; } Err(e) => break e, Ok(Step::End { .. }) => panic!() } };
            assert_eq!(err, SecureBodyError::OverheadTooLarge);
            assert!(!pull.is_done());
            let (mut ip1, mut sip, mut ip2) = (case.clone(), SecureInPlaceChunkedDecoder::new(sc), case.clone());
            assert_eq!(sip.step(&mut ip1).unwrap_err(), SecureBodyError::OverheadTooLarge);
            assert!(!sip.is_done());
            assert_eq!(decode_secure_chunked_in_place(&mut ip2, &sc).unwrap_err(), SecureBodyError::OverheadTooLarge);
            let (mut ud, mut ucur) = (SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap(), 0usize);
            let uerr = loop { match ud.step(&case[ucur..]) { Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => ucur += consumed, Err(e) => break e, Ok(Step::End { .. }) => panic!() } };
            assert_eq!(uerr, SecureBodyError::OverheadTooLarge);
            assert!(!ud.is_done());
        }
    }

    #[test]
    fn over_100kib_checked_path_scalar_driver_and_trailers() {
        let c = cfg();
        let mut out = Vec::new();
        assert_eq!(decode_secure_chunked_with(b"5\r\nhello\r\n0\r\n\r\n", &c, |s| out.extend_from_slice(s)).unwrap(), 15);
        assert_eq!(out, b"hello");

        let mut big = Vec::with_capacity(0x20000 + 128);
        big.extend_from_slice(b"20000\r\n");
        big.extend(core::iter::repeat_n(b'a', 0x20000));
        big.extend_from_slice(b"\r\n0\r\nX-Digest: sha256=abc\r\nX-Check: \t ok \t\r\n\r\nNEXT");
        let (mut big_len, mut big_len2) = (0usize, 0usize);
        assert_eq!(decode_secure_chunked_with(&big, &c, |s| big_len += s.len()).unwrap(), big.len() - 4);
        assert_eq!(big_len, 0x20000);
        let dec = decode_secure_chunked_with_trailers(&big, &c, |s| big_len2 += s.len()).unwrap();
        assert_eq!((big_len2, dec.consumed, dec.trailers), (0x20000, big.len() - 4, b"X-Digest: sha256=abc\r\nX-Check: \t ok \t\r\n".as_slice()));
        assert_eq!(SecureTrailerIter::new(dec.trailers, c).map(Result::unwrap).collect::<Vec<_>>(), vec![Trailer { name: b"X-Digest", value: b"sha256=abc" }, Trailer { name: b"X-Check", value: b"ok" }]);

        for (trailer, expected) in [
            (b"Transfer-Encoding: chunked\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"Content-Length: 0\r\n", SecureBodyError::TrailerFramingHeader),
            (b"Host: evil.test\r\n", SecureBodyError::TrailerFramingHeader),
            (b"X_Bad: 1\r\n", SecureBodyError::TrailerUnderscore),
            (b"X-Ctrl: a\x00b\r\n", SecureBodyError::TrailerMalformedValue),
        ] {
            let mut bad = Vec::with_capacity(0x20000 + 64);
            bad.extend_from_slice(b"20000\r\n");
            bad.extend(core::iter::repeat_n(b'b', 0x20000));
            bad.extend_from_slice(b"\r\n0\r\n");
            bad.extend_from_slice(trailer);
            bad.extend_from_slice(b"\r\n");
            assert_eq!(decode_secure_chunked_with_trailers(&bad, &c, |_| {}).unwrap_err(), expected);
            assert_eq!(decode_secure_chunked_with(&bad, &c, |_| {}).unwrap_err(), expected);
        }
        assert_eq!(decode_secure_chunked_with_trailers(&abusive_chunks(150), &c, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);

        let mut lf_out = Vec::new();
        assert_eq!(decode_secure_chunked_with(b"5\nhello\n0\n\n", &SecureBodyConfig::new().with_strict_crlf(false), |s| lf_out.extend_from_slice(s)).unwrap(), 11);
        assert_eq!(lf_out, b"hello");
        let ext3 = SecureBodyConfig::new().with_max_extension(3);
        assert!(decode_secure_chunked_with(b"1;abc\r\nx\r\n0\r\n\r\n", &ext3, |_| {}).is_ok());
        assert_eq!(decode_secure_chunked_with(b"1;abcd\r\nx\r\n0\r\n\r\n", &ext3, |_| {}).unwrap_err(), SecureBodyError::MalformedChunkExtension);
    }

    #[test]
    fn decode_secure_chunked_with_trailers_and_secure_trailer_iter() {
        let (strict, lenient) = (cfg(), SecureBodyConfig::new().with_strict_no_underscores(false));
        let mut out = Vec::new();
        let r0 = decode_secure_chunked_with_trailers(b"5\r\nhello\r\n0\r\n\r\nNEXT", &strict, |s| out.extend_from_slice(s)).unwrap();
        assert_eq!((out.as_slice(), r0.consumed, r0.trailers), (b"hello".as_slice(), 15, b"".as_slice()));
        assert!(SecureTrailerIter::new(r0.trailers, strict).next().is_none());

        let long_val = b"sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let wire = [b"5\r\nhello\r\n0\r\ngrpc-status:\t 0 \t\r\nX-Content-Digest-Sha256:   ".as_slice(), long_val, b"  \t\r\n\r\nPIPE"].concat();
        let mut slices: Vec<&[u8]> = Vec::new();
        let res = decode_secure_chunked_with_trailers(&wire, &strict, |s| slices.push(s)).unwrap();
        assert_eq!((slices, res.consumed), (vec![b"hello".as_slice()], wire.len() - 4));
        let parsed: Vec<_> = SecureTrailerIter::new(res.trailers, strict).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(parsed, vec![Trailer { name: b"grpc-status", value: b"0" }, Trailer { name: b"X-Content-Digest-Sha256", value: long_val }]);
        let (pb, pn, pt) = drive_secure_chunked(&wire, strict, 7).unwrap();
        assert_eq!((pb.as_slice(), pn, pt.as_slice()), (b"hello".as_slice(), res.consumed, res.trailers));
        assert_eq!(SecureTrailerIter::new(&pt, strict).collect::<Result<Vec<_>, _>>().unwrap(), parsed);

        for bad_pos in 0..=40usize {
            let mut val = vec![b'a'; 41];
            val[bad_pos] = 0x01;
            let raw = [b"X-Long-Val: ".as_slice(), &val, b"\r\n"].concat();
            assert_eq!(validate_trailers(&raw, &strict).unwrap_err(), SecureBodyError::TrailerMalformedValue);
            assert_eq!(SecureTrailerIter::new(&raw, strict).next().unwrap().unwrap_err(), SecureBodyError::TrailerMalformedValue);
        }
        for &(raw, conf, err) in &[
            (b"Content-Length: 5\r\n".as_slice(), strict, SecureBodyError::TrailerFramingHeader),
            (b"Transfer-Encoding: chunked\r\n", strict, SecureBodyError::TrailerFramingHeader),
            (b"Host: evil.com\r\n", strict, SecureBodyError::TrailerFramingHeader),
            (b"Content_Length: 5\r\n", lenient, SecureBodyError::TrailerFramingHeader),
            (b"X_Custom: 1\r\n", strict, SecureBodyError::TrailerUnderscore),
            (b"Bad;Name: 1\r\n", strict, SecureBodyError::TrailerMalformedName),
            (b" X-Fold: 1\r\n", strict, SecureBodyError::TrailerMalformedName),
            (b"X-T: a\x7fb\r\n", strict, SecureBodyError::TrailerMalformedValue),
            (b"nocolon\r\n", strict, SecureBodyError::MalformedTrailer),
            (b"X-T: truncated", strict, SecureBodyError::MalformedTrailer),
            (b"X-A: 1\r\nX-B: 2\r\n", SecureBodyConfig::new().with_max_trailers(1), SecureBodyError::MalformedTrailer),
            (b"X-A: 123456789\r\n", SecureBodyConfig::new().with_max_trailer_line(8), SecureBodyError::MalformedTrailer),
        ] {
            assert_eq!(validate_trailers(raw, &conf).unwrap_err(), err);
            let mut it = SecureTrailerIter::new(raw, conf);
            assert_eq!(it.by_ref().find_map(Result::err), Some(err));
            assert!(it.next().is_none());
        }
        assert_eq!(SecureTrailerIter::new(b"X_Custom:  ok \r\n", lenient).collect::<Result<Vec<_>, _>>().unwrap(), vec![Trailer { name: b"X_Custom", value: b"ok" }]);
    }

    #[test]
    fn secure_in_place_close_delimited_and_concrete_resets() {
        let strict = cfg();
        let wire = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Sig:  sha256=ok \r\n\r\nNEXT";
        let mut buf = wire.to_vec();
        let dec = decode_secure_chunked_in_place(&mut buf, &strict).unwrap();
        assert_eq!((dec.body(&buf), dec.trailers(&buf), dec.remaining(&buf), dec.consumed), (b"hellobye".as_slice(), b"X-Sig:  sha256=ok \r\n".as_slice(), b"NEXT".as_slice(), wire.len() - 4));
        assert_eq!(SecureTrailerIter::new(dec.trailers(&buf), strict).collect::<Result<Vec<_>, _>>().unwrap(), vec![Trailer { name: b"X-Sig", value: b"sha256=ok" }]);
        for rs in [1usize, 5, 16, wire.len()] {
            assert_eq!(drive_in_place(wire, strict, rs).unwrap(), (b"hellobye".to_vec(), wire.len() - 4, b"X-Sig:  sha256=ok \r\n".to_vec()));
        }
        for &inp in &[
            b"".as_slice(), b"zz\r\n", b"12345678901234567\r\n", b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n",
            b"5\r\nhelloXX", b"0\r\nContent-Length: 5\r\n\r\n", b"0\r\nContent_Length: 5\r\n\r\n", b"0\r\nX_Under: 1\r\n\r\n",
            b"0\r\nBad;Name: 1\r\n\r\n", b"0\r\nX-T: a\x01b\r\n\r\n",
        ] {
            let mut copy = inp.to_vec();
            assert_eq!(decode_secure_chunked_in_place(&mut copy, &strict).unwrap_err(), pull_full(inp, strict).unwrap_err());
        }
        let mut ab = abusive_chunks(150);
        assert_eq!(decode_secure_chunked_in_place(&mut ab, &strict).unwrap_err(), SecureBodyError::OverheadTooLarge);

        // SecureCloseDelimitedDecoder & finish_eof on all concrete decoders.
        let mut scd = SecureCloseDelimitedDecoder::new(SecureBodyConfig::new().with_max_body(6));
        assert!(!scd.is_done());
        assert_eq!(scd.step(b"").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(scd.step(b"abcd").unwrap(), Step::Data { data: b"abcd", consumed: 4 });
        assert_eq!(scd.total_decoded(), 4);
        assert_eq!(scd.step(b"efg").unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(scd.step(b"ef").unwrap(), Step::Data { data: b"ef", consumed: 2 });
        assert_eq!(scd.finish_eof(), Ok(()));
        assert!(scd.is_done());
        assert_eq!(scd.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });
        scd.reset();
        assert!(!scd.is_done() && scd.total_decoded() == 0);
        assert_eq!(scd.step(b"123456").unwrap(), Step::Data { data: b"123456", consumed: 6 });
        assert_eq!(scd.step(b"7").unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(scd.finish_eof(), Ok(()));

        // Concrete resets: SecureClDecoder, SecureChunkedDecoder, SecureInPlaceChunkedDecoder.
        let c16 = SecureBodyConfig::new().with_max_body(16).with_strict_no_underscores(true);
        let mut scl = SecureClDecoder::new(5, c16).unwrap();
        assert_eq!(scl.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(scl.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        scl.reset(4, c16).unwrap();
        assert_eq!((scl.remaining(), scl.total_decoded()), (4, 0));
        assert_eq!(scl.step(b"test").unwrap(), Step::Data { data: b"test", consumed: 4 });
        assert_eq!(scl.finish_eof(), Ok(()));
        assert_eq!(scl.reset(17, c16).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert!(scl.is_done() && scl.remaining() == 0 && scl.total_decoded() == 0);
        assert_eq!(scl.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });

        let mut sch = SecureChunkedDecoder::new(c16);
        assert_eq!(sch.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(sch.step(b"4\r\nabcd\r\n").unwrap(), Step::Data { data: b"abcd", consumed: 9 });
        assert_eq!(sch.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(sch.step(b"0\r\nContent-Length: 4\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader);
        sch.reset();
        assert!(!sch.is_done() && sch.total_decoded() == 0 && sch.total_read() == 0);
        assert_eq!(sch.step(b"0\r\nX_Under: 1\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore);
        sch.reset();
        assert_eq!(sch.step(b"3\r\nfoo\r\n").unwrap(), Step::Data { data: b"foo", consumed: 8 });
        assert_eq!(sch.step(b"0\r\nX-B: 2\r\n\r\n").unwrap(), Step::End { trailers: b"X-B: 2\r\n", consumed: 13 });
        assert_eq!(sch.finish_eof(), Ok(()));

        let mut sip = SecureInPlaceChunkedDecoder::new(c16);
        assert_eq!(sip.finish_eof(), Err(SecureBodyError::Incomplete));
        let mut b1 = b"4\r\nabcd\r\n".to_vec();
        assert_eq!(sip.step(&mut b1).unwrap(), InPlaceStep::Incomplete { written: 4, consumed: 9 });
        assert_eq!(sip.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(sip.step(&mut b"0\r\nContent-Length: 1\r\n\r\n".to_vec()).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        sip.reset();
        assert!(!sip.is_done() && sip.total_decoded() == 0 && sip.total_read() == 0);
        assert_eq!(sip.step(&mut b"0\r\nX_Under: 1\r\n\r\n".to_vec()).unwrap_err(), SecureBodyError::TrailerUnderscore);
        sip.reset();
        let mut good = b"4\r\ntest\r\n0\r\nX-T: v\r\n\r\n".to_vec();
        assert_eq!(sip.step(&mut good).unwrap(), InPlaceStep::End { written: 4, consumed: good.len(), trailers_start: 12, trailers_end: 20 });
        assert_eq!((&good[..4], &good[12..20], sip.finish_eof()), (b"test".as_slice(), b"X-T: v\r\n".as_slice(), Ok(())));
    }

    #[test]
    fn secure_body_decoder_parity_constructors_and_all_16_resets() {
        let c = SecureBodyConfig::new().with_max_body(1024);
        let mut nb = SecureBodyDecoder::new(SecureFraming::NoBody, c).unwrap();
        assert!(nb.framing() == SecureFraming::NoBody && nb.config() == c && nb.is_done() && nb.total_decoded() == 0 && nb.finish_eof() == Ok(()));
        assert_eq!(nb.step(b"PIPELINED").unwrap(), Step::End { trailers: &[], consumed: 0 });

        let (cl_wire, ch_wire, cd_wire) = (b"hello worldPIPELINED", b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: ok\r\n\r\nNEXT", b"secure-eof-body");
        for rs in [1usize, 3, 7, cl_wire.len()] {
            let mut ud = SecureBodyDecoder::new(SecureFraming::ContentLength(11), c).unwrap();
            assert_eq!(drive_secure_unified(&mut ud, cl_wire, rs, false).unwrap(), (b"hello world".to_vec(), 11, vec![]));
            assert_eq!(ud.framing(), SecureFraming::ContentLength(11));
        }
        for rs in [1usize, 2, 5, 13, ch_wire.len()] {
            let mut ud = SecureBodyDecoder::new(SecureFraming::Chunked, c).unwrap();
            assert_eq!(drive_secure_unified(&mut ud, ch_wire, rs, false).unwrap(), drive_secure_chunked(ch_wire, c, rs).unwrap());
        }
        for rs in [1usize, 4, cd_wire.len()] {
            let mut ud = SecureBodyDecoder::new(SecureFraming::CloseDelimited, c).unwrap();
            assert_eq!(drive_secure_unified(&mut ud, cd_wire, rs, true).unwrap(), (cd_wire.to_vec(), cd_wire.len(), vec![]));
        }

        let (req, tiny) = (mk_req_outcome(Some(5), false), SecureBodyConfig::new().with_max_body(4));
        let mut d_req = SecureBodyDecoder::from_secure_outcome(&req, c).unwrap();
        assert_eq!((d_req.framing(), drive_secure_unified(&mut d_req, b"hello", 2, false).unwrap().0), (SecureFraming::ContentLength(5), b"hello".to_vec()));
        assert_eq!(SecureBodyDecoder::from_secure_outcome(&req, tiny).unwrap_err(), SecureBodyError::BodyTooLarge);
        let resp_ch = mk_resp_outcome(200, None, true);
        assert_eq!(SecureBodyDecoder::from_secure_response_outcome(&resp_ch, c).unwrap().framing(), SecureFraming::Chunked);
        let d_head = SecureBodyDecoder::from_secure_response_outcome_for_method(&resp_ch, RequestMethod::Head, c).unwrap();
        assert!(d_head.framing() == SecureFraming::NoBody && d_head.is_done());
        assert_eq!(SecureBodyDecoder::from_secure_response_outcome(&mk_resp_outcome(200, Some(5), true), c).unwrap_err(), SecureBodyError::FramingConflict);
        assert_eq!(SecureBodyDecoder::from_secure_response_outcome_for_method(&mk_resp_outcome(200, Some(10), false), RequestMethod::Other, tiny).unwrap_err(), SecureBodyError::BodyTooLarge);

        // All 16 (from -> to) reset transitions and error recovery.
        let rc = SecureBodyConfig::new().with_max_body(32).with_strict_no_underscores(true);
        let modes = [SecureFraming::NoBody, SecureFraming::ContentLength(5), SecureFraming::Chunked, SecureFraming::CloseDelimited];
        let run_mode = |d: &mut SecureBodyDecoder, f: SecureFraming| {
            assert_eq!((d.framing(), d.config(), d.total_decoded()), (f, rc, 0));
            match f {
                SecureFraming::NoBody => { assert!(d.is_done() && d.finish_eof() == Ok(())); assert_eq!(d.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 }); }
                SecureFraming::ContentLength(5) => { assert!(!d.is_done()); assert_eq!(drive_secure_unified(d, b"helloNEXT", 2, false).unwrap(), (b"hello".to_vec(), 5, vec![])); }
                SecureFraming::Chunked => { assert!(!d.is_done()); assert_eq!(drive_secure_unified(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nNEXT", 3, false).unwrap(), (b"abc".to_vec(), 21, b"X-T: 1\r\n".to_vec())); }
                SecureFraming::CloseDelimited => { assert!(!d.is_done()); assert_eq!(drive_secure_unified(d, b"closebody", 4, true).unwrap(), (b"closebody".to_vec(), 9, vec![])); }
                _ => unreachable!(),
            }
        };
        for &from in &modes {
            for &to in &modes {
                let mut d = SecureBodyDecoder::new(from, rc).unwrap();
                run_mode(&mut d, from);
                d.reset(to).unwrap();
                run_mode(&mut d, to);
            }
        }
        let mut d = SecureBodyDecoder::new(SecureFraming::Chunked, rc).unwrap();
        assert_eq!(d.step(b"3\r\nabc\r\n").unwrap(), Step::Data { data: b"abc", consumed: 8 });
        assert_eq!(d.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(d.step(b"0\r\nX_Bad: 1\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore);
        assert_eq!(d.reset(SecureFraming::ContentLength(33)).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert!(d.framing() == SecureFraming::NoBody && d.total_decoded() == 0 && d.is_done() && d.config() == rc);
        assert_eq!(d.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });
        d.reset(SecureFraming::ContentLength(10)).unwrap();
        assert_eq!(d.step(b"1234").unwrap(), Step::Data { data: b"1234", consumed: 4 });
        assert_eq!(d.reset(SecureFraming::ContentLength(99)).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert!(d.framing() == SecureFraming::NoBody && d.total_decoded() == 0 && d.is_done());
        d.reset(SecureFraming::Chunked).unwrap();
        assert_eq!(d.step(b"0\r\nX_Still_Bad: 1\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore);
        d.reset(SecureFraming::Chunked).unwrap();
        assert_eq!(drive_secure_unified(&mut d, b"4\r\ngood\r\n0\r\nX-Ok: yes\r\n\r\n", 5, false).unwrap(), (b"good".to_vec(), 25, b"X-Ok: yes\r\n".to_vec()));
    }

    #[test]
    fn secure_extensions_5_to_8_digit_sizes_prime_windows_and_cwe444() {
        let c4 = SecureBodyConfig::new().with_max_body(4 * 1024 * 1024);
        for wire in [b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(), b"5;ext=val;flag\r\nhello\r\n0;done=1\r\n\r\n", b"5 ;k=\"a;b\"\r\nhello\r\n0\r\n\r\n", b"5\t;k=\tv\r\nhello\r\n0\r\n\r\n"] {
            let mut out = Vec::new();
            assert_eq!(decode_secure_chunked_with(wire, &c4, |s| out.extend_from_slice(s)).unwrap(), wire.len());
            assert_eq!(out, b"hello");
            assert_eq!(drive_secure_chunked(wire, c4, 3).unwrap().0, b"hello");
        }
        for &(hex, sz, win) in &[
            (b"10000".as_slice(), 0x10000usize, 4096usize), (b"40000", 0x40000, 16384),
            (b"100000", 0x100000, 65536), (b"0010000", 0x10000, 7919), (b"00010000", 0x10000, 13107),
        ] {
            let payload: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
            let wire = [hex, b"\r\n", &payload, b"\r\n0\r\nX-Sz: ok\r\n\r\n"].concat();
            let mut eager_out = Vec::with_capacity(sz);
            let dec = decode_secure_chunked_with_trailers(&wire, &c4, |s| eager_out.extend_from_slice(s)).unwrap();
            assert_eq!((dec.consumed, dec.trailers, &eager_out), (wire.len(), b"X-Sz: ok\r\n".as_slice(), &payload));
            assert_eq!(drive_secure_chunked(&wire, c4, win).unwrap(), (payload.clone(), wire.len(), b"X-Sz: ok\r\n".to_vec()));
            let mut ip = wire.clone();
            let ip_res = decode_secure_chunked_in_place(&mut ip, &c4).unwrap();
            assert_eq!((ip_res.consumed, ip_res.body(&ip), ip_res.trailers(&ip)), (wire.len(), payload.as_slice(), b"X-Sz: ok\r\n".as_slice()));
        }

        // Prime & small split-buffer windows across all 5 secure decoders.
        let c = cfg();
        let ch_wire = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
        let (exp_ch, exp_n, exp_t) = (b"hello0123456789abcdef".to_vec(), ch_wire.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
        let exp_ch = [exp_ch.as_slice(), b"!"].concat();
        let (cl_wire, cl_len, close_wire) = (b"0123456789abcdefghijklmnopqrstuvwxyzTRAILING", 36u64, b"secure-close-delimited-streaming-payload-0123");
        for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
            assert_eq!(drive_secure_chunked(ch_wire, c, win).unwrap(), (exp_ch.clone(), exp_n, exp_t.clone()));
            assert_eq!(drive_in_place(ch_wire, c, win).unwrap(), (exp_ch.clone(), exp_n, exp_t.clone()));
            let (mut cl, mut cl_out, mut pos) = (SecureClDecoder::new(cl_len, c).unwrap(), Vec::new(), 0usize);
            loop {
                match cl.step(&cl_wire[pos..(pos + win).min(cl_wire.len())]).unwrap() {
                    Step::Data { data, consumed } => { cl_out.extend_from_slice(data); pos += consumed; }
                    Step::End { trailers, consumed } => { assert!(trailers.is_empty()); pos += consumed; break; }
                    Step::Incomplete { consumed } => pos += consumed,
                }
            }
            assert_eq!((cl_out.as_slice(), pos, cl.finish_eof()), (&cl_wire[..36], 36, Ok(())));
            let (mut cd, mut cd_out, mut cpos) = (SecureCloseDelimitedDecoder::new(c), Vec::new(), 0usize);
            while cpos < close_wire.len() {
                if let Step::Data { data, consumed } = cd.step(&close_wire[cpos..(cpos + win).min(close_wire.len())]).unwrap() { cd_out.extend_from_slice(data); cpos += consumed; } else { panic!(); }
            }
            assert_eq!((cd.finish_eof(), cd.step(b"").unwrap(), cd_out.as_slice()), (Ok(()), Step::End { trailers: &[], consumed: 0 }, close_wire.as_slice()));
            assert_eq!(drive_secure_unified(&mut SecureBodyDecoder::new(SecureFraming::Chunked, c).unwrap(), ch_wire, win, false).unwrap(), (exp_ch.clone(), exp_n, exp_t.clone()));
            assert_eq!(drive_secure_unified(&mut SecureBodyDecoder::new(SecureFraming::ContentLength(cl_len), c).unwrap(), cl_wire, win, false).unwrap(), (cl_wire[..36].to_vec(), 36, vec![]));
            assert_eq!(drive_secure_unified(&mut SecureBodyDecoder::new(SecureFraming::CloseDelimited, c).unwrap(), close_wire, win, true).unwrap(), (close_wire.to_vec(), close_wire.len(), vec![]));
        }

        // CWE-444 smuggling / desync boundaries across all 6 secure decode paths.
        for &(wire, expected) in &[
            (b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), SecureBodyError::MalformedChunkSize),
            (b"-0\r\n\r\n", SecureBodyError::MalformedChunkSize), (b"+5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"+0\r\n\r\n", SecureBodyError::MalformedChunkSize), (b" 5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"\t5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize), (b"0x5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"\r\n", SecureBodyError::MalformedChunkSize), (b"10000000000000000\r\n", SecureBodyError::ChunkSizeOverflow),
            (b"00000000000000001\r\n", SecureBodyError::ChunkSizeOverflow), (b"ffffffffffffffff0\r\n", SecureBodyError::ChunkSizeOverflow),
            (b"5\r\nhello0\r\n\r\n", SecureBodyError::MissingChunkTerminator), (b"5\r\nhello\n0\r\n\r\n", SecureBodyError::MissingChunkTerminator),
            (b"5\r\nhello\rX0\r\n\r\n", SecureBodyError::MissingChunkTerminator),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nContent-Length: 42\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nHost: smuggled.local\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nTransfer_Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nContent_Length: 42\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nH_o_s_t: smuggled.local\r\n\r\n", SecureBodyError::TrailerFramingHeader),
        ] {
            assert_eq!(decode_secure_chunked_with(wire, &c, |_| {}).unwrap_err(), expected, "{wire:?}");
            assert_eq!(decode_secure_chunked_with_trailers(wire, &c, |_| {}).unwrap_err(), expected, "{wire:?}");
            assert_eq!(pull_full(wire, c).unwrap_err(), expected, "{wire:?}");
            assert_eq!(pull_bytewise(wire, c).unwrap_err(), expected, "{wire:?}");
            assert_eq!(decode_secure_chunked_in_place(&mut wire.to_vec(), &c).unwrap_err(), expected, "{wire:?}");
            assert_eq!(drive_secure_unified(&mut SecureBodyDecoder::new(SecureFraming::Chunked, c).unwrap(), wire, usize::MAX, false).unwrap_err(), expected, "{wire:?}");
        }
        let lenient_u = SecureBodyConfig::new().with_strict_no_underscores(false);
        for raw in [b"Transfer-Encoding: chunked\r\n".as_slice(), b"Content-Length: 0\r\n", b"Host: a.test\r\n", b"Transfer_Encoding: chunked\r\n", b"Content_Length: 0\r\n", b"H_o_s_t: a.test\r\n"] {
            assert_eq!(validate_trailers(raw, &lenient_u).unwrap_err(), SecureBodyError::TrailerFramingHeader);
            assert_eq!(SecureTrailerIter::new(raw, lenient_u).next().unwrap().unwrap_err(), SecureBodyError::TrailerFramingHeader);
        }
        // One-shot vs streaming secure in-place parity across >= 100 KiB checked driver, trailers, and pipelined bytes.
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
        let big_res = decode_secure_chunked_in_place(&mut big_ip, &c).unwrap();
        assert_eq!((big_res.body(&big_ip), big_res.trailers(&big_ip), big_res.remaining(&big_ip)), (big_exp.as_slice(), b"X-Big: ok\r\n".as_slice(), b"PIPE".as_slice()));
        assert_eq!(drive_in_place(&big, c, 4096).unwrap(), (big_exp, big_res.consumed, b"X-Big: ok\r\n".to_vec()));
    }
}
