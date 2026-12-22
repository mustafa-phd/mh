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
use marbhttp_body::{BodyError, ChunkedPullCore, ClDecoder, CloseDelimitedDecoder, CrlfError, TrailerBlockOutcome, consume_crlf, decode_chunked_driver_parts, decode_chunked_driver_parts_checked, decode_cl, overhead_exceeded, overhead_exceeded_slow, scan_trailer_block, trim_ows};
use marbhttp_header_secure::_swar::{NAME_HOST, is_content_length_14, is_transfer_encoding_17, swar_alnum_hyphen_masked, word_has_mask};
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

/// Cold scalar fallback for trailer lines that hit non-`[A-Za-z0-9-]` name
/// bytes, missing/leading colons, >256-byte names, `< 8`-byte remaining buffer
/// tails, non-CRLF line endings, or `max_trailer_line` boundaries. Preserves
/// exact `SecureBodyError` precedence.
#[cold]
#[inline(never)]
fn scan_and_validate_trailer_line_slow(s: &[u8], config: &SecureBodyConfig) -> Result<(usize, usize, usize), SecureBodyError> {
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
    Ok((colon_pos, eol, consumed))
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

/// Two-phase bounded SWAR + auto-vectorizable 16-byte scan and validation of
/// one trailer line starting at the beginning of `s`:
/// 1. Name-scan 8-byte SWAR loop locates `:` or `CR`/`LF` while
///    validating each name word in-flight via `swar_alnum_hyphen_masked`
///    (covering all 1..=256-byte `[A-Za-z0-9-]` names with no spills).
/// 2. Value-scan skips 16-byte printable-ASCII blocks via a tight
///    auto-vectorizable loop, then finishes with an 8-byte SWAR loop to
///    locate `CR`/`LF` and flag non-printable/control bytes.
///
/// Returns `Ok((colon, eol, consumed))` on a valid line,
/// `Err(SecureBodyError::Incomplete)` if the line has no terminator within the
/// available buffer while still within `max_trailer_line`, or another `Err`
/// immediately on any syntax or security violation.
#[inline]
fn scan_and_validate_trailer_line_parts(s: &[u8], count: usize, config: &SecureBodyConfig) -> Result<(usize, usize, usize), SecureBodyError> {
    if count > config.max_trailers { return Err(SecureBodyError::MalformedTrailer); }
    let scan_end = s.len().min(config.max_trailer_line);
    let (chunks, _) = s[..scan_end].as_chunks::<8>();

    // Phase 1: name-scan 8-byte SWAR loop. Every word where all 8 bytes are
    // in `[A-Za-z0-9-]` is guaranteed free of ':', '\r', '\n', and '_'.
    let mut idx = 0usize;
    while idx < chunks.len() {
        let w = u64::from_le_bytes(chunks[idx]);
        if !swar_alnum_hyphen_masked(w, SWAR_HI) {
            break;
        }
        idx += 1;
    }
    if idx >= chunks.len() {
        return scan_and_validate_trailer_line_slow(s, config);
    }

    // Inspect the first non-alnum-hyphen word: on the fast path it contains ':'.
    let w = u64::from_le_bytes(chunks[idx]);
    let cm = word_has_mask(w, b':');
    let crlf = word_has_mask(w, b'\r') | word_has_mask(w, b'\n');
    if cm == 0 || (crlf != 0 && crlf.trailing_zeros() < cm.trailing_zeros()) {
        return scan_and_validate_trailer_line_slow(s, config);
    }
    let col_in_w = (cm.trailing_zeros() >> 3) as usize;
    let colon = idx * 8 + col_in_w;
    if colon == 0 || colon > 256 {
        return scan_and_validate_trailer_line_slow(s, config);
    }
    if col_in_w > 0 {
        let name_mask = (1u64 << (col_in_w * 8)) - 1;
        if !swar_alnum_hyphen_masked(w & name_mask, name_mask & SWAR_HI) {
            return scan_and_validate_trailer_line_slow(s, config);
        }
    }

    // Check value bytes in the colon word and transition to Phase 2 if EOL not yet seen.
    let mut bad_ctrl: u64 = 0;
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
        // Phase 2a: tight 16-byte auto-vectorizable fast-skip for long printable-ASCII values.
        let mut off = (idx + 1) * 8;
        let (vchunks16, _) = s[off..scan_end].as_chunks::<16>();
        for chunk16 in vchunks16 {
            let mut any_ctrl = false;
            for &b in chunk16 {
                any_ctrl |= b.wrapping_sub(0x20) >= 0x5F;
            }
            if any_ctrl {
                break;
            }
            off += 16;
        }
        // Phase 2b: tight value-only 8-byte SWAR loop to pinpoint EOL and suspect bytes.
        let (vchunks8, _) = s[off..scan_end].as_chunks::<8>();
        let mut found = usize::MAX;
        for chunk in vchunks8 {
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
                return scan_and_validate_trailer_line_slow(s, config);
            }
            found = tail_eol;
        }
        found
    };

    if eol + 1 >= s.len() || s[eol] != b'\r' || s[eol + 1] != b'\n' {
        return scan_and_validate_trailer_line_slow(s, config);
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
    Ok((colon, eol, eol + 2))
}

#[inline(always)]
fn scan_and_validate_trailer_line(s: &[u8], count: usize, config: &SecureBodyConfig) -> Result<usize, SecureBodyError> {
    scan_and_validate_trailer_line_parts(s, count, config).map(|(_, _, consumed)| consumed)
}

/// Zero-allocation iterator over a raw HTTP trailer block (such as
/// [`DecodedChunked::trailers`] or [`Step::End::trailers`]) with full
/// [`SecureBodyConfig`] validation.
///
/// Enforces every security rule of [`validate_trailers`] (forbidden framing
/// headers including underscore-obscured forms, `strict_no_underscores`,
/// `tchar` names, obs-fold rejection, control-free values, `max_trailers`,
/// `max_trailer_line`, and `strict_crlf`) and trims leading/trailing `SP` and
/// `HTAB` (OWS) from each trailer value.
#[derive(Clone, Debug)]
pub struct SecureTrailerIter<'a> {
    raw: &'a [u8],
    pos: usize,
    count: usize,
    config: SecureBodyConfig,
    done: bool,
}
impl<'a> SecureTrailerIter<'a> {
    /// Creates a new secure trailer iterator over `raw`.
    #[inline(always)]
    pub const fn new(raw: &'a [u8], config: SecureBodyConfig) -> Self {
        SecureTrailerIter {
            raw,
            pos: 0,
            count: 0,
            config,
            done: false,
        }
    }
}
impl<'a> Iterator for SecureTrailerIter<'a> {
    type Item = Result<Trailer<'a>, SecureBodyError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.pos >= self.raw.len() {
            self.done = true;
            return None;
        }
        let line = &self.raw[self.pos..];
        let (colon, eol, consumed) = match scan_and_validate_trailer_line_parts(line, self.count + 1, &self.config) {
            Ok(parts) => parts,
            Err(SecureBodyError::Incomplete) => {
                self.done = true;
                return Some(Err(SecureBodyError::MalformedTrailer));
            }
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };
        self.count += 1;
        let name = &line[..colon];
        let value = trim_ows(&line[colon + 1..eol]);
        self.pos += consumed;
        Some(Ok(Trailer { name, value }))
    }
}
impl core::iter::FusedIterator for SecureTrailerIter<'_> {}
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
/// Cold path for non-empty trailers (or non-CRLF trailer block
/// terminator) after the `0\r\n` last chunk. Single-pass bounded
/// scan that enforces `max_trailers` and `max_trailer_line` on
/// the fly without pre-scanning.
#[cold]
#[inline(never)]
fn decode_trailers_with_slice_slow<'a>(buf: &'a [u8], pos: usize, config: &SecureBodyConfig, total_decoded: u64) -> Result<DecodedChunked<'a>, SecureBodyError> {
    match scan_trailer_block(buf, pos, 0, config.strict_crlf, |p, next_count| {
        match scan_and_validate_trailer_line(&buf[p..], next_count, config) {
            Ok(consumed) => {
                let next_p = p + consumed;
                if next_p >= 102_400 && overhead_exceeded(next_p as u64, total_decoded) {
                    return Err(SecureBodyError::OverheadTooLarge);
                }
                Ok(Some(next_p))
            }
            Err(SecureBodyError::Incomplete) => Ok(None),
            Err(e) => Err(e),
        }
    })? {
        TrailerBlockOutcome::Done { trailers_end, consumed } => {
            if consumed >= 102_400 && overhead_exceeded(consumed as u64, total_decoded) {
                return Err(SecureBodyError::OverheadTooLarge);
            }
            Ok(DecodedChunked { consumed, trailers: &buf[pos..trailers_end] })
        }
        TrailerBlockOutcome::Incomplete { .. } => {
            if buf.len() >= 102_400 && overhead_exceeded(buf.len() as u64, total_decoded) {
                Err(SecureBodyError::OverheadTooLarge)
            } else {
                Err(SecureBodyError::Incomplete)
            }
        }
    }
}
#[cold]
#[inline(never)]
fn decode_trailers_slow(buf: &[u8], pos: usize, config: &SecureBodyConfig, total_decoded: u64) -> Result<usize, SecureBodyError> {
    decode_trailers_with_slice_slow(buf, pos, config, total_decoded).map(|d| d.consumed)
}
/// Eager secure chunked decode: calls `f` once per chunk-data
/// slice, validates trailers at the last chunk, returns total
/// consumed. Trailer errors surface only after all data
/// frames are valid; a chunk-size/extension/terminator error
/// surfaces before any trailer is examined (precedence:
/// errors in byte order win).
#[inline]
pub fn decode_secure_chunked_with<F: FnMut(&[u8])>(buf: &[u8], config: &SecureBodyConfig, f: F) -> Result<usize, SecureBodyError> {
    if buf.len() < 102_400 {
        decode_chunked_driver_parts::<false, usize, SecureBodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| end,
            |b, pos, total| decode_trailers_slow(b, pos, config, total),
        )
    } else {
        decode_chunked_driver_parts_checked::<usize, SecureBodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| end,
            |b, pos, total| decode_trailers_slow(b, pos, config, total),
        )
    }
}
/// Eager secure chunked decode returning both the total `consumed` byte count
/// and the validated raw `trailers` block slice (excluding the final blank
/// line).
///
/// Pass the returned [`DecodedChunked::trailers`] slice into
/// [`SecureTrailerIter::new`] to iterate OWS-trimmed `(name, value)` pairs
/// without heap allocation.
#[inline]
pub fn decode_secure_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(
    buf: &'a [u8],
    config: &SecureBodyConfig,
    f: F,
) -> Result<DecodedChunked<'a>, SecureBodyError> {
    if buf.len() < 102_400 {
        decode_chunked_driver_parts::<false, DecodedChunked<'a>, SecureBodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| DecodedChunked { consumed: end, trailers: &[] },
            |b, pos, total| decode_trailers_with_slice_slow(b, pos, config, total),
        )
    } else {
        decode_chunked_driver_parts_checked::<DecodedChunked<'a>, SecureBodyError, _, _, _>(
            buf,
            config.max_body,
            config.max_extension,
            config.strict_crlf,
            f,
            |end| DecodedChunked { consumed: end, trailers: &[] },
            |b, pos, total| decode_trailers_with_slice_slow(b, pos, config, total),
        )
    }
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
    inner: ClDecoder,
}
impl SecureClDecoder {
    #[inline(always)]
    pub fn new(content_length: u64, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        Ok(SecureClDecoder { inner: ClDecoder::new(content_length, config.to_body_config()).map_err(SecureBodyError::from)? })
    }
    /// Resets the decoder for a new `Content-Length` message, enforcing
    /// `config.max_body`. On [`SecureBodyError::BodyTooLarge`], clears all
    /// prior message counters so no stale bytes or counts leak.
    #[inline(always)]
    pub fn reset(&mut self, content_length: u64, config: SecureBodyConfig) -> Result<(), SecureBodyError> {
        self.inner.reset(content_length, config.to_body_config()).map_err(SecureBodyError::from)
    }
    #[inline(always)]
    pub fn remaining(&self) -> u64 { self.inner.remaining() }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 { self.inner.total_decoded() }
    #[inline(always)]
    pub fn is_done(&self) -> bool { self.inner.is_done() }
    /// Validates transport EOF: returns `Ok(())` only when all `content_length`
    /// bytes have been decoded, or `Err(SecureBodyError::Incomplete)` on
    /// premature EOF.
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), SecureBodyError> {
        self.inner.finish_eof().map_err(SecureBodyError::from)
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize { self.inner.advance_len() }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> {
        self.inner.next_frame_inner(buf).map_err(SecureBodyError::from)
    }
    /// Explicit-advance pull decoding step. Returns `Step::Data`, `Step::End`,
    /// or `Step::Incomplete`, each carrying the exact `consumed` byte count to
    /// advance the input cursor by.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        self.inner.step(buf).map_err(SecureBodyError::from)
    }
}

/// Zero-copy streaming decoder for close-delimited secure HTTP response bodies
/// ([`SecureFraming::CloseDelimited`]).
///
/// Yields zero-copy [`Step::Data`] slices until transport EOF, enforces
/// `config.max_body` (`SecureBodyError::BodyTooLarge`), and completes cleanly
/// on [`Self::finish_eof`].
#[derive(Clone, Debug)]
pub struct SecureCloseDelimitedDecoder {
    inner: CloseDelimitedDecoder,
}
impl SecureCloseDelimitedDecoder {
    #[inline(always)]
    pub const fn new(config: SecureBodyConfig) -> Self {
        SecureCloseDelimitedDecoder {
            inner: CloseDelimitedDecoder::new(config.to_body_config()),
        }
    }
    /// Resets the decoder to the start of a new close-delimited body while
    /// preserving `max_body`.
    #[inline(always)]
    pub fn reset(&mut self) {
        self.inner.reset();
    }
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 { self.inner.total_decoded() }
    #[inline(always)]
    pub const fn is_done(&self) -> bool { self.inner.is_done() }
    /// Marks transport EOF so the close-delimited body completes cleanly.
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), SecureBodyError> {
        self.inner.finish_eof().map_err(SecureBodyError::from)
    }
    /// Explicit-advance pull decoding step.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        self.inner.step(buf).map_err(SecureBodyError::from)
    }
}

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
    core: ChunkedPullCore,
    strict_no_underscores: bool,
}
impl SecureChunkedDecoder {
    #[inline(always)]
    pub fn new(config: SecureBodyConfig) -> Self {
        SecureChunkedDecoder {
            core: ChunkedPullCore::new(config.to_body_config()),
            strict_no_underscores: config.strict_no_underscores,
        }
    }
    /// Resets the decoder to the start of a new chunked message while
    /// preserving its [`SecureBodyConfig`].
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
    /// `Err(SecureBodyError::Incomplete)` on premature EOF.
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), SecureBodyError> {
        if self.is_done() { Ok(()) } else { Err(SecureBodyError::Incomplete) }
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize { self.core.advance }

    #[inline(always)]
    fn save_trailer_incomplete(core: &mut ChunkedPullCore, buf_len: usize, tstart: usize, p: usize, count: usize) -> SecureBodyError {
        core.trailer_cursor = p - tstart;
        core.trailer_count = count;
        core.advance = tstart;
        core.read += tstart as u64;
        let seen = core.read.saturating_add((buf_len - tstart) as u64);
        if seen >= 102_400 && overhead_exceeded_slow(seen, core.total) {
            return SecureBodyError::OverheadTooLarge;
        }
        SecureBodyError::Incomplete
    }

    #[cold]
    #[inline(never)]
    fn decode_trailers_slow<'a>(strict_no_underscores: bool, core: &mut ChunkedPullCore, buf: &'a [u8], tstart: usize) -> Result<&'a [u8], SecureBodyError> {
        let config = SecureBodyConfig {
            max_body: core.config.max_body,
            max_extension: core.config.max_extension,
            strict_crlf: core.config.strict_crlf,
            strict_no_underscores,
            max_trailers: core.config.max_trailers,
            max_trailer_line: core.config.max_trailer_line,
        };
        let (core_read, core_total) = (core.read, core.total);
        match scan_trailer_block(buf, tstart.saturating_add(core.trailer_cursor), core.trailer_count, config.strict_crlf, |p, next_count| {
            match scan_and_validate_trailer_line(&buf[p..], next_count, &config) {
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
            TrailerBlockOutcome::Incomplete { p, count } => Err(Self::save_trailer_incomplete(core, buf.len(), tstart, p, count)),
        }
    }

    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> {
        let strict = self.strict_no_underscores;
        self.core.next_frame_with(buf, |core, b, tstart| Self::decode_trailers_slow(strict, core, b, tstart))
    }
    /// Explicit-advance pull decoding step. Returns `Step::Data`, `Step::End`,
    /// or `Step::Incomplete`, each carrying the exact `consumed` byte count to
    /// advance the input cursor by. Fatal protocol and trailer policy errors
    /// return `Err`.
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        let strict = self.strict_no_underscores;
        self.core.step_with(buf, |core, b, tstart| Self::decode_trailers_slow(strict, core, b, tstart))
    }
}

/// Stateful, zero-allocation, `#![forbid(unsafe_code)]` in-place secure
/// chunked decoder.
///
/// Compacts decoded chunk payloads to the front of the caller's `&mut [u8]`
/// buffer via safe [`slice::copy_within`] while enforcing all
/// [`SecureBodyConfig`] limits and trailer security rules (framing headers,
/// underscore policy, `tchar` names, obs-fold rejection, control-free values,
/// and overhead guard). Raw trailers (`&buf[trailers_start..trailers_end]`)
/// and pipelined trailing bytes (`&buf[consumed..]`) remain intact.
#[derive(Clone, Debug)]
pub struct SecureInPlaceChunkedDecoder {
    core: ChunkedPullCore,
    strict_no_underscores: bool,
}
impl SecureInPlaceChunkedDecoder {
    #[inline(always)]
    pub fn new(config: SecureBodyConfig) -> Self {
        SecureInPlaceChunkedDecoder {
            core: ChunkedPullCore::new(config.to_body_config()),
            strict_no_underscores: config.strict_no_underscores,
        }
    }
    /// Resets the decoder to the start of a new chunked message while
    /// preserving its [`SecureBodyConfig`].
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
    /// complete, or `Err(SecureBodyError::Incomplete)` on premature EOF.
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), SecureBodyError> {
        if self.is_done() { Ok(()) } else { Err(SecureBodyError::Incomplete) }
    }
    /// Advances decoding across `buf`, compacting all available chunk payloads
    /// into `&buf[..written]` and returning exact `written` and `consumed`
    /// counts.
    #[inline]
    pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, SecureBodyError> {
        let strict = self.strict_no_underscores;
        self.core.in_place_step_with(buf, |core, slice, tstart| {
            SecureChunkedDecoder::decode_trailers_slow(strict, core, slice, tstart).map(<[u8]>::len)
        })
    }
}

/// One-shot in-place secure chunked decoder for a buffered `&mut [u8]` slice.
///
/// Compacts chunk payloads into `&buf[..decoded_len]` via safe
/// [`slice::copy_within`], validates framing and trailers against `config`,
/// and keeps both the raw trailer block (`&buf[trailers_start..trailers_end]`)
/// and any pipelined bytes (`&buf[consumed..]`) intact.
#[inline]
pub fn decode_secure_chunked_in_place(buf: &mut [u8], config: &SecureBodyConfig) -> Result<InPlaceDecoded, SecureBodyError> {
    let mut decoder = SecureInPlaceChunkedDecoder::new(*config);
    match decoder.step(buf)? {
        InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok(InPlaceDecoded {
            decoded_len: written,
            consumed,
            trailers_start,
            trailers_end,
        }),
        InPlaceStep::Incomplete { .. } => Err(SecureBodyError::Incomplete),
    }
}

#[derive(Clone, Debug)]
enum SecureBodyDecoderInner {
    NoBody,
    ContentLength(SecureClDecoder),
    Chunked(SecureChunkedDecoder),
    CloseDelimited(SecureCloseDelimitedDecoder),
}

/// Unified, stack-allocated streaming secure HTTP/1.1 body decoder supporting
/// all four [`SecureFraming`] modes (`NoBody`, `ContentLength`, `Chunked`,
/// `CloseDelimited`) with config-preserving [`Self::reset`] for keep-alive
/// connection reuse.
#[derive(Clone, Debug)]
pub struct SecureBodyDecoder {
    config: SecureBodyConfig,
    inner: SecureBodyDecoderInner,
}
impl SecureBodyDecoder {
    /// Constructs a unified secure decoder for `framing` with limits and
    /// policy from `config`. Rejects `SecureFraming::ContentLength(n)` when
    /// `n > config.max_body` with [`SecureBodyError::BodyTooLarge`].
    #[inline]
    pub fn new(framing: SecureFraming, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        let inner = match framing {
            SecureFraming::NoBody => SecureBodyDecoderInner::NoBody,
            SecureFraming::ContentLength(len) => SecureBodyDecoderInner::ContentLength(SecureClDecoder::new(len, config)?),
            SecureFraming::Chunked => SecureBodyDecoderInner::Chunked(SecureChunkedDecoder::new(config)),
            SecureFraming::CloseDelimited => SecureBodyDecoderInner::CloseDelimited(SecureCloseDelimitedDecoder::new(config)),
        };
        Ok(SecureBodyDecoder { config, inner })
    }
    /// Constructs a unified secure decoder directly from a [`SecureOutcome`].
    #[inline]
    pub fn from_secure_outcome(
        outcome: &SecureOutcome,
        config: SecureBodyConfig,
    ) -> Result<Self, SecureBodyError> {
        let framing = framing_from_secure_outcome(outcome)?;
        Self::new(framing, config)
    }
    /// Constructs a unified secure decoder directly from a
    /// [`SecureResponseOutcome`].
    #[inline]
    pub fn from_secure_response_outcome(
        outcome: &SecureResponseOutcome,
        config: SecureBodyConfig,
    ) -> Result<Self, SecureBodyError> {
        let framing = framing_from_secure_response_outcome(outcome)?;
        Self::new(framing, config)
    }
    /// Constructs a unified secure decoder directly from a
    /// [`SecureResponseOutcome`] and [`RequestMethod`] per RFC 9112
    /// section 6.3.
    #[inline]
    pub fn from_secure_response_outcome_for_method(
        outcome: &SecureResponseOutcome,
        method: RequestMethod,
        config: SecureBodyConfig,
    ) -> Result<Self, SecureBodyError> {
        let framing = framing_from_secure_response_outcome_for_method(outcome, method)?;
        Self::new(framing, config)
    }
    /// Explicit-advance pull decoding step across any secure framing mode.
    #[inline]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        match &mut self.inner {
            SecureBodyDecoderInner::NoBody => Ok(Step::End { trailers: &[], consumed: 0 }),
            SecureBodyDecoderInner::ContentLength(d) => d.step(buf),
            SecureBodyDecoderInner::Chunked(d) => d.step(buf),
            SecureBodyDecoderInner::CloseDelimited(d) => d.step(buf),
        }
    }
    /// Validates or finalizes transport EOF for the active framing mode.
    #[inline]
    pub fn finish_eof(&mut self) -> Result<(), SecureBodyError> {
        match &mut self.inner {
            SecureBodyDecoderInner::NoBody => Ok(()),
            SecureBodyDecoderInner::ContentLength(d) => d.finish_eof(),
            SecureBodyDecoderInner::Chunked(d) => d.finish_eof(),
            SecureBodyDecoderInner::CloseDelimited(d) => d.finish_eof(),
        }
    }
    /// Returns `true` when the active body is complete.
    #[inline]
    pub fn is_done(&self) -> bool {
        match &self.inner {
            SecureBodyDecoderInner::NoBody => true,
            SecureBodyDecoderInner::ContentLength(d) => d.is_done(),
            SecureBodyDecoderInner::Chunked(d) => d.is_done(),
            SecureBodyDecoderInner::CloseDelimited(d) => d.is_done(),
        }
    }
    /// Returns the total number of decoded payload bytes for the current
    /// message.
    #[inline]
    pub fn total_decoded(&self) -> u64 {
        match &self.inner {
            SecureBodyDecoderInner::NoBody => 0,
            SecureBodyDecoderInner::ContentLength(d) => d.total_decoded(),
            SecureBodyDecoderInner::Chunked(d) => d.total_decoded(),
            SecureBodyDecoderInner::CloseDelimited(d) => d.total_decoded(),
        }
    }
    /// Returns the active [`SecureFraming`] mode for the current message.
    #[inline]
    pub fn framing(&self) -> SecureFraming {
        match &self.inner {
            SecureBodyDecoderInner::NoBody => SecureFraming::NoBody,
            SecureBodyDecoderInner::ContentLength(d) => SecureFraming::ContentLength(d.total_decoded() + d.remaining()),
            SecureBodyDecoderInner::Chunked(_) => SecureFraming::Chunked,
            SecureBodyDecoderInner::CloseDelimited(_) => SecureFraming::CloseDelimited,
        }
    }
    /// Returns the stored [`SecureBodyConfig`] preserved across
    /// [`Self::reset`] calls.
    #[inline(always)]
    pub const fn config(&self) -> SecureBodyConfig {
        self.config
    }
    /// Resets the decoder for the next message with `framing`, preserving
    /// [`Self::config`]. On failure (such as [`SecureBodyError::BodyTooLarge`]),
    /// clears prior message state to [`SecureFraming::NoBody`] so no stale
    /// bytes or counters leak.
    #[inline]
    pub fn reset(&mut self, framing: SecureFraming) -> Result<(), SecureBodyError> {
        match (framing, &mut self.inner) {
            (SecureFraming::NoBody, _) => {
                self.inner = SecureBodyDecoderInner::NoBody;
                Ok(())
            }
            (SecureFraming::ContentLength(len), SecureBodyDecoderInner::ContentLength(cl)) => {
                if let Err(e) = cl.reset(len, self.config) {
                    self.inner = SecureBodyDecoderInner::NoBody;
                    return Err(e);
                }
                Ok(())
            }
            (SecureFraming::ContentLength(len), _) => match SecureClDecoder::new(len, self.config) {
                Ok(cl) => {
                    self.inner = SecureBodyDecoderInner::ContentLength(cl);
                    Ok(())
                }
                Err(e) => {
                    self.inner = SecureBodyDecoderInner::NoBody;
                    Err(e)
                }
            },
            (SecureFraming::Chunked, SecureBodyDecoderInner::Chunked(ch)) => {
                ch.reset();
                Ok(())
            }
            (SecureFraming::Chunked, _) => {
                self.inner = SecureBodyDecoderInner::Chunked(SecureChunkedDecoder::new(self.config));
                Ok(())
            }
            (SecureFraming::CloseDelimited, SecureBodyDecoderInner::CloseDelimited(cd)) => {
                cd.reset();
                Ok(())
            }
            (SecureFraming::CloseDelimited, _) => {
                self.inner = SecureBodyDecoderInner::CloseDelimited(SecureCloseDelimitedDecoder::new(self.config));
                Ok(())
            }
        }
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
    #[test]
    fn secure_cl_exact_short_overlimit() { let c = cfg(); assert_eq!(decode_secure_cl(b"hello", 5, &c).unwrap(), b"hello"); assert_eq!(decode_secure_cl(b"hi", 5, &c).unwrap_err(), SecureBodyError::Incomplete); let mut small = cfg(); small.max_body = 4; assert_eq!(decode_secure_cl(b"hello", 5, &small).unwrap_err(), SecureBodyError::BodyTooLarge); }
    #[test]
    fn trailer_policy_rules_and_obscured_framing() {
        for &(wire, expected) in &[
            (b"0\r\nContent-Length: 5\r\n\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nHost: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nContent_Length: 5\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nH_ost: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\n_Host: evil.com\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nX_Custom: v\r\n\r\n", SecureBodyError::TrailerUnderscore),
            (b"0\r\nBad;Name: v\r\n\r\n", SecureBodyError::TrailerMalformedName),
            (b"0\r\n X-T: v\r\n\r\n", SecureBodyError::TrailerMalformedName),
            (b"0\r\nX-T: va\x01l\r\n\r\n", SecureBodyError::TrailerMalformedValue),
        ] {
            assert_eq!(eager(wire).unwrap_err(), expected, "{:?}", wire);
        }
        let lenient = SecureBodyConfig::new().with_strict_no_underscores(false);
        assert_eq!(decode_secure_chunked_with(b"0\r\nContent_Length: 5\r\n\r\n", &lenient, |_| {}).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &lenient, |_| {}).is_ok());
        assert!(eager(b"0\r\nX-T: a\r\nX-T: b\r\n\r\n").is_ok());
    }
    #[test]
    fn precedence_extension_and_overlimit_beat_trailer() {
        assert_eq!(eager(b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n").unwrap_err(), SecureBodyError::MalformedChunkExtension);
        let c = SecureBodyConfig::new().with_max_body(4);
        assert_eq!(decode_secure_chunked_with(b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", &c, |_| {}).unwrap_err(), SecureBodyError::BodyTooLarge);
    }
    #[test]
    fn secure_chunked_overflow_and_strict_crlf() { assert_eq!(eager(b"12345678901234567\r\n").unwrap_err(), SecureBodyError::ChunkSizeOverflow); assert_eq!(eager(b"5\nhello\n0\n\n").unwrap_err(), SecureBodyError::MalformedChunkSize); }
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
    #[test]
    fn secure_chunked_overhead_guard() {
        assert_eq!(decode_secure_chunked_with(&abusive_chunks(150), &cfg(), |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
        assert!(decode_secure_chunked_with(&abusive_chunks(90), &cfg(), |_| {}).is_ok());
    }
    #[test]
    fn framing_from_outcome() {
        let mut o = SecureOutcome { consumed: 0, method: marbhttp_header_secure::Span { off: 0, len: 0 }, path: marbhttp_header_secure::Span { off: 0, len: 0 }, version: 1, header_count: 0, content_length: None, is_chunked: false, host: None, upgrade: None, h2c_upgrade: false };
        assert_eq!(framing_from_secure_outcome(&o).unwrap(), SecureFraming::NoBody);
        o.content_length = Some(7);
        assert_eq!(framing_from_secure_outcome(&o).unwrap(), SecureFraming::ContentLength(7));
        o.is_chunked = true;
        assert_eq!(framing_from_secure_outcome(&o).unwrap_err(), SecureBodyError::FramingConflict);
        o.content_length = None;
        assert_eq!(framing_from_secure_outcome(&o).unwrap(), SecureFraming::Chunked);
        let mut d = SecureBodyDecoder::from_secure_outcome(&o, cfg()).unwrap();
        assert_eq!(d.framing(), SecureFraming::Chunked);
        let (body, consumed, trailers) = drive_secure_unified(&mut d, b"4\r\ntest\r\n0\r\nX-Ok: 1\r\n\r\n", 3, false).unwrap();
        assert_eq!(body, b"test");
        assert_eq!(consumed, 23);
        assert_eq!(trailers, b"X-Ok: 1\r\n");
    }
    #[test]
    fn framing_response_status_wins() { assert_eq!(framing_from_secure_response(Some(5), false, 204).unwrap(), SecureFraming::NoBody); assert_eq!(framing_from_secure_response(Some(5), false, 304).unwrap(), SecureFraming::NoBody); assert_eq!(framing_from_secure_response(None, false, 200).unwrap(), SecureFraming::CloseDelimited); assert_eq!(framing_from_secure_response(None, true, 200).unwrap(), SecureFraming::Chunked); assert_eq!(framing_from_secure_response(Some(5), true, 200).unwrap_err(), SecureBodyError::FramingConflict); }
    #[test]
    fn nonstrict_crlf_trailers_accepted() {
        let nonstrict = SecureBodyConfig::new().with_strict_crlf(false);
        let strict = cfg();

        // Bare-LF trailers and bare-LF final blank line accepted in non-strict mode.
        let lf_all = b"5\nhello\n0\nX-T: v\nX-U: w\n\n";
        assert!(validate_trailers(b"X-T: v\nX-U: w\n", &nonstrict).is_ok());
        let mut out = Vec::new();
        assert_eq!(decode_secure_chunked_with(lf_all, &nonstrict, |s| out.push(s.to_vec())).unwrap(), lf_all.len());
        assert_eq!(out, vec![b"hello".to_vec()]);
        let dec = decode_secure_chunked_with_trailers(lf_all, &nonstrict, |_| {}).unwrap();
        assert_eq!(dec.consumed, lf_all.len());
        assert_eq!(dec.trailers, b"X-T: v\nX-U: w\n");
        let parsed: Vec<_> = SecureTrailerIter::new(dec.trailers, nonstrict).map(Result::unwrap).collect();
        assert_eq!(parsed, vec![
            Trailer { name: b"X-T", value: b"v" },
            Trailer { name: b"X-U", value: b"w" },
        ]);
        let (pb, pn, pt) = pull_bytewise(lf_all, nonstrict).unwrap();
        assert_eq!(pb, b"hello");
        assert_eq!(pn, lf_all.len());
        assert_eq!(pt, b"X-T: v\nX-U: w\n");
        let mut ip_buf = lf_all.to_vec();
        let ip = decode_secure_chunked_in_place(&mut ip_buf, &nonstrict).unwrap();
        assert_eq!(ip.body(&ip_buf), b"hello");
        assert_eq!(ip.trailers(&ip_buf), b"X-T: v\nX-U: w\n");

        // Strict mode rejects bare-LF trailers and bare-LF final blank line (CWE-444 / CWE-113).
        for mixed in [
            b"5\r\nhello\r\n0\r\nX-T: v\n\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\nX-T: v\r\n\n".as_slice(),
            b"5\r\nhello\r\n0\r\nX-T: v\n\n".as_slice(),
        ] {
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
        // 4..=8-digit hex sizes on the inline fast path.
        assert_eq!(
            eager(b"0003\r\nabc\r\n00002\r\nde\r\n000001\r\nf\r\n00000001\r\ng\r\n0\r\n\r\n").unwrap(),
            vec![b"abc".to_vec(), b"de".to_vec(), b"f".to_vec(), b"g".to_vec()]
        );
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

    fn drive_secure_chunked(wire: &[u8], c: SecureBodyConfig, read_size: usize) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        let mut d = SecureChunkedDecoder::new(c);
        let mut cursor = 0usize;
        let mut avail = if read_size == 1 { 0 } else { read_size.min(wire.len()) };
        let mut body = Vec::new();
        loop {
            match d.step(&wire[cursor..avail])? {
                Step::Data { data, consumed } => {
                    cursor += consumed;
                    if avail < cursor { avail = cursor; }
                    body.extend_from_slice(data);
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
                    if avail < cursor { avail = cursor; }
                    if consumed == 0 {
                        if avail >= wire.len() { return Err(SecureBodyError::Incomplete); }
                        avail = avail.saturating_add(read_size).min(wire.len());
                    }
                }
            }
        }
    }
    fn pull_full(buf: &[u8], c: SecureBodyConfig) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        drive_secure_chunked(buf, c, usize::MAX)
    }
    fn pull_bytewise(full: &[u8], c: SecureBodyConfig) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
        drive_secure_chunked(full, c, 1)
    }

    #[test]
    fn secure_cl_decoder_streaming_trickle_and_limits() {
        let c = cfg();
        let small = SecureBodyConfig::new().with_max_body(4);
        assert_eq!(SecureClDecoder::new(5, small).err(), Some(SecureBodyError::BodyTooLarge));

        let mut d0 = SecureClDecoder::new(0, c).unwrap();
        assert!(d0.is_done());
        assert_eq!(d0.remaining(), 0);
        assert_eq!(d0.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });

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
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Byte-at-a-time trickle with empty reads interleaved and pipelined bytes untouched.
        let payload = b"secure-cl-0123456789";
        let mut wire = payload.to_vec();
        wire.extend_from_slice(b"TAIL");
        let mut dt = SecureClDecoder::new(payload.len() as u64, c).unwrap();
        let (mut cursor, mut window, mut out) = (0usize, 0usize, Vec::new());
        loop {
            match dt.step(&wire[cursor..window]).unwrap() {
                Step::Data { data, consumed } => {
                    assert_eq!(consumed, data.len());
                    out.extend_from_slice(data);
                    cursor += consumed;
                    if window < cursor { window = cursor; }
                }
                Step::End { trailers, consumed } => {
                    assert!(trailers.is_empty());
                    assert_eq!(consumed, 0);
                    assert!(dt.is_done());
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
    fn secure_chunked_decoder_trickle_policy_and_precedence() {
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n\r\n";
        let (b1, n1, t1) = pull_full(full, cfg()).unwrap();
        let (b2, n2, t2) = pull_bytewise(full, cfg()).unwrap();
        assert_eq!((&b1[..], n1, &t1[..]), (b"hellobye".as_slice(), full.len(), b"X-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n".as_slice()));
        assert_eq!((b2, n2, t2), (b1, n1, t1.clone()));

        let mut piped = full.to_vec();
        piped.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        assert_eq!(pull_bytewise(&piped, cfg()).unwrap(), (b"hellobye".to_vec(), full.len(), t1));

        // Incomplete with non-zero consumed after chunk-size line, and speculative CRLF in handle_data.
        let mut d = SecureChunkedDecoder::new(cfg());
        assert_eq!(d.step(b"5\r\n").unwrap(), Step::Incomplete { consumed: 3 });
        assert_eq!(d.step(b"hello\r\n").unwrap(), Step::Data { data: b"hello", consumed: 7 });
        assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });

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
        let lenient = SecureBodyConfig::new().with_strict_no_underscores(false);
        assert_eq!(pull_bytewise(b"0\r\nContent_Length: 5\r\n\r\n", lenient).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert_eq!(pull_bytewise(b"0\r\nX_Custom: v\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerUnderscore);
        assert!(pull_bytewise(b"0\r\nX_Custom: v\r\n\r\n", lenient).is_ok());
        assert_eq!(pull_bytewise(b"0\r\n X-Fold: v\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedName);
        assert_eq!(pull_bytewise(b"0\r\nBad;Name: v\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedName);
        assert_eq!(pull_bytewise(b"0\r\nX-V: bad\x01val\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedValue);
        assert_eq!(pull_bytewise(b"0\r\nX-V: bad\x7fval\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::TrailerMalformedValue);
        assert!(pull_bytewise(b"0\r\nX-V: ok\tval\x80\xff\r\n\r\n", cfg()).is_ok());
        // Byte-order error precedence: chunk framing errors beat trailer errors.
        assert_eq!(pull_bytewise(b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", cfg()).unwrap_err(), SecureBodyError::MalformedChunkExtension);
        assert_eq!(pull_bytewise(b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n", SecureBodyConfig::new().with_max_body(4)).unwrap_err(), SecureBodyError::BodyTooLarge);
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
        assert_eq!(pull_full(&abusive_chunks(150), cfg()).unwrap_err(), SecureBodyError::OverheadTooLarge);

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
        let mut buf_zero = abusive_chunks_prefix(99);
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
        assert_eq!(ch.last_advance(), 10);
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
    fn secure_body_error_display_and_core_error() {
        fn assert_core_error<E: core::error::Error>(_: &E) {}
        for err in [
            SecureBodyError::Incomplete, SecureBodyError::BodyTooLarge, SecureBodyError::MalformedChunkSize,
            SecureBodyError::ChunkSizeOverflow, SecureBodyError::MalformedChunkExtension,
            SecureBodyError::MissingChunkTerminator, SecureBodyError::MalformedTrailer,
            SecureBodyError::TrailerFramingHeader, SecureBodyError::TrailerUnderscore,
            SecureBodyError::TrailerMalformedName, SecureBodyError::TrailerMalformedValue,
            SecureBodyError::FramingConflict, SecureBodyError::MalformedContentLength,
            SecureBodyError::OverheadTooLarge,
        ] {
            assert_core_error(&err);
            let msg = format!("{err}");
            assert!(!msg.is_empty());
            assert_ne!(msg, format!("{err:?}"), "Display must be human-readable, not raw Debug");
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

    fn mk_resp_outcome(code: u16, content_length: Option<u64>, is_chunked: bool) -> SecureResponseOutcome {
        SecureResponseOutcome {
            consumed: 32,
            version: 1,
            code,
            reason: Span { off: 13, len: 2 },
            header_count: 1,
            content_length,
            is_chunked,
            upgrade: None,
            h2c_upgrade: false,
        }
    }

    #[test]
    fn framing_from_secure_response_outcome_matches_framing_from_secure_response() {
        for status in [100u16, 101, 103, 199, 200, 201, 204, 206, 301, 304, 400, 404, 500] {
            for cl in [None, Some(0), Some(42)] {
                for is_chunked in [false, true] {
                    assert_eq!(
                        framing_from_secure_response_outcome(&mk_resp_outcome(status, cl, is_chunked)),
                        framing_from_secure_response(cl, is_chunked, status),
                        "status={status} cl={cl:?} chunked={is_chunked}"
                    );
                }
            }
        }
        for &(code, cl, chunked, expected) in &[
            (100, Some(10), false, Ok(SecureFraming::NoBody)),
            (204, None, true, Ok(SecureFraming::NoBody)),
            (304, Some(10), true, Ok(SecureFraming::NoBody)),
            (200, None, true, Ok(SecureFraming::Chunked)),
            (200, Some(128), false, Ok(SecureFraming::ContentLength(128))),
            (200, None, false, Ok(SecureFraming::CloseDelimited)),
            (200, Some(10), true, Err(SecureBodyError::FramingConflict)),
        ] {
            assert_eq!(framing_from_secure_response_outcome(&mk_resp_outcome(code, cl, chunked)), expected);
        }
    }

    #[test]
    fn secure_chunked_decoder_speculative_crlf_and_split_windows() {
        // Speculative CRLF consumption in Size state consumes hdr + data + 2 in one step.
        let mut d = SecureChunkedDecoder::new(cfg());
        assert_eq!(d.step(b"5\r\nhello\r\n3\r\nbye\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"hello", consumed: 10 });
        assert_eq!(d.step(b"3\r\nbye\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"bye", consumed: 8 });
        assert_eq!(d.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        assert!(d.is_done());
        // Repeated End is idempotent.
        assert_eq!(d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Buffer ending right after chunk payload falls back to DataCrlf.
        let mut d2 = SecureChunkedDecoder::new(cfg());
        assert_eq!(d2.step(b"5\r\nhello").unwrap(), Step::Data { data: b"hello", consumed: 8 });
        assert_eq!(d2.step(b"\r").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d2.step(b"\r\n0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 7 });

        // Split `\r` and `\n` directly after payload in Size state falls back to DataCrlf.
        let mut d3 = SecureChunkedDecoder::new(cfg());
        assert_eq!(d3.step(b"5\r\nhello\r").unwrap(), Step::Data { data: b"hello", consumed: 8 });
        assert_eq!(d3.step(b"\r").unwrap(), Step::Incomplete { consumed: 0 });
        assert_eq!(d3.step(b"\r\n0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 7 });

        // Invalid terminator after complete payload surfaces MissingChunkTerminator via DataCrlf.
        let mut d4 = SecureChunkedDecoder::new(cfg());
        assert_eq!(d4.step(b"5\r\nhelloXX").unwrap(), Step::Data { data: b"hello", consumed: 8 });
        assert_eq!(d4.step(b"XX").unwrap_err(), SecureBodyError::MissingChunkTerminator);

        // Bare `\n` after chunk payload: rejected under strict_crlf, accepted via DataCrlf under !strict_crlf.
        let mut d5 = SecureChunkedDecoder::new(cfg());
        assert_eq!(d5.step(b"5\r\nhello\n0\r\n\r\n").unwrap(), Step::Data { data: b"hello", consumed: 8 });
        assert_eq!(d5.step(b"\n0\r\n\r\n").unwrap_err(), SecureBodyError::MissingChunkTerminator);

        let nonstrict = SecureBodyConfig::new().with_strict_crlf(false);
        let mut d6 = SecureChunkedDecoder::new(nonstrict);
        assert_eq!(d6.step(b"5\nhello\n0\n\n").unwrap(), Step::Data { data: b"hello", consumed: 7 });
        assert_eq!(d6.step(b"\n0\n\n").unwrap(), Step::End { trailers: &[], consumed: 4 });

        // Split-window streaming (64B and 1024B) with trailers.
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for c in 0..8usize {
            wire.extend_from_slice(b"80\r\n");
            let chunk: Vec<u8> = (0..128).map(|i| b'a' + ((i + c) % 26) as u8).collect();
            wire.extend_from_slice(&chunk);
            expected.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\nX-Checksum: sha256=deadbeef\r\nServer-Timing: app;dur=1.2\r\n\r\n");
        for read_size in [1, 7, 64, 1024] {
            let (b, n, t) = drive_secure_chunked(&wire, cfg(), read_size).unwrap();
            assert_eq!(b, expected, "read_size={read_size}");
            assert_eq!(n, wire.len(), "read_size={read_size}");
            assert_eq!(t, b"X-Checksum: sha256=deadbeef\r\nServer-Timing: app;dur=1.2\r\n", "read_size={read_size}");
        }
    }

    #[test]
    fn swar_trailer_lengths_1_to_257_alignment_and_error_precedence() {
        let strict = cfg();
        let lenient = SecureBodyConfig::new().with_strict_no_underscores(false);

        // Colon across every lane 0..=15 and CRLF across every lane 0..=15, plus 1..=257 name boundary.
        for name_len in 1..=20 {
            for val_len in 0..=24 {
                let mut raw = vec![b'X'; name_len];
                raw.push(b':');
                raw.extend(core::iter::repeat_n(b'v', val_len));
                raw.extend_from_slice(b"\r\n");
                assert!(validate_trailers(&raw, &strict).is_ok(), "name_len={name_len} val_len={val_len}");
            }
        }
        for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
            for pos in 0..=17 {
                let mut raw = b"X-Swar-Test: ".to_vec();
                let mut val = vec![b'a'; 18];
                val[pos] = ctrl;
                raw.extend_from_slice(&val);
                raw.extend_from_slice(b"\r\n");
                assert_eq!(validate_trailers(&raw, &strict).unwrap_err(), SecureBodyError::TrailerMalformedValue, "ctrl={ctrl:#x} pos={pos}");
            }
        }
        for ok_b in [0x09u8, 0x80, 0xFE, 0xFF] {
            for pos in 0..=17 {
                let mut raw = b"X-Swar-Test: ".to_vec();
                let mut val = vec![b'a'; 18];
                val[pos] = ok_b;
                raw.extend_from_slice(&val);
                raw.extend_from_slice(b"\r\n");
                assert!(validate_trailers(&raw, &strict).is_ok(), "ok_b={ok_b:#x} pos={pos}");
            }
        }
        for nlen in 1..=257usize {
            let mut raw = vec![b'X'; nlen];
            raw.extend_from_slice(b": v\r\n");
            let res = validate_trailers(&raw, &strict);
            if nlen <= 256 {
                assert!(res.is_ok(), "nlen={nlen} should be valid, got {res:?}");
            } else {
                assert_eq!(res.unwrap_err(), SecureBodyError::TrailerMalformedName, "nlen={nlen}");
            }
        }

        // Exact short-buffer tails (< 8 bytes and 8..16 bytes) with framing headers.
        assert_eq!(validate_trailers(b"Host:\r\n", &strict).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert_eq!(validate_trailers(b"HOST:\r\n", &strict).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert_eq!(validate_trailers(b"Content-Length:\r\n", &strict).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert_eq!(validate_trailers(b"Content-Length:\n", &SecureBodyConfig::new().with_strict_crlf(false)).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        assert_eq!(validate_trailers(b"Transfer-Encoding: x\r\n", &strict).unwrap_err(), SecureBodyError::TrailerFramingHeader);

        // Colon on next line must not satisfy missing colon on current line, and
        // control byte on next line must not taint current line.
        assert_eq!(validate_trailers(b"NoColon\r\nX-Ok: 1\r\n", &strict).unwrap_err(), SecureBodyError::MalformedTrailer);
        assert_eq!(validate_trailers(b"NoCo\r\nX-Ok: 1\r\n", &strict).unwrap_err(), SecureBodyError::MalformedTrailer);
        assert_eq!(validate_trailers(b"X-Ok: 1\r\nX-Bad: a\x01b\r\n", &strict).unwrap_err(), SecureBodyError::TrailerMalformedValue);

        // Exact SecureBodyError precedence:
        // 1. Underscore-obscured framing beats strict/lenient underscore and tchar.
        for obscured in [
            b"Content_Length: 1\r\n".as_slice(),
            b"Transfer_Encoding: chunked\r\n",
            b"H_ost: a\r\n",
            b"_Host: a\r\n",
            b"Host_: a\r\n",
            b"Content-_Length: 1\r\n",
        ] {
            assert_eq!(validate_trailers(obscured, &strict).unwrap_err(), SecureBodyError::TrailerFramingHeader, "strict {:?}", obscured);
            assert_eq!(validate_trailers(obscured, &lenient).unwrap_err(), SecureBodyError::TrailerFramingHeader, "lenient {:?}", obscured);
        }

        // 2. Name with BOTH '_' and invalid tchar:
        //    - strict mode -> TrailerUnderscore (underscore checked before tchar)
        //    - lenient mode -> TrailerMalformedName
        for both in [
            b"X_Bad;1: v\r\n".as_slice(),             // <= 8 bytes
            b"X_Bad_Name;1: v\r\n",                  // 9..=16 bytes
            b"X_Very_Long_Bad_Name;1: v\r\n",        // > 16 bytes
        ] {
            assert_eq!(validate_trailers(both, &strict).unwrap_err(), SecureBodyError::TrailerUnderscore, "strict {:?}", both);
            assert_eq!(validate_trailers(both, &lenient).unwrap_err(), SecureBodyError::TrailerMalformedName, "lenient {:?}", both);
        }

        // 3. Valid non-alnum-hyphen tchars across <=8, 9..=16, and >16 byte names.
        for valid_sym in [
            b"X.1!: v\r\n".as_slice(),
            b"X-Foo.Bar~1: v\r\n",
            b"X-Long.Token!#$%&'*+^`|~: v\r\n",
        ] {
            assert!(validate_trailers(valid_sym, &strict).is_ok(), "should accept {:?}", valid_sym);
        }

        // 4. Non-ASCII byte in trailer name across <=8, 9..=16, and >16 byte names.
        for non_ascii in [
            b"X\x80a: v\r\n".as_slice(),
            b"X-Long\xffName: v\r\n",
            b"X-Very-Long-Name-\x80-End: v\r\n",
        ] {
            assert_eq!(validate_trailers(non_ascii, &strict).unwrap_err(), SecureBodyError::TrailerMalformedName, "{:?}", non_ascii);
        }

        // 5. Long trailer names (>16B) on the SWAR fast path across eager and pull decoders,
        //    including 21B X-Amz-Checksum-Sha256 and 17B Transfer-Encoding framing rejection.
        let long_ok = b"5\r\nhello\r\n0\r\nX-Amz-Checksum-Sha256: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\r\nX-Very-Long-Custom-Trailer-Name-32: value-ok\r\n\r\n";
        assert_eq!(eager(long_ok).unwrap(), vec![b"hello".to_vec()]);
        for read_size in [1, 7, 17, 64, usize::MAX] {
            let (b, n, t) = drive_secure_chunked(long_ok, strict, read_size).unwrap();
            assert_eq!(b, b"hello", "read_size={read_size}");
            assert_eq!(n, long_ok.len(), "read_size={read_size}");
            assert_eq!(
                t,
                b"X-Amz-Checksum-Sha256: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\r\nX-Very-Long-Custom-Trailer-Name-32: value-ok\r\n",
                "read_size={read_size}"
            );
        }
        // 17-byte Transfer-Encoding (exact & mixed-case) rejected on both eager and pull.
        for te_bad in [
            b"0\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"0\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n",
        ] {
            assert_eq!(eager(te_bad).unwrap_err(), SecureBodyError::TrailerFramingHeader);
            assert_eq!(pull_bytewise(te_bad, strict).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        }
        // Truncated malformed trailer name still returns Incomplete (not TrailerMalformedName).
        assert_eq!(eager(b"0\r\nBad;Name: val").unwrap_err(), SecureBodyError::Incomplete);
        assert_eq!(pull_full(b"0\r\nBad;Name: val", strict).unwrap_err(), SecureBodyError::Incomplete);
        assert_eq!(pull_full(b"0\r\nBad;Name: val\r", strict).unwrap_err(), SecureBodyError::Incomplete);

        // 6. Speculative CRLF in handle_data for SecureChunkedDecoder: immediate CRLF,
        //    split CR+LF, non-strict LF, invalid terminator, and OverheadTooLarge.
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

        // OverheadTooLarge triggered specifically by the +2 speculative CRLF advance in handle_data.
        let mut sd_ov = SecureChunkedDecoder::new(strict);
        let ov_prefix = abusive_chunks_prefix(99);
        let mut pos = 0;
        while pos < ov_prefix.len() {
            match sd_ov.step(&ov_prefix[pos..]).unwrap() {
                Step::Data { consumed, .. } => pos += consumed,
                other => panic!("unexpected step: {other:?}"),
            }
        }
        let mut part1 = b"2;".to_vec();
        part1.extend_from_slice(&[b'e'; 425]);
        part1.extend_from_slice(b"\r\nA");
        assert_eq!(sd_ov.step(&part1).unwrap(), Step::Data { data: b"A", consumed: 430 });
        assert_eq!(sd_ov.step(b"B\r\n").unwrap_err(), SecureBodyError::OverheadTooLarge);
    }

    #[test]
    fn secure_chunked_decoder_size_bound() {
        assert!(
            core::mem::size_of::<SecureChunkedDecoder>() <= 104,
            "SecureChunkedDecoder size {} exceeds 104 bytes",
            core::mem::size_of::<SecureChunkedDecoder>()
        );
        assert!(
            core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104,
            "SecureInPlaceChunkedDecoder size {} exceeds 104 bytes",
            core::mem::size_of::<SecureInPlaceChunkedDecoder>()
        );
    }

    #[test]
    fn scalar_driver_regression_sub_and_over_100k_and_nonstrict() {
        let c = cfg();
        // Sub-100 KiB buffer (CHECK_OVERHEAD = false).
        let mut out = Vec::new();
        let n = decode_secure_chunked_with(b"5\r\nhello\r\n0\r\n\r\n", &c, |s| out.extend_from_slice(s)).unwrap();
        assert_eq!(out, b"hello");
        assert_eq!(n, 15);

        // >= 100 KiB legitimate buffer (CHECK_OVERHEAD = true).
        let mut big = Vec::new();
        big.extend_from_slice(b"20000\r\n");
        big.extend(core::iter::repeat_n(b'z', 0x20000));
        big.extend_from_slice(b"\r\n0\r\nX-Check: ok\r\n\r\n");
        let mut big_len = 0usize;
        let big_n = decode_secure_chunked_with(&big, &c, |s| big_len += s.len()).unwrap();
        assert_eq!(big_len, 0x20000);
        assert_eq!(big_n, big.len());

        // >= 100 KiB abusive buffer triggers OverheadTooLarge.
        assert_eq!(decode_secure_chunked_with(&abusive_chunks(150), &c, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);

        // strict_crlf = false accepts bare LF on size line and chunk terminator.
        let nonstrict = SecureBodyConfig::new().with_strict_crlf(false);
        let mut lf_out = Vec::new();
        assert_eq!(decode_secure_chunked_with(b"5\nhello\n0\n\n", &nonstrict, |s| lf_out.extend_from_slice(s)).unwrap(), 11);
        assert_eq!(lf_out, b"hello");

        // max_extension enforcement.
        let ext_cfg = SecureBodyConfig::new().with_max_extension(3);
        assert!(decode_secure_chunked_with(b"1;abc\r\nx\r\n0\r\n\r\n", &ext_cfg, |_| {}).is_ok());
        assert_eq!(decode_secure_chunked_with(b"1;abcd\r\nx\r\n0\r\n\r\n", &ext_cfg, |_| {}).unwrap_err(), SecureBodyError::MalformedChunkExtension);
    }

    #[test]
    fn decode_secure_chunked_with_trailers_and_secure_trailer_iter() {
        let strict = cfg();
        let lenient = SecureBodyConfig::new().with_strict_no_underscores(false);

        // 1. No trailers.
        let mut out = Vec::new();
        let res = decode_secure_chunked_with_trailers(b"5\r\nhello\r\n0\r\n\r\nNEXT", &strict, |s| out.extend_from_slice(s)).unwrap();
        assert_eq!(out, b"hello");
        assert_eq!(res.consumed, 15);
        assert!(res.trailers.is_empty());
        assert!(SecureTrailerIter::new(res.trailers, strict).next().is_none());

        // 2. Multiple trailers with OWS SP/HTAB trimming, long name (24B), and long value (>32B for 16B scan).
        let long_val = b"sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let mut wire = b"5\r\nhello\r\n0\r\ngrpc-status:\t 0 \t\r\nX-Content-Digest-Sha256:   ".to_vec();
        wire.extend_from_slice(long_val);
        wire.extend_from_slice(b"  \t\r\n\r\nPIPE");
        let mut slices: Vec<&[u8]> = Vec::new();
        let res = decode_secure_chunked_with_trailers(&wire, &strict, |s| slices.push(s)).unwrap();
        assert_eq!(slices, vec![b"hello".as_slice()]);
        assert_eq!(res.consumed, wire.len() - 4);
        let parsed: Vec<Trailer<'_>> = SecureTrailerIter::new(res.trailers, strict).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(
            parsed,
            vec![
                Trailer { name: b"grpc-status", value: b"0" },
                Trailer { name: b"X-Content-Digest-Sha256", value: long_val },
            ]
        );

        // 3. Pull decoder parity.
        let (body, consumed, pull_trailers) = drive_secure_chunked(&wire, strict, 7).unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(consumed, res.consumed);
        assert_eq!(pull_trailers, res.trailers);
        let pull_parsed: Vec<Trailer<'_>> = SecureTrailerIter::new(&pull_trailers, strict).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(pull_parsed, parsed);

        // 4. Control byte at every offset 0..=40 in long value rejected by both validate_trailers and SecureTrailerIter.
        for bad_pos in 0..=40usize {
            let mut raw = b"X-Long-Val: ".to_vec();
            let mut val = vec![b'a'; 41];
            val[bad_pos] = 0x01;
            raw.extend_from_slice(&val);
            raw.extend_from_slice(b"\r\n");
            assert_eq!(validate_trailers(&raw, &strict).unwrap_err(), SecureBodyError::TrailerMalformedValue, "bad_pos={bad_pos}");
            assert_eq!(SecureTrailerIter::new(&raw, strict).next().unwrap().unwrap_err(), SecureBodyError::TrailerMalformedValue, "bad_pos={bad_pos}");
        }

        // 5. Security policy parity with validate_trailers + fused iterator after error.
        let bad_cases: &[(&[u8], SecureBodyConfig, SecureBodyError)] = &[
            (b"Content-Length: 5\r\n", strict, SecureBodyError::TrailerFramingHeader),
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
        ];
        for &(raw, conf, expected_err) in bad_cases {
            assert_eq!(validate_trailers(raw, &conf).unwrap_err(), expected_err, "validate_trailers mismatch for {:?}", raw);
            let mut it = SecureTrailerIter::new(raw, conf);
            let mut got_err = None;
            for item in it.by_ref() {
                if let Err(e) = item {
                    got_err = Some(e);
                    break;
                }
            }
            assert_eq!(got_err, Some(expected_err), "SecureTrailerIter mismatch for {:?}", raw);
            assert!(it.next().is_none(), "SecureTrailerIter must be fused after error for {:?}", raw);
        }
        // Lenient underscore allowed.
        assert_eq!(
            SecureTrailerIter::new(b"X_Custom:  ok \r\n", lenient).collect::<Result<Vec<_>, _>>().unwrap(),
            vec![Trailer { name: b"X_Custom", value: b"ok" }]
        );
    }

    #[test]
    fn secure_in_place_chunked_decoder_one_shot_streaming_and_parity() {
        let strict = cfg();
        let wire = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Sig:  sha256=ok \r\n\r\nNEXT";
        let mut buf = wire.to_vec();
        let dec = decode_secure_chunked_in_place(&mut buf, &strict).unwrap();
        assert_eq!(dec.body(&buf), b"hellobye");
        assert_eq!(dec.trailers(&buf), b"X-Sig:  sha256=ok \r\n");
        assert_eq!(dec.remaining(&buf), b"NEXT");
        assert_eq!(dec.consumed, wire.len() - 4);
        let parsed: Vec<Trailer<'_>> = SecureTrailerIter::new(dec.trailers(&buf), strict).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(parsed, vec![Trailer { name: b"X-Sig", value: b"sha256=ok" }]);

        // Streaming byte-by-byte and 5-byte splits.
        for read_size in [1usize, 5, 16, wire.len()] {
            let mut d = SecureInPlaceChunkedDecoder::new(strict);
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
                match d.step(&mut work).unwrap() {
                    InPlaceStep::Incomplete { written, consumed } => {
                        assert!(written <= consumed);
                        body.extend_from_slice(&work[..written]);
                        work.drain(..consumed);
                        total_consumed += consumed;
                    }
                    InPlaceStep::End { written, consumed, trailers_start, trailers_end } => {
                        assert!(written <= trailers_start && trailers_start <= trailers_end && trailers_end <= consumed);
                        body.extend_from_slice(&work[..written]);
                        let t = work[trailers_start..trailers_end].to_vec();
                        total_consumed += consumed;
                        assert!(d.is_done());
                        assert_eq!(d.finish_eof(), Ok(()));
                        break t;
                    }
                }
            };
            assert_eq!(body, b"hellobye", "read_size={read_size}");
            assert_eq!(trailers, b"X-Sig:  sha256=ok \r\n", "read_size={read_size}");
            assert_eq!(total_consumed, wire.len() - 4, "read_size={read_size}");
        }

        // Security error parity with SecureChunkedDecoder.
        let invalid_cases: &[&[u8]] = &[
            b"",
            b"zz\r\n",
            b"12345678901234567\r\n",
            b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n",
            b"5\r\nhelloXX",
            b"0\r\nContent-Length: 5\r\n\r\n",
            b"0\r\nContent_Length: 5\r\n\r\n",
            b"0\r\nX_Under: 1\r\n\r\n",
            b"0\r\nBad;Name: 1\r\n\r\n",
            b"0\r\nX-T: a\x01b\r\n\r\n",
        ];
        for &inp in invalid_cases {
            let pull_err = drive_secure_chunked(inp, strict, usize::MAX).unwrap_err();
            let mut copy = inp.to_vec();
            let ip_err = decode_secure_chunked_in_place(&mut copy, &strict).unwrap_err();
            assert_eq!(ip_err, pull_err, "error mismatch for {:?}", inp);
        }
        let mut abusive = abusive_chunks(150);
        assert_eq!(decode_secure_chunked_in_place(&mut abusive, &strict).unwrap_err(), SecureBodyError::OverheadTooLarge);
    }

    #[test]
    fn secure_response_framing_for_method_close_delimited_and_finish_eof() {
        // HEAD always NoBody even with CL or TE.
        assert_eq!(framing_from_secure_response_for_method(Some(100), false, 200, RequestMethod::Head), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_for_method(None, true, 200, RequestMethod::Head), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(200, Some(100), true), RequestMethod::Head), Ok(SecureFraming::NoBody));

        // CONNECT 2xx is NoBody; non-2xx CONNECT uses normal framing.
        assert_eq!(framing_from_secure_response_for_method(Some(10), false, 200, RequestMethod::Connect), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_for_method(None, true, 204, RequestMethod::Connect), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(299, Some(5), false), RequestMethod::Connect), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(407, Some(15), false), RequestMethod::Connect), Ok(SecureFraming::ContentLength(15)));
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(502, None, true), RequestMethod::Connect), Ok(SecureFraming::Chunked));
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(502, None, false), RequestMethod::Connect), Ok(SecureFraming::CloseDelimited));

        // Other method: 1xx/204/304 -> NoBody, else TE/CL/CloseDelimited/FramingConflict.
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(101, Some(5), false), RequestMethod::Other), Ok(SecureFraming::NoBody));
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(200, Some(5), true), RequestMethod::Other), Err(SecureBodyError::FramingConflict));
        assert_eq!(framing_from_secure_response_outcome_for_method(&mk_resp_outcome(200, None, false), RequestMethod::Other), Ok(SecureFraming::CloseDelimited));

        // SecureCloseDelimitedDecoder.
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

        // finish_eof on SecureClDecoder, SecureChunkedDecoder, SecureInPlaceChunkedDecoder.
        let mut scl = SecureClDecoder::new(4, cfg()).unwrap();
        assert_eq!(scl.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(scl.step(b"abcd").unwrap(), Step::Data { data: b"abcd", consumed: 4 });
        assert_eq!(scl.finish_eof(), Ok(()));

        let mut sch = SecureChunkedDecoder::new(cfg());
        assert_eq!(sch.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(sch.step(b"4\r\nabcd\r\n").unwrap(), Step::Data { data: b"abcd", consumed: 9 });
        assert_eq!(sch.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(sch.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
        assert_eq!(sch.finish_eof(), Ok(()));

        let mut sip = SecureInPlaceChunkedDecoder::new(cfg());
        assert_eq!(sip.finish_eof(), Err(SecureBodyError::Incomplete));
        let mut b1 = b"4\r\nabcd\r\n".to_vec();
        assert_eq!(sip.step(&mut b1).unwrap(), InPlaceStep::Incomplete { written: 4, consumed: 9 });
        assert_eq!(sip.finish_eof(), Err(SecureBodyError::Incomplete));
        let mut b2 = b"0\r\n\r\n".to_vec();
        assert_eq!(sip.step(&mut b2).unwrap(), InPlaceStep::End { written: 0, consumed: 5, trailers_start: 3, trailers_end: 3 });
        assert_eq!(sip.finish_eof(), Ok(()));
    }

    fn drive_secure_unified(
        d: &mut SecureBodyDecoder,
        wire: &[u8],
        read_size: usize,
        call_eof: bool,
    ) -> Result<(Vec<u8>, usize, Vec<u8>), SecureBodyError> {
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
                        return Err(SecureBodyError::Incomplete);
                    }
                    avail = (avail + read_size).min(wire.len());
                }
            }
        }
    }

    #[test]
    fn secure_decoder_size_parity_and_constructors() {
        assert!(core::mem::size_of::<SecureChunkedDecoder>() <= 104);

        let c = SecureBodyConfig::new().with_max_body(1024);

        // 1. NoBody semantics.
        let mut nb = SecureBodyDecoder::new(SecureFraming::NoBody, c).unwrap();
        assert_eq!(nb.framing(), SecureFraming::NoBody);
        assert_eq!(nb.config(), c);
        assert!(nb.is_done());
        assert_eq!(nb.total_decoded(), 0);
        assert_eq!(nb.finish_eof(), Ok(()));
        assert_eq!(nb.step(b"PIPELINED").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // 2. ContentLength parity across full, byte-by-byte, and split streams.
        let cl_wire = b"hello worldPIPELINED";
        for read_size in [1usize, 3, 7, cl_wire.len()] {
            let mut ud = SecureBodyDecoder::new(SecureFraming::ContentLength(11), c).unwrap();
            assert_eq!(ud.framing(), SecureFraming::ContentLength(11));
            let (body, consumed, trailers) = drive_secure_unified(&mut ud, cl_wire, read_size, false).unwrap();
            assert_eq!(body, b"hello world");
            assert_eq!(consumed, 11);
            assert!(trailers.is_empty());
            assert_eq!(ud.framing(), SecureFraming::ContentLength(11));
        }

        // 3. Chunked parity across full, byte-by-byte, and split-chunk streams.
        let ch_wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: ok\r\n\r\nNEXT";
        for read_size in [1usize, 2, 5, 13, ch_wire.len()] {
            let mut ud = SecureBodyDecoder::new(SecureFraming::Chunked, c).unwrap();
            let (body, consumed, trailers) = drive_secure_unified(&mut ud, ch_wire, read_size, false).unwrap();
            let (ref_body, ref_consumed, ref_trailers) = drive_secure_chunked(ch_wire, c, read_size).unwrap();
            assert_eq!(body, ref_body, "read_size={read_size}");
            assert_eq!(consumed, ref_consumed, "read_size={read_size}");
            assert_eq!(trailers, ref_trailers, "read_size={read_size}");
        }

        // 4. CloseDelimited parity.
        let cd_wire = b"secure-eof-body";
        for read_size in [1usize, 4, cd_wire.len()] {
            let mut ud = SecureBodyDecoder::new(SecureFraming::CloseDelimited, c).unwrap();
            let (body, consumed, trailers) = drive_secure_unified(&mut ud, cd_wire, read_size, true).unwrap();
            assert_eq!(body, cd_wire);
            assert_eq!(consumed, cd_wire.len());
            assert!(trailers.is_empty());
        }

        // 5. Outcome constructors & error paths.
        let req_outcome = SecureOutcome {
            consumed: 0,
            method: Span { off: 0, len: 0 },
            path: Span { off: 0, len: 0 },
            version: 1,
            header_count: 0,
            content_length: Some(5),
            is_chunked: false,
            host: None,
            upgrade: None,
            h2c_upgrade: false,
        };
        let mut d_req = SecureBodyDecoder::from_secure_outcome(&req_outcome, c).unwrap();
        assert_eq!(d_req.framing(), SecureFraming::ContentLength(5));
        let (body, _, _) = drive_secure_unified(&mut d_req, b"hello", 2, false).unwrap();
        assert_eq!(body, b"hello");

        let tiny = SecureBodyConfig::new().with_max_body(4);
        assert_eq!(SecureBodyDecoder::from_secure_outcome(&req_outcome, tiny).unwrap_err(), SecureBodyError::BodyTooLarge);

        let resp_ch = mk_resp_outcome(200, None, true);
        let d_resp = SecureBodyDecoder::from_secure_response_outcome(&resp_ch, c).unwrap();
        assert_eq!(d_resp.framing(), SecureFraming::Chunked);

        let d_head = SecureBodyDecoder::from_secure_response_outcome_for_method(&resp_ch, RequestMethod::Head, c).unwrap();
        assert_eq!(d_head.framing(), SecureFraming::NoBody);
        assert!(d_head.is_done());

        let resp_conflict = mk_resp_outcome(200, Some(5), true);
        assert_eq!(
            SecureBodyDecoder::from_secure_response_outcome(&resp_conflict, c).unwrap_err(),
            SecureBodyError::FramingConflict
        );
        let resp_cl = mk_resp_outcome(200, Some(10), false);
        assert_eq!(
            SecureBodyDecoder::from_secure_response_outcome_for_method(&resp_cl, RequestMethod::Other, tiny).unwrap_err(),
            SecureBodyError::BodyTooLarge
        );
    }

    #[test]
    fn secure_body_decoder_all_16_reset_transitions_and_error_recovery() {
        let c = SecureBodyConfig::new().with_max_body(32).with_strict_no_underscores(true);
        let modes = [
            SecureFraming::NoBody,
            SecureFraming::ContentLength(5),
            SecureFraming::Chunked,
            SecureFraming::CloseDelimited,
        ];
        let run_mode = |d: &mut SecureBodyDecoder, framing: SecureFraming| {
            assert_eq!(d.framing(), framing);
            assert_eq!(d.config(), c);
            assert_eq!(d.total_decoded(), 0);
            match framing {
                SecureFraming::NoBody => {
                    assert!(d.is_done());
                    assert_eq!(d.step(b"EXTRA").unwrap(), Step::End { trailers: &[], consumed: 0 });
                    assert_eq!(d.finish_eof(), Ok(()));
                }
                SecureFraming::ContentLength(5) => {
                    assert!(!d.is_done());
                    let (body, consumed, trailers) = drive_secure_unified(d, b"helloNEXT", 2, false).unwrap();
                    assert_eq!(body, b"hello");
                    assert_eq!(consumed, 5);
                    assert!(trailers.is_empty());
                }
                SecureFraming::Chunked => {
                    assert!(!d.is_done());
                    let (body, consumed, trailers) = drive_secure_unified(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nNEXT", 3, false).unwrap();
                    assert_eq!(body, b"abc");
                    assert_eq!(consumed, 21);
                    assert_eq!(trailers, b"X-T: 1\r\n");
                }
                SecureFraming::CloseDelimited => {
                    assert!(!d.is_done());
                    let (body, consumed, _) = drive_secure_unified(d, b"closebody", 4, true).unwrap();
                    assert_eq!(body, b"closebody");
                    assert_eq!(consumed, 9);
                }
                _ => unreachable!(),
            }
        };

        // Exercise all 16 (from -> to) framing transitions.
        for &from in &modes {
            for &to in &modes {
                let mut d = SecureBodyDecoder::new(from, c).unwrap();
                run_mode(&mut d, from);
                d.reset(to).unwrap();
                run_mode(&mut d, to);
            }
        }

        // Recovery after secure trailer error, premature EOF, and failed reset.
        let mut d = SecureBodyDecoder::new(SecureFraming::Chunked, c).unwrap();
        assert_eq!(d.step(b"3\r\nabc\r\n").unwrap(), Step::Data { data: b"abc", consumed: 8 });
        assert_eq!(d.finish_eof(), Err(SecureBodyError::Incomplete));
        assert_eq!(d.step(b"0\r\nX_Bad: 1\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore);

        // Failed reset wipes prior state cleanly.
        assert_eq!(d.reset(SecureFraming::ContentLength(33)).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(d.framing(), SecureFraming::NoBody);
        assert_eq!(d.total_decoded(), 0);
        assert!(d.is_done());
        assert_eq!(d.config(), c);
        assert_eq!(d.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // Failed same-variant ContentLength -> ContentLength reset.
        d.reset(SecureFraming::ContentLength(10)).unwrap();
        assert_eq!(d.step(b"1234").unwrap(), Step::Data { data: b"1234", consumed: 4 });
        assert_eq!(d.reset(SecureFraming::ContentLength(99)).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(d.framing(), SecureFraming::NoBody);
        assert_eq!(d.total_decoded(), 0);
        assert!(d.is_done());

        // Preserves strict_no_underscores after reset and decodes cleanly.
        d.reset(SecureFraming::Chunked).unwrap();
        assert_eq!(d.step(b"0\r\nX_Still_Bad: 1\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore);
        d.reset(SecureFraming::Chunked).unwrap();
        let (body, _, trailers) = drive_secure_unified(&mut d, b"4\r\ngood\r\n0\r\nX-Ok: yes\r\n\r\n", 5, false).unwrap();
        assert_eq!(body, b"good");
        assert_eq!(trailers, b"X-Ok: yes\r\n");
    }

    #[test]
    fn concrete_secure_decoders_reset_behavior() {
        let c = SecureBodyConfig::new().with_max_body(16).with_strict_no_underscores(true);

        // 1. SecureClDecoder::reset.
        let mut scl = SecureClDecoder::new(5, c).unwrap();
        assert_eq!(scl.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        scl.reset(4, c).unwrap();
        assert_eq!(scl.remaining(), 4);
        assert_eq!(scl.total_decoded(), 0);
        assert_eq!(scl.step(b"test").unwrap(), Step::Data { data: b"test", consumed: 4 });
        assert_eq!(scl.finish_eof(), Ok(()));
        assert_eq!(scl.reset(17, c).unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(scl.remaining(), 0);
        assert_eq!(scl.total_decoded(), 0);
        assert!(scl.is_done());
        assert_eq!(scl.step(b"stale").unwrap(), Step::End { trailers: &[], consumed: 0 });

        // 2. SecureChunkedDecoder::reset (trailers, policy preserved, error recovery).
        let mut sch = SecureChunkedDecoder::new(c);
        assert_eq!(sch.step(b"4\r\nabcd\r\n").unwrap(), Step::Data { data: b"abcd", consumed: 9 });
        assert_eq!(sch.step(b"0\r\nContent-Length: 4\r\n\r\n").unwrap_err(), SecureBodyError::TrailerFramingHeader);
        sch.reset();
        assert!(!sch.is_done());
        assert_eq!(sch.total_decoded(), 0);
        assert_eq!(sch.total_read(), 0);
        assert_eq!(sch.step(b"0\r\nX_Under: 1\r\n\r\n").unwrap_err(), SecureBodyError::TrailerUnderscore);
        sch.reset();
        assert_eq!(sch.step(b"3\r\nfoo\r\n").unwrap(), Step::Data { data: b"foo", consumed: 8 });
        assert_eq!(sch.step(b"0\r\nX-B: 2\r\n\r\n").unwrap(), Step::End { trailers: b"X-B: 2\r\n", consumed: 13 });
        assert_eq!(sch.finish_eof(), Ok(()));

        // 3. SecureCloseDelimitedDecoder::reset.
        let mut scd = SecureCloseDelimitedDecoder::new(SecureBodyConfig::new().with_max_body(6));
        assert_eq!(scd.step(b"abcd").unwrap(), Step::Data { data: b"abcd", consumed: 4 });
        assert_eq!(scd.step(b"efg").unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(scd.finish_eof(), Ok(()));
        scd.reset();
        assert!(!scd.is_done());
        assert_eq!(scd.total_decoded(), 0);
        assert_eq!(scd.step(b"123456").unwrap(), Step::Data { data: b"123456", consumed: 6 });
        assert_eq!(scd.step(b"7").unwrap_err(), SecureBodyError::BodyTooLarge);
        assert_eq!(scd.finish_eof(), Ok(()));

        // 4. SecureInPlaceChunkedDecoder::reset.
        let mut sip = SecureInPlaceChunkedDecoder::new(c);
        let mut bad = b"0\r\nContent-Length: 1\r\n\r\n".to_vec();
        assert_eq!(sip.step(&mut bad).unwrap_err(), SecureBodyError::TrailerFramingHeader);
        sip.reset();
        assert!(!sip.is_done());
        assert_eq!(sip.total_decoded(), 0);
        assert_eq!(sip.total_read(), 0);
        let mut bad_u = b"0\r\nX_Under: 1\r\n\r\n".to_vec();
        assert_eq!(sip.step(&mut bad_u).unwrap_err(), SecureBodyError::TrailerUnderscore);
        sip.reset();
        let mut good = b"4\r\ntest\r\n0\r\nX-T: v\r\n\r\n".to_vec();
        assert_eq!(
            sip.step(&mut good).unwrap(),
            InPlaceStep::End { written: 4, consumed: good.len(), trailers_start: 12, trailers_end: 20 }
        );
        assert_eq!(&good[..4], b"test");
        assert_eq!(&good[12..20], b"X-T: v\r\n");
        assert_eq!(sip.finish_eof(), Ok(()));
    }

    #[test]
    fn partial_trailer_overhead_dos_parity_all_paths() {
        let sc = cfg();
        let bc = sc.to_body_config();

        // 1. Abusive chunk prefix (~102,000B) + "0\r\n" + single UNTERMINATED partial trailer
        //    pushing total seen >= 102,400B (trailer_cursor == 0).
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
            // Parity with marbhttp-body.
            let plain_err = marbhttp_body::decode_chunked_with(case, &bc, |_| {}).unwrap_err();
            assert_eq!(plain_err, BodyError::OverheadTooLarge);

            // Eager secure paths.
            assert_eq!(decode_secure_chunked_with(case, &sc, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);
            assert_eq!(decode_secure_chunked_with_trailers(case, &sc, |_| {}).unwrap_err(), SecureBodyError::OverheadTooLarge);

            // Pull SecureChunkedDecoder (full and incremental chunked reads).
            let mut pull = SecureChunkedDecoder::new(sc);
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
            assert_eq!(err, SecureBodyError::OverheadTooLarge);
            assert!(!pull.is_done());

            // In-place SecureInPlaceChunkedDecoder + one-shot.
            let mut ip_buf = case.clone();
            let mut sip = SecureInPlaceChunkedDecoder::new(sc);
            assert_eq!(sip.step(&mut ip_buf).unwrap_err(), SecureBodyError::OverheadTooLarge);
            assert!(!sip.is_done());
            let mut ip_one = case.clone();
            assert_eq!(decode_secure_chunked_in_place(&mut ip_one, &sc).unwrap_err(), SecureBodyError::OverheadTooLarge);

            // Unified SecureBodyDecoder.
            let mut ud = SecureBodyDecoder::new(SecureFraming::Chunked, sc).unwrap();
            let mut ucursor = 0usize;
            let uerr = loop {
                match ud.step(&case[ucursor..]) {
                    Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => ucursor += consumed,
                    Ok(Step::End { .. }) => panic!("unexpected End on unified partial oversized trailers"),
                    Err(e) => break e,
                }
            };
            assert_eq!(uerr, SecureBodyError::OverheadTooLarge);
            assert!(!ud.is_done());
        }
    }

    #[test]
    fn over_100kib_secure_trailers_checked_path() {
        let c = cfg();
        // >= 100 KiB legitimate body with valid trailers exercising CHECK_OVERHEAD = true.
        let mut wire = Vec::with_capacity(0x20000 + 128);
        wire.extend_from_slice(b"20000\r\n");
        wire.extend(core::iter::repeat_n(b'a', 0x20000));
        wire.extend_from_slice(b"\r\n0\r\nX-Digest: sha256=abc\r\nX-Check: \t ok \t\r\n\r\nNEXT");
        let mut total = 0usize;
        let dec = decode_secure_chunked_with_trailers(&wire, &c, |s| total += s.len()).unwrap();
        assert_eq!(total, 0x20000);
        assert_eq!(dec.consumed, wire.len() - 4);
        assert_eq!(dec.trailers, b"X-Digest: sha256=abc\r\nX-Check: \t ok \t\r\n");
        let items: Vec<_> = SecureTrailerIter::new(dec.trailers, c).map(Result::unwrap).collect();
        assert_eq!(items, vec![
            Trailer { name: b"X-Digest", value: b"sha256=abc" },
            Trailer { name: b"X-Check", value: b"ok" },
        ]);

        // >= 100 KiB body with forbidden/malformed trailers still enforces secure trailer rules.
        for (trailer, expected) in [
            (b"Transfer-Encoding: chunked\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"Content-Length: 0\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"Host: evil.test\r\n".as_slice(), SecureBodyError::TrailerFramingHeader),
            (b"X_Bad: 1\r\n".as_slice(), SecureBodyError::TrailerUnderscore),
            (b"X-Ctrl: a\x00b\r\n".as_slice(), SecureBodyError::TrailerMalformedValue),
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

        // >= 100 KiB abusive overhead triggers OverheadTooLarge on decode_secure_chunked_with_trailers.
        assert_eq!(
            decode_secure_chunked_with_trailers(&abusive_chunks(150), &c, |_| {}).unwrap_err(),
            SecureBodyError::OverheadTooLarge
        );
    }

    #[test]
    fn secure_chunk_extensions_and_5_to_8_digit_streaming_sizes() {
        let c = SecureBodyConfig::new().with_max_body(4 * 1024 * 1024);

        // Valid chunk extensions including BWS, quoted values, multiple params, HTAB, terminal zero.
        for wire in [
            b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5;ext=val;flag\r\nhello\r\n0;done=1\r\n\r\n".as_slice(),
            b"5 ;k=\"a;b\"\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5\t;k=\tv\r\nhello\r\n0\r\n\r\n".as_slice(),
        ] {
            let mut out = Vec::new();
            assert_eq!(decode_secure_chunked_with(wire, &c, |s| out.extend_from_slice(s)).unwrap(), wire.len());
            assert_eq!(out, b"hello");
            let (pb, pn, _) = drive_secure_chunked(wire, c, 3).unwrap();
            assert_eq!(pb, b"hello");
            assert_eq!(pn, wire.len());
        }

        // 5-8 digit streaming chunk sizes (10000, 40000, 100000, 7-digit, 8-digit).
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
            let dec = decode_secure_chunked_with_trailers(&wire, &c, |s| eager_out.extend_from_slice(s)).unwrap();
            assert_eq!(dec.consumed, wire.len());
            assert_eq!(dec.trailers, b"X-Sz: ok\r\n");
            assert_eq!(eager_out, payload);

            let (pb, pn, pt) = drive_secure_chunked(&wire, c, read_win).unwrap();
            assert_eq!(pn, wire.len());
            assert_eq!(pt, b"X-Sz: ok\r\n");
            assert_eq!(pb, payload);

            let mut ip = wire.clone();
            let ip_res = decode_secure_chunked_in_place(&mut ip, &c).unwrap();
            assert_eq!(ip_res.consumed, wire.len());
            assert_eq!(ip_res.body(&ip), payload.as_slice());
            assert_eq!(ip_res.trailers(&ip), b"X-Sz: ok\r\n");
        }
    }

    #[test]
    fn secure_split_buffer_prime_and_small_windows_all_decoders() {
        let c = cfg();
        let windows = [1usize, 2, 3, 5, 7, 11, 13, 17, 31];
        let chunked_wire = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
        let expected_chunked = b"hello0123456789abcdef!";
        let expected_consumed = chunked_wire.len() - 5;
        let expected_trailers = b"X-One: 1\r\nX-Two: two\r\n";

        let cl_wire = b"0123456789abcdefghijklmnopqrstuvwxyzTRAILING";
        let cl_len = 36u64;
        let close_wire = b"secure-close-delimited-streaming-payload-0123";

        for win in windows {
            // 1. SecureChunkedDecoder
            let (pb, pn, pt) = drive_secure_chunked(chunked_wire, c, win).unwrap();
            assert_eq!(pb, expected_chunked, "SecureChunkedDecoder win={win}");
            assert_eq!(pn, expected_consumed, "SecureChunkedDecoder consumed win={win}");
            assert_eq!(pt, expected_trailers, "SecureChunkedDecoder trailers win={win}");

            // 2. SecureInPlaceChunkedDecoder streaming with rolling window
            let mut sip = SecureInPlaceChunkedDecoder::new(c);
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
                match sip.step(&mut work).unwrap() {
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
            assert_eq!(out, expected_chunked, "SecureInPlaceChunkedDecoder win={win}");
            assert_eq!(total_consumed, expected_consumed, "SecureInPlaceChunkedDecoder consumed win={win}");
            assert_eq!(got_trailers, expected_trailers, "SecureInPlaceChunkedDecoder trailers win={win}");

            // 3. SecureClDecoder
            let mut cl = SecureClDecoder::new(cl_len, c).unwrap();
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
            assert_eq!(cl_out, &cl_wire[..cl_len as usize], "SecureClDecoder win={win}");
            assert_eq!(pos, cl_len as usize, "SecureClDecoder pos win={win}");
            assert_eq!(cl.finish_eof(), Ok(()));

            // 4. SecureCloseDelimitedDecoder
            let mut cd = SecureCloseDelimitedDecoder::new(c);
            let mut cd_out = Vec::new();
            let mut cpos = 0usize;
            while cpos < close_wire.len() {
                let end = (cpos + win).min(close_wire.len());
                match cd.step(&close_wire[cpos..end]).unwrap() {
                    Step::Data { data, consumed } => { cd_out.extend_from_slice(data); cpos += consumed; }
                    other => panic!("unexpected SecureCloseDelimited step: {other:?}"),
                }
            }
            assert_eq!(cd.finish_eof(), Ok(()));
            assert_eq!(cd.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });
            assert_eq!(cd_out, close_wire, "SecureCloseDelimitedDecoder win={win}");

            // 5. Unified SecureBodyDecoder across Chunked, ContentLength, CloseDelimited
            let mut u_ch = SecureBodyDecoder::new(SecureFraming::Chunked, c).unwrap();
            let (ub, un, ut) = drive_secure_unified(&mut u_ch, chunked_wire, win, false).unwrap();
            assert_eq!(ub, expected_chunked);
            assert_eq!(un, expected_consumed);
            assert_eq!(ut, expected_trailers);

            let mut u_cl = SecureBodyDecoder::new(SecureFraming::ContentLength(cl_len), c).unwrap();
            let (ub, un, ut) = drive_secure_unified(&mut u_cl, cl_wire, win, false).unwrap();
            assert_eq!(ub, &cl_wire[..cl_len as usize]);
            assert_eq!(un, cl_len as usize);
            assert!(ut.is_empty());

            let mut u_cd = SecureBodyDecoder::new(SecureFraming::CloseDelimited, c).unwrap();
            let (ub, un, ut) = drive_secure_unified(&mut u_cd, close_wire, win, true).unwrap();
            assert_eq!(ub, close_wire);
            assert_eq!(un, close_wire.len());
            assert!(ut.is_empty());
        }
    }

    #[test]
    fn secure_cwe444_chunked_desync_smuggling_boundaries() {
        let c = cfg();
        let cases: &[(&[u8], SecureBodyError)] = &[
            // Negative / signed chunk sizes
            (b"-5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"-0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"+5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"+0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            // Leading whitespace / 0x prefix / empty chunk size
            (b" 5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"\t5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"0x5\r\nhello\r\n0\r\n\r\n", SecureBodyError::MalformedChunkSize),
            (b"\r\n", SecureBodyError::MalformedChunkSize),
            // 17-hex-digit overflow
            (b"10000000000000000\r\n", SecureBodyError::ChunkSizeOverflow),
            (b"00000000000000001\r\n", SecureBodyError::ChunkSizeOverflow),
            (b"ffffffffffffffff0\r\n", SecureBodyError::ChunkSizeOverflow),
            // Missing or malformed CRLF after chunk data
            (b"5\r\nhello0\r\n\r\n", SecureBodyError::MissingChunkTerminator),
            (b"5\r\nhello\n0\r\n\r\n", SecureBodyError::MissingChunkTerminator),
            (b"5\r\nhello\rX0\r\n\r\n", SecureBodyError::MissingChunkTerminator),
            // Forbidden framing headers in trailers (including underscore-obscured)
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nContent-Length: 42\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nHost: smuggled.local\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nTransfer_Encoding: chunked\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nContent_Length: 42\r\n\r\n", SecureBodyError::TrailerFramingHeader),
            (b"0\r\nH_o_s_t: smuggled.local\r\n\r\n", SecureBodyError::TrailerFramingHeader),
        ];
        for &(wire, expected) in cases {
            assert_eq!(decode_secure_chunked_with(wire, &c, |_| {}).unwrap_err(), expected, "eager {:?}", wire);
            assert_eq!(decode_secure_chunked_with_trailers(wire, &c, |_| {}).unwrap_err(), expected, "eager_trailers {:?}", wire);
            assert_eq!(pull_full(wire, c).unwrap_err(), expected, "pull_full {:?}", wire);
            assert_eq!(pull_bytewise(wire, c).unwrap_err(), expected, "pull_1b {:?}", wire);
            let mut ip = wire.to_vec();
            assert_eq!(decode_secure_chunked_in_place(&mut ip, &c).unwrap_err(), expected, "in_place {:?}", wire);
            let mut ud = SecureBodyDecoder::new(SecureFraming::Chunked, c).unwrap();
            assert_eq!(drive_secure_unified(&mut ud, wire, usize::MAX, false).unwrap_err(), expected, "unified {:?}", wire);
        }

        // Forbidden framing trailers also rejected directly by validate_trailers and SecureTrailerIter
        // even when strict_no_underscores is disabled.
        let lenient_u = SecureBodyConfig::new().with_strict_no_underscores(false);
        for raw in [
            b"Transfer-Encoding: chunked\r\n".as_slice(),
            b"Content-Length: 0\r\n".as_slice(),
            b"Host: a.test\r\n".as_slice(),
            b"Transfer_Encoding: chunked\r\n".as_slice(),
            b"Content_Length: 0\r\n".as_slice(),
            b"H_o_s_t: a.test\r\n".as_slice(),
        ] {
            assert_eq!(validate_trailers(raw, &lenient_u).unwrap_err(), SecureBodyError::TrailerFramingHeader);
            assert_eq!(SecureTrailerIter::new(raw, lenient_u).next().unwrap().unwrap_err(), SecureBodyError::TrailerFramingHeader);
        }
    }
}
