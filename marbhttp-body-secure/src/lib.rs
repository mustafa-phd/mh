//! marbhttp-body-secure: zero-copy, zero-dependency, `no_std`-capable secure HTTP/1.1 body decoder
//! coupled to `marbhttp-header-secure` outcomes. Shares chunk syntax with `marbhttp-body` and adds
//! secure trailer validation, framing-header rejection, underscore policy, and EOF enforcement.
//!
//! ```
//! use marbhttp_body_secure::{SecureBodyConfig, SecureBodyDecoder, Step};
//! use marbhttp_header_secure::{ConnectionSignals, SecureOutcome, Span};
//!
//! let outcome = SecureOutcome {
//!     consumed: 0, method: Span::default(), path: Span::default(), version: 1,
//!     header_count: 1, content_length: None, is_chunked: true, host: None,
//!     upgrade: None, h2c_upgrade: false, connection: ConnectionSignals::default(),
//! };
//! let cfg = SecureBodyConfig::new().with_max_body(1024).with_max_trailers(8);
//! let mut dec = SecureBodyDecoder::from_secure_outcome(&outcome, cfg).unwrap();
//! let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256\r\n\r\n";
//! let Step::Data { data, consumed } = dec.step(wire).unwrap() else { unreachable!() };
//! assert_eq!(data, b"hello");
//! let Step::End { trailers, .. } = dec.step(&wire[consumed..]).unwrap() else { unreachable!() };
//! assert_eq!(trailers, b"X-Digest: sha256\r\n");
//! ```
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
use marbhttp_body::{
    consume_crlf, decode_cl, finish_trailer_block, overhead_exceeded, scan_trailer_block, trim_ows,
    BodyError, ChunkedPullCore, ClDecoder, CloseDelimitedDecoder, CrlfError, TrailerBlockOutcome,
    TrailerPullResult,
};
pub use marbhttp_body::{
    DecodedChunked, Frame, InPlaceDecoded, InPlaceStep, RequestMethod, Step, Trailer,
};
use marbhttp_header_secure::_swar::{
    is_content_length_14, is_transfer_encoding_17, word_has_mask, NAME_HOST,
};
use marbhttp_header_secure::{
    normalized_eq_security, stripped_eq_security, value_control_free, SecureOutcome,
    SecureResponseOutcome, TE_TOKEN_CHARS,
};

/// Errors returned by secure HTTP body decoders and trailer validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBodyError {
    Incomplete,
    BodyTooLarge,
    MalformedChunkSize,
    ChunkSizeOverflow,
    MalformedChunkExtension,
    MissingChunkTerminator,
    MalformedTrailer,
    TrailerFramingHeader,
    TrailerUnderscore,
    TrailerMalformedName,
    TrailerMalformedValue,
    FramingConflict,
    MalformedContentLength,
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
impl From<BodyError> for SecureBodyError {
    #[inline]
    fn from(e: BodyError) -> Self {
        match e {
            BodyError::Incomplete => Self::Incomplete,
            BodyError::MalformedChunkSize => Self::MalformedChunkSize,
            BodyError::ChunkSizeOverflow => Self::ChunkSizeOverflow,
            BodyError::MalformedChunkExtension => Self::MalformedChunkExtension,
            BodyError::MissingChunkTerminator => Self::MissingChunkTerminator,
            BodyError::MalformedTrailer => Self::MalformedTrailer,
            BodyError::BodyTooLarge => Self::BodyTooLarge,
            BodyError::MalformedContentLength => Self::MalformedContentLength,
            BodyError::FramingConflict => Self::FramingConflict,
            BodyError::OverheadTooLarge => Self::OverheadTooLarge,
        }
    }
}

/// Secure-by-default body decoding limits (prefer [`SecureBodyConfig::new()`] and `with_*` builders).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureBodyConfig {
    pub max_body: u64,
    pub max_extension: usize,
    pub strict_crlf: bool,
    pub strict_no_underscores: bool,
    pub max_trailers: usize,
    pub max_trailer_line: usize,
}
impl SecureBodyConfig {
    /// Creates a `SecureBodyConfig` with the default secure-by-default limits.
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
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
    fn default() -> Self {
        Self::new()
    }
}

/// Body framing decided from a validated secure head outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureFraming {
    NoBody,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

#[inline]
pub fn framing_from_secure_outcome(o: &SecureOutcome) -> Result<SecureFraming, SecureBodyError> {
    if o.is_chunked {
        return if o.content_length.is_some() {
            Err(SecureBodyError::FramingConflict)
        } else {
            Ok(SecureFraming::Chunked)
        };
    }
    Ok(o.content_length.map_or(SecureFraming::NoBody, SecureFraming::ContentLength))
}

/// Response framing per RFC 9112 §6.3 (`1xx`/204/304 -> `NoBody`; else `Chunked`, `ContentLength`, or `CloseDelimited`).
#[inline]
pub fn framing_from_secure_response(
    content_length: Option<u64>,
    is_chunked: bool,
    status: u16,
) -> Result<SecureFraming, SecureBodyError> {
    if (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok(SecureFraming::NoBody);
    }
    if is_chunked {
        return if content_length.is_some() {
            Err(SecureBodyError::FramingConflict)
        } else {
            Ok(SecureFraming::Chunked)
        };
    }
    Ok(content_length.map_or(SecureFraming::CloseDelimited, SecureFraming::ContentLength))
}

/// Response framing decided directly from a [`SecureResponseOutcome`].
#[inline]
pub fn framing_from_secure_response_outcome(
    o: &SecureResponseOutcome,
) -> Result<SecureFraming, SecureBodyError> {
    framing_from_secure_response(o.content_length, o.is_chunked, o.code)
}

/// Response framing per RFC 9112 §6.3 including request method (`HEAD` and `2xx` `CONNECT` -> `NoBody`).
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

/// Response framing decided directly from a [`SecureResponseOutcome`] and [`RequestMethod`].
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
const TCHAR_NO_UNDERSCORE: [bool; 256] = {
    let mut t = TE_TOKEN_CHARS;
    t[b'_' as usize] = false;
    t
};

#[cold]
#[inline(never)]
fn value_control_free_slow(value: &[u8]) -> bool {
    value_control_free(value)
}

#[cold]
#[inline(never)]
fn scan_and_validate_trailer_line_slow(
    s: &[u8],
    max_trailer_line: usize,
    strict_crlf: bool,
    strict_no_underscores: bool,
) -> Result<(usize, usize, usize), SecureBodyError> {
    let (len, scan_end, mut i, mut colon_pos) =
        (s.len(), s.len().min(max_trailer_line), 0usize, usize::MAX);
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
    let consumed = if s[i] == b'\r' || s[i] == b'\n' {
        match consume_crlf(&s[i..], strict_crlf) {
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
    validate_trailer_name_slow(&s[..colon_pos], strict_no_underscores)?;
    if !value_control_free(&s[colon_pos + 1..i]) {
        return Err(SecureBodyError::TrailerMalformedValue);
    }
    Ok((consumed, colon_pos, i))
}

#[cold]
fn is_obscured_framing_trailer(name: &[u8]) -> bool {
    [b"content-length".as_slice(), b"transfer-encoding", b"host"]
        .iter()
        .any(|t| normalized_eq_security(name, t) || stripped_eq_security(name, t))
}

/// Cold trailer name validator preserving precedence: `TrailerFramingHeader` > `TrailerUnderscore` > `TrailerMalformedName`.
#[cold]
#[inline(never)]
fn validate_trailer_name_slow(
    name: &[u8],
    strict_no_underscores: bool,
) -> Result<(), SecureBodyError> {
    let nlen = name.len();
    if (nlen == 4 && name.eq_ignore_ascii_case(b"host"))
        || (nlen == 14 && name.eq_ignore_ascii_case(b"content-length"))
        || (nlen == 17 && name.eq_ignore_ascii_case(b"transfer-encoding"))
    {
        return Err(SecureBodyError::TrailerFramingHeader);
    }
    let (mut has_underscore, mut bad_tchar) = (false, false);
    for &b in name {
        if b == b'_' {
            has_underscore = true;
        } else if !TE_TOKEN_CHARS[b as usize] {
            bad_tchar = true;
        }
    }
    if has_underscore {
        if is_obscured_framing_trailer(name) {
            return Err(SecureBodyError::TrailerFramingHeader);
        }
        if strict_no_underscores {
            return Err(SecureBodyError::TrailerUnderscore);
        }
    }
    if bad_tchar {
        return Err(SecureBodyError::TrailerMalformedName);
    }
    Ok(())
}

/// Bounded LUT name scan + 3-constant 8-byte SWAR value scan for one secure trailer line.
#[inline]
fn scan_and_validate_trailer_line_inner(
    s: &[u8],
    count: usize,
    max_trailers: usize,
    max_trailer_line: usize,
    strict_crlf: bool,
    strict_no_underscores: bool,
) -> Result<(usize, usize, usize), SecureBodyError> {
    if count > max_trailers {
        return Err(SecureBodyError::MalformedTrailer);
    }
    let scan_end = s.len().min(max_trailer_line);
    let (name_scan, mut colon) = (&s[..scan_end.min(257)], 0usize);
    while colon + 4 <= name_scan.len()
        && TCHAR_NO_UNDERSCORE[name_scan[colon] as usize]
        && TCHAR_NO_UNDERSCORE[name_scan[colon + 1] as usize]
        && TCHAR_NO_UNDERSCORE[name_scan[colon + 2] as usize]
        && TCHAR_NO_UNDERSCORE[name_scan[colon + 3] as usize]
    {
        colon += 4;
    }
    while colon < name_scan.len() && TCHAR_NO_UNDERSCORE[name_scan[colon] as usize] {
        colon += 1;
    }
    if colon == 0 || colon > 256 || colon >= scan_end || s[colon] != b':' {
        return scan_and_validate_trailer_line_slow(
            s,
            max_trailer_line,
            strict_crlf,
            strict_no_underscores,
        );
    }

    let (chunks, rem) = s[colon + 1..scan_end].as_chunks::<8>();
    let (mut bad_ctrl, mut off, mut eol) = (0u64, colon + 1, usize::MAX);
    for chunk in chunks {
        let vw = u64::from_le_bytes(*chunk);
        let ctrl = (vw | vw.wrapping_add(SWAR_LO) | !vw.wrapping_add(SWAR_0X60)) & SWAR_HI;
        if ctrl != 0 {
            let vcrlf = word_has_mask(vw, b'\r') | word_has_mask(vw, b'\n');
            if vcrlf != 0 {
                let eol_in_w = (vcrlf.trailing_zeros() >> 3) as usize;
                if eol_in_w > 0 {
                    bad_ctrl |= ctrl & ((1u64 << (eol_in_w * 8)) - 1);
                }
                eol = off + eol_in_w;
                break;
            }
            bad_ctrl |= ctrl;
        }
        off += 8;
    }
    if eol == usize::MAX {
        for (i, &b) in rem.iter().enumerate() {
            if b == b'\r' || b == b'\n' {
                eol = off + i;
                break;
            }
            if !(0x20..=0x7E).contains(&b) {
                bad_ctrl |= 1;
            }
        }
        if eol == usize::MAX {
            return if scan_end >= s.len() {
                Err(SecureBodyError::Incomplete)
            } else {
                scan_and_validate_trailer_line_slow(
                    s,
                    max_trailer_line,
                    strict_crlf,
                    strict_no_underscores,
                )
            };
        }
    }
    if eol + 1 >= s.len() || s[eol] != b'\r' || s[eol + 1] != b'\n' {
        return scan_and_validate_trailer_line_slow(
            s,
            max_trailer_line,
            strict_crlf,
            strict_no_underscores,
        );
    }
    let name = &s[..colon];
    let is_framing = match colon {
        4 => {
            ((u32::from_le_bytes(name.try_into().unwrap()) as u64) | 0x0000_0000_2020_2020)
                == NAME_HOST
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
    Ok((eol + 2, colon, eol))
}

#[inline]
fn scan_and_validate_trailer_line(
    s: &[u8],
    count: usize,
    max_trailers: usize,
    max_trailer_line: usize,
    strict_crlf: bool,
    strict_no_underscores: bool,
) -> Result<usize, SecureBodyError> {
    scan_and_validate_trailer_line_inner(
        s,
        count,
        max_trailers,
        max_trailer_line,
        strict_crlf,
        strict_no_underscores,
    )
    .map(|(c, _, _)| c)
}

marbhttp_body::_define_trailer_iter!(
    /// Zero-allocation iterator over a raw HTTP trailer block with full [`SecureBodyConfig`] validation.
    SecureTrailerIter,
    SecureBodyConfig,
    SecureBodyError,
    |raw, pos, count, config| {
        let line = &raw[pos..];
        let (consumed, colon, eol) = match scan_and_validate_trailer_line_inner(
            line,
            count + 1,
            config.max_trailers,
            config.max_trailer_line,
            config.strict_crlf,
            config.strict_no_underscores,
        ) {
            Ok(v) => v,
            Err(SecureBodyError::Incomplete) => return Err(SecureBodyError::MalformedTrailer),
            Err(e) => return Err(e),
        };
        Ok((&line[..colon], trim_ows(&line[colon + 1..eol]), pos + consumed))
    }
);

/// Validates a raw trailer block against all [`SecureBodyConfig`] rules (framing headers, underscores, `tchar`, control-free values).
pub fn validate_trailers(raw: &[u8], config: &SecureBodyConfig) -> Result<(), SecureBodyError> {
    let (mut pos, mut count, mt, mtl, sc, snu) = (
        0usize,
        0usize,
        config.max_trailers,
        config.max_trailer_line,
        config.strict_crlf,
        config.strict_no_underscores,
    );
    while pos < raw.len() {
        count += 1;
        pos += match scan_and_validate_trailer_line(&raw[pos..], count, mt, mtl, sc, snu) {
            Ok(consumed) => consumed,
            Err(SecureBodyError::Incomplete) => return Err(SecureBodyError::MalformedTrailer),
            Err(e) => return Err(e),
        };
    }
    Ok(())
}

/// Eager secure Content-Length decode: returns the first `content_length` bytes without copying.
#[inline]
pub fn decode_secure_cl<'a>(
    buf: &'a [u8],
    content_length: u64,
    config: &SecureBodyConfig,
) -> Result<&'a [u8], SecureBodyError> {
    decode_cl(buf, content_length, &config.to_body_config()).map_err(SecureBodyError::from)
}

#[inline(never)]
fn scan_secure_trailer_block(
    buf: &[u8],
    start: usize,
    count: usize,
    (mt, mtl, sc, snu): (usize, usize, bool, bool),
    overhead_limit: usize,
) -> Result<TrailerBlockOutcome, SecureBodyError> {
    scan_trailer_block(buf, start, count, sc, |p, next_count| match scan_and_validate_trailer_line(
        &buf[p..],
        next_count,
        mt,
        mtl,
        sc,
        snu,
    ) {
        Ok(consumed) => {
            let next_p = p + consumed;
            if next_p >= overhead_limit {
                Err(SecureBodyError::OverheadTooLarge)
            } else {
                Ok(Some(next_p))
            }
        }
        Err(SecureBodyError::Incomplete) => Ok(None),
        Err(e) => Err(e),
    })
}

#[inline(never)]
fn decode_trailers_with_slice_slow<'a>(
    buf: &'a [u8],
    pos: usize,
    total_decoded: u64,
    config: &SecureBodyConfig,
) -> Result<DecodedChunked<'a>, SecureBodyError> {
    let overhead_limit = if buf.len() >= 102_400
        && overhead_exceeded(buf.len() as u64, total_decoded)
    {
        total_decoded.saturating_add(102_400).max(total_decoded.saturating_add(1).saturating_mul(4))
            as usize
    } else {
        usize::MAX
    };
    match scan_secure_trailer_block(
        buf,
        pos,
        0,
        (
            config.max_trailers,
            config.max_trailer_line,
            config.strict_crlf,
            config.strict_no_underscores,
        ),
        overhead_limit,
    )? {
        TrailerBlockOutcome::Done { trailers_end, consumed } => {
            if consumed >= overhead_limit {
                return Err(SecureBodyError::OverheadTooLarge);
            }
            Ok(DecodedChunked { consumed, trailers: &buf[pos..trailers_end] })
        }
        TrailerBlockOutcome::Incomplete { .. } => Err(if overhead_limit != usize::MAX {
            SecureBodyError::OverheadTooLarge
        } else {
            SecureBodyError::Incomplete
        }),
    }
}

/// Eager secure chunked decode: calls `f` per chunk slice, validates trailers, and returns total consumed bytes.
#[inline]
pub fn decode_secure_chunked_with<F: FnMut(&[u8])>(
    buf: &[u8],
    config: &SecureBodyConfig,
    f: F,
) -> Result<usize, SecureBodyError> {
    marbhttp_body::_decode_chunked_dispatch!(
        buf,
        config.max_body,
        config.max_extension,
        config.strict_crlf,
        f,
        |end| end,
        |b, pos, total| decode_trailers_with_slice_slow(b, pos, total, config).map(|d| d.consumed)
    )
}

/// Eager secure chunked decode returning total `consumed` bytes and validated raw `trailers` slice.
#[inline]
pub fn decode_secure_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(
    buf: &'a [u8],
    config: &SecureBodyConfig,
    f: F,
) -> Result<DecodedChunked<'a>, SecureBodyError> {
    marbhttp_body::_decode_chunked_dispatch!(
        buf,
        config.max_body,
        config.max_extension,
        config.strict_crlf,
        f,
        |end| DecodedChunked { consumed: end, trailers: &[] },
        |b, pos, total| decode_trailers_with_slice_slow(b, pos, total, config)
    )
}

/// Zero-copy streaming / pull secure Content-Length decoder.
#[derive(Clone, Debug)]
pub struct SecureClDecoder {
    inner: ClDecoder,
}
impl SecureClDecoder {
    #[inline(always)]
    pub fn new(content_length: u64, config: SecureBodyConfig) -> Result<Self, SecureBodyError> {
        Ok(Self { inner: ClDecoder::new(content_length, config.to_body_config())? })
    }
    #[inline(always)]
    pub fn reset(
        &mut self,
        content_length: u64,
        config: SecureBodyConfig,
    ) -> Result<(), SecureBodyError> {
        self.inner.reset(content_length, config.to_body_config()).map_err(Into::into)
    }
    #[inline(always)]
    pub fn remaining(&self) -> u64 {
        self.inner.remaining()
    }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 {
        self.inner.total_decoded()
    }
    #[inline(always)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), SecureBodyError> {
        self.inner.finish_eof().map_err(Into::into)
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize {
        self.inner.advance_len()
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> {
        self.inner.next_frame_inner(buf).map_err(Into::into)
    }
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        self.inner.step(buf).map_err(Into::into)
    }
}

/// Zero-copy streaming decoder for close-delimited secure HTTP response bodies.
#[derive(Clone, Debug)]
pub struct SecureCloseDelimitedDecoder {
    inner: CloseDelimitedDecoder,
}
impl SecureCloseDelimitedDecoder {
    #[inline(always)]
    pub const fn new(config: SecureBodyConfig) -> Self {
        Self { inner: CloseDelimitedDecoder::new(config.to_body_config()) }
    }
    #[inline(always)]
    pub fn reset(&mut self) {
        self.inner.reset();
    }
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 {
        self.inner.total_decoded()
    }
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        self.inner.is_done()
    }
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), SecureBodyError> {
        self.inner.finish_eof().map_err(Into::into)
    }
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        self.inner.step(buf).map_err(Into::into)
    }
}

/// Zero-copy streaming / pull secure chunked decoder enforcing all [`SecureBodyConfig`] invariants.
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
    #[inline(never)]
    fn decode_trailers_slow<'a>(
        (cursor, count, read, total): (usize, usize, u64, u64),
        lim: (usize, usize, bool, bool),
        buf: &'a [u8],
        tstart: usize,
    ) -> Result<TrailerPullResult<'a>, SecureBodyError> {
        let max_seen = read.saturating_add(buf.len() as u64);
        let overhead_limit = if max_seen >= 102_400 && overhead_exceeded(max_seen, total) {
            total
                .saturating_add(102_400)
                .max(total.saturating_add(1).saturating_mul(4))
                .saturating_sub(read) as usize
        } else {
            usize::MAX
        };
        let out = scan_secure_trailer_block(
            buf,
            tstart.saturating_add(cursor),
            count,
            lim,
            overhead_limit,
        )?;
        finish_trailer_block(buf, tstart, read, total, out).map_err(Into::into)
    }
    #[inline(never)]
    fn step_slow<'a>(
        core: &mut ChunkedPullCore,
        config: &SecureBodyConfig,
        buf: &'a [u8],
    ) -> Result<Step<'a>, SecureBodyError> {
        let lim = (
            config.max_trailers,
            config.max_trailer_line,
            config.strict_crlf,
            config.strict_no_underscores,
        );
        core.step_slow_with(
            buf,
            config.max_body,
            config.max_extension,
            lim.2,
            |cur, cnt, r, tot, b, t| Self::decode_trailers_slow((cur, cnt, r, tot), lim, b, t),
        )
    }
    #[inline(always)]
    fn step_core_with<'a>(
        core: &mut ChunkedPullCore,
        config: &SecureBodyConfig,
        buf: &'a [u8],
    ) -> Result<Step<'a>, SecureBodyError> {
        if let Some((data, consumed)) = core.step_fast_data(buf, config.max_body) {
            return Ok(Step::Data { data, consumed });
        }
        Self::step_slow(core, config, buf)
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, SecureBodyError> {
        let (mb, me, lim) = (
            self.config.max_body,
            self.config.max_extension,
            (
                self.config.max_trailers,
                self.config.max_trailer_line,
                self.config.strict_crlf,
                self.config.strict_no_underscores,
            ),
        );
        self.core.next_frame_with(buf, mb, me, lim.2, |cur, cnt, r, tot, b, t| {
            Self::decode_trailers_slow((cur, cnt, r, tot), lim, b, t)
        })
    }
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, SecureBodyError> {
        Self::step_core_with(&mut self.core, &self.config, buf)
    }
}

/// Stateful, zero-allocation, safe in-place secure chunked decoder.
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
    #[inline]
    pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, SecureBodyError> {
        let (mb, me, lim) = (
            self.config.max_body,
            self.config.max_extension,
            (
                self.config.max_trailers,
                self.config.max_trailer_line,
                self.config.strict_crlf,
                self.config.strict_no_underscores,
            ),
        );
        self.core.in_place_step_with(buf, mb, me, lim.2, |cur, cnt, r, tot, s, t| {
            SecureChunkedDecoder::decode_trailers_slow((cur, cnt, r, tot), lim, s, t)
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
    /// Unified, stack-allocated streaming secure HTTP/1.1 body decoder with config-preserving [`Self::reset`].
    SecureBodyDecoder,
    SecureBodyDecoderInner,
    SecureFraming,
    SecureBodyConfig,
    SecureBodyError,
    SecureChunkedDecoder::step_core_with
);
impl SecureBodyDecoder {
    #[inline]
    pub fn from_secure_outcome(
        outcome: &SecureOutcome,
        config: SecureBodyConfig,
    ) -> Result<Self, SecureBodyError> {
        Self::new(framing_from_secure_outcome(outcome)?, config)
    }
    #[inline]
    pub fn from_secure_response_outcome(
        outcome: &SecureResponseOutcome,
        config: SecureBodyConfig,
    ) -> Result<Self, SecureBodyError> {
        Self::new(framing_from_secure_response_outcome(outcome)?, config)
    }
    #[inline]
    pub fn from_secure_response_outcome_for_method(
        outcome: &SecureResponseOutcome,
        method: RequestMethod,
        config: SecureBodyConfig,
    ) -> Result<Self, SecureBodyError> {
        Self::new(framing_from_secure_response_outcome_for_method(outcome, method)?, config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use marbhttp_header_secure::Span;
    use RequestMethod as M;
    use SecureBodyConfig as C;
    use SecureBodyError as E;
    use SecureFraming as F;
    fn cfg() -> C {
        C::default()
    }

    macro_rules! check_steps {
        ($d:expr, $($inp:expr => $exp:expr),* $(,)?) => { $(assert_eq!($d.step($inp), $exp);)* };
    }

    fn eager(buf: &[u8]) -> Result<Vec<Vec<u8>>, E> {
        let mut out = Vec::new();
        decode_secure_chunked_with(buf, &cfg(), |s| out.push(s.to_vec()))?;
        Ok(out)
    }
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
        [abusive_chunks_prefix(n).as_slice(), b"0\r\n\r\n"].concat()
    }
    fn mk_resp(code: u16, content_length: Option<u64>, is_chunked: bool) -> SecureResponseOutcome {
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
            connection: marbhttp_header_secure::ConnectionSignals::default(),
        }
    }
    fn mk_req(content_length: Option<u64>, is_chunked: bool) -> SecureOutcome {
        SecureOutcome {
            consumed: 0,
            method: Span { off: 0, len: 0 },
            path: Span { off: 0, len: 0 },
            version: 1,
            header_count: 0,
            content_length,
            is_chunked,
            host: None,
            upgrade: None,
            h2c_upgrade: false,
            connection: marbhttp_header_secure::ConnectionSignals::default(),
        }
    }
    fn drive_secure_chunked(wire: &[u8], c: C, rs: usize) -> Result<(Vec<u8>, usize, Vec<u8>), E> {
        let (mut d, mut cur, mut body, mut avail) = (
            SecureChunkedDecoder::new(c),
            0,
            Vec::new(),
            if rs == 1 { 0 } else { rs.min(wire.len()) },
        );
        loop {
            match d.step(&wire[cur..avail])? {
                Step::Data { data, consumed } => {
                    cur += consumed;
                    avail = avail.max(cur);
                    body.extend_from_slice(data);
                }
                Step::End { trailers, consumed } => {
                    cur += consumed;
                    assert!(
                        d.is_done()
                            && (d.total_decoded(), d.total_read())
                                == (body.len() as u64, cur as u64)
                    );
                    return Ok((body, cur, trailers.to_vec()));
                }
                Step::Incomplete { consumed } => {
                    cur += consumed;
                    avail = avail.max(cur);
                    if consumed == 0 {
                        if avail >= wire.len() {
                            return Err(E::Incomplete);
                        }
                        avail = avail.saturating_add(rs).min(wire.len());
                    }
                }
            }
        }
    }
    fn pull_full(buf: &[u8], c: C) -> Result<(Vec<u8>, usize, Vec<u8>), E> {
        drive_secure_chunked(buf, c, usize::MAX)
    }
    fn pull_bytewise(full: &[u8], c: C) -> Result<(Vec<u8>, usize, Vec<u8>), E> {
        drive_secure_chunked(full, c, 1)
    }
    fn drive_in_place(wire: &[u8], c: C, rs: usize) -> Result<(Vec<u8>, usize, Vec<u8>), E> {
        let (mut d, mut work, mut body, mut src, mut tot) =
            (SecureInPlaceChunkedDecoder::new(c), Vec::new(), Vec::new(), 0, 0);
        loop {
            if src < wire.len() {
                let next = (src + rs).min(wire.len());
                work.extend_from_slice(&wire[src..next]);
                src = next;
            }
            match d.step(&mut work)? {
                InPlaceStep::Incomplete { written, consumed } => {
                    assert!(written <= consumed);
                    body.extend_from_slice(&work[..written]);
                    work.drain(..consumed);
                    tot += consumed;
                }
                InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => {
                    assert!(
                        written <= ts
                            && ts <= te
                            && te <= consumed
                            && d.is_done()
                            && d.finish_eof() == Ok(())
                    );
                    body.extend_from_slice(&work[..written]);
                    return Ok((body, tot + consumed, work[ts..te].to_vec()));
                }
            }
        }
    }
    fn drive_secure_unified(
        d: &mut SecureBodyDecoder,
        wire: &[u8],
        rs: usize,
        call_eof: bool,
    ) -> Result<(Vec<u8>, usize, Vec<u8>), E> {
        let (mut cur, mut body, mut avail) =
            (0, Vec::new(), if rs == 1 { 0 } else { rs.min(wire.len()) });
        loop {
            match d.step(&wire[cur..avail])? {
                Step::Data { data, consumed } => {
                    body.extend_from_slice(data);
                    cur += consumed;
                    avail = avail.max(cur);
                }
                Step::End { trailers, consumed } => {
                    cur += consumed;
                    assert!(
                        d.is_done()
                            && (d.total_decoded(), d.finish_eof()) == (body.len() as u64, Ok(()))
                    );
                    return Ok((body, cur, trailers.to_vec()));
                }
                Step::Incomplete { consumed } => {
                    cur += consumed;
                    if avail >= wire.len() {
                        if call_eof {
                            d.finish_eof()?;
                            assert!(
                                d.is_done()
                                    && d.step(b"")? == Step::End { trailers: &[], consumed: 0 }
                                    && d.total_decoded() == body.len() as u64
                            );
                            return Ok((body, cur, Vec::new()));
                        }
                        return Err(E::Incomplete);
                    }
                    avail = (avail + rs).min(wire.len());
                }
            }
        }
    }
    fn assert_all_secure_err(wire: &[u8], c: C, exp: E) {
        assert_eq!(decode_secure_chunked_with(wire, &c, |_| {}).unwrap_err(), exp, "{wire:?}");
        assert_eq!(
            decode_secure_chunked_with_trailers(wire, &c, |_| {}).unwrap_err(),
            exp,
            "{wire:?}"
        );
        assert_eq!(pull_full(wire, c).unwrap_err(), exp, "{wire:?}");
        assert_eq!(pull_bytewise(wire, c).unwrap_err(), exp, "{wire:?}");
        assert_eq!(
            decode_secure_chunked_in_place(&mut wire.to_vec(), &c).unwrap_err(),
            exp,
            "{wire:?}"
        );
        assert_eq!(
            drive_secure_unified(
                &mut SecureBodyDecoder::new(F::Chunked, c).unwrap(),
                wire,
                usize::MAX,
                false
            )
            .unwrap_err(),
            exp,
            "{wire:?}"
        );
    }
    fn padded_trailers(lines: usize, val_len: usize, tail: &[u8]) -> Vec<u8> {
        let mut b = b"0\r\n".to_vec();
        for _ in 0..lines {
            b.extend_from_slice(b"X-Pad: ");
            b.extend(core::iter::repeat_n(b'v', val_len));
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(tail);
        b
    }

    #[test]
    fn secure_cl_chunked_policy_precedence_and_bounds() {
        let (c, lenient, ext4, lim) = (
            cfg(),
            C::new().with_strict_no_underscores(false),
            C::new().with_max_extension(4),
            C::new().with_max_trailer_line(8).with_max_trailers(2),
        );
        assert_eq!(
            (
                decode_secure_cl(b"hello", 5, &c),
                decode_secure_cl(b"", 0, &c),
                decode_secure_cl(b"helloEXTRA", 5, &c)
            ),
            (Ok(b"hello".as_slice()), Ok(b"".as_slice()), Ok(b"hello".as_slice()))
        );
        assert_eq!(
            (
                decode_secure_cl(b"hi", 5, &c),
                decode_secure_cl(b"hello", 5, &C::new().with_max_body(4))
            ),
            (Err(E::Incomplete), Err(E::BodyTooLarge))
        );

        for &(wire, expected) in &[
            (b"0\r\nContent-Length: 5\r\n\r\n".as_slice(), E::TrailerFramingHeader),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nHost: evil.com\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nCONTENT-LENGTH: 0\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nTrAnSfEr-EnCoDiNg: chunked\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nhOsT: a\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nContent_Length: 5\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nH_ost: evil.com\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\n_Host: evil.com\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nX_Custom: v\r\n\r\n", E::TrailerUnderscore),
            (b"0\r\nBad;Name: v\r\n\r\n", E::TrailerMalformedName),
            (b"0\r\n X-T: v\r\n\r\n", E::TrailerMalformedName),
            (b"0\r\nX-T: va\x01l\r\n\r\n", E::TrailerMalformedValue),
            (
                b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n",
                E::MalformedChunkExtension,
            ),
            (b"12345678901234567\r\n", E::ChunkSizeOverflow),
            (b"00000000000000005\r\nhello\r\n0\r\n\r\n", E::ChunkSizeOverflow),
            (b"5\nhello\n0\n\n", E::MalformedChunkSize),
        ] {
            assert_eq!(eager(wire).unwrap_err(), expected, "{wire:?}");
        }
        assert_eq!(
            decode_secure_chunked_with(b"0\r\nContent_Length: 5\r\n\r\n", &lenient, |_| {})
                .unwrap_err(),
            E::TrailerFramingHeader
        );
        assert!(decode_secure_chunked_with(b"0\r\nX_Custom: v\r\n\r\n", &lenient, |_| {}).is_ok());
        assert_eq!(
            decode_secure_chunked_with(
                b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n",
                &C::new().with_max_body(4),
                |_| {}
            )
            .unwrap_err(),
            E::BodyTooLarge
        );
        for ok in [
            b"0\r\nX-T: a\r\nX-T: b\r\n\r\n".as_slice(),
            b"0\r\nX-Ok: 1\r\n\r\n",
            b"0\r\nUpgrade: h2\r\n\r\n",
            b"0\r\nConnection: close\r\n\r\n",
            b"0\r\nHTTP2-Settings: x\r\n\r\n",
            b"0\r\nX-Transfer-Encode: 1\r\n\r\n",
        ] {
            assert!(eager(ok).is_ok(), "{ok:?}");
        }
        assert_eq!(
            decode_secure_chunked_with(&abusive_chunks(150), &c, |_| {}).unwrap_err(),
            E::OverheadTooLarge
        );
        assert!(decode_secure_chunked_with(&abusive_chunks(90), &c, |_| {}).is_ok());

        let mut out = Vec::new();
        assert_eq!(
            (
                decode_secure_chunked_with(
                    b"0000000000000005\r\nhello\r\n0\r\n\r\nEXTRA",
                    &c,
                    |s| out.push(s.to_vec())
                )
                .unwrap(),
                out
            ),
            (30, vec![b"hello".to_vec()])
        );
        assert_eq!(
            eager(b"0003\r\nabc\r\n00002\r\nde\r\n000001\r\nf\r\n00000001\r\ng\r\n0\r\n\r\n")
                .unwrap(),
            vec![b"abc".to_vec(), b"de".to_vec(), b"f".to_vec(), b"g".to_vec()]
        );
        assert!(decode_secure_chunked_with(b"1;abcd\r\nx\r\n0\r\n\r\n", &ext4, |_| {}).is_ok());
        for bad in [b"1;abcde\r\nx\r\n0\r\n\r\n".as_slice(), b"1;abcdef"] {
            assert_eq!(
                decode_secure_chunked_with(bad, &ext4, |_| {}).unwrap_err(),
                E::MalformedChunkExtension
            );
        }
        assert!(
            decode_secure_chunked_with(b"0\r\nX-T: 123\r\nX-U: 456\r\n\r\n", &lim, |_| {}).is_ok()
        );
        for &(wire, err) in &[
            (b"0\r\nX-T: 1234\r\n\r\n".as_slice(), E::MalformedTrailer),
            (b"0\r\nX-T: 1234567890", E::MalformedTrailer),
            (b"0\r\nX-T: 123", E::Incomplete),
            (b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", E::MalformedTrailer),
        ] {
            assert_eq!(decode_secure_chunked_with(wire, &lim, |_| {}).unwrap_err(), err);
        }
    }

    #[test]
    fn framing_outcomes_response_methods_and_differential_parity() {
        let mut o = mk_req(None, false);
        assert_eq!(framing_from_secure_outcome(&o), Ok(F::NoBody));
        o.content_length = Some(7);
        assert_eq!(framing_from_secure_outcome(&o), Ok(F::ContentLength(7)));
        o.is_chunked = true;
        assert_eq!(framing_from_secure_outcome(&o), Err(E::FramingConflict));
        o.content_length = None;
        assert_eq!(framing_from_secure_outcome(&o), Ok(F::Chunked));
        let mut d = SecureBodyDecoder::from_secure_outcome(&o, cfg()).unwrap();
        assert_eq!(
            (
                d.framing(),
                drive_secure_unified(&mut d, b"4\r\ntest\r\n0\r\nX-Ok: 1\r\n\r\n", 3, false)
                    .unwrap()
            ),
            (F::Chunked, (b"test".to_vec(), 23, b"X-Ok: 1\r\n".to_vec()))
        );

        for status in [100u16, 101, 103, 199, 200, 201, 204, 206, 301, 304, 400, 404, 500] {
            for cl in [None, Some(0), Some(42)] {
                for ch in [false, true] {
                    assert_eq!(
                        framing_from_secure_response_outcome(&mk_resp(status, cl, ch)),
                        framing_from_secure_response(cl, ch, status)
                    );
                }
            }
        }
        for &(code, cl, ch, m, exp) in &[
            (100u16, Some(10u64), false, M::Other, Ok(F::NoBody)),
            (204, Some(5), false, M::Other, Ok(F::NoBody)),
            (304, Some(10), true, M::Other, Ok(F::NoBody)),
            (200, None, true, M::Other, Ok(F::Chunked)),
            (200, Some(128), false, M::Other, Ok(F::ContentLength(128))),
            (200, None, false, M::Other, Ok(F::CloseDelimited)),
            (200, Some(10), true, M::Other, Err(E::FramingConflict)),
            (200, Some(100), false, M::Head, Ok(F::NoBody)),
            (200, None, true, M::Head, Ok(F::NoBody)),
            (200, Some(100), true, M::Head, Ok(F::NoBody)),
            (200, Some(10), false, M::Connect, Ok(F::NoBody)),
            (204, None, true, M::Connect, Ok(F::NoBody)),
            (299, Some(5), false, M::Connect, Ok(F::NoBody)),
            (407, Some(15), false, M::Connect, Ok(F::ContentLength(15))),
            (502, None, true, M::Connect, Ok(F::Chunked)),
            (502, None, false, M::Connect, Ok(F::CloseDelimited)),
            (101, Some(5), false, M::Other, Ok(F::NoBody)),
        ] {
            assert_eq!(
                (
                    framing_from_secure_response_for_method(cl, ch, code, m),
                    framing_from_secure_response_outcome_for_method(&mk_resp(code, cl, ch), m)
                ),
                (exp, exp)
            );
        }

        let c = cfg();
        for input in [
            b"5\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"a;ext=1\r\n0123456789\r\n0\r\n\r\n",
            b"FF\r\n",
            b"5\r\nhelloXX",
            b"5\nhello\n0\n\n",
            b"12345678901234567\r\n",
            b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n",
            b"5\r\nhello\r\n0\r\n",
            b"5\r\nhello\r",
            b"5\r\nhel",
            b"5\r\nhello\r\n3\r\nbye\r\n0\r\n\r\n",
            b"0\r\n\r\n",
            b"",
            b"zz\r\n",
            b"3\r\nabcX",
            b"3\r\nabc\r",
        ] {
            let (mut ff, mut sf) = (Vec::new(), Vec::new());
            let plain = marbhttp_body::decode_chunked_with(input, &c.to_body_config(), |s| {
                ff.push(s.to_vec())
            })
            .map_err(E::from);
            let secure = decode_secure_chunked_with(input, &c, |s| sf.push(s.to_vec()));
            assert_eq!(plain, secure, "{input:?}");
            if plain.is_ok() {
                assert_eq!(ff, sf, "{input:?}");
            }
        }
        for &input in &[
            b"5\r\nhello\r\n0\r\n\r\n".as_slice(),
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
        ] {
            let mut eb = Vec::new();
            match (
                decode_secure_chunked_with(input, &c, |s| eb.extend_from_slice(s)),
                pull_full(input, c),
                pull_bytewise(input, c),
            ) {
                (Ok(en), Ok((pb, pn, _)), Ok((tb, tn, _))) => {
                    assert_eq!((en, en, &eb, &eb), (pn, tn, &pb, &tb))
                }
                (Err(ee), Err(pe), Err(te)) => assert_eq!((ee, ee), (pe, te), "{input:?}"),
                other => panic!("verdict mismatch {input:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn nonstrict_crlf_trailers_and_mixed_strict_rejection() {
        let (ns, strict, lf_all) =
            (C::new().with_strict_crlf(false), cfg(), b"5\nhello\n0\nX-T: v\nX-U: w\n\n");
        let (mut out, mut ip_buf) = (Vec::new(), lf_all.to_vec());
        assert!(validate_trailers(b"X-T: v\nX-U: w\n", &ns).is_ok());
        assert_eq!(
            decode_secure_chunked_with(lf_all, &ns, |s| out.push(s.to_vec())).unwrap(),
            lf_all.len()
        );
        let (dec, ip) = (
            decode_secure_chunked_with_trailers(lf_all, &ns, |_| {}).unwrap(),
            decode_secure_chunked_in_place(&mut ip_buf, &ns).unwrap(),
        );
        assert_eq!(
            (out, dec.consumed, dec.trailers, ip.body(&ip_buf), ip.trailers(&ip_buf)),
            (
                vec![b"hello".to_vec()],
                lf_all.len(),
                b"X-T: v\nX-U: w\n".as_slice(),
                b"hello".as_slice(),
                b"X-T: v\nX-U: w\n".as_slice()
            )
        );
        assert_eq!(
            SecureTrailerIter::new(dec.trailers, ns).map(Result::unwrap).collect::<Vec<_>>(),
            vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]
        );
        assert_eq!(
            pull_bytewise(lf_all, ns).unwrap(),
            (b"hello".to_vec(), lf_all.len(), b"X-T: v\nX-U: w\n".to_vec())
        );
        for mixed in [
            b"5\r\nhello\r\n0\r\nX-T: v\n\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\nX-T: v\r\n\n",
            b"5\r\nhello\r\n0\r\nX-T: v\n\n",
        ] {
            assert_eq!(decode_secure_chunked_with(mixed, &ns, |_| {}).unwrap(), mixed.len());
            assert_all_secure_err(mixed, strict, E::MalformedTrailer);
        }
        assert_eq!(
            (
                validate_trailers(b"X-T: v\n", &strict),
                SecureTrailerIter::new(b"X-T: v\n", strict).next().unwrap()
            ),
            (Err(E::MalformedTrailer), Err(E::MalformedTrailer))
        );
    }

    #[test]
    fn streaming_cl_chunked_trickle_limits_and_speculative_crlf() {
        let (c, lenient, lim) = (
            cfg(),
            C::new().with_strict_no_underscores(false),
            C::new().with_max_trailer_line(12).with_max_trailers(2),
        );
        assert_eq!(SecureClDecoder::new(5, C::new().with_max_body(4)).err(), Some(E::BodyTooLarge));
        let mut d0 = SecureClDecoder::new(0, c).unwrap();
        assert!(
            d0.is_done()
                && d0.remaining() == 0
                && d0.step(b"EXTRA").unwrap() == Step::End { trailers: &[], consumed: 0 }
        );
        let mut d = SecureClDecoder::new(5, c).unwrap();
        assert!(!d.is_done());
        check_steps!(d, b"" => Ok(Step::Incomplete { consumed: 0 }), b"he" => Ok(Step::Data { data: b"he", consumed: 2 }));
        assert_eq!((d.remaining(), d.total_decoded()), (3, 2));
        check_steps!(d, b"lloEXTRA" => Ok(Step::Data { data: b"llo", consumed: 3 }), b"EXTRA" => Ok(Step::End { trailers: &[], consumed: 0 }), b"" => Ok(Step::End { trailers: &[], consumed: 0 }));
        assert!(d.is_done() && d.total_decoded() == 5);

        let payload = b"secure-cl-0123456789";
        let mut wire = [payload.as_slice(), b"TAIL"].concat();
        let (mut dt, mut cur, mut win, mut out) =
            (SecureClDecoder::new(payload.len() as u64, c).unwrap(), 0, 0, Vec::new());
        loop {
            match dt.step(&wire[cur..win]).unwrap() {
                Step::Data { data, consumed } => {
                    assert_eq!(consumed, data.len());
                    out.extend_from_slice(data);
                    cur += consumed;
                    win = win.max(cur);
                }
                Step::End { trailers, consumed } => {
                    assert!(trailers.is_empty() && consumed == 0 && dt.is_done());
                    break;
                }
                Step::Incomplete { consumed } => {
                    assert_eq!(consumed, 0);
                    win += 1;
                }
            }
        }
        assert_eq!(
            (out.as_slice(), cur, &wire[cur..]),
            (payload.as_slice(), payload.len(), b"TAIL".as_slice())
        );

        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n\r\n";
        let exp_t =
            b"X-Checksum-SHA256: e3b0c44298fc1c149afbf4c8996fb924\r\nX-Second: ok\r\n".to_vec();
        assert_eq!(pull_full(full, c).unwrap(), (b"hellobye".to_vec(), full.len(), exp_t.clone()));
        assert_eq!(
            pull_bytewise(full, c).unwrap(),
            (b"hellobye".to_vec(), full.len(), exp_t.clone())
        );
        assert_eq!(
            pull_bytewise(&[full.as_slice(), b"GET /next HTTP/1.1\r\n"].concat(), c).unwrap(),
            (b"hellobye".to_vec(), full.len(), exp_t)
        );

        let mut ch = SecureChunkedDecoder::new(c);
        check_steps!(ch, b"5\r\n" => Ok(Step::Incomplete { consumed: 3 }), b"hello\r\n" => Ok(Step::Data { data: b"hello", consumed: 7 }), b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }), b"" => Ok(Step::End { trailers: &[], consumed: 0 }));

        for &(bad, err) in &[
            (b"0\r\nContent-Length: 5\r\n\r\n".as_slice(), E::TrailerFramingHeader),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nHost: evil.com\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nCONTENT-LENGTH: 0\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nContent_Length: 5\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nH_ost: evil.com\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nX-Ok: 1\r\nTransfer_Encoding: chunked\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nX_Custom: v\r\n\r\n", E::TrailerUnderscore),
            (b"0\r\n X-Fold: v\r\n\r\n", E::TrailerMalformedName),
            (b"0\r\nBad;Name: v\r\n\r\n", E::TrailerMalformedName),
            (b"0\r\nX-V: bad\x01val\r\n\r\n", E::TrailerMalformedValue),
            (b"0\r\nX-V: bad\x7fval\r\n\r\n", E::TrailerMalformedValue),
            (
                b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n",
                E::MalformedChunkExtension,
            ),
            (b"12345678901234567\r\n", E::ChunkSizeOverflow),
            (b"5\nhello\n0\n\n", E::MalformedChunkSize),
        ] {
            assert_eq!(
                (pull_full(bad, c).unwrap_err(), pull_bytewise(bad, c).unwrap_err()),
                (err, err),
                "{bad:?}"
            );
        }
        assert_eq!(
            pull_bytewise(b"0\r\nContent_Length: 5\r\n\r\n", lenient).unwrap_err(),
            E::TrailerFramingHeader
        );
        assert!(
            pull_bytewise(b"0\r\nX_Custom: v\r\n\r\n", lenient).is_ok()
                && pull_bytewise(b"0\r\nX-V: ok\tval\x80\xff\r\n\r\n", c).is_ok()
        );
        assert_eq!(
            pull_bytewise(
                b"5\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n",
                C::new().with_max_body(4)
            )
            .unwrap_err(),
            E::BodyTooLarge
        );
        assert_eq!(
            SecureChunkedDecoder::new(C::new().with_max_body(4)).step(b"5\r\n").unwrap_err(),
            E::BodyTooLarge
        );
        assert_eq!(
            pull_bytewise(b"1;abcde\r\nx\r\n0\r\n\r\n", C::new().with_max_extension(4))
                .unwrap_err(),
            E::MalformedChunkExtension
        );
        assert!(pull_bytewise(b"0\r\nX-A: 1234567\r\nX-B: 1234567\r\n\r\n", lim).is_ok());
        assert_eq!(
            (
                pull_bytewise(b"0\r\nX-A: 12345678", lim).unwrap_err(),
                pull_bytewise(b"0\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3", lim).unwrap_err()
            ),
            (E::MalformedTrailer, E::MalformedTrailer)
        );
        let (b, _, t) =
            pull_bytewise(b"5\nhello\n0\nX-T: v\n\n", C::new().with_strict_crlf(false)).unwrap();
        assert_eq!((b.as_slice(), t.as_slice()), (b"hello".as_slice(), b"X-T: v\n".as_slice()));

        let mut d1 = SecureChunkedDecoder::new(c);
        check_steps!(d1, b"5\r\nhello\r\n3\r\nbye\r\n0\r\n\r\n" => Ok(Step::Data { data: b"hello", consumed: 10 }), b"3\r\nbye\r\n0\r\n\r\n" => Ok(Step::Data { data: b"bye", consumed: 8 }), b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }));
        for first in [b"5\r\nhello".as_slice(), b"5\r\nhello\r"] {
            let mut dx = SecureChunkedDecoder::new(c);
            check_steps!(dx, first => Ok(Step::Data { data: b"hello", consumed: 8 }), b"\r" => Ok(Step::Incomplete { consumed: 0 }), b"\r\n0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 7 }));
        }
        for (a, bt) in [
            (b"5\r\nhelloXX".as_slice(), b"XX".as_slice()),
            (b"5\r\nhello\n0\r\n\r\n", b"\n0\r\n\r\n"),
        ] {
            let mut dx = SecureChunkedDecoder::new(c);
            check_steps!(dx, a => Ok(Step::Data { data: b"hello", consumed: 8 }), bt => Err(E::MissingChunkTerminator));
        }
        let mut d6 = SecureChunkedDecoder::new(C::new().with_strict_crlf(false));
        check_steps!(d6, b"5\nhello\n0\n\n" => Ok(Step::Data { data: b"hello", consumed: 7 }), b"\n0\n\n" => Ok(Step::End { trailers: &[], consumed: 4 }));

        wire.clear();
        let mut expected = Vec::new();
        for idx in 0..8usize {
            let chunk: Vec<u8> = (0..128).map(|i| b'a' + ((i + idx) % 26) as u8).collect();
            wire.extend_from_slice(b"80\r\n");
            wire.extend_from_slice(&chunk);
            expected.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(
            b"0\r\nX-Checksum: sha256=deadbeef\r\nServer-Timing: app;dur=1.2\r\n\r\n",
        );
        for rs in [1, 7, 64, 1024] {
            assert_eq!(
                drive_secure_chunked(&wire, c, rs).unwrap(),
                (
                    expected.clone(),
                    wire.len(),
                    b"X-Checksum: sha256=deadbeef\r\nServer-Timing: app;dur=1.2\r\n".to_vec()
                )
            );
        }
    }

    #[test]
    fn swar_trailer_alignments_error_precedence_and_handle_data_crlf() {
        let (strict, lenient) = (cfg(), C::new().with_strict_no_underscores(false));
        for nlen in 1..=20 {
            for vlen in 0..=24 {
                assert!(validate_trailers(
                    &[vec![b'X'; nlen].as_slice(), b":", &vec![b'v'; vlen], b"\r\n"].concat(),
                    &strict
                )
                .is_ok());
            }
        }
        for ctrl in [0x00u8, 0x01, 0x08, 0x0B, 0x1F, 0x7F] {
            for pos in 0..=17 {
                let mut val = vec![b'a'; 18];
                val[pos] = ctrl;
                assert_eq!(
                    validate_trailers(
                        &[b"X-Swar-Test: ".as_slice(), &val, b"\r\n"].concat(),
                        &strict
                    )
                    .unwrap_err(),
                    E::TrailerMalformedValue
                );
            }
        }
        for ok_b in [0x09u8, 0x80, 0xFE, 0xFF] {
            for pos in 0..=17 {
                let mut val = vec![b'a'; 18];
                val[pos] = ok_b;
                assert!(validate_trailers(
                    &[b"X-Swar-Test: ".as_slice(), &val, b"\r\n"].concat(),
                    &strict
                )
                .is_ok());
            }
        }
        for nlen in 1..=257usize {
            let res =
                validate_trailers(&[vec![b'X'; nlen].as_slice(), b": v\r\n"].concat(), &strict);
            assert_eq!(res, if nlen <= 256 { Ok(()) } else { Err(E::TrailerMalformedName) });
        }
        for &(raw, conf, err) in &[
            (b"Host:\r\n".as_slice(), strict, E::TrailerFramingHeader),
            (b"HOST:\r\n", strict, E::TrailerFramingHeader),
            (b"Content-Length:\r\n", strict, E::TrailerFramingHeader),
            (b"Content-Length:\n", C::new().with_strict_crlf(false), E::TrailerFramingHeader),
            (b"Transfer-Encoding: x\r\n", strict, E::TrailerFramingHeader),
            (b"NoColon\r\nX-Ok: 1\r\n", strict, E::MalformedTrailer),
            (b"NoCo\r\nX-Ok: 1\r\n", strict, E::MalformedTrailer),
            (b"X-Ok: 1\r\nX-Bad: a\x01b\r\n", strict, E::TrailerMalformedValue),
        ] {
            assert_eq!(validate_trailers(raw, &conf).unwrap_err(), err, "{raw:?}");
        }
        for ob in [
            b"Content_Length: 1\r\n".as_slice(),
            b"Transfer_Encoding: chunked\r\n",
            b"H_ost: a\r\n",
            b"_Host: a\r\n",
            b"Host_: a\r\n",
            b"Content-_Length: 1\r\n",
        ] {
            assert_eq!(
                (
                    validate_trailers(ob, &strict).unwrap_err(),
                    validate_trailers(ob, &lenient).unwrap_err()
                ),
                (E::TrailerFramingHeader, E::TrailerFramingHeader)
            );
        }
        for both in
            [b"X_Bad;1: v\r\n".as_slice(), b"X_Bad_Name;1: v\r\n", b"X_Very_Long_Bad_Name;1: v\r\n"]
        {
            assert_eq!(
                (
                    validate_trailers(both, &strict).unwrap_err(),
                    validate_trailers(both, &lenient).unwrap_err()
                ),
                (E::TrailerUnderscore, E::TrailerMalformedName)
            );
        }
        for ok in
            [b"X.1!: v\r\n".as_slice(), b"X-Foo.Bar~1: v\r\n", b"X-Long.Token!#$%&'*+^`|~: v\r\n"]
        {
            assert!(validate_trailers(ok, &strict).is_ok());
        }
        for bad in [
            b"X\x80a: v\r\n".as_slice(),
            b"X-Long\xffName: v\r\n",
            b"X-Very-Long-Name-\x80-End: v\r\n",
        ] {
            assert_eq!(validate_trailers(bad, &strict).unwrap_err(), E::TrailerMalformedName);
        }

        let (long_ok, long_t) = (b"5\r\nhello\r\n0\r\nX-Amz-Checksum-Sha256: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\r\nX-Very-Long-Custom-Trailer-Name-32: value-ok\r\n\r\n", b"X-Amz-Checksum-Sha256: 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\r\nX-Very-Long-Custom-Trailer-Name-32: value-ok\r\n");
        assert_eq!(eager(long_ok).unwrap(), vec![b"hello".to_vec()]);
        for rs in [1, 7, 17, 64, usize::MAX] {
            assert_eq!(
                drive_secure_chunked(long_ok, strict, rs).unwrap(),
                (b"hello".to_vec(), long_ok.len(), long_t.to_vec())
            );
        }
        for te_bad in [
            b"0\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"0\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n",
        ] {
            assert_eq!(
                (eager(te_bad).unwrap_err(), pull_bytewise(te_bad, strict).unwrap_err()),
                (E::TrailerFramingHeader, E::TrailerFramingHeader)
            );
        }
        assert_eq!(
            (
                eager(b"0\r\nBad;Name: val").unwrap_err(),
                pull_full(b"0\r\nBad;Name: val", strict).unwrap_err(),
                pull_full(b"0\r\nBad;Name: val\r", strict).unwrap_err()
            ),
            (E::Incomplete, E::Incomplete, E::Incomplete)
        );

        let (mut sd, mut sd_lf, mut sd_bad) = (
            SecureChunkedDecoder::new(strict),
            SecureChunkedDecoder::new(C::new().with_strict_crlf(false)),
            SecureChunkedDecoder::new(strict),
        );
        check_steps!(sd, b"5\r\nhe" => Ok(Step::Data { data: b"he", consumed: 5 }), b"llo\r\n0\r\n\r\n" => Ok(Step::Data { data: b"llo", consumed: 5 }), b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }));
        check_steps!(sd_lf, b"5\nhe" => Ok(Step::Data { data: b"he", consumed: 4 }), b"llo\n0\n\n" => Ok(Step::Data { data: b"llo", consumed: 3 }), b"\n0\n\n" => Ok(Step::End { trailers: &[], consumed: 4 }));
        check_steps!(sd_bad, b"5\r\nhe" => Ok(Step::Data { data: b"he", consumed: 5 }), b"lloXX" => Ok(Step::Data { data: b"llo", consumed: 3 }), b"XX" => Err(E::MissingChunkTerminator));
        let (mut sd_ov, ovp, mut pos) =
            (SecureChunkedDecoder::new(strict), abusive_chunks_prefix(99), 0);
        while pos < ovp.len() {
            let Step::Data { consumed, .. } = sd_ov.step(&ovp[pos..]).unwrap() else { panic!() };
            pos += consumed;
        }
        let part1 = [b"2;".as_slice(), &[b'e'; 425], b"\r\nA"].concat();
        check_steps!(sd_ov, &part1 => Ok(Step::Data { data: b"A", consumed: 430 }), b"B\r\n" => Err(E::OverheadTooLarge));
    }

    #[test]
    fn errors_config_builders_size_bounds_and_internal_frame_derives() {
        fn check<T: core::error::Error>(err: T) {
            let msg = format!("{err}");
            assert!(!msg.is_empty() && msg != format!("{err:?}"));
        }
        for err in [
            E::Incomplete,
            E::BodyTooLarge,
            E::MalformedChunkSize,
            E::ChunkSizeOverflow,
            E::MalformedChunkExtension,
            E::MissingChunkTerminator,
            E::MalformedTrailer,
            E::TrailerFramingHeader,
            E::TrailerUnderscore,
            E::TrailerMalformedName,
            E::TrailerMalformedValue,
            E::FramingConflict,
            E::MalformedContentLength,
            E::OverheadTooLarge,
        ] {
            check(err);
        }
        const BUILT: C = C::new()
            .with_max_body(8192)
            .with_max_extension(256)
            .with_strict_crlf(false)
            .with_strict_no_underscores(false)
            .with_max_trailers(16)
            .with_max_trailer_line(1024);
        assert_eq!(
            (C::new(), BUILT),
            (
                C::default(),
                C {
                    max_body: 8192,
                    max_extension: 256,
                    strict_crlf: false,
                    strict_no_underscores: false,
                    max_trailers: 16,
                    max_trailer_line: 1024
                }
            )
        );
        assert!(
            core::mem::size_of::<SecureChunkedDecoder>() <= 104
                && core::mem::size_of::<SecureInPlaceChunkedDecoder>() <= 104
        );
        assert!(
            core::mem::size_of::<SecureBodyDecoder>()
                <= core::mem::size_of::<C>() + core::mem::size_of::<ChunkedPullCore>() + 8
                && core::mem::size_of::<SecureBodyDecoder>() < 144
        );

        let (mut cl, mut ch) =
            (SecureClDecoder::new(5, cfg()).unwrap(), SecureChunkedDecoder::new(cfg()));
        assert!(!format!("{:?}{:?}", cl.clone(), ch.clone()).is_empty());
        assert_eq!(
            (cl.inner.next_frame_inner(b"hel").unwrap(), cl.inner.advance_len()),
            (Frame::Data(b"hel"), 3)
        );
        let lim = (
            ch.config.max_trailers,
            ch.config.max_trailer_line,
            ch.config.strict_crlf,
            ch.config.strict_no_underscores,
        );
        assert_eq!(
            ch.core
                .next_frame_with(
                    b"5\r\nhello\r\n0\r\n\r\n",
                    ch.config.max_body,
                    ch.config.max_extension,
                    lim.2,
                    |cur, cnt, r, tot, b, t| SecureChunkedDecoder::decode_trailers_slow(
                        (cur, cnt, r, tot),
                        lim,
                        b,
                        t
                    )
                )
                .unwrap(),
            Frame::Data(b"hello")
        );
        assert_eq!(ch.core.advance, 10);
    }

    #[test]
    fn overhead_guard_is_done_false_and_partial_trailer_dos_all_paths() {
        let (sc, bc) = (cfg(), cfg().to_body_config());
        let trailer_abuse = padded_trailers(20, 6000, b"\r\n");
        assert_eq!(
            (
                pull_full(&abusive_chunks(150), sc).unwrap_err(),
                decode_secure_chunked_with(&trailer_abuse, &sc, |_| {}).unwrap_err(),
                pull_full(&trailer_abuse, sc).unwrap_err()
            ),
            (E::OverheadTooLarge, E::OverheadTooLarge, E::OverheadTooLarge)
        );

        let buf_zero =
            [abusive_chunks_prefix(99).as_slice(), b"0;", &[b'e'; 499], b"\r\n\r\n"].concat();
        let (mut dz, mut pos) = (SecureChunkedDecoder::new(sc), 0);
        let err = loop {
            match dz.step(&buf_zero[pos..]) {
                Ok(Step::Data { consumed, .. }) => pos += consumed,
                Err(e) => break e,
                other => panic!("{other:?}"),
            }
        };
        assert!(err == E::OverheadTooLarge && !dz.is_done());

        let buf_trl =
            padded_trailers(17, 6000, &[b"X-End: ".as_slice(), &[b'v'; 234], b"\r\n\r\n"].concat());
        let mut dt = SecureChunkedDecoder::new(sc);
        assert!(dt.step(&buf_trl).unwrap_err() == E::OverheadTooLarge && !dt.is_done());

        let partial_single =
            [abusive_chunks_prefix(99).as_slice(), b"0\r\nX-Partial: ", &[b'p'; 600]].concat();
        let partial_multi =
            padded_trailers(17, 6000, &[b"X-Tail: ".as_slice(), &[b't'; 400]].concat());
        let no_blank = padded_trailers(18, 6000, b"");
        for case in [&partial_single, &partial_multi, &no_blank] {
            assert!(case.len() >= 102_400);
            assert_eq!(
                marbhttp_body::decode_chunked_with(case, &bc, |_| {}).unwrap_err(),
                BodyError::OverheadTooLarge
            );
            assert_eq!(
                (
                    decode_secure_chunked_with(case, &sc, |_| {}).unwrap_err(),
                    decode_secure_chunked_with_trailers(case, &sc, |_| {}).unwrap_err()
                ),
                (E::OverheadTooLarge, E::OverheadTooLarge)
            );
            let (mut pull, mut cur) = (SecureChunkedDecoder::new(sc), 0);
            let perr = loop {
                match pull.step(&case[cur..]) {
                    Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                        assert!(consumed > 0);
                        cur += consumed;
                    }
                    Err(e) => break e,
                    Ok(Step::End { .. }) => panic!(),
                }
            };
            assert!(perr == E::OverheadTooLarge && !pull.is_done());
            let mut sip = SecureInPlaceChunkedDecoder::new(sc);
            assert!(
                sip.step(&mut case.clone()).unwrap_err() == E::OverheadTooLarge && !sip.is_done()
            );
            assert_eq!(
                decode_secure_chunked_in_place(&mut case.clone(), &sc).unwrap_err(),
                E::OverheadTooLarge
            );
            let (mut ud, mut ucur) = (SecureBodyDecoder::new(F::Chunked, sc).unwrap(), 0);
            let uerr = loop {
                match ud.step(&case[ucur..]) {
                    Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                        ucur += consumed
                    }
                    Err(e) => break e,
                    Ok(Step::End { .. }) => panic!(),
                }
            };
            assert!(uerr == E::OverheadTooLarge && !ud.is_done());
        }
    }

    #[test]
    fn over_100kib_checked_path_scalar_driver_and_trailers() {
        let (c, ext3, mut out) = (cfg(), C::new().with_max_extension(3), Vec::new());
        assert_eq!(
            (
                decode_secure_chunked_with(b"5\r\nhello\r\n0\r\n\r\n", &c, |s| out
                    .extend_from_slice(s))
                .unwrap(),
                out.as_slice()
            ),
            (15, b"hello".as_slice())
        );

        let big = [
            b"20000\r\n".as_slice(),
            &vec![b'a'; 0x20000],
            b"\r\n0\r\nX-Digest: sha256=abc\r\nX-Check: \t ok \t\r\n\r\nNEXT",
        ]
        .concat();
        let (mut l1, mut l2) = (0, 0);
        assert_eq!(
            (decode_secure_chunked_with(&big, &c, |s| l1 += s.len()).unwrap(), l1),
            (big.len() - 4, 0x20000)
        );
        let dec = decode_secure_chunked_with_trailers(&big, &c, |s| l2 += s.len()).unwrap();
        assert_eq!(
            (l2, dec.consumed, dec.trailers),
            (0x20000, big.len() - 4, b"X-Digest: sha256=abc\r\nX-Check: \t ok \t\r\n".as_slice())
        );
        assert_eq!(
            SecureTrailerIter::new(dec.trailers, c).map(Result::unwrap).collect::<Vec<_>>(),
            vec![
                Trailer { name: b"X-Digest", value: b"sha256=abc" },
                Trailer { name: b"X-Check", value: b"ok" }
            ]
        );

        for (trl, exp) in [
            (b"Transfer-Encoding: chunked\r\n".as_slice(), E::TrailerFramingHeader),
            (b"Content-Length: 0\r\n", E::TrailerFramingHeader),
            (b"Host: evil.test\r\n", E::TrailerFramingHeader),
            (b"X_Bad: 1\r\n", E::TrailerUnderscore),
            (b"X-Ctrl: a\x00b\r\n", E::TrailerMalformedValue),
        ] {
            let bad = [b"20000\r\n".as_slice(), &vec![b'b'; 0x20000], b"\r\n0\r\n", trl, b"\r\n"]
                .concat();
            assert_eq!(
                (
                    decode_secure_chunked_with_trailers(&bad, &c, |_| {}).unwrap_err(),
                    decode_secure_chunked_with(&bad, &c, |_| {}).unwrap_err()
                ),
                (exp, exp)
            );
        }
        assert_eq!(
            decode_secure_chunked_with_trailers(&abusive_chunks(150), &c, |_| {}).unwrap_err(),
            E::OverheadTooLarge
        );
        let mut lf_out = Vec::new();
        assert_eq!(
            (
                decode_secure_chunked_with(
                    b"5\nhello\n0\n\n",
                    &C::new().with_strict_crlf(false),
                    |s| lf_out.extend_from_slice(s)
                )
                .unwrap(),
                lf_out.as_slice()
            ),
            (11, b"hello".as_slice())
        );
        assert!(decode_secure_chunked_with(b"1;abc\r\nx\r\n0\r\n\r\n", &ext3, |_| {}).is_ok());
        assert_eq!(
            decode_secure_chunked_with(b"1;abcd\r\nx\r\n0\r\n\r\n", &ext3, |_| {}).unwrap_err(),
            E::MalformedChunkExtension
        );
    }

    #[test]
    fn decode_secure_chunked_with_trailers_and_secure_trailer_iter() {
        let (strict, lenient, mut out) =
            (cfg(), C::new().with_strict_no_underscores(false), Vec::new());
        let r0 =
            decode_secure_chunked_with_trailers(b"5\r\nhello\r\n0\r\n\r\nNEXT", &strict, |s| {
                out.extend_from_slice(s)
            })
            .unwrap();
        assert_eq!(
            (
                out.as_slice(),
                r0.consumed,
                r0.trailers,
                SecureTrailerIter::new(r0.trailers, strict).next()
            ),
            (b"hello".as_slice(), 15, b"".as_slice(), None)
        );

        let long_val = b"sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let wire = [
            b"5\r\nhello\r\n0\r\ngrpc-status:\t 0 \t\r\nX-Content-Digest-Sha256:   ".as_slice(),
            long_val,
            b"  \t\r\n\r\nPIPE",
        ]
        .concat();
        let mut slices = Vec::new();
        let res = decode_secure_chunked_with_trailers(&wire, &strict, |s| slices.push(s)).unwrap();
        let parsed: Vec<_> =
            SecureTrailerIter::new(res.trailers, strict).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(
            (slices, res.consumed, &parsed),
            (
                vec![b"hello".as_slice()],
                wire.len() - 4,
                &vec![
                    Trailer { name: b"grpc-status", value: b"0" },
                    Trailer { name: b"X-Content-Digest-Sha256", value: long_val }
                ]
            )
        );
        let (pb, pn, pt) = drive_secure_chunked(&wire, strict, 7).unwrap();
        assert_eq!(
            (
                pb.as_slice(),
                pn,
                pt.as_slice(),
                SecureTrailerIter::new(&pt, strict).collect::<Result<Vec<_>, _>>().unwrap()
            ),
            (b"hello".as_slice(), res.consumed, res.trailers, parsed)
        );

        for bad_pos in 0..=40usize {
            let mut val = vec![b'a'; 41];
            val[bad_pos] = 0x01;
            let raw = [b"X-Long-Val: ".as_slice(), &val, b"\r\n"].concat();
            assert_eq!(
                (
                    validate_trailers(&raw, &strict).unwrap_err(),
                    SecureTrailerIter::new(&raw, strict).next().unwrap().unwrap_err()
                ),
                (E::TrailerMalformedValue, E::TrailerMalformedValue)
            );
        }
        for &(raw, conf, err) in &[
            (b"Content-Length: 5\r\n".as_slice(), strict, E::TrailerFramingHeader),
            (b"Transfer-Encoding: chunked\r\n", strict, E::TrailerFramingHeader),
            (b"Host: evil.com\r\n", strict, E::TrailerFramingHeader),
            (b"Content_Length: 5\r\n", lenient, E::TrailerFramingHeader),
            (b"X_Custom: 1\r\n", strict, E::TrailerUnderscore),
            (b"Bad;Name: 1\r\n", strict, E::TrailerMalformedName),
            (b" X-Fold: 1\r\n", strict, E::TrailerMalformedName),
            (b"X-T: a\x7fb\r\n", strict, E::TrailerMalformedValue),
            (b"nocolon\r\n", strict, E::MalformedTrailer),
            (b"X-T: truncated", strict, E::MalformedTrailer),
            (b"X-A: 1\r\nX-B: 2\r\n", C::new().with_max_trailers(1), E::MalformedTrailer),
            (b"X-A: 123456789\r\n", C::new().with_max_trailer_line(8), E::MalformedTrailer),
        ] {
            let mut it = SecureTrailerIter::new(raw, conf);
            assert_eq!(
                (
                    validate_trailers(raw, &conf).unwrap_err(),
                    it.by_ref().find_map(Result::err),
                    it.next()
                ),
                (err, Some(err), None)
            );
        }
        assert_eq!(
            SecureTrailerIter::new(b"X_Custom:  ok \r\n", lenient)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            vec![Trailer { name: b"X_Custom", value: b"ok" }]
        );
        for &(raw, conf) in &[
            (b"".as_slice(), strict),
            (res.trailers, strict),
            (b"X-A: 1\r\nHost: bad\r\nX-C: 3\r\n", strict),
            (b"X-A: 1\r\nX_U: 2\r\n", strict),
        ] {
            let (mut it, mut part, mut n_out, mut f_out) = (
                SecureTrailerIter::new(raw, conf),
                SecureTrailerIter::new(raw, conf),
                Vec::new(),
                Vec::new(),
            );
            for v in it.by_ref() {
                n_out.push(v);
            }
            SecureTrailerIter::new(raw, conf).for_each(|v| f_out.push(v));
            let first = part.next();
            let p_out = part.fold(first.into_iter().collect::<Vec<_>>(), |mut a, v| {
                a.push(v);
                a
            });
            assert_eq!((&f_out, &p_out, it.fold(0usize, |a, _| a + 1)), (&n_out, &n_out, 0));
        }
    }

    #[test]
    fn secure_in_place_close_delimited_and_concrete_resets() {
        let (strict, wire) =
            (cfg(), b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Sig:  sha256=ok \r\n\r\nNEXT");
        let mut buf = wire.to_vec();
        let dec = decode_secure_chunked_in_place(&mut buf, &strict).unwrap();
        assert_eq!(
            (dec.body(&buf), dec.trailers(&buf), dec.remaining(&buf), dec.consumed),
            (
                b"hellobye".as_slice(),
                b"X-Sig:  sha256=ok \r\n".as_slice(),
                b"NEXT".as_slice(),
                wire.len() - 4
            )
        );
        assert_eq!(
            SecureTrailerIter::new(dec.trailers(&buf), strict)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            vec![Trailer { name: b"X-Sig", value: b"sha256=ok" }]
        );
        for rs in [1, 5, 16, wire.len()] {
            assert_eq!(
                drive_in_place(wire, strict, rs).unwrap(),
                (b"hellobye".to_vec(), wire.len() - 4, b"X-Sig:  sha256=ok \r\n".to_vec())
            );
        }
        for &inp in &[
            b"".as_slice(),
            b"zz\r\n",
            b"12345678901234567\r\n",
            b"5;ext\x01bad\r\nhello\r\n0\r\nContent-Length: 5\r\n\r\n",
            b"5\r\nhelloXX",
            b"0\r\nContent-Length: 5\r\n\r\n",
            b"0\r\nContent_Length: 5\r\n\r\n",
            b"0\r\nX_Under: 1\r\n\r\n",
            b"0\r\nBad;Name: 1\r\n\r\n",
            b"0\r\nX-T: a\x01b\r\n\r\n",
        ] {
            assert_eq!(
                decode_secure_chunked_in_place(&mut inp.to_vec(), &strict).unwrap_err(),
                pull_full(inp, strict).unwrap_err()
            );
        }
        assert_eq!(
            decode_secure_chunked_in_place(&mut abusive_chunks(150), &strict).unwrap_err(),
            E::OverheadTooLarge
        );
        let mut sip_b = SecureInPlaceChunkedDecoder::new(strict);
        let (mut p1, mut p2, mut p3) =
            (b"5\r\nhe".to_vec(), b"llo\r".to_vec(), b"\r\n0\r\nX-T: 1\r\n\r\n".to_vec());
        assert_eq!(
            (
                sip_b.step(&mut p1).unwrap(),
                sip_b.step(&mut p2).unwrap(),
                sip_b.step(&mut p3).unwrap()
            ),
            (
                InPlaceStep::Incomplete { written: 2, consumed: 5 },
                InPlaceStep::Incomplete { written: 3, consumed: 3 },
                InPlaceStep::End { written: 0, consumed: 15, trailers_start: 5, trailers_end: 13 }
            )
        );
        let (mut ov_s, mut ov_b) = (
            SecureInPlaceChunkedDecoder::new(strict),
            [abusive_chunks_prefix(99).as_slice(), b"2;", &[b'e'; 426], b"\r\nABXX"].concat(),
        );
        assert!(ov_s.step(&mut ov_b).unwrap_err() == E::OverheadTooLarge && !ov_s.is_done());

        let mut scd = SecureCloseDelimitedDecoder::new(C::new().with_max_body(6));
        assert!(!scd.is_done());
        check_steps!(scd, b"" => Ok(Step::Incomplete { consumed: 0 }), b"abcd" => Ok(Step::Data { data: b"abcd", consumed: 4 }), b"efg" => Err(E::BodyTooLarge), b"ef" => Ok(Step::Data { data: b"ef", consumed: 2 }));
        assert!(
            scd.total_decoded() == 6
                && scd.finish_eof() == Ok(())
                && scd.is_done()
                && scd.step(b"").unwrap() == Step::End { trailers: &[], consumed: 0 }
        );
        scd.reset();
        assert!(!scd.is_done() && scd.total_decoded() == 0);
        check_steps!(scd, b"123456" => Ok(Step::Data { data: b"123456", consumed: 6 }), b"7" => Err(E::BodyTooLarge));
        assert_eq!(scd.finish_eof(), Ok(()));

        let c16 = C::new().with_max_body(16).with_strict_no_underscores(true);
        let mut scl = SecureClDecoder::new(5, c16).unwrap();
        assert_eq!(
            (scl.finish_eof(), scl.step(b"hel").unwrap()),
            (Err(E::Incomplete), Step::Data { data: b"hel", consumed: 3 })
        );
        scl.reset(4, c16).unwrap();
        assert_eq!(
            (scl.remaining(), scl.total_decoded(), scl.step(b"test").unwrap(), scl.finish_eof()),
            (4, 0, Step::Data { data: b"test", consumed: 4 }, Ok(()))
        );
        assert_eq!(scl.reset(17, c16).unwrap_err(), E::BodyTooLarge);
        assert!(
            scl.is_done()
                && scl.remaining() == 0
                && scl.total_decoded() == 0
                && scl.step(b"stale").unwrap() == Step::End { trailers: &[], consumed: 0 }
        );

        let mut sch = SecureChunkedDecoder::new(c16);
        assert_eq!(
            (
                sch.finish_eof(),
                sch.step(b"4\r\nabcd\r\n").unwrap(),
                sch.finish_eof(),
                sch.step(b"0\r\nContent-Length: 4\r\n\r\n").unwrap_err()
            ),
            (
                Err(E::Incomplete),
                Step::Data { data: b"abcd", consumed: 9 },
                Err(E::Incomplete),
                E::TrailerFramingHeader
            )
        );
        sch.reset();
        assert!(
            !sch.is_done()
                && sch.total_decoded() == 0
                && sch.total_read() == 0
                && sch.step(b"0\r\nX_Under: 1\r\n\r\n").unwrap_err() == E::TrailerUnderscore
        );
        sch.reset();
        check_steps!(sch, b"3\r\nfoo\r\n" => Ok(Step::Data { data: b"foo", consumed: 8 }), b"0\r\nX-B: 2\r\n\r\n" => Ok(Step::End { trailers: b"X-B: 2\r\n", consumed: 13 }));
        assert_eq!(sch.finish_eof(), Ok(()));

        let mut sip = SecureInPlaceChunkedDecoder::new(c16);
        assert_eq!(
            (
                sip.finish_eof(),
                sip.step(&mut b"4\r\nabcd\r\n".to_vec()).unwrap(),
                sip.finish_eof(),
                sip.step(&mut b"0\r\nContent-Length: 1\r\n\r\n".to_vec()).unwrap_err()
            ),
            (
                Err(E::Incomplete),
                InPlaceStep::Incomplete { written: 4, consumed: 9 },
                Err(E::Incomplete),
                E::TrailerFramingHeader
            )
        );
        sip.reset();
        assert!(
            !sip.is_done()
                && sip.total_decoded() == 0
                && sip.total_read() == 0
                && sip.step(&mut b"0\r\nX_Under: 1\r\n\r\n".to_vec()).unwrap_err()
                    == E::TrailerUnderscore
        );
        sip.reset();
        let mut good = b"4\r\ntest\r\n0\r\nX-T: v\r\n\r\n".to_vec();
        assert_eq!(
            sip.step(&mut good).unwrap(),
            InPlaceStep::End {
                written: 4,
                consumed: good.len(),
                trailers_start: 12,
                trailers_end: 20
            }
        );
        assert_eq!(
            (&good[..4], &good[12..20], sip.finish_eof()),
            (b"test".as_slice(), b"X-T: v\r\n".as_slice(), Ok(()))
        );
    }

    #[test]
    fn secure_body_decoder_parity_constructors_and_all_16_resets() {
        let (c, tiny, rc) = (
            C::new().with_max_body(1024),
            C::new().with_max_body(4),
            C::new().with_max_body(32).with_strict_no_underscores(true),
        );
        let mut nb = SecureBodyDecoder::new(F::NoBody, c).unwrap();
        assert!(
            nb.framing() == F::NoBody
                && nb.config() == c
                && nb.is_done()
                && nb.total_decoded() == 0
                && nb.finish_eof() == Ok(())
                && nb.step(b"PIPELINED").unwrap() == Step::End { trailers: &[], consumed: 0 }
        );

        let (cl_w, ch_w, cd_w) = (
            b"hello worldPIPELINED",
            b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: ok\r\n\r\nNEXT",
            b"secure-eof-body",
        );
        for rs in [1, 3, 7, cl_w.len()] {
            let mut ud = SecureBodyDecoder::new(F::ContentLength(11), c).unwrap();
            assert_eq!(
                (drive_secure_unified(&mut ud, cl_w, rs, false).unwrap(), ud.framing()),
                ((b"hello world".to_vec(), 11, vec![]), F::ContentLength(11))
            );
        }
        for rs in [1, 2, 5, 13, ch_w.len()] {
            assert_eq!(
                drive_secure_unified(
                    &mut SecureBodyDecoder::new(F::Chunked, c).unwrap(),
                    ch_w,
                    rs,
                    false
                )
                .unwrap(),
                drive_secure_chunked(ch_w, c, rs).unwrap()
            );
        }
        for rs in [1, 4, cd_w.len()] {
            assert_eq!(
                drive_secure_unified(
                    &mut SecureBodyDecoder::new(F::CloseDelimited, c).unwrap(),
                    cd_w,
                    rs,
                    true
                )
                .unwrap(),
                (cd_w.to_vec(), cd_w.len(), vec![])
            );
        }

        let (req, resp_ch) = (mk_req(Some(5), false), mk_resp(200, None, true));
        let mut d_req = SecureBodyDecoder::from_secure_outcome(&req, c).unwrap();
        assert_eq!(
            (d_req.framing(), drive_secure_unified(&mut d_req, b"hello", 2, false).unwrap().0),
            (F::ContentLength(5), b"hello".to_vec())
        );
        assert_eq!(
            SecureBodyDecoder::from_secure_outcome(&req, tiny).unwrap_err(),
            E::BodyTooLarge
        );
        assert_eq!(
            SecureBodyDecoder::from_secure_response_outcome(&resp_ch, c).unwrap().framing(),
            F::Chunked
        );
        let d_head =
            SecureBodyDecoder::from_secure_response_outcome_for_method(&resp_ch, M::Head, c)
                .unwrap();
        assert!(d_head.framing() == F::NoBody && d_head.is_done());
        assert_eq!(
            SecureBodyDecoder::from_secure_response_outcome(&mk_resp(200, Some(5), true), c)
                .unwrap_err(),
            E::FramingConflict
        );
        assert_eq!(
            SecureBodyDecoder::from_secure_response_outcome_for_method(
                &mk_resp(200, Some(10), false),
                M::Other,
                tiny
            )
            .unwrap_err(),
            E::BodyTooLarge
        );

        let modes = [F::NoBody, F::ContentLength(5), F::Chunked, F::CloseDelimited];
        let run_mode = |d: &mut SecureBodyDecoder, f: F| {
            assert_eq!((d.framing(), d.config(), d.total_decoded()), (f, rc, 0));
            match f {
                F::NoBody => assert!(
                    d.is_done()
                        && d.finish_eof() == Ok(())
                        && d.step(b"EXTRA").unwrap() == Step::End { trailers: &[], consumed: 0 }
                ),
                F::ContentLength(5) => assert!(
                    !d.is_done()
                        && drive_secure_unified(d, b"helloNEXT", 2, false).unwrap()
                            == (b"hello".to_vec(), 5, vec![])
                ),
                F::Chunked => assert!(
                    !d.is_done()
                        && drive_secure_unified(
                            d,
                            b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nNEXT",
                            3,
                            false
                        )
                        .unwrap()
                            == (b"abc".to_vec(), 21, b"X-T: 1\r\n".to_vec())
                ),
                F::CloseDelimited => assert!(
                    !d.is_done()
                        && drive_secure_unified(d, b"closebody", 4, true).unwrap()
                            == (b"closebody".to_vec(), 9, vec![])
                ),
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

        let mut d = SecureBodyDecoder::new(F::Chunked, rc).unwrap();
        assert_eq!(
            (
                d.step(b"3\r\nabc\r\n").unwrap(),
                d.finish_eof(),
                d.step(b"0\r\nX_Bad: 1\r\n\r\n").unwrap_err()
            ),
            (Step::Data { data: b"abc", consumed: 8 }, Err(E::Incomplete), E::TrailerUnderscore)
        );
        assert_eq!(d.reset(F::ContentLength(33)).unwrap_err(), E::BodyTooLarge);
        assert!(
            d.framing() == F::NoBody
                && d.total_decoded() == 0
                && d.is_done()
                && d.config() == rc
                && d.step(b"stale").unwrap() == Step::End { trailers: &[], consumed: 0 }
        );
        d.reset(F::ContentLength(10)).unwrap();
        assert_eq!(
            (d.step(b"1234").unwrap(), d.reset(F::ContentLength(99)).unwrap_err()),
            (Step::Data { data: b"1234", consumed: 4 }, E::BodyTooLarge)
        );
        assert!(d.framing() == F::NoBody && d.total_decoded() == 0 && d.is_done());
        d.reset(F::Chunked).unwrap();
        assert_eq!(d.step(b"0\r\nX_Still_Bad: 1\r\n\r\n").unwrap_err(), E::TrailerUnderscore);
        d.reset(F::Chunked).unwrap();
        assert_eq!(
            drive_secure_unified(&mut d, b"4\r\ngood\r\n0\r\nX-Ok: yes\r\n\r\n", 5, false).unwrap(),
            (b"good".to_vec(), 25, b"X-Ok: yes\r\n".to_vec())
        );
    }

    #[test]
    fn secure_extensions_5_to_8_digit_sizes_prime_windows_and_cwe444() {
        let (c, c4, lenient) = (
            cfg(),
            C::new().with_max_body(4 * 1024 * 1024),
            C::new().with_strict_no_underscores(false),
        );
        for wire in [
            b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5;ext=val;flag\r\nhello\r\n0;done=1\r\n\r\n",
            b"5 ;k=\"a;b\"\r\nhello\r\n0\r\n\r\n",
            b"5\t;k=\tv\r\nhello\r\n0\r\n\r\n",
        ] {
            let mut out = Vec::new();
            assert_eq!(
                (
                    decode_secure_chunked_with(wire, &c4, |s| out.extend_from_slice(s)).unwrap(),
                    out.as_slice(),
                    drive_secure_chunked(wire, c4, 3).unwrap().0.as_slice()
                ),
                (wire.len(), b"hello".as_slice(), b"hello".as_slice())
            );
        }
        for &(hex, sz, win) in &[
            (b"10000".as_slice(), 0x10000usize, 4096usize),
            (b"40000", 0x40000, 16384),
            (b"100000", 0x100000, 65536),
            (b"0010000", 0x10000, 7919),
            (b"00010000", 0x10000, 13107),
        ] {
            let payload: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
            let wire = [hex, b"\r\n", &payload, b"\r\n0\r\nX-Sz: ok\r\n\r\n"].concat();
            let (mut eo, mut ip) = (Vec::with_capacity(sz), wire.clone());
            let (dec, ipr) = (
                decode_secure_chunked_with_trailers(&wire, &c4, |s| eo.extend_from_slice(s))
                    .unwrap(),
                decode_secure_chunked_in_place(&mut ip, &c4).unwrap(),
            );
            assert_eq!(
                (dec.consumed, dec.trailers, &eo),
                (wire.len(), b"X-Sz: ok\r\n".as_slice(), &payload)
            );
            assert_eq!(
                drive_secure_chunked(&wire, c4, win).unwrap(),
                (payload.clone(), wire.len(), b"X-Sz: ok\r\n".to_vec())
            );
            assert_eq!(
                (ipr.consumed, ipr.body(&ip), ipr.trailers(&ip)),
                (wire.len(), payload.as_slice(), b"X-Sz: ok\r\n".as_slice())
            );
        }

        let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
        let (exp_ch, exp_n, exp_t) = (
            b"hello0123456789abcdef!".to_vec(),
            ch_w.len() - 5,
            b"X-One: 1\r\nX-Two: two\r\n".to_vec(),
        );
        let (cl_w, cl_len, close_w) = (
            b"0123456789abcdefghijklmnopqrstuvwxyzTRAILING",
            36u64,
            b"secure-close-delimited-streaming-payload-0123",
        );
        for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
            let exp_ch_t = (exp_ch.clone(), exp_n, exp_t.clone());
            assert_eq!(
                (
                    drive_secure_chunked(ch_w, c, win).unwrap(),
                    drive_in_place(ch_w, c, win).unwrap()
                ),
                (exp_ch_t.clone(), exp_ch_t.clone())
            );
            let (mut cl, mut co, mut pos) =
                (SecureClDecoder::new(cl_len, c).unwrap(), Vec::new(), 0);
            loop {
                match cl.step(&cl_w[pos..(pos + win).min(cl_w.len())]).unwrap() {
                    Step::Data { data, consumed } => {
                        co.extend_from_slice(data);
                        pos += consumed;
                    }
                    Step::End { trailers, consumed } => {
                        assert!(trailers.is_empty());
                        pos += consumed;
                        break;
                    }
                    Step::Incomplete { consumed } => pos += consumed,
                }
            }
            assert_eq!((co.as_slice(), pos, cl.finish_eof()), (&cl_w[..36], 36, Ok(())));
            let (mut cd, mut cdo, mut cp) = (SecureCloseDelimitedDecoder::new(c), Vec::new(), 0);
            while cp < close_w.len() {
                let Step::Data { data, consumed } =
                    cd.step(&close_w[cp..(cp + win).min(close_w.len())]).unwrap()
                else {
                    panic!()
                };
                cdo.extend_from_slice(data);
                cp += consumed;
            }
            assert_eq!(
                (cd.finish_eof(), cd.step(b"").unwrap(), cdo.as_slice()),
                (Ok(()), Step::End { trailers: &[], consumed: 0 }, close_w.as_slice())
            );
            assert_eq!(
                drive_secure_unified(
                    &mut SecureBodyDecoder::new(F::Chunked, c).unwrap(),
                    ch_w,
                    win,
                    false
                )
                .unwrap(),
                exp_ch_t
            );
            assert_eq!(
                drive_secure_unified(
                    &mut SecureBodyDecoder::new(F::ContentLength(cl_len), c).unwrap(),
                    cl_w,
                    win,
                    false
                )
                .unwrap(),
                (cl_w[..36].to_vec(), 36, vec![])
            );
            assert_eq!(
                drive_secure_unified(
                    &mut SecureBodyDecoder::new(F::CloseDelimited, c).unwrap(),
                    close_w,
                    win,
                    true
                )
                .unwrap(),
                (close_w.to_vec(), close_w.len(), vec![])
            );
        }

        for &(wire, exp) in &[
            (b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), E::MalformedChunkSize),
            (b"-0\r\n\r\n", E::MalformedChunkSize),
            (b"+5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"+0\r\n\r\n", E::MalformedChunkSize),
            (b" 5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"\t5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"0x5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"\r\n", E::MalformedChunkSize),
            (b"10000000000000000\r\n", E::ChunkSizeOverflow),
            (b"00000000000000001\r\n", E::ChunkSizeOverflow),
            (b"ffffffffffffffff0\r\n", E::ChunkSizeOverflow),
            (b"5\r\nhello0\r\n\r\n", E::MissingChunkTerminator),
            (b"5\r\nhello\n0\r\n\r\n", E::MissingChunkTerminator),
            (b"5\r\nhello\rX0\r\n\r\n", E::MissingChunkTerminator),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nContent-Length: 42\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nHost: smuggled.local\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nTransfer_Encoding: chunked\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nContent_Length: 42\r\n\r\n", E::TrailerFramingHeader),
            (b"0\r\nH_o_s_t: smuggled.local\r\n\r\n", E::TrailerFramingHeader),
            (b"5;====\"unterminated\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
            (b"5;\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
            (b"5;=val\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
            (b"5;foo bar*\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
            (b"5;a=1 \r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
            (b"5   \r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        ] {
            assert_all_secure_err(wire, c, exp);
        }
        for raw in [
            b"Transfer-Encoding: chunked\r\n".as_slice(),
            b"Content-Length: 0\r\n",
            b"Host: a.test\r\n",
            b"Transfer_Encoding: chunked\r\n",
            b"Content_Length: 0\r\n",
            b"H_o_s_t: a.test\r\n",
        ] {
            assert_eq!(
                (
                    validate_trailers(raw, &lenient).unwrap_err(),
                    SecureTrailerIter::new(raw, lenient).next().unwrap().unwrap_err()
                ),
                (E::TrailerFramingHeader, E::TrailerFramingHeader)
            );
        }

        let (mut big, mut big_exp) = (Vec::with_capacity(110_000), Vec::with_capacity(106_496));
        for i in 0..104usize {
            let b = [b'a' + (i % 26) as u8; 1024];
            big.extend_from_slice(b"400\r\n");
            big.extend_from_slice(&b);
            big_exp.extend_from_slice(&b);
            big.extend_from_slice(b"\r\n");
        }
        big.extend_from_slice(b"0\r\nX-Big: ok\r\n\r\nPIPE");
        assert!(big.len() >= 102_400);
        let mut big_ip = big.clone();
        let big_res = decode_secure_chunked_in_place(&mut big_ip, &c).unwrap();
        assert_eq!(
            (big_res.body(&big_ip), big_res.trailers(&big_ip), big_res.remaining(&big_ip)),
            (big_exp.as_slice(), b"X-Big: ok\r\n".as_slice(), b"PIPE".as_slice())
        );
        assert_eq!(
            drive_in_place(&big, c, 4096).unwrap(),
            (big_exp, big_res.consumed, b"X-Big: ok\r\n".to_vec())
        );
    }
}
