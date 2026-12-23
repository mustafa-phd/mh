//! marbhttp-body: zero-copy, zero-dependency, `no_std`-capable syntax-level HTTP/1.1 body decoder
//! coupled directly to `marbhttp-header` spans (CL slices, chunked pull/buffered/in-place, close-delimited).
//! Secure policy checks live exclusively in `marbhttp-body-secure`.
//!
//! # Unified streaming `BodyDecoder` with `reset`
//! ```
//! use marbhttp_body::{BodyConfig, BodyDecoder, Framing, Step};
//!
//! let cfg = BodyConfig::new().with_max_body(1024);
//! let mut dec = BodyDecoder::new(Framing::ContentLength(5), cfg).unwrap();
//! assert_eq!(dec.step(b"hello"), Ok(Step::Data { data: b"hello", consumed: 5 }));
//! assert!(matches!(dec.step(b""), Ok(Step::End { consumed: 0, .. })));
//!
//! dec.reset(Framing::Chunked).unwrap();
//! let wire = b"3\r\nabc\r\n0\r\n\r\n";
//! let Step::Data { data, consumed } = dec.step(wire).unwrap() else { unreachable!() };
//! assert_eq!(data, b"abc");
//! assert!(matches!(dec.step(&wire[consumed..]), Ok(Step::End { .. })));
//! ```
//!
//! # In-place chunked decoding and `TrailerIter`
//! ```
//! use marbhttp_body::{BodyConfig, Trailer, TrailerIter, decode_chunked_in_place};
//!
//! let cfg = BodyConfig::new();
//! let mut buf = *b"5\r\nhello\r\n0\r\nX-Check: ok\r\n\r\n";
//! let dec = decode_chunked_in_place(&mut buf, &cfg).unwrap();
//! assert_eq!(dec.body(&buf), b"hello");
//! let mut it = TrailerIter::new(dec.trailers(&buf), cfg);
//! assert_eq!(it.next(), Some(Ok(Trailer { name: b"X-Check", value: b"ok" })));
//! ```
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
use marbhttp_header::span::{RequestN, ResponseN};
use marbhttp_header_secure::_swar::{is_content_length_14, is_transfer_encoding_17};

const HEX_LUT: [u8; 256] = {
    let (mut t, mut b) = ([0xFFu8; 256], b'0');
    while b <= b'9' {
        t[b as usize] = b - b'0';
        b += 1;
    }
    b = b'a';
    while b <= b'f' {
        t[b as usize] = b - b'a' + 10;
        b += 1;
    }
    b = b'A';
    while b <= b'F' {
        t[b as usize] = b - b'A' + 10;
        b += 1;
    }
    t
};
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;

#[inline(always)]
fn swar_eq_mask(w: u64, pat: u64) -> u64 {
    let x = w ^ pat;
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}
#[inline(always)]
fn swar_lt_0e_mask(w: u64) -> u64 {
    w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI
}

/// Leaf SWAR 8-byte scan for first `\r`/`\n` and (when `FIND_COLON`) first preceding `:`.
#[inline(never)]
fn scan_eol_and_colon<const FIND_COLON: bool>(s: &[u8]) -> (usize, usize) {
    let (mut colon_pos, (chunks, rem), mut idx) = (usize::MAX, s.as_chunks::<8>(), 0usize);
    if FIND_COLON {
        while idx < chunks.len() {
            let w = u64::from_le_bytes(chunks[idx]);
            let (lt0e, col) = (swar_lt_0e_mask(w), swar_eq_mask(w, SWAR_COLON));
            let hit = lt0e | col;
            if hit != 0 {
                let lane = (hit.trailing_zeros() >> 3) as usize;
                let b = chunks[idx][lane];
                if b == b'\r' || b == b'\n' {
                    return (idx * 8 + lane, colon_pos);
                }
                if b == b':' {
                    colon_pos = idx * 8 + lane;
                    if lt0e != 0 {
                        for (j, &c) in chunks[idx].iter().enumerate().skip(lane + 1) {
                            if c == b'\r' || c == b'\n' {
                                return (idx * 8 + j, colon_pos);
                            }
                        }
                    }
                    idx += 1;
                    break;
                }
                for (j, &c) in chunks[idx].iter().enumerate().skip(lane + 1) {
                    if c == b'\r' || c == b'\n' {
                        return (idx * 8 + j, colon_pos);
                    }
                    if colon_pos == usize::MAX && c == b':' {
                        colon_pos = idx * 8 + j;
                    }
                }
                if colon_pos != usize::MAX {
                    idx += 1;
                    break;
                }
            }
            idx += 1;
        }
    }
    while idx < chunks.len() {
        let w = u64::from_le_bytes(chunks[idx]);
        let lt0e = swar_lt_0e_mask(w);
        if lt0e != 0 {
            let lane = (lt0e.trailing_zeros() >> 3) as usize;
            let b = chunks[idx][lane];
            if b == b'\r' || b == b'\n' {
                return (idx * 8 + lane, colon_pos);
            }
            for (j, &c) in chunks[idx].iter().enumerate().skip(lane + 1) {
                if c == b'\r' || c == b'\n' {
                    return (idx * 8 + j, colon_pos);
                }
            }
        }
        idx += 1;
    }
    let base = chunks.len() * 8;
    for (i, &b) in rem.iter().enumerate() {
        if b == b'\r' || b == b'\n' {
            return (base + i, colon_pos);
        }
        if FIND_COLON && colon_pos == usize::MAX && b == b':' {
            colon_pos = base + i;
        }
    }
    (usize::MAX, colon_pos)
}

#[inline]
fn find_crlf_byte(s: &[u8]) -> Option<usize> {
    let (eol, _) = scan_eol_and_colon::<false>(s);
    (eol != usize::MAX).then_some(eol)
}

macro_rules! impl_display_error {
    ($ty:ident { $($var:ident => $msg:literal),* $(,)? }) => {
        impl core::fmt::Display for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(match *self { $($ty::$var => $msg),* })
            }
        }
        impl core::error::Error for $ty {}
    };
}

/// Errors returned by the syntax-level HTTP body decoders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError {
    Incomplete,
    MalformedChunkSize,
    ChunkSizeOverflow,
    MalformedChunkExtension,
    MissingChunkTerminator,
    MalformedTrailer,
    BodyTooLarge,
    MalformedContentLength,
    FramingConflict,
    OverheadTooLarge,
}
impl_display_error!(BodyError {
    Incomplete => "incomplete HTTP body", MalformedChunkSize => "malformed chunk size",
    ChunkSizeOverflow => "chunk size overflow", MalformedChunkExtension => "malformed chunk extension",
    MissingChunkTerminator => "missing chunk terminator", MalformedTrailer => "malformed trailer",
    BodyTooLarge => "body exceeds configured maximum size", MalformedContentLength => "malformed Content-Length header",
    FramingConflict => "conflicting HTTP body framing headers", OverheadTooLarge => "chunked framing overhead exceeds limit",
});

/// HTTP request method category relevant to RFC 9112 §6.3 response framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestMethod {
    Other,
    Head,
    Connect,
}
impl RequestMethod {
    /// Classifies a case-sensitive HTTP method token per RFC 9110.
    #[inline(always)]
    pub const fn from_bytes(method: &[u8]) -> Self {
        match method {
            b"HEAD" => Self::Head,
            b"CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }
}

/// Framing decided from an already-parsed HTTP head without re-parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    NoBody,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

/// Secure-by-default limits for body decoding. Prefer [`BodyConfig::new()`] and `with_*` builders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyConfig {
    pub max_body: u64,
    pub max_extension: usize,
    pub strict_crlf: bool,
    pub max_trailers: usize,
    pub max_trailer_line: usize,
}
#[doc(hidden)]
#[macro_export]
macro_rules! _body_config_setters {
    ($($(#[$doc:meta])* $fn_name:ident($field:ident: $ty:ty)),* $(,)?) => {
        $($(#[$doc])* #[inline(always)] pub const fn $fn_name(mut self, $field: $ty) -> Self { self.$field = $field; self })*
    };
}
impl BodyConfig {
    /// Creates a `BodyConfig` with the default secure-by-default limits.
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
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
    fn default() -> Self {
        Self::new()
    }
}

/// One body frame from the pull API (`Data` slice or `End` with raw trailers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Data(&'a [u8]),
    End { trailers: &'a [u8] },
}

/// One step from the explicit-advance pull API (`step()`), carrying exact `consumed` input bytes.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<'a> {
    Data { data: &'a [u8], consumed: usize },
    End { trailers: &'a [u8], consumed: usize },
    Incomplete { consumed: usize },
}

/// Error returned by [`consume_crlf`] when a line terminator is missing or malformed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlfError {
    Incomplete,
    Invalid,
}
impl_display_error!(CrlfError { Incomplete => "incomplete CRLF line terminator", Invalid => "invalid CRLF line terminator" });

#[cold]
#[inline(never)]
fn consume_crlf_slow(s: &[u8], strict_crlf: bool) -> Result<&[u8], CrlfError> {
    match s.first() {
        None => Err(CrlfError::Incomplete),
        Some(&b'\r') => Err(if s.len() < 2 { CrlfError::Incomplete } else { CrlfError::Invalid }),
        Some(&b'\n') if !strict_crlf => Ok(&s[1..]),
        _ => Err(CrlfError::Invalid),
    }
}

/// Shared CRLF / non-strict LF terminator helper returning the remaining unconsumed slice.
#[inline(always)]
pub fn consume_crlf(s: &[u8], strict_crlf: bool) -> Result<&[u8], CrlfError> {
    if s.len() >= 2 && s[0] == b'\r' && s[1] == b'\n' {
        return Ok(&s[2..]);
    }
    consume_crlf_slow(s, strict_crlf)
}

/// Buffered Content-Length decode: returns the first `content_length` bytes without copying.
#[inline(always)]
pub fn decode_cl<'a>(
    buf: &'a [u8],
    content_length: u64,
    config: &BodyConfig,
) -> Result<&'a [u8], BodyError> {
    if content_length > config.max_body {
        return Err(BodyError::BodyTooLarge);
    }
    let n = usize::try_from(content_length).map_err(|_| BodyError::BodyTooLarge)?;
    buf.get(..n).ok_or(BodyError::Incomplete)
}

#[inline(never)]
fn parse_chunk_size_after_hex(
    s: &[u8],
    i: usize,
    size: u64,
    max_extension: usize,
    strict_crlf: bool,
) -> Result<(u64, &[u8]), BodyError> {
    let eol =
        marbhttp_header::validate_chunk_ext(s, i, Some(max_extension)).map_err(|e| match e {
            marbhttp_header::ChunkExtError::Incomplete => BodyError::Incomplete,
            marbhttp_header::ChunkExtError::MalformedSize => BodyError::MalformedChunkSize,
            marbhttp_header::ChunkExtError::MalformedExt => BodyError::MalformedChunkExtension,
        })?;
    consume_crlf(&s[eol..], strict_crlf).map(|rest| (size, rest)).map_err(|e| match e {
        CrlfError::Incomplete => BodyError::Incomplete,
        CrlfError::Invalid => BodyError::MalformedChunkSize,
    })
}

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
        let (b, d) = (s[i], HEX_LUT[s[i] as usize]);
        if d != 0xFF {
            if i == 16 {
                return Err(BodyError::ChunkSizeOverflow);
            }
            size = (size << 4) | d as u64;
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

#[cold]
#[inline(never)]
fn parse_chunk_size_slice_short(
    s: &[u8],
    max_extension: usize,
    strict_crlf: bool,
) -> Result<(u64, &[u8]), BodyError> {
    let Some(&b0) = s.first() else {
        return Err(BodyError::Incomplete);
    };
    let d0 = HEX_LUT[b0 as usize];
    if d0 == 0xFF {
        return Err(BodyError::MalformedChunkSize);
    }
    parse_chunk_size_continue(s, 1, d0 as u64, max_extension, strict_crlf)
}

#[inline(always)]
fn parse_chunk_size_slice(
    s: &[u8],
    max_extension: usize,
    strict_crlf: bool,
) -> Result<(u64, &[u8]), BodyError> {
    if s.len() >= 5 {
        let d0 = HEX_LUT[s[0] as usize];
        if d0 == 0xFF {
            return Err(BodyError::MalformedChunkSize);
        }
        macro_rules! hex_step {
            ($i:literal, $prev:expr, $check_len:expr) => {{
                let b = s[$i];
                let d = HEX_LUT[b as usize];
                if d == 0xFF {
                    if b == b'\r' && $check_len && s[$i + 1] == b'\n' {
                        return Ok(($prev, &s[$i + 2..]));
                    }
                    return parse_chunk_size_after_hex(s, $i, $prev, max_extension, strict_crlf);
                }
                ($prev << 4) | d as u64
            }};
        }
        let v1 = hex_step!(1, d0 as u64, true);
        let v2 = hex_step!(2, v1, true);
        let v3 = hex_step!(3, v2, true);
        let v4 = hex_step!(4, v3, s.len() >= 6);
        return parse_chunk_size_continue(s, 5, v4, max_extension, strict_crlf);
    }
    parse_chunk_size_slice_short(s, max_extension, strict_crlf)
}

/// Parses one chunk-size line from `buf[pos..]`, returning `(size, data_start)`.
#[inline(always)]
pub fn parse_chunk_size_line(
    buf: &[u8],
    pos: usize,
    config: &BodyConfig,
) -> Result<(u64, usize), BodyError> {
    let s = buf.get(pos..).ok_or(BodyError::Incomplete)?;
    let (size, rest) = parse_chunk_size_slice(s, config.max_extension, config.strict_crlf)?;
    Ok((size, pos + (s.len() - rest.len())))
}

#[inline]
pub fn line_end(buf: &[u8], pos: usize, strict_crlf: bool) -> Result<Option<usize>, BodyError> {
    let Some(s) = buf.get(pos..) else {
        return Ok(None);
    };
    let Some(rel) = find_crlf_byte(s) else {
        return Ok(None);
    };
    match consume_crlf(&s[rel..], strict_crlf) {
        Ok(rest) => Ok(Some(buf.len() - rest.len())),
        Err(CrlfError::Incomplete) => Ok(None),
        Err(CrlfError::Invalid) => Err(BodyError::MalformedTrailer),
    }
}

/// Offsets of one parsed trailer line (`after` = next line, `eol` = before terminator, `colon` = relative offset).
#[derive(Clone, Debug)]
pub struct TrailerStep {
    pub after: usize,
    pub eol: usize,
    pub colon: usize,
}

#[inline(always)]
fn trailer_step_parts(
    buf: &[u8],
    pos: usize,
    strict_crlf: bool,
    max_trailer_line: usize,
) -> Result<Option<TrailerStep>, BodyError> {
    let Some(s) = buf.get(pos..) else {
        return Ok(None);
    };
    let (eol_rel, colon_pos) =
        scan_eol_and_colon::<true>(&s[..s.len().min(max_trailer_line.saturating_add(1))]);
    if eol_rel == usize::MAX {
        return if s.len() > max_trailer_line {
            Err(BodyError::MalformedTrailer)
        } else {
            Ok(None)
        };
    }
    let after = if eol_rel + 1 < s.len() && s[eol_rel] == b'\r' && s[eol_rel + 1] == b'\n' {
        pos + eol_rel + 2
    } else {
        match consume_crlf_slow(&s[eol_rel..], strict_crlf) {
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

/// Scans one trailer line from `buf[pos..]`, enforcing `max_trailer_line`, CRLF policy, and non-empty name before `:`.
#[inline(always)]
pub fn trailer_step(
    buf: &[u8],
    pos: usize,
    config: &BodyConfig,
) -> Result<Option<TrailerStep>, BodyError> {
    trailer_step_parts(buf, pos, config.strict_crlf, config.max_trailer_line)
}

/// Visits each trailer line in `raw`, invoking `f(name_off, name_len, value_off, value_len)`.
pub fn for_each_trailer_line<F: FnMut(usize, usize, usize, usize)>(
    raw: &[u8],
    config: &BodyConfig,
    mut f: F,
) -> Result<(), BodyError> {
    let (mut pos, mut count) = (0usize, 0usize);
    while pos < raw.len() {
        let step = trailer_step(raw, pos, config)?.ok_or(BodyError::MalformedTrailer)?;
        count += 1;
        if count > config.max_trailers {
            return Err(BodyError::MalformedTrailer);
        }
        f(pos, step.colon, pos + step.colon + 1, step.eol - pos - step.colon - 1);
        pos = step.after;
    }
    Ok(())
}

/// Result of eager chunked decoding with raw trailer block access.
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

/// Trims leading and trailing HTTP optional whitespace (`SP`/`HTAB`, RFC 9110 §5.6.3).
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
            pub const fn new(raw: &'a [u8], config: $cfg) -> Self { Self { raw, pos: 0, count: 0, config, done: false } }
        }
        impl<'a> core::iter::Iterator for $name<'a> {
            type Item = core::result::Result<$crate::Trailer<'a>, $err>;
            #[inline]
            fn next(&mut self) -> core::option::Option<Self::Item> {
                if self.done || self.pos >= self.raw.len() { self.done = true; return None; }
                let ($raw, $pos, $count, $config) = (self.raw, self.pos, self.count, &self.config);
                let step = || -> core::result::Result<(&'a [u8], &'a [u8], usize), $err> { $step };
                match step() {
                    Ok((name, value, next_pos)) => { self.count += 1; self.pos = next_pos; Some(Ok($crate::Trailer { name, value })) }
                    Err(e) => { self.done = true; Some(Err(e)) }
                }
            }
            #[inline]
            fn fold<B, F: FnMut(B, Self::Item) -> B>(self, mut init: B, mut f: F) -> B {
                if self.done { return init; }
                let ($raw, mut $pos, mut $count, $config) = (self.raw, self.pos, self.count, &self.config);
                while $pos < $raw.len() {
                    let step = || -> core::result::Result<(&'a [u8], &'a [u8], usize), $err> { $step };
                    match step() { Ok((name, value, next_pos)) => { $count += 1; $pos = next_pos; init = f(init, Ok($crate::Trailer { name, value })); } Err(e) => return f(init, Err(e)) }
                }
                init
            }
        }
        impl core::iter::FusedIterator for $name<'_> {}
    };
}

_define_trailer_iter!(
    /// Zero-allocation iterator over a raw HTTP trailer block enforcing [`BodyConfig`] limits and OWS trimming.
    TrailerIter,
    BodyConfig,
    BodyError,
    |raw, pos, count, config| {
        let step = trailer_step(raw, pos, config)?.ok_or(BodyError::MalformedTrailer)?;
        if count + 1 > config.max_trailers {
            return Err(BodyError::MalformedTrailer);
        }
        Ok((
            &raw[pos..pos + step.colon],
            trim_ows(&raw[pos + step.colon + 1..step.eol]),
            step.after,
        ))
    }
);

#[doc(hidden)]
pub enum TrailerBlockOutcome {
    Done { trailers_end: usize, consumed: usize },
    Incomplete { p: usize, count: usize },
}

/// Shared trailer-block loop used by buffered and pull decoders across `marbhttp-body` and `marbhttp-body-secure`.
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailer_block<
    E: From<BodyError>,
    StepLine: FnMut(usize, usize) -> Result<Option<usize>, E>,
>(
    buf: &[u8],
    mut p: usize,
    mut count: usize,
    strict_crlf: bool,
    mut step_line: StepLine,
) -> Result<TrailerBlockOutcome, E> {
    loop {
        if p >= buf.len() {
            return Ok(TrailerBlockOutcome::Incomplete { p, count });
        }
        if buf[p] == b'\r' || buf[p] == b'\n' {
            return match consume_crlf(&buf[p..], strict_crlf) {
                Ok(rest) => Ok(TrailerBlockOutcome::Done {
                    trailers_end: p,
                    consumed: buf.len() - rest.len(),
                }),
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

#[inline(always)]
fn scan_body_trailer_block(
    buf: &[u8],
    mut p: usize,
    mut count: usize,
    (strict_crlf, max_trailers, max_trailer_line): (bool, usize, usize),
    overhead_limit: usize,
) -> Result<TrailerBlockOutcome, BodyError> {
    loop {
        if p >= buf.len() {
            return Ok(TrailerBlockOutcome::Incomplete { p, count });
        }
        if buf[p] == b'\r' || buf[p] == b'\n' {
            return match consume_crlf(&buf[p..], strict_crlf) {
                Ok(rest) => Ok(TrailerBlockOutcome::Done {
                    trailers_end: p,
                    consumed: buf.len() - rest.len(),
                }),
                Err(CrlfError::Incomplete) => Ok(TrailerBlockOutcome::Incomplete { p, count }),
                Err(CrlfError::Invalid) => Err(BodyError::MalformedTrailer),
            };
        }
        if count + 1 > max_trailers {
            return Err(BodyError::MalformedTrailer);
        }
        match trailer_step_parts(buf, p, strict_crlf, max_trailer_line)? {
            Some(step) if step.after >= overhead_limit => return Err(BodyError::OverheadTooLarge),
            Some(step) => {
                count += 1;
                p = step.after;
            }
            None => return Ok(TrailerBlockOutcome::Incomplete { p, count }),
        }
    }
}

#[inline(never)]
fn finish_buffered_trailers_with_slice<'a>(
    buf: &'a [u8],
    pos: usize,
    total: u64,
    config: &BodyConfig,
) -> Result<DecodedChunked<'a>, BodyError> {
    let overhead_limit = if buf.len() >= 102_400 && overhead_exceeded(buf.len() as u64, total) {
        total.saturating_add(102_400).max(total.saturating_add(1).saturating_mul(4)) as usize
    } else {
        usize::MAX
    };
    match scan_body_trailer_block(
        buf,
        pos,
        0,
        (config.strict_crlf, config.max_trailers, config.max_trailer_line),
        overhead_limit,
    )? {
        TrailerBlockOutcome::Done { trailers_end, consumed } => {
            if consumed >= overhead_limit {
                return Err(BodyError::OverheadTooLarge);
            }
            Ok(DecodedChunked { consumed, trailers: &buf[pos..trailers_end] })
        }
        TrailerBlockOutcome::Incomplete { .. } => Err(if overhead_limit != usize::MAX {
            BodyError::OverheadTooLarge
        } else {
            BodyError::Incomplete
        }),
    }
}

/// Scalar, const-generic buffered chunked decoding loop shared across plain and secure decoders.
#[doc(hidden)]
#[inline(always)]
pub fn decode_chunked_driver_parts<
    'a,
    const CHECK_OVERHEAD: bool,
    R,
    E: From<BodyError>,
    F: FnMut(&'a [u8]),
    M: FnMut(usize) -> R,
    T: FnMut(&'a [u8], usize, u64) -> Result<R, E>,
>(
    buf: &'a [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    mut on_data: F,
    mut on_empty_trailers: M,
    mut on_trailers: T,
) -> Result<R, E> {
    let (mut rem, mut rem_max_body) = (buf, max_body);
    loop {
        if CHECK_OVERHEAD
            && overhead_exceeded((buf.len() - rem.len()) as u64, max_body - rem_max_body)
        {
            return Err(E::from(BodyError::OverheadTooLarge));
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
        if size > rem_max_body {
            return Err(E::from(BodyError::BodyTooLarge));
        }
        rem = after_hdr;
        if size == 0 {
            if rem.len() >= 2 && rem[0] == b'\r' && rem[1] == b'\n' {
                let end = buf.len() - rem.len() + 2;
                if CHECK_OVERHEAD && overhead_exceeded(end as u64, max_body - rem_max_body) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Ok(on_empty_trailers(end));
            }
            return on_trailers(buf, buf.len() - rem.len(), max_body - rem_max_body);
        }
        rem_max_body -= size;
        if size > rem.len() as u64 {
            if usize::try_from(size).is_err() {
                return Err(E::from(BodyError::ChunkSizeOverflow));
            }
            if CHECK_OVERHEAD
                && overhead_exceeded((buf.len() - rem.len()) as u64, max_body - rem_max_body - size)
            {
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
pub fn decode_chunked_driver_parts_checked<
    'a,
    R,
    E: From<BodyError>,
    F: FnMut(&'a [u8]),
    M: FnMut(usize) -> R,
    T: FnMut(&'a [u8], usize, u64) -> Result<R, E>,
>(
    buf: &'a [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    on_data: F,
    on_empty_trailers: M,
    on_trailers: T,
) -> Result<R, E> {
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

/// Scalar, const-generic buffered in-place chunked decoding loop shared across plain and secure decoders.
#[doc(hidden)]
#[inline(always)]
pub fn decode_chunked_in_place_driver<
    const CHECK_OVERHEAD: bool,
    E: From<BodyError>,
    T: FnMut(&[u8], usize, u64) -> Result<(usize, usize), E>,
>(
    buf: &mut [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    mut on_trailers: T,
) -> Result<InPlaceDecoded, E> {
    let (len, mut read, mut written, mut rem_max_body) = (buf.len(), 0usize, 0usize, max_body);
    loop {
        if CHECK_OVERHEAD && overhead_exceeded(read as u64, written as u64) {
            return Err(E::from(BodyError::OverheadTooLarge));
        }
        let (size, data_start) =
            match parse_chunk_size_slice(&buf[read..], max_extension, strict_crlf) {
                Ok((sz, after_hdr)) => (sz, len - after_hdr.len()),
                Err(BodyError::Incomplete)
                    if CHECK_OVERHEAD && overhead_exceeded(len as u64, written as u64) =>
                {
                    return Err(E::from(BodyError::OverheadTooLarge))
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
        if size > (len - data_start) as u64 {
            if usize::try_from(size).is_err() {
                return Err(E::from(BodyError::ChunkSizeOverflow));
            }
            if CHECK_OVERHEAD && overhead_exceeded(data_start as u64, written as u64) {
                return Err(E::from(BodyError::OverheadTooLarge));
            }
            return Err(E::from(BodyError::Incomplete));
        }
        let (sz, data_end) = (size as usize, data_start + size as usize);
        if data_start != written {
            buf.copy_within(data_start..data_end, written);
        }
        written += sz;
        match consume_crlf(&buf[data_end..], strict_crlf) {
            Ok(next) => read = len - next.len(),
            Err(CrlfError::Incomplete) => {
                return Err(E::from(
                    if CHECK_OVERHEAD && overhead_exceeded(len as u64, written as u64) {
                        BodyError::OverheadTooLarge
                    } else {
                        BodyError::Incomplete
                    },
                ))
            }
            Err(CrlfError::Invalid) => return Err(E::from(BodyError::MissingChunkTerminator)),
        }
    }
}

#[doc(hidden)]
#[inline(never)]
pub fn decode_chunked_in_place_driver_checked<
    E: From<BodyError>,
    T: FnMut(&[u8], usize, u64) -> Result<(usize, usize), E>,
>(
    buf: &mut [u8],
    max_body: u64,
    max_extension: usize,
    strict_crlf: bool,
    on_trailers: T,
) -> Result<InPlaceDecoded, E> {
    decode_chunked_in_place_driver::<true, E, T>(
        buf,
        max_body,
        max_extension,
        strict_crlf,
        on_trailers,
    )
}

#[doc(hidden)]
#[macro_export]
macro_rules! _decode_chunked_dispatch {
    ($buf:expr, $max_body:expr, $max_ext:expr, $strict:expr, $on_data:expr, $on_empty:expr, $on_trailers:expr) => {{
        let buf = $buf;
        if buf.len() < 102_400 {
            $crate::decode_chunked_driver_parts::<false, _, _, _, _, _>(
                buf,
                $max_body,
                $max_ext,
                $strict,
                $on_data,
                $on_empty,
                $on_trailers,
            )
        } else {
            $crate::decode_chunked_driver_parts_checked::<_, _, _, _, _>(
                buf,
                $max_body,
                $max_ext,
                $strict,
                $on_data,
                $on_empty,
                $on_trailers,
            )
        }
    }};
}

#[doc(hidden)]
#[deprecated(
    since = "0.1.1",
    note = "use decode_chunked_with() or decode_chunked_with_trailers() instead"
)]
#[inline(always)]
pub fn decode_chunked_driver<
    E: From<BodyError>,
    F: FnMut(&[u8]),
    T: FnMut(&[u8], usize, u64) -> Result<usize, E>,
>(
    buf: &[u8],
    config: &BodyConfig,
    on_data: F,
    on_trailers: T,
) -> Result<usize, E> {
    _decode_chunked_dispatch!(
        buf,
        config.max_body,
        config.max_extension,
        config.strict_crlf,
        on_data,
        |end| end,
        on_trailers
    )
}

/// Buffered chunked decode: invokes `f` per chunk slice and returns total consumed bytes.
#[inline]
pub fn decode_chunked_with<F: FnMut(&[u8])>(
    buf: &[u8],
    config: &BodyConfig,
    f: F,
) -> Result<usize, BodyError> {
    _decode_chunked_dispatch!(
        buf,
        config.max_body,
        config.max_extension,
        config.strict_crlf,
        f,
        |end| end,
        |b, pos, total| finish_buffered_trailers_with_slice(b, pos, total, config)
            .map(|d| d.consumed)
    )
}

/// Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
#[inline]
pub fn decode_chunked_with_trailers<'a, F: FnMut(&'a [u8])>(
    buf: &'a [u8],
    config: &BodyConfig,
    f: F,
) -> Result<DecodedChunked<'a>, BodyError> {
    _decode_chunked_dispatch!(
        buf,
        config.max_body,
        config.max_extension,
        config.strict_crlf,
        f,
        |end| DecodedChunked { consumed: end, trailers: &[] },
        |b, pos, total| finish_buffered_trailers_with_slice(b, pos, total, config)
    )
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkPullState {
    Size,
    Data,
    DataCrlf,
    Trailers,
    Done,
}

/// Shared chunked overhead guard: rejects streams with >= 100 KiB overhead and `< 25%` decoded payload.
#[inline(always)]
pub fn overhead_exceeded(read: u64, decoded: u64) -> bool {
    read >= 102_400 && read.saturating_sub(decoded) >= 102_400 && decoded < read / 4
}
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn overhead_exceeded_slow(read: u64, decoded: u64) -> bool {
    overhead_exceeded(read, decoded)
}

#[doc(hidden)]
pub enum TrailerPullResult<'a> {
    Done { trailers: &'a [u8], consumed: usize, new_read: u64 },
    Incomplete { cursor: usize, count: usize, advance: usize, new_read: u64 },
}
#[doc(hidden)]
#[inline(always)]
pub fn finish_trailer_block<'a>(
    buf: &'a [u8],
    tstart: usize,
    read: u64,
    total: u64,
    out: TrailerBlockOutcome,
) -> Result<TrailerPullResult<'a>, BodyError> {
    match out {
        TrailerBlockOutcome::Done { trailers_end, consumed } => {
            let new_read = read + consumed as u64;
            if new_read >= 102_400 && overhead_exceeded_slow(new_read, total) {
                return Err(BodyError::OverheadTooLarge);
            }
            Ok(TrailerPullResult::Done { trailers: &buf[tstart..trailers_end], consumed, new_read })
        }
        TrailerBlockOutcome::Incomplete { p, count } => {
            let new_read = read + tstart as u64;
            let seen = new_read.saturating_add((buf.len() - tstart) as u64);
            if seen >= 102_400 && overhead_exceeded_slow(seen, total) {
                return Err(BodyError::OverheadTooLarge);
            }
            Ok(TrailerPullResult::Incomplete {
                cursor: p - tstart,
                count,
                advance: tstart,
                new_read,
            })
        }
    }
}

enum InPlaceEnter {
    Step(InPlaceStep),
    Continue(usize, usize),
}

/// Shared chunked pull state machine core used by plain and secure streaming/in-place decoders.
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
    fn default() -> Self {
        Self::new()
    }
}
impl ChunkedPullCore {
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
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
        *self = Self::new();
    }
    #[inline(always)]
    pub fn is_done(&self) -> bool {
        self.state == ChunkPullState::Done
    }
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
        let take = usize::try_from(self.remaining).map_or(buf.len(), |rem| buf.len().min(rem));
        let (data, after) = buf.split_at(take);
        (self.remaining, self.total) = (self.remaining - take as u64, self.total + take as u64);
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
    #[inline(always)]
    fn parse_size_fast(s: &[u8]) -> Option<(u64, usize)> {
        if s.len() < 5 {
            return None;
        }
        let d0 = HEX_LUT[s[0] as usize];
        if d0 == 0xFF {
            return None;
        }
        let (mut v, (b1, d1)) = (d0 as u64, (s[1], HEX_LUT[s[1] as usize]));
        if d1 == 0xFF {
            return (b1 == b'\r' && s[2] == b'\n').then_some((v, 3));
        }
        v = (v << 4) | d1 as u64;
        let (b2, d2) = (s[2], HEX_LUT[s[2] as usize]);
        if d2 == 0xFF {
            return (b2 == b'\r' && s[3] == b'\n').then_some((v, 4));
        }
        v = (v << 4) | d2 as u64;
        let (b3, d3) = (s[3], HEX_LUT[s[3] as usize]);
        (d3 == 0xFF && b3 == b'\r' && s[4] == b'\n').then_some((v, 5))
    }
    #[doc(hidden)]
    #[inline]
    pub fn step_slow_with<
        'a,
        E: From<BodyError>,
        T: FnMut(usize, usize, u64, u64, &'a [u8], usize) -> Result<TrailerPullResult<'a>, E>,
    >(
        &mut self,
        buf: &'a [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
        mut decode_trailers: T,
    ) -> Result<Step<'a>, E> {
        let mut finish_trailers = |core: &mut Self, tstart: usize| -> Result<Step<'a>, E> {
            match decode_trailers(
                core.trailer_cursor,
                core.trailer_count,
                core.read,
                core.total,
                buf,
                tstart,
            )? {
                TrailerPullResult::Done { trailers, consumed, new_read } => {
                    (
                        core.trailer_cursor,
                        core.trailer_count,
                        core.advance,
                        core.read,
                        core.state,
                    ) = (0, 0, consumed, new_read, ChunkPullState::Done);
                    Ok(Step::End { trailers, consumed })
                }
                TrailerPullResult::Incomplete { cursor, count, advance, new_read } => {
                    (core.trailer_cursor, core.trailer_count, core.advance, core.read) =
                        (cursor, count, advance, new_read);
                    Ok(Step::Incomplete { consumed: advance })
                }
            }
        };
        let rem = match self.state {
            ChunkPullState::Data => {
                return if buf.is_empty() {
                    self.advance = 0;
                    Ok(Step::Incomplete { consumed: 0 })
                } else {
                    let (data, adv) = self.handle_data_nonempty(buf);
                    Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(E::from)? })
                }
            }
            ChunkPullState::Size => buf,
            ChunkPullState::DataCrlf => match consume_crlf(buf, strict_crlf) {
                Ok(rest) => {
                    self.state = ChunkPullState::Size;
                    rest
                }
                Err(CrlfError::Incomplete) => {
                    self.advance = 0;
                    let seen = self.read.saturating_add(buf.len() as u64);
                    return if seen >= 102_400 && overhead_exceeded_slow(seen, self.total) {
                        Err(E::from(BodyError::OverheadTooLarge))
                    } else {
                        Ok(Step::Incomplete { consumed: 0 })
                    };
                }
                Err(CrlfError::Invalid) => return Err(E::from(BodyError::MissingChunkTerminator)),
            },
            ChunkPullState::Trailers => return finish_trailers(self, 0),
            ChunkPullState::Done => {
                self.advance = 0;
                return Ok(Step::End { trailers: &[], consumed: 0 });
            }
        };
        let (size, after_hdr) = match parse_chunk_size_slice(rem, max_extension, strict_crlf) {
            Ok(v) => v,
            Err(BodyError::Incomplete) => {
                let pos = buf.len() - rem.len();
                (self.advance, self.read) = (pos, self.read + pos as u64);
                let seen = self.read.saturating_add(rem.len() as u64);
                return if seen >= 102_400 && overhead_exceeded(seen, self.total) {
                    Err(E::from(BodyError::OverheadTooLarge))
                } else {
                    Ok(Step::Incomplete { consumed: pos })
                };
            }
            Err(e) => return Err(E::from(e)),
        };
        if size > max_body - self.total {
            return Err(E::from(BodyError::BodyTooLarge));
        }
        let hdr = buf.len() - after_hdr.len();
        if size == 0 {
            (self.trailer_cursor, self.trailer_count) = (0, 0);
            if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
                let consumed = self.commit_advance(hdr + 2).map_err(E::from)?;
                self.state = ChunkPullState::Done;
                return Ok(Step::End { trailers: &[], consumed });
            }
            self.state = ChunkPullState::Trailers;
            return finish_trailers(self, hdr);
        }
        let (data, adv) = if size > after_hdr.len() as u64 {
            let avail = after_hdr.len();
            if avail == 0 {
                (self.remaining, self.state) = (size, ChunkPullState::Data);
                return Ok(Step::Incomplete {
                    consumed: self.commit_advance(buf.len()).map_err(E::from)?,
                });
            }
            (self.remaining, self.state, self.total) =
                (size - avail as u64, ChunkPullState::Data, self.total + avail as u64);
            (after_hdr, buf.len())
        } else {
            let rem_sz = size as usize;
            let (data, after_data) = after_hdr.split_at(rem_sz);
            let adv = if after_data.len() >= 2 && after_data[0] == b'\r' && after_data[1] == b'\n' {
                hdr + rem_sz + 2
            } else {
                (self.remaining, self.state) = (0, ChunkPullState::DataCrlf);
                hdr + rem_sz
            };
            self.total += rem_sz as u64;
            (data, adv)
        };
        Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(E::from)? })
    }
    #[inline(always)]
    pub fn step_fast_data<'a>(
        &mut self,
        buf: &'a [u8],
        max_body: u64,
    ) -> Option<(&'a [u8], usize)> {
        if self.state != ChunkPullState::Size {
            return None;
        }
        let (size, hdr) = Self::parse_size_fast(buf)?;
        if size == 0 || size > max_body - self.total {
            return None;
        }
        let after_hdr = &buf[hdr..];
        if size + 2 > after_hdr.len() as u64 {
            return None;
        }
        let rem_sz = size as usize;
        if after_hdr[rem_sz] != b'\r' || after_hdr[rem_sz + 1] != b'\n' {
            return None;
        }
        let (adv, new_read) = (hdr + rem_sz + 2, self.read + (hdr + rem_sz + 2) as u64);
        if new_read >= 102_400 {
            return None;
        }
        (self.total, self.advance, self.read) = (self.total + size, adv, new_read);
        Some((&after_hdr[..rem_sz], adv))
    }
    #[inline]
    pub fn next_frame_with<
        'a,
        E: From<BodyError>,
        T: FnMut(usize, usize, u64, u64, &'a [u8], usize) -> Result<TrailerPullResult<'a>, E>,
    >(
        &mut self,
        buf: &'a [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
        decode_trailers: T,
    ) -> Result<Frame<'a>, E> {
        if let Some((data, _)) = self.step_fast_data(buf, max_body) {
            return Ok(Frame::Data(data));
        }
        match self.step_slow_with(buf, max_body, max_extension, strict_crlf, decode_trailers)? {
            Step::Data { data, .. } => Ok(Frame::Data(data)),
            Step::End { trailers, .. } => Ok(Frame::End { trailers }),
            Step::Incomplete { .. } => Err(E::from(BodyError::Incomplete)),
        }
    }
    #[cold]
    #[inline(never)]
    fn in_place_enter_non_size<
        E: From<BodyError>,
        T: FnMut(usize, usize, u64, u64, &[u8], usize) -> Result<TrailerPullResult<'_>, E>,
    >(
        &mut self,
        buf: &[u8],
        strict_crlf: bool,
        decode_trailers: &mut T,
    ) -> Result<InPlaceEnter, E> {
        let (mut read, mut written) = (0usize, 0usize);
        match self.state {
            ChunkPullState::Done => {
                self.advance = 0;
                return Ok(InPlaceEnter::Step(InPlaceStep::End {
                    written: 0,
                    consumed: 0,
                    trailers_start: 0,
                    trailers_end: 0,
                }));
            }
            ChunkPullState::Trailers => {
                return match decode_trailers(
                    self.trailer_cursor,
                    self.trailer_count,
                    self.read,
                    self.total,
                    buf,
                    0,
                )? {
                    TrailerPullResult::Done { trailers, consumed, new_read } => {
                        let tlen = trailers.len();
                        (
                            self.trailer_cursor,
                            self.trailer_count,
                            self.advance,
                            self.read,
                            self.state,
                        ) = (0, 0, consumed, new_read, ChunkPullState::Done);
                        Ok(InPlaceEnter::Step(InPlaceStep::End {
                            written: 0,
                            consumed,
                            trailers_start: 0,
                            trailers_end: tlen,
                        }))
                    }
                    TrailerPullResult::Incomplete { cursor, count, advance, new_read } => {
                        (self.trailer_cursor, self.trailer_count, self.advance, self.read) =
                            (cursor, count, advance, new_read);
                        Ok(InPlaceEnter::Step(InPlaceStep::Incomplete {
                            written: 0,
                            consumed: advance,
                        }))
                    }
                }
            }
            ChunkPullState::Data => {
                if buf.is_empty() {
                    self.advance = 0;
                    return Ok(InPlaceEnter::Step(InPlaceStep::Incomplete {
                        written: 0,
                        consumed: 0,
                    }));
                }
                let (data, adv) = self.handle_data_nonempty(buf);
                (written, read) = (data.len(), self.commit_advance(adv).map_err(E::from)?);
                if self.state == ChunkPullState::Size {
                    return Ok(InPlaceEnter::Continue(read, written));
                }
                if self.state == ChunkPullState::Data {
                    return Ok(InPlaceEnter::Step(InPlaceStep::Incomplete {
                        written,
                        consumed: read,
                    }));
                }
            }
            ChunkPullState::DataCrlf => {}
            ChunkPullState::Size => unreachable!(),
        }
        match consume_crlf(&buf[read..], strict_crlf) {
            Ok(rest) => {
                let n = buf.len() - read - rest.len();
                self.commit_advance(n).map_err(E::from)?;
                self.state = ChunkPullState::Size;
                Ok(InPlaceEnter::Continue(read + n, written))
            }
            Err(CrlfError::Incomplete) => {
                self.advance = 0;
                let seen = self.read.saturating_add((buf.len() - read) as u64);
                if seen >= 102_400 && overhead_exceeded_slow(seen, self.total) {
                    Err(E::from(BodyError::OverheadTooLarge))
                } else {
                    Ok(InPlaceEnter::Step(InPlaceStep::Incomplete { written, consumed: read }))
                }
            }
            Err(CrlfError::Invalid) => Err(E::from(BodyError::MissingChunkTerminator)),
        }
    }
    #[inline(always)]
    fn in_place_size_loop<
        const CHECK_OVERHEAD: bool,
        E: From<BodyError>,
        T: FnMut(usize, usize, u64, u64, &[u8], usize) -> Result<TrailerPullResult<'_>, E>,
    >(
        &mut self,
        buf: &mut [u8],
        (start_read, start_written): (usize, usize),
        (max_body, max_extension, strict_crlf): (u64, usize, bool),
        mut decode_trailers: T,
    ) -> Result<InPlaceStep, E> {
        let (len, base_read, mut read, mut written, mut rem_max_body) = (
            buf.len(),
            self.read - start_read as u64,
            start_read,
            start_written,
            max_body - self.total,
        );
        loop {
            let (size, data_start) =
                match parse_chunk_size_slice(&buf[read..], max_extension, strict_crlf) {
                    Ok((sz, after_hdr)) => (sz, len - after_hdr.len()),
                    Err(e) => {
                        (self.read, self.total) =
                            (base_read + read as u64, max_body - rem_max_body);
                        if e != BodyError::Incomplete {
                            return Err(E::from(e));
                        }
                        self.advance = 0;
                        if CHECK_OVERHEAD && overhead_exceeded(base_read + len as u64, self.total) {
                            return Err(E::from(BodyError::OverheadTooLarge));
                        }
                        return Ok(InPlaceStep::Incomplete { written, consumed: read });
                    }
                };
            if size > rem_max_body {
                (self.read, self.total) = (base_read + read as u64, max_body - rem_max_body);
                return Err(E::from(BodyError::BodyTooLarge));
            }
            if size == 0 {
                (self.read, self.total, self.trailer_cursor, self.trailer_count) =
                    (base_read + read as u64, max_body - rem_max_body, 0, 0);
                if data_start + 1 < len && buf[data_start] == b'\r' && buf[data_start + 1] == b'\n'
                {
                    let end = data_start + 2;
                    if CHECK_OVERHEAD && overhead_exceeded(base_read + end as u64, self.total) {
                        return Err(E::from(BodyError::OverheadTooLarge));
                    }
                    (self.advance, self.read, self.state) =
                        (end - read, base_read + end as u64, ChunkPullState::Done);
                    return Ok(InPlaceStep::End {
                        written,
                        consumed: end,
                        trailers_start: data_start,
                        trailers_end: data_start,
                    });
                }
                self.state = ChunkPullState::Trailers;
                return match decode_trailers(
                    0,
                    0,
                    self.read,
                    self.total,
                    &buf[read..],
                    data_start - read,
                )? {
                    TrailerPullResult::Done { trailers, consumed, new_read } => {
                        let tlen = trailers.len();
                        (
                            self.trailer_cursor,
                            self.trailer_count,
                            self.advance,
                            self.read,
                            self.state,
                        ) = (0, 0, consumed, new_read, ChunkPullState::Done);
                        Ok(InPlaceStep::End {
                            written,
                            consumed: read + consumed,
                            trailers_start: data_start,
                            trailers_end: data_start + tlen,
                        })
                    }
                    TrailerPullResult::Incomplete { cursor, count, advance, new_read } => {
                        (self.trailer_cursor, self.trailer_count, self.advance, self.read) =
                            (cursor, count, advance, new_read);
                        Ok(InPlaceStep::Incomplete { written, consumed: read + advance })
                    }
                };
            }
            let avail = len - data_start;
            if size > avail as u64 {
                if avail > 0 {
                    if data_start != written {
                        buf.copy_within(data_start..len, written);
                    }
                    written += avail;
                    rem_max_body -= avail as u64;
                }
                (self.remaining, self.state, self.read, self.total, self.advance) = (
                    size - avail as u64,
                    ChunkPullState::Data,
                    base_read + len as u64,
                    max_body - rem_max_body,
                    len - read,
                );
                if CHECK_OVERHEAD && overhead_exceeded(self.read, self.total) {
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                return Ok(InPlaceStep::Incomplete { written, consumed: len });
            }
            let (sz, data_end) = (size as usize, data_start + size as usize);
            if data_start != written {
                buf.copy_within(data_start..data_end, written);
            }
            written += sz;
            rem_max_body -= size;
            if data_end + 1 < len && buf[data_end] == b'\r' && buf[data_end + 1] == b'\n' {
                read = data_end + 2;
                if CHECK_OVERHEAD
                    && overhead_exceeded(base_read + read as u64, max_body - rem_max_body)
                {
                    (self.read, self.total) = (base_read + read as u64, max_body - rem_max_body);
                    return Err(E::from(BodyError::OverheadTooLarge));
                }
                continue;
            }
            (self.remaining, self.read, self.total, self.state) =
                (0, base_read + data_end as u64, max_body - rem_max_body, ChunkPullState::DataCrlf);
            if CHECK_OVERHEAD && overhead_exceeded(self.read, self.total) {
                return Err(E::from(BodyError::OverheadTooLarge));
            }
            match consume_crlf(&buf[data_end..], strict_crlf) {
                Ok(next) => {
                    (read, self.state) = (len - next.len(), ChunkPullState::Size);
                    if CHECK_OVERHEAD && overhead_exceeded(base_read + read as u64, self.total) {
                        self.read = base_read + read as u64;
                        return Err(E::from(BodyError::OverheadTooLarge));
                    }
                }
                Err(CrlfError::Incomplete) => {
                    self.advance = 0;
                    if CHECK_OVERHEAD && overhead_exceeded(base_read + len as u64, self.total) {
                        return Err(E::from(BodyError::OverheadTooLarge));
                    }
                    return Ok(InPlaceStep::Incomplete { written, consumed: data_end });
                }
                Err(CrlfError::Invalid) => return Err(E::from(BodyError::MissingChunkTerminator)),
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn in_place_size_loop_checked<
        E: From<BodyError>,
        T: FnMut(usize, usize, u64, u64, &[u8], usize) -> Result<TrailerPullResult<'_>, E>,
    >(
        &mut self,
        buf: &mut [u8],
        start: (usize, usize),
        limits: (u64, usize, bool),
        decode_trailers: T,
    ) -> Result<InPlaceStep, E> {
        self.in_place_size_loop::<true, E, T>(buf, start, limits, decode_trailers)
    }
    #[inline]
    pub fn in_place_step_with<
        E: From<BodyError>,
        T: FnMut(usize, usize, u64, u64, &[u8], usize) -> Result<TrailerPullResult<'_>, E>,
    >(
        &mut self,
        buf: &mut [u8],
        max_body: u64,
        max_extension: usize,
        strict_crlf: bool,
        mut decode_trailers: T,
    ) -> Result<InPlaceStep, E> {
        let start = if self.state == ChunkPullState::Size {
            (0, 0)
        } else {
            match self.in_place_enter_non_size(buf, strict_crlf, &mut decode_trailers)? {
                InPlaceEnter::Step(s) => return Ok(s),
                InPlaceEnter::Continue(r, w) => (r, w),
            }
        };
        if self.read.saturating_add((buf.len() - start.0) as u64) < 102_400 {
            self.in_place_size_loop::<false, E, T>(
                buf,
                start,
                (max_body, max_extension, strict_crlf),
                decode_trailers,
            )
        } else {
            self.in_place_size_loop_checked(
                buf,
                start,
                (max_body, max_extension, strict_crlf),
                decode_trailers,
            )
        }
    }
}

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
        #[inline(always)] pub fn reset(&mut self) { self.core.reset(); }
        #[inline(always)] pub fn total_decoded(&self) -> u64 { self.core.total }
        #[inline(always)] pub fn total_read(&self) -> u64 { self.core.read }
        #[inline(always)] pub fn is_done(&self) -> bool { self.core.is_done() }
        /// Returns `Ok(())` only when the chunked body has been completely decoded.
        #[inline(always)] pub fn finish_eof(&self) -> core::result::Result<(), $err> { if self.is_done() { Ok(()) } else { Err(<$err>::Incomplete) } }
        $(#[deprecated(since = "0.1.1", note = "use step() instead")] #[inline(always)] pub fn $depr(&self) -> usize { self.core.advance })?
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_in_place_one_shot {
    ($(#[$doc:meta])* $fn_name:ident, $cfg:ty, $err:ty, $trailers_fn:path) => {
        $(#[$doc])*
        #[inline]
        pub fn $fn_name(buf: &mut [u8], config: &$cfg) -> core::result::Result<$crate::InPlaceDecoded, $err> {
            let on_trailers = |b: &[u8], pos: usize, total: u64| $trailers_fn(b, pos, total, config).map(|d| (pos + d.trailers.len(), d.consumed));
            if buf.len() < 102_400 {
                $crate::decode_chunked_in_place_driver::<false, $err, _>(buf, config.max_body, config.max_extension, config.strict_crlf, on_trailers)
            } else {
                $crate::decode_chunked_in_place_driver_checked::<$err, _>(buf, config.max_body, config.max_extension, config.strict_crlf, on_trailers)
            }
        }
    };
}

/// Zero-copy streaming / pull chunked decoder; pass `&buf[cursor..]` to [`Self::step()`] and advance by `consumed`.
#[derive(Clone, Debug)]
pub struct ChunkedDecoder {
    config: BodyConfig,
    core: ChunkedPullCore,
}
impl ChunkedDecoder {
    #[inline(always)]
    pub fn new(config: BodyConfig) -> Self {
        Self { config, core: ChunkedPullCore::new() }
    }
    _chunked_decoder_methods!(BodyError, last_advance);
    #[inline(never)]
    fn decode_trailers_slow<'a>(
        (cursor, count, read, total): (usize, usize, u64, u64),
        limits: (bool, usize, usize),
        buf: &'a [u8],
        tstart: usize,
    ) -> Result<TrailerPullResult<'a>, BodyError> {
        finish_trailer_block(
            buf,
            tstart,
            read,
            total,
            scan_body_trailer_block(buf, tstart + cursor, count, limits, usize::MAX)?,
        )
    }
    #[inline(never)]
    fn step_slow<'a>(
        core: &mut ChunkedPullCore,
        config: &BodyConfig,
        buf: &'a [u8],
    ) -> Result<Step<'a>, BodyError> {
        let lim = (config.strict_crlf, config.max_trailers, config.max_trailer_line);
        core.step_slow_with(
            buf,
            config.max_body,
            config.max_extension,
            lim.0,
            |cur, cnt, r, tot, b, t| Self::decode_trailers_slow((cur, cnt, r, tot), lim, b, t),
        )
    }
    #[inline(always)]
    fn step_core_with<'a>(
        core: &mut ChunkedPullCore,
        config: &BodyConfig,
        buf: &'a [u8],
    ) -> Result<Step<'a>, BodyError> {
        if let Some((data, consumed)) = core.step_fast_data(buf, config.max_body) {
            return Ok(Step::Data { data, consumed });
        }
        Self::step_slow(core, config, buf)
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        let (mb, me, lim) = (
            self.config.max_body,
            self.config.max_extension,
            (self.config.strict_crlf, self.config.max_trailers, self.config.max_trailer_line),
        );
        self.core.next_frame_with(buf, mb, me, lim.0, |cur, cnt, r, tot, b, t| {
            Self::decode_trailers_slow((cur, cnt, r, tot), lim, b, t)
        })
    }
    /// Explicit-advance pull decoding step returning `Step::{Data,End,Incomplete}` or a fatal [`BodyError`].
    #[inline(always)]
    pub fn step<'a>(&mut self, buf: &'a [u8]) -> Result<Step<'a>, BodyError> {
        Self::step_core_with(&mut self.core, &self.config, buf)
    }
}

/// One step from [`InPlaceChunkedDecoder::step`] or `SecureInPlaceChunkedDecoder::step`.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InPlaceStep {
    Incomplete { written: usize, consumed: usize },
    End { written: usize, consumed: usize, trailers_start: usize, trailers_end: usize },
}

/// Completion result of one-shot in-place chunked decoding (`&buf[..decoded_len]`, trailers, and pipelined tail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InPlaceDecoded {
    pub decoded_len: usize,
    pub consumed: usize,
    pub trailers_start: usize,
    pub trailers_end: usize,
}
impl InPlaceDecoded {
    #[inline(always)]
    pub const fn trailers_range(&self) -> core::ops::Range<usize> {
        self.trailers_start..self.trailers_end
    }
    #[inline(always)]
    pub fn body<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[..self.decoded_len]
    }
    #[inline(always)]
    pub fn trailers<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.trailers_start..self.trailers_end]
    }
    #[inline(always)]
    pub fn remaining<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[self.consumed..]
    }
}

/// Stateful, zero-allocation, safe in-place chunked decoder compacting payloads to `&buf[..written]`.
#[derive(Clone, Debug)]
pub struct InPlaceChunkedDecoder {
    config: BodyConfig,
    core: ChunkedPullCore,
}
impl InPlaceChunkedDecoder {
    #[inline(always)]
    pub fn new(config: BodyConfig) -> Self {
        Self { config, core: ChunkedPullCore::new() }
    }
    _chunked_decoder_methods!(BodyError);
    /// Advances decoding across `buf`, compacting decoded payloads into `&buf[..written]`.
    #[inline]
    pub fn step(&mut self, buf: &mut [u8]) -> Result<InPlaceStep, BodyError> {
        let (mb, me, lim) = (
            self.config.max_body,
            self.config.max_extension,
            (self.config.strict_crlf, self.config.max_trailers, self.config.max_trailer_line),
        );
        self.core.in_place_step_with(buf, mb, me, lim.0, |cur, cnt, r, tot, s, t| {
            ChunkedDecoder::decode_trailers_slow((cur, cnt, r, tot), lim, s, t)
        })
    }
}

_define_in_place_one_shot!(
    /// One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]` while preserving trailers and pipelined bytes.
    decode_chunked_in_place,
    BodyConfig,
    BodyError,
    finish_buffered_trailers_with_slice
);

#[inline]
fn framing_from_headers(
    buf: &[u8],
    headers: &[marbhttp_header::span::Header],
    version: u8,
    default_framing: Framing,
) -> Result<Framing, BodyError> {
    let (mut cl, mut te) = (None, false);
    for h in headers {
        let (noff, nlen, voff, vlen) =
            (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
        if nlen == 14 && is_content_length_14(&buf[noff..noff + 14]) {
            if cl.is_some() {
                return Err(BodyError::FramingConflict);
            }
            cl = Some(
                marbhttp_header_secure::parse_content_length(&buf[voff..voff + vlen])
                    .ok_or(BodyError::MalformedContentLength)?,
            );
        } else if nlen == 17 && is_transfer_encoding_17(&buf[noff..noff + 17]) {
            if version == 0
                || te
                || !marbhttp_header_secure::te_chunked(&buf[voff..voff + vlen], false)
            {
                return Err(BodyError::FramingConflict);
            }
            te = true;
        }
    }
    if te {
        return if cl.is_some() { Err(BodyError::FramingConflict) } else { Ok(Framing::Chunked) };
    }
    Ok(cl.map_or(default_framing, Framing::ContentLength))
}

/// Decides request body framing from already-parsed header spans without re-parsing.
pub fn framing_from_request<const N: usize>(
    buf: &[u8],
    req: &RequestN<N>,
) -> Result<Framing, BodyError> {
    framing_from_headers(buf, &req.headers[..req.count], req.version, Framing::NoBody)
}

/// Decides response body framing per RFC 9112 §6.3 from parsed header spans and request method.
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

/// Zero-copy streaming / pull Content-Length decoder.
#[derive(Clone, Debug)]
pub struct ClDecoder {
    remaining: u64,
    total: u64,
    advance: usize,
}
impl ClDecoder {
    #[inline(always)]
    pub fn new(content_length: u64, config: BodyConfig) -> Result<Self, BodyError> {
        if content_length > config.max_body {
            return Err(BodyError::BodyTooLarge);
        }
        Ok(Self { remaining: content_length, total: 0, advance: 0 })
    }
    /// Resets for a new Content-Length message, clearing stale counters on `BodyTooLarge`.
    #[inline(always)]
    pub fn reset(&mut self, content_length: u64, config: BodyConfig) -> Result<(), BodyError> {
        *self = Self { remaining: 0, total: 0, advance: 0 };
        if content_length > config.max_body {
            return Err(BodyError::BodyTooLarge);
        }
        self.remaining = content_length;
        Ok(())
    }
    #[inline(always)]
    pub fn remaining(&self) -> u64 {
        self.remaining
    }
    #[inline(always)]
    pub fn total_decoded(&self) -> u64 {
        self.total
    }
    #[inline(always)]
    pub fn is_done(&self) -> bool {
        self.remaining == 0
    }
    #[inline(always)]
    pub fn finish_eof(&self) -> Result<(), BodyError> {
        if self.is_done() {
            Ok(())
        } else {
            Err(BodyError::Incomplete)
        }
    }
    #[doc(hidden)]
    #[inline(always)]
    pub fn advance_len(&self) -> usize {
        self.advance
    }
    #[deprecated(since = "0.1.1", note = "use step() instead")]
    #[inline(always)]
    pub fn last_advance(&self) -> usize {
        self.advance
    }
    #[doc(hidden)]
    #[inline(always)]
    pub fn next_frame_inner<'a>(&mut self, buf: &'a [u8]) -> Result<Frame<'a>, BodyError> {
        self.advance = 0;
        if self.remaining == 0 {
            return Ok(Frame::End { trailers: &[] });
        }
        if buf.is_empty() {
            return Err(BodyError::Incomplete);
        }
        let take = usize::try_from(self.remaining).map_or(buf.len(), |rem| buf.len().min(rem));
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
    /// Explicit-advance pull decoding step.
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

/// Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`]).
#[derive(Clone, Debug)]
pub struct CloseDelimitedDecoder {
    max_body: u64,
    total: u64,
    done: bool,
}
impl CloseDelimitedDecoder {
    #[inline(always)]
    pub const fn new(config: BodyConfig) -> Self {
        Self { max_body: config.max_body, total: 0, done: false }
    }
    #[inline(always)]
    pub fn reset(&mut self) {
        self.total = 0;
        self.done = false;
    }
    #[inline(always)]
    pub const fn total_decoded(&self) -> u64 {
        self.total
    }
    #[inline(always)]
    pub const fn is_done(&self) -> bool {
        self.done
    }
    #[inline(always)]
    pub fn finish_eof(&mut self) -> Result<(), BodyError> {
        self.done = true;
        Ok(())
    }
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
    ($(#[$doc:meta])* $name:ident, $inner:ident, $framing:ident, $cfg:ty, $err:ty, $step_chunked:path) => {
        #[derive(Clone, Debug)]
        enum $inner { NoBody, ContentLength { remaining: u64, total: u64 }, Chunked($crate::ChunkedPullCore), CloseDelimited { total: u64, done: bool } }
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name { config: $cfg, inner: $inner }
        impl $name {
            /// Constructs a unified decoder for `framing` with limits from `config`.
            #[inline(always)] pub fn new(framing: $framing, config: $cfg) -> core::result::Result<Self, $err> {
                let inner = match framing {
                    $framing::NoBody => $inner::NoBody,
                    $framing::ContentLength(remaining) => if remaining > config.max_body { return Err(<$err>::BodyTooLarge); } else { $inner::ContentLength { remaining, total: 0 } },
                    $framing::Chunked => $inner::Chunked($crate::ChunkedPullCore::new()),
                    $framing::CloseDelimited => $inner::CloseDelimited { total: 0, done: false },
                };
                Ok(Self { config, inner })
            }
            #[inline(never)] fn step_chunked<'a>(core: &mut $crate::ChunkedPullCore, config: &$cfg, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { $step_chunked(core, config, buf) }
            /// Explicit-advance pull decoding step across any framing mode.
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> {
                if let $inner::ContentLength { remaining, total } = &mut self.inner {
                    if *remaining == 0 { return Ok($crate::Step::End { trailers: &[], consumed: 0 }); }
                    if buf.is_empty() { return Ok($crate::Step::Incomplete { consumed: 0 }); }
                    let take = usize::try_from(*remaining).map_or(buf.len(), |rem| buf.len().min(rem));
                    (*remaining, *total) = (*remaining - take as u64, *total + take as u64);
                    return Ok($crate::Step::Data { data: &buf[..take], consumed: take });
                }
                if let $inner::CloseDelimited { total, done } = &mut self.inner {
                    if *done { return Ok($crate::Step::End { trailers: &[], consumed: 0 }); }
                    if buf.is_empty() { return Ok($crate::Step::Incomplete { consumed: 0 }); }
                    let len = buf.len() as u64;
                    if len > self.config.max_body - *total { return Err(<$err>::BodyTooLarge); }
                    *total += len;
                    return Ok($crate::Step::Data { data: buf, consumed: buf.len() });
                }
                if let $inner::Chunked(core) = &mut self.inner { return Self::step_chunked(core, &self.config, buf); }
                Ok($crate::Step::End { trailers: &[], consumed: 0 })
            }
            /// Validates or finalizes transport EOF for the active framing mode.
            #[inline(always)] pub fn finish_eof(&mut self) -> core::result::Result<(), $err> {
                if let $inner::ContentLength { remaining, .. } = &self.inner { return if *remaining == 0 { Ok(()) } else { Err(<$err>::Incomplete) }; }
                if let $inner::CloseDelimited { done, .. } = &mut self.inner { *done = true; return Ok(()); }
                if let $inner::Chunked(core) = &self.inner { return if core.is_done() { Ok(()) } else { Err(<$err>::Incomplete) }; }
                Ok(())
            }
            #[inline(always)] pub fn is_done(&self) -> bool {
                match &self.inner { $inner::NoBody => true, $inner::ContentLength { remaining, .. } => *remaining == 0, $inner::Chunked(c) => c.is_done(), $inner::CloseDelimited { done, .. } => *done }
            }
            #[inline(always)] pub fn total_decoded(&self) -> u64 {
                match &self.inner { $inner::NoBody => 0, $inner::ContentLength { total, .. } | $inner::CloseDelimited { total, .. } => *total, $inner::Chunked(c) => c.total }
            }
            #[inline(always)] pub fn framing(&self) -> $framing {
                match &self.inner { $inner::NoBody => $framing::NoBody, $inner::ContentLength { remaining, total } => $framing::ContentLength(*total + *remaining), $inner::Chunked(_) => $framing::Chunked, $inner::CloseDelimited { .. } => $framing::CloseDelimited }
            }
            #[inline(always)] pub const fn config(&self) -> $cfg { self.config }
            /// Resets for the next message with `framing`, preserving `config` and clearing state to `NoBody` on error.
            #[inline(always)] pub fn reset(&mut self, framing: $framing) -> core::result::Result<(), $err> {
                match framing {
                    $framing::NoBody => { self.inner = $inner::NoBody; Ok(()) }
                    $framing::ContentLength(remaining) => if remaining > self.config.max_body { self.inner = $inner::NoBody; Err(<$err>::BodyTooLarge) } else { self.inner = $inner::ContentLength { remaining, total: 0 }; Ok(()) },
                    $framing::Chunked => { if let $inner::Chunked(core) = &mut self.inner { core.reset(); } else { self.inner = $inner::Chunked($crate::ChunkedPullCore::new()); } Ok(()) }
                    $framing::CloseDelimited => { self.inner = $inner::CloseDelimited { total: 0, done: false }; Ok(()) }
                }
            }
        }
    };
}

_define_body_decoder!(
    /// Unified, stack-allocated streaming HTTP/1.1 body decoder with config-preserving [`Self::reset`].
    BodyDecoder,
    BodyDecoderInner,
    Framing,
    BodyConfig,
    BodyError,
    ChunkedDecoder::step_core_with
);
impl BodyDecoder {
    #[inline]
    pub fn from_request<const N: usize>(
        buf: &[u8],
        req: &RequestN<N>,
        config: BodyConfig,
    ) -> Result<Self, BodyError> {
        Self::new(framing_from_request(buf, req)?, config)
    }
    #[inline]
    pub fn from_response<const N: usize>(
        buf: &[u8],
        resp: &ResponseN<N>,
        method: RequestMethod,
        config: BodyConfig,
    ) -> Result<Self, BodyError> {
        Self::new(framing_from_response(buf, resp, method)?, config)
    }
}

/// Alias for [`decode_cl`].
pub use self::decode_cl as cl_slice;

#[cfg(test)]
mod tests {
    use super::*;
    use BodyError as E;
    use Framing as F;
    use RequestMethod as M;
    type ChunkedRun = (Vec<Vec<u8>>, usize, Vec<u8>);
    fn cfg() -> BodyConfig {
        BodyConfig::default()
    }

    macro_rules! check_steps {
        ($d:expr, $($inp:expr => $exp:expr),* $(,)?) => { $(assert_eq!($d.step($inp), $exp);)* };
    }

    fn drive_chunked(wire: &[u8], c: BodyConfig, rs: usize) -> Result<ChunkedRun, BodyError> {
        let (mut d, mut cur, mut avail, mut frames) =
            (ChunkedDecoder::new(c), 0, if rs == 1 { 0 } else { rs.min(wire.len()) }, Vec::new());
        loop {
            match d.step(&wire[cur..avail])? {
                Step::Data { data, consumed } => {
                    frames.push(data.to_vec());
                    cur += consumed;
                    avail = avail.max(cur);
                }
                Step::End { trailers, consumed } => {
                    cur += consumed;
                    assert!(d.is_done() && d.total_read() == cur as u64);
                    return Ok((frames, cur, trailers.to_vec()));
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
    fn drive_in_place(wire: &[u8], c: BodyConfig, rs: usize) -> (Vec<u8>, usize, Vec<u8>, Vec<u8>) {
        let (mut d, mut work, mut body, mut src, mut tot) =
            (InPlaceChunkedDecoder::new(c), Vec::new(), Vec::new(), 0, 0);
        loop {
            if src < wire.len() {
                let next = (src + rs).min(wire.len());
                work.extend_from_slice(&wire[src..next]);
                src = next;
            }
            match d.step(&mut work).unwrap() {
                InPlaceStep::Incomplete { written, consumed } => {
                    assert!(written <= consumed && !(src >= wire.len() && consumed == 0));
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
                    let (t, rem) = (work[ts..te].to_vec(), work[consumed..].to_vec());
                    assert_eq!(
                        d.step(&mut []).unwrap(),
                        InPlaceStep::End {
                            written: 0,
                            consumed: 0,
                            trailers_start: 0,
                            trailers_end: 0
                        }
                    );
                    return (body, tot + consumed, t, rem);
                }
            }
        }
    }
    fn drive_unified(
        d: &mut BodyDecoder,
        wire: &[u8],
        rs: usize,
        call_eof: bool,
    ) -> Result<(Vec<u8>, usize, Vec<u8>), BodyError> {
        let (mut cur, mut avail, mut body) =
            (0, if rs == 1 { 0 } else { rs.min(wire.len()) }, Vec::new());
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
                            && d.total_decoded() == body.len() as u64
                            && d.finish_eof() == Ok(())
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
    fn collect(buf: &[u8]) -> ChunkedRun {
        drive_chunked(buf, cfg(), usize::MAX).unwrap()
    }
    fn collect_bytewise(full: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        let (f, n, t) = drive_chunked(full, cfg(), 1).unwrap();
        assert_eq!(n, full.len());
        (f, t)
    }
    fn assert_all_chunked_err(wire: &[u8], c: BodyConfig, exp: BodyError) {
        assert_eq!(decode_chunked_with(wire, &c, |_| {}).unwrap_err(), exp, "eager {wire:?}");
        assert_eq!(
            decode_chunked_with_trailers(wire, &c, |_| {}).unwrap_err(),
            exp,
            "eager_trl {wire:?}"
        );
        assert_eq!(drive_chunked(wire, c, usize::MAX).unwrap_err(), exp, "pull_full {wire:?}");
        assert_eq!(drive_chunked(wire, c, 1).unwrap_err(), exp, "pull_1b {wire:?}");
        assert_eq!(
            decode_chunked_in_place(&mut wire.to_vec(), &c).unwrap_err(),
            exp,
            "in_place {wire:?}"
        );
        assert_eq!(
            drive_unified(&mut BodyDecoder::new(F::Chunked, c).unwrap(), wire, usize::MAX, false)
                .unwrap_err(),
            exp,
            "unified {wire:?}"
        );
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
    fn pad_trailer_line(n: usize) -> Vec<u8> {
        [b"X-Pad: ".as_slice(), &vec![b'a'; n], b"\r\n"].concat()
    }

    #[test]
    fn cl_and_chunked_basics_and_errors() {
        let c = cfg();
        assert_eq!(
            (decode_cl(b"hello world", 5, &c), decode_cl(b"hello", 5, &c)),
            (Ok(b"hello".as_slice()), Ok(b"hello".as_slice()))
        );
        assert_eq!(
            (decode_cl(b"hi", 5, &c), decode_cl(b"hello", 5, &c.with_max_body(4))),
            (Err(E::Incomplete), Err(E::BodyTooLarge))
        );

        let mut d = ClDecoder::new(5, c).unwrap();
        assert!(!d.is_done() && d.total_decoded() == 0);
        check_steps!(d, b"hel" => Ok(Step::Data { data: b"hel", consumed: 3 }), b"loXX" => Ok(Step::Data { data: b"lo", consumed: 2 }), b"" => Ok(Step::End { trailers: &[], consumed: 0 }));
        assert!(d.is_done() && d.total_decoded() == 5);

        assert_eq!(collect(b"5\r\nhello\r\n0\r\n\r\n"), (vec![b"hello".to_vec()], 15, vec![]));
        let (f, _, t) = collect(b"5;ext=1;foo\r\nhello\r\n3\r\nbye\r\n0\r\nX-Check: yes\r\n\r\n");
        assert_eq!(
            (f, t),
            (vec![b"hello".to_vec(), b"bye".to_vec()], b"X-Check: yes\r\n".to_vec())
        );
        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-T: v\r\n\r\n";
        let ((a, _, ta), (b, tb)) = (collect(full), collect_bytewise(full));
        assert_eq!((a.concat(), b.concat(), ta), (b"hellobye".to_vec(), b"hellobye".to_vec(), tb));

        let mut d = ChunkedDecoder::new(c);
        check_steps!(d, b"b\r\nhello" => Ok(Step::Data { data: b"hello", consumed: 8 }), b" wor" => Ok(Step::Data { data: b" wor", consumed: 4 }),
            b"ld\r\n0\r\n\r\n" => Ok(Step::Data { data: b"ld", consumed: 4 }), b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }));
        assert!(d.is_done());

        for &(inp, conf, exp) in &[
            (b"zz\r\n".as_slice(), c, E::MalformedChunkSize),
            (b"12345678901234567\r\n", c, E::ChunkSizeOverflow),
            (b"5\nhello\n0\n\n", c, E::MalformedChunkSize),
            (b"5\rX\r\n", c, E::MalformedChunkSize),
            (
                b"5;extlong\r\nhello\r\n0\r\n\r\n",
                c.with_max_extension(4),
                E::MalformedChunkExtension,
            ),
            (b"0\r\nbadline\r\n\r\n", c, E::MalformedTrailer),
            (b"64\r\n", c.with_max_body(10), E::BodyTooLarge),
        ] {
            assert_eq!(ChunkedDecoder::new(conf).step(inp).unwrap_err(), exp, "{inp:?}");
        }

        let (mut d1, mut d2, mut d3) =
            (ChunkedDecoder::new(c), ChunkedDecoder::new(c), ChunkedDecoder::new(c));
        check_steps!(d1, b"5\r\nhello" => Ok(Step::Data { data: b"hello", consumed: 8 }), b"XX\r\n" => Err(E::MissingChunkTerminator));
        check_steps!(d2, b"5\r\nhello" => Ok(Step::Data { data: b"hello", consumed: 8 }), b"" => Ok(Step::Incomplete { consumed: 0 }));
        check_steps!(d3, b"3\r\nabcX" => Ok(Step::Data { data: b"abc", consumed: 6 }), b"X" => Err(E::MissingChunkTerminator));
        for &(wire, err) in &[
            (b"3\r\nabcX".as_slice(), E::MissingChunkTerminator),
            (b"3\r\nabc\r", E::Incomplete),
            (b"3\r\nabc", E::Incomplete),
        ] {
            assert_eq!(decode_chunked_with(wire, &c, |_| {}).unwrap_err(), err);
        }
    }

    #[test]
    fn chunk_size_parity_bws_and_hex_boundaries() {
        let (c, ns, c4) =
            (cfg(), BodyConfig::new().with_strict_crlf(false), cfg().with_max_extension(4));
        for line in [
            b"5\r\n".as_slice(),
            b"a\r\n",
            b"FF\r\n",
            b"5;ext\r\n",
            b"0\r\n",
            b"5 ;ext\r\n",
            b"5\t;e\r\n",
        ] {
            let (sz, hdr) = parse_chunk_size_line(line, 0, &c).unwrap();
            assert!(
                matches!(marbhttp_header::parse_chunk_size(line).unwrap(), marbhttp_header::Status::Complete((n, v)) if (n, v) == (hdr, sz))
            );
        }
        assert_eq!(
            (
                parse_chunk_size_line(b"5 \r\n", 0, &c),
                marbhttp_header::parse_chunk_size(b"5 \r\n").is_err()
            ),
            (Err(E::MalformedChunkSize), true)
        );
        assert_eq!(collect(b"5 ;ext=1\r\nhello\r\n0\r\n\r\n").0, vec![b"hello".to_vec()]);
        assert_eq!(
            (parse_chunk_size_line(b"5 ", 0, &c), parse_chunk_size_line(b"5 x\r\n", 0, &c)),
            (Err(E::Incomplete), Err(E::MalformedChunkSize))
        );
        assert_eq!(
            (
                parse_chunk_size_line(b"5     \r\n", 0, &c4),
                parse_chunk_size_line(b"5    ;e\r\n", 0, &c4)
            ),
            (Err(E::MalformedChunkSize), Ok((5, 9)))
        );

        for &(inp, sz, pos) in &[
            (b"0\r\n".as_slice(), 0u64, 3usize),
            (b"f\r\n", 0xf, 3),
            (b"40\r\n", 0x40, 4),
            (b"400\r\n", 0x400, 5),
            (b"1000\r\n", 0x1000, 6),
            (b"ffff\r\n", 0xffff, 6),
            (b"ffff\r\nXXXX", 0xffff, 6),
            (b"10000\r\n", 0x10000, 7),
            (b"40000\r\n", 0x40000, 7),
            (b"100000\r\n", 0x100000, 8),
            (b"1234567\r\n", 0x1234567, 9),
            (b"10000\r\nPAYLOAD", 0x10000, 7),
            (b"40000\r\nPAYLOAD", 0x40000, 7),
            (b"100000\r\nPAYLOAD", 0x100000, 8),
            (b"1234567\r\nPAYLOAD", 0x1234567, 9),
            (b"ffffffff\r\n", 0xffff_ffff, 10),
            (b"FFFFFFFF\r\nPAYLOAD", 0xffff_ffff, 10),
            (b"DeAdBeEf\r\nPAYLOAD", 0xdead_beef, 10),
            (b"100000000\r\n", 0x1_0000_0000, 11),
            (b"123456789abcdef\r\n", 0x0123_4567_89ab_cdef, 17),
            (b"ffffffffffffffff\r\n", u64::MAX, 18),
            (b"FFFFFFFFFFFFFFFF\r\n", u64::MAX, 18),
            (b"ffff;ext=1\r\n", 0xffff, 12),
            (b"10000;ext=1\r\nDATA", 0x10000, 13),
            (b"10000 \t;e\r\nDATA", 0x10000, 11),
            (b"10000000;e\r\n", 0x1000_0000, 12),
        ] {
            assert_eq!(parse_chunk_size_line(inp, 0, &c).unwrap(), (sz, pos), "{inp:?}");
        }
        for &(inp, sz, pos) in &[
            (b"ffff\nDATA".as_slice(), 0xffffu64, 5usize),
            (b"10000\nDATA", 0x10000, 6),
            (b"ffffffff\nDATA", 0xffff_ffff, 9),
        ] {
            assert_eq!(
                (parse_chunk_size_line(inp, 0, &c), parse_chunk_size_line(inp, 0, &ns)),
                (Err(E::MalformedChunkSize), Ok((sz, pos)))
            );
        }
        for &(inp, exp) in &[
            (b"10000000000000000\r\n".as_slice(), E::ChunkSizeOverflow),
            (b"00000000000000001\r\n", E::ChunkSizeOverflow),
            (b"", E::Incomplete),
            (b"a", E::Incomplete),
            (b"a\r", E::Incomplete),
            (b"ffff\r", E::Incomplete),
            (b"10000", E::Incomplete),
            (b"10000\r", E::Incomplete),
            (b"10000000", E::Incomplete),
            (b"10000000\r", E::Incomplete),
            (b"ffffffffffffffff", E::Incomplete),
            (b"a\rX", E::MalformedChunkSize),
            (b"ffff\rX", E::MalformedChunkSize),
            (b"10000\rX123", E::MalformedChunkSize),
            (b"ffffffff\rX", E::MalformedChunkSize),
            (b"z123456789", E::MalformedChunkSize),
        ] {
            assert_eq!(parse_chunk_size_line(inp, 0, &c).unwrap_err(), exp, "{inp:?}");
        }
    }

    #[test]
    fn nonstrict_crlf_trailers_and_mixed_strict_rejection() {
        let (ns, strict, lf_all) =
            (BodyConfig::new().with_strict_crlf(false), cfg(), b"5\nhello\n0\nX-T: v\nX-U: w\n\n");
        let (mut frames, mut seen, mut ip_buf) = (Vec::new(), Vec::new(), lf_all.to_vec());
        assert_eq!(
            decode_chunked_with(lf_all, &ns, |s| frames.push(s.to_vec())).unwrap(),
            lf_all.len()
        );
        let dec = decode_chunked_with_trailers(lf_all, &ns, |_| {}).unwrap();
        let ip = decode_chunked_in_place(&mut ip_buf, &ns).unwrap();
        assert_eq!(
            (frames, dec.consumed, dec.trailers),
            (vec![b"hello".to_vec()], lf_all.len(), b"X-T: v\nX-U: w\n".as_slice())
        );
        assert_eq!(
            TrailerIter::new(dec.trailers, ns).map(Result::unwrap).collect::<Vec<_>>(),
            vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]
        );
        let (pf, n, pt) = drive_chunked(lf_all, ns, 1).unwrap();
        assert_eq!(
            (pf.concat(), n, pt, ip.body(&ip_buf), ip.trailers(&ip_buf)),
            (
                b"hello".to_vec(),
                lf_all.len(),
                b"X-T: v\nX-U: w\n".to_vec(),
                b"hello".as_slice(),
                b"X-T: v\nX-U: w\n".as_slice()
            )
        );
        for_each_trailer_line(b"X-T: v\nX-U: w\n", &ns, |a, b, c, d| seen.push((a, b, c, d)))
            .unwrap();
        assert_eq!(seen, vec![(0, 3, 4, 2), (7, 3, 11, 2)]);
        for mixed in [
            b"5\r\nhello\r\n0\r\nX-T: v\n\r\n".as_slice(),
            b"5\r\nhello\r\n0\r\nX-T: v\r\n\n",
            b"5\r\nhello\r\n0\r\nX-T: v\n\n",
        ] {
            assert_eq!(decode_chunked_with(mixed, &ns, |_| {}).unwrap(), mixed.len());
            assert_all_chunked_err(mixed, strict, E::MalformedTrailer);
        }
        assert_eq!(
            (
                for_each_trailer_line(b"X-T: v\n", &strict, |_, _, _, _| {}),
                TrailerIter::new(b"X-T: v\n", strict).next().unwrap()
            ),
            (Err(E::MalformedTrailer), Err(E::MalformedTrailer))
        );
    }

    #[test]
    fn buffered_vs_pull_differential() {
        let lcg = |st: &mut u64| {
            *st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *st >> 33
        };
        let mut st = 0x12345678u64;
        for _ in 0..300 {
            let mut full = Vec::new();
            for _ in 0..(lcg(&mut st) % 4) {
                let sz = (lcg(&mut st) % 13) as usize;
                full.extend_from_slice(
                    if lcg(&mut st).is_multiple_of(2) {
                        format!("{sz:X}")
                    } else {
                        format!("{sz:x}")
                    }
                    .as_bytes(),
                );
                full.extend_from_slice(
                    [b"".as_slice(), b";ext", b";a=b;c", b";\x01bad"][(lcg(&mut st) % 4) as usize],
                );
                full.extend_from_slice(b"\r\n");
                full.extend((0..sz).map(|i| b'a' + (i % 26) as u8));
                full.extend_from_slice(
                    [b"\r\n".as_slice(), b"XX", b"\n", b"\r\n"][(lcg(&mut st) % 4) as usize],
                );
            }
            full.extend_from_slice(b"0\r\n");
            full.extend_from_slice(
                [b"".as_slice(), b"X-T: v\r\n", b"badline\r\n"][(lcg(&mut st) % 3) as usize],
            );
            full.extend_from_slice(b"\r\n");
            let input = &full[..(lcg(&mut st) % (full.len() as u64 + 1)) as usize];
            let mut bf = Vec::new();
            let b = decode_chunked_with(input, &cfg(), |s| bf.push(s.to_vec())).map(|n| (bf, n));
            assert_eq!(
                b,
                drive_chunked(input, cfg(), usize::MAX).map(|(f, n, _)| (f, n)),
                "diff {input:?}"
            );
        }
    }

    #[test]
    fn overhead_guard_incremental_trailers_and_pre_terminator_bounds() {
        let c = cfg();
        assert_eq!(
            (
                drive_chunked(&abusive_chunks(150), c, usize::MAX).unwrap_err(),
                decode_chunked_with(&abusive_chunks(150), &c, |_| {}).unwrap_err()
            ),
            (E::OverheadTooLarge, E::OverheadTooLarge)
        );
        assert!(
            collect(&abusive_chunks(90)).0.len() == 90
                && decode_chunked_with(&abusive_chunks(90), &c, |_| {}).is_ok()
        );
        let mut legit: Vec<u8> = (0..10)
            .flat_map(|_| {
                [b"100;".as_slice(), &[b'e'; 100], b"\r\n", &[b'd'; 256], b"\r\n"].concat()
            })
            .collect();
        legit.extend_from_slice(b"0\r\n\r\n");
        assert!(decode_chunked_with(&legit, &c, |_| {}).is_ok() && collect(&legit).0.len() == 10);

        let (full, exp_t) = (
            b"5\r\nhello\r\n0\r\nX-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n\r\n",
            b"X-One: 1\r\nX-Two: 2222222222222222\r\nX-Three: 3\r\n",
        );
        let (frames, trailers) = collect_bytewise(full);
        assert_eq!((frames.concat(), trailers), (b"hello".to_vec(), exp_t.to_vec()));
        let (mut d, mut cur, mut prev_tc, mut prev_tn) = (ChunkedDecoder::new(c), 0, 0, 0);
        for w in 1..=full.len() {
            if cur >= w {
                continue;
            }
            match d.step(&full[cur..w]).unwrap() {
                Step::Data { consumed, .. } => cur += consumed,
                Step::End { trailers: t, consumed } => {
                    cur += consumed;
                    assert_eq!(
                        (t, cur, d.total_read()),
                        (exp_t.as_slice(), full.len(), full.len() as u64)
                    );
                    break;
                }
                Step::Incomplete { consumed } => {
                    cur += consumed;
                    if d.core.state == ChunkPullState::Trailers {
                        assert!(
                            d.core.trailer_cursor >= prev_tc && d.core.trailer_count >= prev_tn
                        );
                        (prev_tc, prev_tn) = (d.core.trailer_cursor, d.core.trailer_count);
                    }
                }
            }
        }
        assert_eq!((prev_tn, prev_tc), (3, exp_t.len()));

        let (mut buf, line, mut d, mut cur, mut tripped) =
            (b"0\r\n".to_vec(), pad_trailer_line(4000), ChunkedDecoder::new(c), 0, None);
        for i in 1..=35 {
            buf.extend_from_slice(&line);
            match d.step(&buf[cur..]) {
                Ok(Step::Incomplete { consumed }) => cur += consumed,
                Err(E::OverheadTooLarge) => {
                    tripped = Some(i);
                    break;
                }
                other => panic!("unexpected at {i}: {other:?}"),
            }
        }
        assert!(
            (25..=27).contains(&tripped.unwrap())
                && decode_chunked_with(&buf, &c, |_| {}).unwrap_err() == E::OverheadTooLarge
        );

        let (mut d, mut tb) =
            (ChunkedDecoder::new(c.with_max_trailers(2)), b"0\r\nX-1: a\r\n".to_vec());
        let Step::Incomplete { consumed: mut cur } = d.step(&tb).unwrap() else { panic!() };
        tb.extend_from_slice(b"X-2: b\r\n");
        let Step::Incomplete { consumed } = d.step(&tb[cur..]).unwrap() else { panic!() };
        cur += consumed;
        tb.extend_from_slice(b"X-3: c\r\n");
        assert_eq!(d.step(&tb[cur..]).unwrap_err(), E::MalformedTrailer);

        for &(at, over, conf, err) in &[
            (
                b"5;12345678".as_slice(),
                b"5;123456789".as_slice(),
                c.with_max_extension(8),
                E::MalformedChunkExtension,
            ),
            (b"5    ", b"5     ", c.with_max_extension(4), E::MalformedChunkSize),
            (
                b"0\r\nX-A: 12345678901",
                b"0\r\nX-A: 123456789012",
                c.with_max_trailer_line(16),
                E::MalformedTrailer,
            ),
        ] {
            assert_eq!(decode_chunked_with(at, &conf, |_| {}).unwrap_err(), E::Incomplete);
            assert!(matches!(ChunkedDecoder::new(conf).step(at).unwrap(), Step::Incomplete { .. }));
            assert_eq!(
                (
                    decode_chunked_with(over, &conf, |_| {}).unwrap_err(),
                    ChunkedDecoder::new(conf).step(over).unwrap_err()
                ),
                (err, err)
            );
        }
        let ob = [abusive_chunks_prefix(99).as_slice(), b"1;", &[b'e'; 500]].concat();
        assert_eq!(
            (
                decode_chunked_with(&ob, &c, |_| {}).unwrap_err(),
                drive_chunked(&ob, c, usize::MAX).unwrap_err()
            ),
            (E::OverheadTooLarge, E::OverheadTooLarge)
        );
        let mut tbuf = b"0\r\n".to_vec();
        for _ in 0..25 {
            tbuf.extend_from_slice(&line);
        }
        tbuf.extend_from_slice(b"X-Last: ");
        tbuf.extend_from_slice(&[b'b'; 2992]);
        assert_eq!(
            (
                decode_chunked_with(&tbuf, &c, |_| {}).unwrap_err(),
                ChunkedDecoder::new(c).step(&tbuf).unwrap_err()
            ),
            (E::OverheadTooLarge, E::OverheadTooLarge)
        );

        let bz = [abusive_chunks_prefix(99).as_slice(), b"0;", &[b'e'; 499], b"\r\n\r\n"].concat();
        let (mut dz, mut pos) = (ChunkedDecoder::new(c), 0);
        let err = loop {
            match dz.step(&bz[pos..]) {
                Ok(Step::Data { consumed, .. }) => pos += consumed,
                Err(e) => break e,
                o => panic!("{o:?}"),
            }
        };
        assert!(err == E::OverheadTooLarge && !dz.is_done());
        let mut bt = b"0\r\n".to_vec();
        for _ in 0..26 {
            bt.extend_from_slice(&line);
        }
        bt.extend_from_slice(b"\r\n");
        let mut dt = ChunkedDecoder::new(c);
        assert!(dt.step(&bt).unwrap_err() == E::OverheadTooLarge && !dt.is_done());
    }

    #[test]
    fn swar_line_end_and_trailer_step_alignments() {
        let (c, ns, c8) =
            (cfg(), BodyConfig::new().with_strict_crlf(false), cfg().with_max_trailer_line(8));
        for pad in 0..=24 {
            let mk = |suf: &[u8]| [vec![b'x'; pad].as_slice(), suf].concat();
            assert_eq!(
                (line_end(&mk(b"\r\ntrailing"), 0, true), line_end(&mk(b"\r\ntrailing"), 0, false)),
                (Ok(Some(pad + 2)), Ok(Some(pad + 2)))
            );
            assert_eq!(
                (line_end(&mk(b"\ntrailing"), 0, true), line_end(&mk(b"\ntrailing"), 0, false)),
                (Err(E::MalformedTrailer), Ok(Some(pad + 1)))
            );
            assert_eq!(
                (line_end(&mk(b"\rX"), 0, true), line_end(&mk(b"\rX"), 0, false)),
                (Err(E::MalformedTrailer), Err(E::MalformedTrailer))
            );
            assert_eq!(
                (line_end(&mk(b"\r"), 0, true), line_end(&mk(b""), 0, true)),
                (Ok(None), Ok(None))
            );
        }
        for n in 1..=24 {
            for v in 0..=24 {
                let line =
                    [vec![b'N'; n].as_slice(), b":", &vec![b'v'; v], b"\r\nNext: 1\r\n"].concat();
                let s = trailer_step(&line, 0, &c).unwrap().unwrap();
                assert_eq!((s.colon, s.eol, s.after), (n, n + 1 + v, n + 3 + v));
            }
        }
        for len in 1..=16 {
            assert_eq!(
                trailer_step(&[vec![b'a'; len].as_slice(), b"\r\nX:1\r\n"].concat(), 0, &c).err(),
                Some(E::MalformedTrailer)
            );
        }
        for &(raw, conf, exp) in &[
            (b":val\r\n".as_slice(), c, Some(E::MalformedTrailer)),
            (b"X-A: 123\rX", c8, Some(E::MalformedTrailer)),
            (b"X-A: 1234", c8, Some(E::MalformedTrailer)),
        ] {
            assert_eq!(trailer_step(raw, 0, &conf).err(), exp);
        }
        for &(raw, conf, exp) in &[
            (b"X-T: a:b:c\r\n".as_slice(), c, (3, 10, 12)), (b"X-A: 123\r\n", c8, (3, 8, 10)),
            (b"X:1\nNext: 2\n", ns, (1, 3, 4)), (b"X-Multi-Word-Name: 0123456789abcdef0123456789abcdef\nNext: 2\n", ns, (17, 51, 52)),
            (b"X-Checksum-Sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\r\n", c, (17, 83, 85)),
        ] { let s = trailer_step(raw, 0, &conf).unwrap().unwrap(); assert_eq!((s.colon, s.eol, s.after), exp); }
        for trunc in [
            b"X-A: 123\r".as_slice(),
            b":val\r",
            b":0123456789abcdef\r",
            b"nocolon\r",
            b"nocolon_long_line_over_8_bytes\r",
        ] {
            assert!(trailer_step(trunc, 0, if trunc.starts_with(b"X-A") { &c8 } else { &c })
                .unwrap()
                .is_none());
        }
    }

    #[test]
    fn framing_from_request_response_and_swar_names() {
        let parse_req = |raw: &[u8]| {
            let mut r = marbhttp_header::span::Request::default();
            marbhttp_header::span::parse_request(raw, &mut r).unwrap();
            framing_from_request(raw, &r)
        };
        for &(raw, exp) in &[
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\n\r\n".as_slice(), Ok(F::ContentLength(7))),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict)),
            (b"POST /x HTTP/1.0\r\nHost: a.com\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict)),
            (b"POST /x HTTP/1.0\r\nContent-Length: 42\r\n\r\n", Ok(F::ContentLength(42))),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nAccept-Charset: utf-8\r\nIf-Modified-Since: Wed\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n", Ok(F::Chunked)),
            (b"POST /x HTTP/1.1\r\nHost: a.com\r\nAccept-Charset: utf-8\r\ncOnTeNt-LeNgTh: 123\r\n\r\n", Ok(F::ContentLength(123))),
        ] { assert_eq!(parse_req(raw), exp); }
        assert!(
            is_content_length_14(b"Content-Length")
                && is_content_length_14(b"cOnTeNt-LeNgTh")
                && !is_content_length_14(b"content\rlength")
        );
        assert!(
            is_transfer_encoding_17(b"Transfer-Encoding")
                && is_transfer_encoding_17(b"tRaNsFeR-eNcOdInG")
                && !is_transfer_encoding_17(b"transfer\rencoding")
        );
        for &(m, exp) in &[
            (b"HEAD".as_slice(), M::Head),
            (b"CONNECT", M::Connect),
            (b"GET", M::Other),
            (b"POST", M::Other),
            (b"head", M::Other),
            (b"connect", M::Other),
        ] {
            assert_eq!(M::from_bytes(m), exp);
        }
        let parse_resp = |raw: &[u8], m: M| {
            let mut r = marbhttp_header::span::Response::default();
            marbhttp_header::span::parse_response(raw, &mut r).unwrap();
            framing_from_response(raw, &r, m)
        };
        for &(raw, m, exp) in &[
            (
                b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n".as_slice(),
                M::Other,
                Ok(F::NoBody),
            ),
            (
                b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
                M::Other,
                Ok(F::NoBody),
            ),
            (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", M::Other, Ok(F::NoBody)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", M::Head, Ok(F::NoBody)),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", M::Head, Ok(F::NoBody)),
            (
                b"HTTP/1.1 200 Connection Established\r\nContent-Length: 12\r\n\r\n",
                M::Connect,
                Ok(F::NoBody),
            ),
            (
                b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n",
                M::Connect,
                Ok(F::NoBody),
            ),
            (
                b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 15\r\n\r\n",
                M::Connect,
                Ok(F::ContentLength(15)),
            ),
            (
                b"HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\n\r\n",
                M::Connect,
                Ok(F::Chunked),
            ),
            (b"HTTP/1.1 502 Bad Gateway\r\n\r\n", M::Connect, Ok(F::CloseDelimited)),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Ok(F::Chunked)),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n", M::Other, Ok(F::ContentLength(42))),
            (b"HTTP/1.1 200 OK\r\n\r\n", M::Other, Ok(F::CloseDelimited)),
            (b"HTTP/1.0 200 OK\r\n\r\n", M::Other, Ok(F::CloseDelimited)),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
                M::Other,
                Err(E::FramingConflict),
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
                M::Other,
                Err(E::FramingConflict),
            ),
            (
                b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                M::Other,
                Err(E::FramingConflict),
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
                M::Other,
                Err(E::FramingConflict),
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
                M::Other,
                Err(E::MalformedContentLength),
            ),
        ] {
            assert_eq!(parse_resp(raw, m), exp);
        }
    }

    #[test]
    fn errors_config_builders_and_internal_frame_derives() {
        fn check<T: core::error::Error>(err: T) {
            let msg = format!("{err}");
            assert!(!msg.is_empty() && msg != format!("{err:?}"));
        }
        for e in [
            E::Incomplete,
            E::MalformedChunkSize,
            E::ChunkSizeOverflow,
            E::MalformedChunkExtension,
            E::MissingChunkTerminator,
            E::MalformedTrailer,
            E::BodyTooLarge,
            E::MalformedContentLength,
            E::FramingConflict,
            E::OverheadTooLarge,
        ] {
            check(e);
        }
        for e in [CrlfError::Incomplete, CrlfError::Invalid] {
            check(e);
        }
        const BUILT: BodyConfig = BodyConfig::new()
            .with_max_body(4096)
            .with_max_extension(128)
            .with_strict_crlf(false)
            .with_max_trailers(8)
            .with_max_trailer_line(512);
        assert_eq!(
            (BodyConfig::new(), BUILT),
            (
                BodyConfig::default(),
                BodyConfig {
                    max_body: 4096,
                    max_extension: 128,
                    strict_crlf: false,
                    max_trailers: 8,
                    max_trailer_line: 512
                }
            )
        );

        let (mut cl, mut ch) = (ClDecoder::new(5, cfg()).unwrap(), ChunkedDecoder::new(cfg()));
        assert!(!format!(
            "{:?}{:?}{:?}",
            cl.clone(),
            ch.clone(),
            TrailerStep { after: 10, eol: 8, colon: 3 }.clone()
        )
        .is_empty());
        assert_eq!(
            (cl.next_frame_inner(b"hel").unwrap(), cl.advance_len(), cl.total_decoded()),
            (Frame::Data(b"hel"), 3, 3)
        );
        let lim = (ch.config.strict_crlf, ch.config.max_trailers, ch.config.max_trailer_line);
        assert_eq!(
            ch.core
                .next_frame_with(
                    b"5\r\nhello\r\n0\r\n\r\n",
                    ch.config.max_body,
                    ch.config.max_extension,
                    lim.0,
                    |cur, cnt, r, tot, b, t| ChunkedDecoder::decode_trailers_slow(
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
        assert!(
            core::mem::size_of::<BodyDecoder>()
                <= core::mem::size_of::<BodyConfig>() + core::mem::size_of::<ChunkedPullCore>() + 8
                && core::mem::size_of::<BodyDecoder>() < 136
        );
    }

    #[test]
    fn streaming_cl_chunked_split_buffers_and_speculative_crlf() {
        let c = cfg();
        assert_eq!(ClDecoder::new(5, c.with_max_body(4)).err(), Some(E::BodyTooLarge));
        assert_eq!(
            ClDecoder::new(0, c).unwrap().step(b"EXTRA").unwrap(),
            Step::End { trailers: &[], consumed: 0 }
        );
        let (wire, mut d, mut cur, mut win, mut out) =
            (b"hello worldNEXT", ClDecoder::new(11, c).unwrap(), 0, 0, Vec::new());
        loop {
            match d.step(&wire[cur..win]).unwrap() {
                Step::Data { data, consumed } => {
                    assert_eq!(consumed, data.len());
                    out.extend_from_slice(data);
                    cur += consumed;
                    win = win.max(cur);
                }
                Step::End { trailers, consumed } => {
                    assert!(trailers.is_empty() && consumed == 0);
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
            (b"hello world".as_slice(), 11, b"NEXT".as_slice())
        );

        let full = b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n";
        let (f, n, t) =
            drive_chunked(&[full.as_slice(), b"GET /next HTTP/1.1\r\n"].concat(), c, 1).unwrap();
        assert_eq!(
            (f.concat(), n, t),
            (b"hellobye".to_vec(), full.len(), b"X-One: 1\r\nX-Two: 2\r\n".to_vec())
        );
        let mut d = ChunkedDecoder::new(c);
        check_steps!(d, b"5\r\n" => Ok(Step::Incomplete { consumed: 3 }), b"hello\r\n" => Ok(Step::Data { data: b"hello", consumed: 7 }), b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }));
        for &(bad, err) in &[
            (b"zz\r\n".as_slice(), E::MalformedChunkSize),
            (b"5\r\nhelloXX", E::MissingChunkTerminator),
            (b"0\r\nbadline\r\n\r\n", E::MalformedTrailer),
            (b"5\r\nhello", E::Incomplete),
        ] {
            assert_eq!(drive_chunked(bad, c, 1).unwrap_err(), err);
        }
        let (f2, n2, t2) =
            drive_chunked(b"5\nhello\n0\nX-T: v\n\n", c.with_strict_crlf(false), 1).unwrap();
        assert_eq!((f2.concat(), n2, t2), (b"hello".to_vec(), 18, b"X-T: v\n".to_vec()));

        let (mut sw, mut se, mut lw, mut le) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for i in 0..8usize {
            let p: Vec<u8> = (0..64).map(|j| b'a' + ((j + i) % 26) as u8).collect();
            sw.extend_from_slice(if i == 0 { b"40;ext=1\r\n" } else { b"40\r\n" });
            sw.extend_from_slice(&p);
            se.extend_from_slice(&p);
            sw.extend_from_slice(b"\r\n");
        }
        sw.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");
        let (sf, sn, st) = drive_chunked(&sw, c, 64).unwrap();
        assert_eq!((sf.concat(), sn, st), (se, sw.len(), b"X-Check: ok\r\n".to_vec()));
        for i in 0..16usize {
            let p: Vec<u8> = (0..1024).map(|j| b'A' + ((j + i) % 26) as u8).collect();
            lw.extend_from_slice(b"400\r\n");
            lw.extend_from_slice(&p);
            le.extend_from_slice(&p);
            lw.extend_from_slice(b"\r\n");
        }
        lw.extend_from_slice(b"0\r\n\r\n");
        let (lf, ln, lt) = drive_chunked(&lw, c, 1024).unwrap();
        assert_eq!((lf.concat(), ln, lt.is_empty()), (le, lw.len(), true));

        let mut d = ChunkedDecoder::new(c);
        check_steps!(d, b"" => Ok(Step::Incomplete { consumed: 0 }), b"5\r\nhe" => Ok(Step::Data { data: b"he", consumed: 5 }),
            b"" => Ok(Step::Incomplete { consumed: 0 }), b"llo\r" => Ok(Step::Data { data: b"llo", consumed: 3 }),
            b"\r" => Ok(Step::Incomplete { consumed: 0 }), b"\r\n3\r\nbye\r\n" => Ok(Step::Data { data: b"bye", consumed: 10 }),
            b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }), b"" => Ok(Step::End { trailers: &[], consumed: 0 }));
        let abusive = abusive_chunks(150);
        for w in [64, 1024] {
            assert_eq!(drive_chunked(&abusive, c, w).unwrap_err(), E::OverheadTooLarge);
        }

        let (mut ds, mut dlf, mut db) = (
            ChunkedDecoder::new(c),
            ChunkedDecoder::new(c.with_strict_crlf(false)),
            ChunkedDecoder::new(c),
        );
        check_steps!(ds, b"5\r\nhe" => Ok(Step::Data { data: b"he", consumed: 5 }), b"llo\r\n0\r\n\r\n" => Ok(Step::Data { data: b"llo", consumed: 5 }), b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }));
        check_steps!(dlf, b"5\nhe" => Ok(Step::Data { data: b"he", consumed: 4 }), b"llo\n0\n\n" => Ok(Step::Data { data: b"llo", consumed: 3 }), b"\n0\n\n" => Ok(Step::End { trailers: &[], consumed: 4 }));
        check_steps!(db, b"5\r\nhe" => Ok(Step::Data { data: b"he", consumed: 5 }), b"lloXX" => Ok(Step::Data { data: b"llo", consumed: 3 }), b"XX" => Err(E::MissingChunkTerminator));

        let (mut dov, ovp, mut pos) = (ChunkedDecoder::new(c), abusive_chunks_prefix(99), 0);
        while pos < ovp.len() {
            let Step::Data { consumed, .. } = dov.step(&ovp[pos..]).unwrap() else { panic!() };
            pos += consumed;
        }
        let part1 = [b"2;".as_slice(), &[b'e'; 425], b"\r\nA"].concat();
        check_steps!(dov, &part1 => Ok(Step::Data { data: b"A", consumed: 430 }), b"B\r\n" => Err(E::OverheadTooLarge));
    }

    #[test]
    fn decode_chunked_with_trailers_and_trailer_iter() {
        let (c, ns, mut out, mut slices) =
            (cfg(), cfg().with_strict_crlf(false), Vec::new(), Vec::new());
        let r0 = decode_chunked_with_trailers(b"5\r\nhello\r\n0\r\n\r\nNEXT", &c, |s| {
            out.extend_from_slice(s)
        })
        .unwrap();
        assert_eq!(
            (
                out.as_slice(),
                r0.consumed,
                r0.trailers.is_empty(),
                TrailerIter::new(r0.trailers, c).next()
            ),
            (b"hello".as_slice(), 15, true, None)
        );

        let wire = b"5\r\nhello\r\n3\r\nbye\r\n0\r\ngrpc-status: \t 0 \t \r\nX-Digest:   sha256=abc def\t \r\nX-Empty:\t \r\n\r\nPIPE";
        let res = decode_chunked_with_trailers(wire, &c, |s| slices.push(s)).unwrap();
        assert_eq!(
            (slices, res.consumed, &wire[res.consumed..]),
            (vec![b"hello".as_slice(), b"bye"], wire.len() - 4, b"PIPE".as_slice())
        );
        let exp = vec![
            Trailer { name: b"grpc-status", value: b"0" },
            Trailer { name: b"X-Digest", value: b"sha256=abc def" },
            Trailer { name: b"X-Empty", value: b"" },
        ];
        assert_eq!(TrailerIter::new(res.trailers, c).collect::<Result<Vec<_>, _>>().unwrap(), exp);
        let (pf, pn, pt) = drive_chunked(wire, c, 7).unwrap();
        assert_eq!(
            (pf.concat(), pn, pt.as_slice()),
            (b"hellobye".to_vec(), res.consumed, res.trailers)
        );

        let mut it = TrailerIter::new(b"X-A: 1\r\nX-B: 2\r\n", c.with_max_trailers(1));
        assert_eq!(
            (it.next(), it.next(), it.next()),
            (Some(Ok(Trailer { name: b"X-A", value: b"1" })), Some(Err(E::MalformedTrailer)), None)
        );
        for &(raw, conf) in &[
            (b"X-A: 123\r\n".as_slice(), c.with_max_trailer_line(6)),
            (b"nocolon\r\n", c),
            (b":empty\r\n", c),
            (b"X-A: trunc", c),
        ] {
            assert_eq!(
                TrailerIter::new(raw, conf).next().unwrap().unwrap_err(),
                E::MalformedTrailer
            );
        }
        let rlf = decode_chunked_with_trailers(b"0\nX-T:  val \n\n", &ns, |_| {}).unwrap();
        assert_eq!(
            (
                rlf.consumed,
                TrailerIter::new(rlf.trailers, ns).collect::<Result<Vec<_>, _>>().unwrap()
            ),
            (14, vec![Trailer { name: b"X-T", value: b"val" }])
        );

        let big = [b"20000\r\n".as_slice(), &vec![b'a'; 0x20000], b"\r\n0\r\nX-Big:  ok \r\n\r\n"]
            .concat();
        let mut bl = 0;
        let br = decode_chunked_with_trailers(&big, &c, |s| bl += s.len()).unwrap();
        assert_eq!(
            (
                bl,
                br.consumed,
                TrailerIter::new(br.trailers, c).collect::<Result<Vec<_>, _>>().unwrap()
            ),
            (0x20000, big.len(), vec![Trailer { name: b"X-Big", value: b"ok" }])
        );
        assert_eq!(
            decode_chunked_with_trailers(&abusive_chunks(150), &c, |_| {}).unwrap_err(),
            E::OverheadTooLarge
        );
        for &(raw, conf) in &[
            (b"".as_slice(), c),
            (res.trailers, c),
            (b"X-A: 1\r\nbad\r\nX-C: 3\r\n", c),
            (b"X-A: 1\r\nX-B: 2\r\n", c.with_max_trailers(1)),
        ] {
            let (mut it, mut part, mut n_out, mut f_out) =
                (TrailerIter::new(raw, conf), TrailerIter::new(raw, conf), Vec::new(), Vec::new());
            for v in it.by_ref() {
                n_out.push(v);
            }
            TrailerIter::new(raw, conf).for_each(|v| f_out.push(v));
            let first = part.next();
            let p_out = part.fold(first.into_iter().collect::<Vec<_>>(), |mut a, v| {
                a.push(v);
                a
            });
            assert_eq!((&f_out, &p_out, it.fold(0usize, |a, _| a + 1)), (&n_out, &n_out, 0));
        }
    }

    #[test]
    fn in_place_chunked_decoder_one_shot_streaming_and_parity() {
        let (c, wire) =
            (cfg(), b"5;ext=1\r\nhello\r\n3\r\nbye\r\n0\r\nX-Sig: abc\r\n\r\nPIPELINED");
        let (mut buf, mut zb) = (wire.to_vec(), b"0\r\n\r\nNEXT".to_vec());
        let (dec, zd) = (
            decode_chunked_in_place(&mut buf, &c).unwrap(),
            decode_chunked_in_place(&mut zb, &c).unwrap(),
        );
        assert_eq!(
            (
                dec.body(&buf),
                dec.trailers(&buf),
                dec.remaining(&buf),
                dec.consumed,
                &buf[dec.trailers_range()]
            ),
            (
                b"hellobye".as_slice(),
                b"X-Sig: abc\r\n".as_slice(),
                b"PIPELINED".as_slice(),
                wire.len() - 9,
                b"X-Sig: abc\r\n".as_slice()
            )
        );
        assert_eq!(
            (zd.body(&zb), zd.trailers(&zb), zd.remaining(&zb), zd.consumed),
            (b"".as_slice(), b"".as_slice(), b"NEXT".as_slice(), 5)
        );
        for rs in [1usize, 3, 7, 16, wire.len()] {
            let (body, consumed, trailers, rem) = drive_in_place(wire, c, rs);
            assert_eq!(
                (body.as_slice(), consumed, trailers.as_slice()),
                (b"hellobye".as_slice(), wire.len() - 9, b"X-Sig: abc\r\n".as_slice())
            );
            assert!(wire[consumed..].starts_with(&rem));
        }
        for &inp in &[
            b"".as_slice(),
            b"zz\r\n",
            b"12345678901234567\r\n",
            b"5;ext\x01bad\r\nhello\r\n0\r\n\r\n",
            b"5\r\nhelloXX",
            b"5\r\nhel",
            b"5\nhello\n0\n\n",
            b"0\r\nbadline\r\n\r\n",
            b"0\r\nX-T: v\r\n",
        ] {
            assert_eq!(
                decode_chunked_in_place(&mut inp.to_vec(), &c).unwrap_err(),
                drive_chunked(inp, c, usize::MAX).unwrap_err(),
                "{inp:?}"
            );
        }
        assert_eq!(
            decode_chunked_in_place(&mut b"5\r\nhello\r\n0\r\n\r\n".to_vec(), &c.with_max_body(4))
                .unwrap_err(),
            E::BodyTooLarge
        );
        assert_eq!(
            decode_chunked_in_place(&mut abusive_chunks(150), &c).unwrap_err(),
            E::OverheadTooLarge
        );
        let (mut sip, mut s1, mut s2, mut s3) = (
            InPlaceChunkedDecoder::new(c),
            b"5\r\nhe".to_vec(),
            b"llo\r".to_vec(),
            b"\r\n0\r\nX-T: 1\r\n\r\n".to_vec(),
        );
        assert_eq!(
            (
                sip.step(&mut s1).unwrap(),
                &s1[..2],
                sip.step(&mut s2).unwrap(),
                &s2[..3],
                sip.step(&mut s3).unwrap()
            ),
            (
                InPlaceStep::Incomplete { written: 2, consumed: 5 },
                b"he".as_slice(),
                InPlaceStep::Incomplete { written: 3, consumed: 3 },
                b"llo".as_slice(),
                InPlaceStep::End { written: 0, consumed: 15, trailers_start: 5, trailers_end: 13 }
            )
        );
        let (mut ov_ip, mut ov_buf) = (
            InPlaceChunkedDecoder::new(c),
            [abusive_chunks_prefix(99).as_slice(), b"2;", &[b'e'; 426], b"\r\nABXX"].concat(),
        );
        assert!(ov_ip.step(&mut ov_buf).unwrap_err() == E::OverheadTooLarge && !ov_ip.is_done());
    }

    #[test]
    fn close_delimited_finish_eof_and_concrete_resets() {
        let c = BodyConfig::new().with_max_body(16);
        let mut cd = CloseDelimitedDecoder::new(BodyConfig::new().with_max_body(8));
        assert!(!cd.is_done() && cd.total_decoded() == 0);
        check_steps!(cd, b"" => Ok(Step::Incomplete { consumed: 0 }), b"hello" => Ok(Step::Data { data: b"hello", consumed: 5 }), b"1234" => Err(E::BodyTooLarge), b"123" => Ok(Step::Data { data: b"123", consumed: 3 }));
        assert!(
            !cd.is_done()
                && cd.total_decoded() == 8
                && cd.finish_eof() == Ok(())
                && cd.is_done()
                && cd.step(b"ignored").unwrap() == Step::End { trailers: &[], consumed: 0 }
        );
        cd.reset();
        assert!(!cd.is_done() && cd.total_decoded() == 0);
        check_steps!(cd, b"12345678" => Ok(Step::Data { data: b"12345678", consumed: 8 }), b"9" => Err(E::BodyTooLarge));
        assert_eq!(cd.finish_eof(), Ok(()));

        assert_eq!(ClDecoder::new(0, c).unwrap().finish_eof(), Ok(()));
        let mut cl = ClDecoder::new(5, c).unwrap();
        assert_eq!(cl.finish_eof(), Err(E::Incomplete));
        assert_eq!(cl.step(b"hel").unwrap(), Step::Data { data: b"hel", consumed: 3 });
        assert_eq!(cl.finish_eof(), Err(E::Incomplete));
        cl.reset(4, c).unwrap();
        assert_eq!(
            (
                cl.remaining(),
                cl.total_decoded(),
                cl.is_done(),
                cl.step(b"testEXTRA").unwrap(),
                cl.finish_eof()
            ),
            (4, 0, false, Step::Data { data: b"test", consumed: 4 }, Ok(()))
        );
        assert_eq!(cl.reset(17, c).unwrap_err(), E::BodyTooLarge);
        assert_eq!(
            (cl.remaining(), cl.total_decoded(), cl.is_done(), cl.step(b"stale").unwrap()),
            (0, 0, true, Step::End { trailers: &[], consumed: 0 })
        );
        cl.reset(2, c).unwrap();
        assert_eq!(cl.step(b"ok").unwrap(), Step::Data { data: b"ok", consumed: 2 });

        let mut ch = ChunkedDecoder::new(c);
        assert_eq!(ch.finish_eof(), Err(E::Incomplete));
        assert_eq!(
            ch.step(b"5\r\nhello\r\n").unwrap(),
            Step::Data { data: b"hello", consumed: 10 }
        );
        assert_eq!(
            (ch.finish_eof(), ch.step(b"0\r\nX-A: 1\r\n").unwrap()),
            (Err(E::Incomplete), Step::Incomplete { consumed: 3 })
        );
        ch.reset();
        assert!((!ch.is_done(), ch.total_decoded(), ch.total_read()) == (true, 0, 0));
        assert_eq!(ch.step(b"11\r\n").unwrap_err(), E::BodyTooLarge);
        ch.reset();
        check_steps!(ch, b"3\r\nfoo\r\n" => Ok(Step::Data { data: b"foo", consumed: 8 }), b"0\r\nX-B: 2\r\n\r\n" => Ok(Step::End { trailers: b"X-B: 2\r\n", consumed: 13 }));
        assert_eq!(ch.finish_eof(), Ok(()));
        ch.reset();
        check_steps!(ch, b"2\r\nhi\r\n" => Ok(Step::Data { data: b"hi", consumed: 7 }), b"0\r\n\r\n" => Ok(Step::End { trailers: &[], consumed: 5 }));

        let mut ip = InPlaceChunkedDecoder::new(c);
        assert_eq!(ip.finish_eof(), Err(E::Incomplete));
        assert_eq!(
            ip.step(&mut b"5\r\nhello\r\n".to_vec()).unwrap(),
            InPlaceStep::Incomplete { written: 5, consumed: 10 }
        );
        assert_eq!(
            (ip.finish_eof(), ip.step(&mut b"0\r\n\r\n".to_vec()).unwrap(), ip.finish_eof()),
            (
                Err(E::Incomplete),
                InPlaceStep::End { written: 0, consumed: 5, trailers_start: 3, trailers_end: 3 },
                Ok(())
            )
        );
        ip.reset();
        assert_eq!(ip.step(&mut b"5\r\nhelloXX".to_vec()).unwrap_err(), E::MissingChunkTerminator);
        ip.reset();
        assert!((!ip.is_done(), ip.total_decoded(), ip.total_read()) == (true, 0, 0));
        assert_eq!(ip.step(&mut b"11\r\n".to_vec()).unwrap_err(), E::BodyTooLarge);
        ip.reset();
        let mut good = b"4\r\ntest\r\n0\r\nX-T: v\r\n\r\n".to_vec();
        assert_eq!(
            ip.step(&mut good).unwrap(),
            InPlaceStep::End {
                written: 4,
                consumed: good.len(),
                trailers_start: 12,
                trailers_end: 20
            }
        );
        assert_eq!(
            (&good[..4], &good[12..20], ip.finish_eof()),
            (b"test".as_slice(), b"X-T: v\r\n".as_slice(), Ok(()))
        );
    }

    #[test]
    fn body_decoder_parity_constructors_and_all_16_resets() {
        let (c, tiny) = (BodyConfig::new().with_max_body(1024), BodyConfig::new().with_max_body(4));
        let mut nb = BodyDecoder::new(F::NoBody, c).unwrap();
        assert_eq!(
            (
                nb.framing(),
                nb.config(),
                nb.is_done(),
                nb.total_decoded(),
                nb.finish_eof(),
                nb.step(b"PIPELINED").unwrap()
            ),
            (F::NoBody, c, true, 0, Ok(()), Step::End { trailers: &[], consumed: 0 })
        );

        let (cl_w, ch_w, cd_w) = (
            b"hello worldPIPELINED",
            b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sig: ok\r\n\r\nNEXT",
            b"stream-to-eof",
        );
        for rs in [1, 3, 7, cl_w.len()] {
            let mut ud = BodyDecoder::new(F::ContentLength(11), c).unwrap();
            assert_eq!(
                (drive_unified(&mut ud, cl_w, rs, false).unwrap(), ud.framing()),
                ((b"hello world".to_vec(), 11, vec![]), F::ContentLength(11))
            );
        }
        for rs in [1, 2, 5, 13, ch_w.len()] {
            let (rf, rn, rt) = drive_chunked(ch_w, c, rs).unwrap();
            assert_eq!(
                drive_unified(&mut BodyDecoder::new(F::Chunked, c).unwrap(), ch_w, rs, false)
                    .unwrap(),
                (rf.concat(), rn, rt)
            );
        }
        for rs in [1, 4, cd_w.len()] {
            assert_eq!(
                drive_unified(&mut BodyDecoder::new(F::CloseDelimited, c).unwrap(), cd_w, rs, true)
                    .unwrap(),
                (cd_w.to_vec(), cd_w.len(), vec![])
            );
        }

        let req_raw = b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello";
        let mut req = marbhttp_header::span::Request::default();
        let hl = marbhttp_header::span::parse_request(req_raw, &mut req).unwrap();
        let mut d_req = BodyDecoder::from_request(req_raw, &req, c).unwrap();
        assert_eq!(
            (d_req.framing(), drive_unified(&mut d_req, &req_raw[hl..], 5, false).unwrap().0),
            (F::ContentLength(5), b"hello".to_vec())
        );
        assert_eq!(
            (
                BodyDecoder::new(F::ContentLength(5), tiny).unwrap_err(),
                BodyDecoder::from_request(req_raw, &req, tiny).unwrap_err()
            ),
            (E::BodyTooLarge, E::BodyTooLarge)
        );

        let (resp_raw, resp_cl) = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n",
        );
        let (mut resp, mut resp2) = (
            marbhttp_header::span::Response::default(),
            marbhttp_header::span::Response::default(),
        );
        let rhl = marbhttp_header::span::parse_response(resp_raw, &mut resp).unwrap();
        marbhttp_header::span::parse_response(resp_cl, &mut resp2).unwrap();
        let mut d_resp = BodyDecoder::from_response(resp_raw, &resp, M::Other, c).unwrap();
        assert_eq!(
            (d_resp.framing(), drive_unified(&mut d_resp, &resp_raw[rhl..], 4, false).unwrap().0),
            (F::Chunked, b"abc".to_vec())
        );
        let d_head = BodyDecoder::from_response(resp_raw, &resp, M::Head, c).unwrap();
        assert!(d_head.framing() == F::NoBody && d_head.is_done());
        assert_eq!(
            BodyDecoder::from_response(resp_cl, &resp2, M::Other, tiny).unwrap_err(),
            E::BodyTooLarge
        );

        let cr = BodyConfig::new().with_max_body(32).with_max_extension(8);
        let modes = [F::NoBody, F::ContentLength(5), F::Chunked, F::CloseDelimited];
        let run_mode = |d: &mut BodyDecoder, f: F| {
            assert_eq!((d.framing(), d.config(), d.total_decoded()), (f, cr, 0));
            match f {
                F::NoBody => assert!(
                    d.is_done()
                        && d.step(b"EXTRA").unwrap() == Step::End { trailers: &[], consumed: 0 }
                        && d.finish_eof() == Ok(())
                ),
                F::ContentLength(5) => assert_eq!(
                    drive_unified(d, b"helloNEXT", 2, false).unwrap(),
                    (b"hello".to_vec(), 5, vec![])
                ),
                F::Chunked => assert_eq!(
                    drive_unified(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nNEXT", 3, false).unwrap(),
                    (b"abc".to_vec(), 21, b"X-T: 1\r\n".to_vec())
                ),
                F::CloseDelimited => assert_eq!(
                    drive_unified(d, b"closebody", 4, true).unwrap(),
                    (b"closebody".to_vec(), 9, vec![])
                ),
                _ => unreachable!(),
            }
        };
        for &from in &modes {
            for &to in &modes {
                let mut d = BodyDecoder::new(from, cr).unwrap();
                run_mode(&mut d, from);
                d.reset(to).unwrap();
                run_mode(&mut d, to);
            }
        }

        let mut d = BodyDecoder::new(F::Chunked, cr).unwrap();
        assert_eq!(d.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
        assert_eq!(d.finish_eof(), Err(E::Incomplete));
        check_steps!(d, b"lloXX" => Ok(Step::Data { data: b"llo", consumed: 3 }), b"XX" => Err(E::MissingChunkTerminator));
        assert_eq!(d.reset(F::ContentLength(33)).unwrap_err(), E::BodyTooLarge);
        assert_eq!(
            (
                d.framing(),
                d.total_decoded(),
                d.is_done(),
                d.config(),
                d.finish_eof(),
                d.step(b"stale").unwrap()
            ),
            (F::NoBody, 0, true, cr, Ok(()), Step::End { trailers: &[], consumed: 0 })
        );
        d.reset(F::ContentLength(10)).unwrap();
        assert_eq!(d.step(b"1234").unwrap(), Step::Data { data: b"1234", consumed: 4 });
        assert_eq!(d.reset(F::ContentLength(100)).unwrap_err(), E::BodyTooLarge);
        assert_eq!(
            (d.framing(), d.total_decoded(), d.is_done(), d.step(b"567890").unwrap()),
            (F::NoBody, 0, true, Step::End { trailers: &[], consumed: 0 })
        );
        d.reset(F::Chunked).unwrap();
        assert_eq!(
            drive_unified(&mut d, b"4\r\ngood\r\n0\r\nX-Ok: yes\r\n\r\n", 5, false).unwrap(),
            (b"good".to_vec(), 25, b"X-Ok: yes\r\n".to_vec())
        );
    }

    #[test]
    fn partial_trailer_overhead_dos_all_paths() {
        let (c, p6000) = (cfg(), pad_trailer_line(6000));
        let partial_single =
            [abusive_chunks_prefix(99).as_slice(), b"0\r\nX-Partial: ", &[b'p'; 600]].concat();
        let mut partial_multi = b"0\r\n".to_vec();
        for _ in 0..17 {
            partial_multi.extend_from_slice(&p6000);
        }
        partial_multi.extend_from_slice(b"X-Tail: ");
        partial_multi.extend_from_slice(&[b't'; 400]);
        let mut no_blank = b"0\r\n".to_vec();
        for _ in 0..18 {
            no_blank.extend_from_slice(&p6000);
        }

        for case in [&partial_single, &partial_multi, &no_blank] {
            assert!(case.len() >= 102_400);
            assert_eq!(
                (
                    decode_chunked_with(case, &c, |_| {}).unwrap_err(),
                    decode_chunked_with_trailers(case, &c, |_| {}).unwrap_err()
                ),
                (E::OverheadTooLarge, E::OverheadTooLarge)
            );
            let (mut pull, mut cur) = (ChunkedDecoder::new(c), 0);
            let err = loop {
                match pull.step(&case[cur..]) {
                    Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                        assert!(consumed > 0);
                        cur += consumed;
                    }
                    Err(e) => break e,
                    Ok(Step::End { .. }) => panic!(),
                }
            };
            assert!(err == E::OverheadTooLarge && !pull.is_done());
            let mut ip = InPlaceChunkedDecoder::new(c);
            assert!(
                ip.step(&mut case.clone()).unwrap_err() == E::OverheadTooLarge && !ip.is_done()
            );
            assert_eq!(
                decode_chunked_in_place(&mut case.clone(), &c).unwrap_err(),
                E::OverheadTooLarge
            );
            let (mut ud, mut uc) = (BodyDecoder::new(F::Chunked, c).unwrap(), 0);
            let uerr = loop {
                match ud.step(&case[uc..]) {
                    Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => {
                        uc += consumed
                    }
                    Err(e) => break e,
                    Ok(Step::End { .. }) => panic!(),
                }
            };
            assert!(uerr == E::OverheadTooLarge && !ud.is_done());
        }
        assert_all_chunked_err(
            b"0\r\nX-1: a\r\nX-2: b\r\nX-3: partial",
            c.with_max_trailers(2),
            E::MalformedTrailer,
        );
    }

    #[test]
    fn chunk_extensions_5_to_8_digit_sizes_prime_windows_and_cwe444() {
        let (c, b8, c4m) =
            (cfg(), cfg().with_max_extension(8), BodyConfig::new().with_max_body(4 * 1024 * 1024));
        for &(wire, exp) in &[
            (b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(), b"hello".as_slice()),
            (b"5;ext=val\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5;ext=\"a;b\"\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5;a=1;b=2;flag\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5 ;ext=1\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"5\t;ext=\tval\r\nhello\r\n0\r\n\r\n", b"hello"),
            (b"3;e1=v1\r\nabc\r\n0;final=yes\r\n\r\n", b"abc"),
        ] {
            let (mut out, mut ip) = (Vec::new(), wire.to_vec());
            assert_eq!(
                decode_chunked_with(wire, &c, |s| out.extend_from_slice(s)).unwrap(),
                wire.len()
            );
            let (pf, n, _) = drive_chunked(wire, c, 3).unwrap();
            let d = decode_chunked_in_place(&mut ip, &c).unwrap();
            assert_eq!(
                (out.as_slice(), pf.concat().as_slice(), n, d.body(&ip), d.consumed),
                (exp, exp, wire.len(), exp, wire.len())
            );
        }
        assert_eq!(decode_chunked_with(b"1;12345678\r\nx\r\n0\r\n\r\n", &b8, |_| {}).unwrap(), 20);
        for bad in [b"1;123456789\r\nx\r\n0\r\n\r\n".as_slice(), b"1;123456789"] {
            assert_all_chunked_err(bad, b8, E::MalformedChunkExtension);
        }
        for bad in [
            b"1;a\x00b\r\nx\r\n0\r\n\r\n".as_slice(),
            b"1;a\x01b\r\nx\r\n0\r\n\r\n",
            b"1;a\x1fb\r\nx\r\n0\r\n\r\n",
            b"1;a\x7fb\r\nx\r\n0\r\n\r\n",
            b"5;====\"unterminated\r\nhello\r\n0\r\n\r\n",
            b"5;\r\nhello\r\n0\r\n\r\n",
            b"5;=val\r\nhello\r\n0\r\n\r\n",
            b"5;foo bar*\r\nhello\r\n0\r\n\r\n",
            b"5;a=1 \r\nhello\r\n0\r\n\r\n",
            b"5;a=\"\\\r\"\r\nhello\r\n0\r\n\r\n",
        ] {
            assert_all_chunked_err(bad, c, E::MalformedChunkExtension);
        }
        assert_all_chunked_err(b"5   \r\nhello\r\n0\r\n\r\n", c, E::MalformedChunkSize);
        for &(raw, exp_colon, exp_eol) in &[
            (b"a\tb:v\r\n".as_slice(), 3usize, 5usize),
            (b"a\x00b:v\r\n", 3, 5),
            (b"a\x0bb:v\r\n", 3, 5),
            (b"a\x0cb:v\r\n", 3, 5),
            (b"a\tb:v\tv\r\n", 3, 7),
            (b"a:v\tv\r\n\r\n", 1, 5),
            (b"a:\x0b\x0c\r\n\r\n", 1, 4),
            (b"a:\x80\xff\xfe\x90\r\n", 1, 6),
        ] {
            assert_eq!(scan_eol_and_colon::<true>(raw), (exp_eol, exp_colon));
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
            let (dec, (pf, n, pt), ipr) = (
                decode_chunked_with_trailers(&wire, &c4m, |s| eo.extend_from_slice(s)).unwrap(),
                drive_chunked(&wire, c4m, win).unwrap(),
                decode_chunked_in_place(&mut ip, &c4m).unwrap(),
            );
            assert_eq!(
                (dec.consumed, dec.trailers, &eo),
                (wire.len(), b"X-Sz: ok\r\n".as_slice(), &payload)
            );
            assert_eq!(
                (
                    n,
                    pt.as_slice(),
                    pf.concat().as_slice(),
                    ipr.consumed,
                    ipr.body(&ip),
                    ipr.trailers(&ip)
                ),
                (
                    wire.len(),
                    b"X-Sz: ok\r\n".as_slice(),
                    payload.as_slice(),
                    wire.len(),
                    payload.as_slice(),
                    b"X-Sz: ok\r\n".as_slice()
                )
            );
        }

        let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
        let (exp_ch, exp_n, exp_t) = (
            b"hello0123456789abcdef!".as_slice(),
            ch_w.len() - 5,
            b"X-One: 1\r\nX-Two: two\r\n".as_slice(),
        );
        let (cl_w, cl_len, cd_w) = (
            b"0123456789abcdefghijklmnopqrstuvwxyzTRAILING",
            36u64,
            b"close-delimited-streaming-payload-0123456789",
        );
        for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
            let ((pf, n, pt), (ib, in_, it, _)) =
                (drive_chunked(ch_w, c, win).unwrap(), drive_in_place(ch_w, c, win));
            assert_eq!(
                (pf.concat().as_slice(), n, pt.as_slice(), ib.as_slice(), in_, it.as_slice()),
                (exp_ch, exp_n, exp_t, exp_ch, exp_n, exp_t)
            );
            let (mut cl, mut co, mut p) = (ClDecoder::new(cl_len, c).unwrap(), Vec::new(), 0);
            loop {
                match cl.step(&cl_w[p..(p + win).min(cl_w.len())]).unwrap() {
                    Step::Data { data, consumed } => {
                        co.extend_from_slice(data);
                        p += consumed;
                    }
                    Step::End { consumed, .. } => {
                        p += consumed;
                        break;
                    }
                    Step::Incomplete { consumed } => p += consumed,
                }
            }
            assert_eq!((co.as_slice(), p, cl.finish_eof()), (&cl_w[..36], 36, Ok(())));
            let (mut cd, mut cdo, mut cp) = (CloseDelimitedDecoder::new(c), Vec::new(), 0);
            while cp < cd_w.len() {
                let Step::Data { data, consumed } =
                    cd.step(&cd_w[cp..(cp + win).min(cd_w.len())]).unwrap()
                else {
                    panic!()
                };
                cdo.extend_from_slice(data);
                cp += consumed;
            }
            assert_eq!(
                (cd.finish_eof(), cd.step(b"").unwrap(), cdo.as_slice()),
                (Ok(()), Step::End { trailers: &[], consumed: 0 }, cd_w.as_slice())
            );
            assert_eq!(
                drive_unified(&mut BodyDecoder::new(F::Chunked, c).unwrap(), ch_w, win, false)
                    .unwrap(),
                (exp_ch.to_vec(), exp_n, exp_t.to_vec())
            );
            assert_eq!(
                drive_unified(
                    &mut BodyDecoder::new(F::ContentLength(cl_len), c).unwrap(),
                    cl_w,
                    win,
                    false
                )
                .unwrap(),
                (cl_w[..36].to_vec(), 36, vec![])
            );
            assert_eq!(
                drive_unified(
                    &mut BodyDecoder::new(F::CloseDelimited, c).unwrap(),
                    cd_w,
                    win,
                    true
                )
                .unwrap(),
                (cd_w.to_vec(), cd_w.len(), vec![])
            );
        }

        for &(wire, expected) in &[
            (b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), E::MalformedChunkSize),
            (b"-0\r\n\r\n", E::MalformedChunkSize),
            (b"-1\r\na\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"+5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"+0\r\n\r\n", E::MalformedChunkSize),
            (b" 5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"\t5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b" 0\r\n\r\n", E::MalformedChunkSize),
            (b"0x5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"0X5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"\r\n", E::MalformedChunkSize),
            (b";ext\r\n0\r\n\r\n", E::MalformedChunkSize),
            (b"10000000000000000\r\n", E::ChunkSizeOverflow),
            (b"00000000000000001\r\n", E::ChunkSizeOverflow),
            (b"00000000000000000\r\n", E::ChunkSizeOverflow),
            (b"ffffffffffffffff0\r\n", E::ChunkSizeOverflow),
            (b"5\r\nhello0\r\n\r\n", E::MissingChunkTerminator),
            (b"5\r\nhello\n0\r\n\r\n", E::MissingChunkTerminator),
            (b"5\r\nhello\rX0\r\n\r\n", E::MissingChunkTerminator),
        ] {
            assert_all_chunked_err(wire, c, expected);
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
        let big_res = decode_chunked_in_place(&mut big_ip, &c).unwrap();
        assert_eq!(
            (big_res.body(&big_ip), big_res.trailers(&big_ip), big_res.remaining(&big_ip)),
            (big_exp.as_slice(), b"X-Big: ok\r\n".as_slice(), b"PIPE".as_slice())
        );
        assert_eq!(
            drive_in_place(&big, c, 4096),
            (big_exp, big_res.consumed, b"X-Big: ok\r\n".to_vec(), b"PIPE".to_vec())
        );
        let mut lf_empty = b"0\r\n\nPIPE".to_vec();
        let lf_res = decode_chunked_in_place(&mut lf_empty, &c.with_strict_crlf(false)).unwrap();
        assert_eq!(
            (
                lf_res.decoded_len,
                lf_res.consumed,
                lf_res.trailers(&lf_empty),
                lf_res.remaining(&lf_empty)
            ),
            (0, 4, b"".as_slice(), b"PIPE".as_slice())
        );
        assert_eq!(
            drive_chunked(b"000000005\r\nhello\r\n0000000000000003\r\nbye\r\n0\r\n\r\n", c, 3)
                .unwrap()
                .0
                .concat(),
            b"hellobye"
        );
    }

    #[test]
    fn shared_trailer_scanner_overhead_boundaries_and_precedence() {
        let (c, p6000, small_ok) =
            (cfg(), pad_trailer_line(6000), b"5\r\nhello\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\n");
        let res = decode_chunked_with_trailers(small_ok, &c, |_| {}).unwrap();
        assert_eq!(
            (
                res.consumed,
                res.trailers,
                decode_chunked_with(b"5\r\nhello\r\n0\r\nbadline\r\n\r\n", &c, |_| {}).unwrap_err()
            ),
            (small_ok.len(), b"X-A: 1\r\nX-B: 2\r\n".as_slice(), E::MalformedTrailer)
        );

        let mut piped_big = small_ok.to_vec();
        piped_big.resize(110_000, b'P');
        assert!(piped_big.len() >= 102_400 && overhead_exceeded(piped_big.len() as u64, 5));
        let (pres, mut piped_ip) =
            (decode_chunked_with_trailers(&piped_big, &c, |_| {}).unwrap(), piped_big.clone());
        let pip = decode_chunked_in_place(&mut piped_ip, &c).unwrap();
        assert_eq!(
            (
                pres.consumed,
                pres.trailers,
                decode_chunked_with(&piped_big, &c, |_| {}).unwrap(),
                pip.consumed,
                pip.body(&piped_ip),
                pip.trailers(&piped_ip)
            ),
            (
                small_ok.len(),
                b"X-A: 1\r\nX-B: 2\r\n".as_slice(),
                small_ok.len(),
                small_ok.len(),
                b"hello".as_slice(),
                b"X-A: 1\r\nX-B: 2\r\n".as_slice()
            )
        );

        let mut ov_then_bad = b"0\r\n".to_vec();
        for _ in 0..18 {
            ov_then_bad.extend_from_slice(&p6000);
        }
        ov_then_bad.extend_from_slice(b"badline-no-colon\r\n\r\n");
        let mut exact_crlf = b"0\r\n".to_vec();
        for _ in 0..17 {
            exact_crlf.extend_from_slice(&p6000);
        }
        exact_crlf.extend_from_slice(&pad_trailer_line(102_399 - exact_crlf.len() - 9));
        assert_eq!(exact_crlf.len(), 102_399);
        exact_crlf.extend_from_slice(b"\r\n");
        for case in [&ov_then_bad, &exact_crlf] {
            assert_eq!(
                (
                    decode_chunked_with(case, &c, |_| {}).unwrap_err(),
                    decode_chunked_with_trailers(case, &c, |_| {}).unwrap_err(),
                    decode_chunked_in_place(&mut case.clone(), &c).unwrap_err()
                ),
                (E::OverheadTooLarge, E::OverheadTooLarge, E::OverheadTooLarge)
            );
        }

        let build_ratio = |target: usize| {
            let mut v =
                [format!("{:x}\r\n", 34_133usize).as_bytes(), &vec![b'a'; 34_133], b"\r\n0\r\n"]
                    .concat();
            while v.len() + p6000.len() + 11 <= target {
                v.extend_from_slice(&p6000);
            }
            let rem = target - 2 - v.len();
            v.extend_from_slice(&pad_trailer_line(rem - 9));
            v.extend_from_slice(b"\r\n");
            assert_eq!(v.len(), target);
            v
        };
        let (under, at) = (build_ratio(136_535), build_ratio(136_536));
        assert!(!overhead_exceeded(136_535, 34_133) && overhead_exceeded(136_536, 34_133));
        assert_eq!(decode_chunked_with(&under, &c, |_| {}).unwrap(), 136_535);
        assert_eq!(
            (
                decode_chunked_with(&at, &c, |_| {}).unwrap_err(),
                decode_chunked_with_trailers(&at, &c, |_| {}).unwrap_err()
            ),
            (E::OverheadTooLarge, E::OverheadTooLarge)
        );

        let (mut pull, mut pull_over, mut ip_over) = (
            ChunkedDecoder::new(c.with_max_trailers(2)),
            ChunkedDecoder::new(c.with_max_trailers(2)),
            InPlaceChunkedDecoder::new(c.with_max_trailers(2)),
        );
        check_steps!(pull, b"0\r\nX-1: a\r\nX-2: " => Ok(Step::Incomplete { consumed: 3 }), b"X-1: a\r\nX-2: b\r\n\r\n" => Ok(Step::End { trailers: b"X-1: a\r\nX-2: b\r\n", consumed: 18 }));
        check_steps!(pull_over, b"0\r\nX-1: a\r\nX-2: " => Ok(Step::Incomplete { consumed: 3 }), b"X-1: a\r\nX-2: b\r\nX-3: c\r\n\r\n" => Err(E::MalformedTrailer));
        assert_eq!(
            ip_over.step(&mut b"0\r\nX-1: a\r\nX-2: ".to_vec()).unwrap(),
            InPlaceStep::Incomplete { written: 0, consumed: 3 }
        );
        assert_eq!(
            ip_over.step(&mut b"X-1: a\r\nX-2: b\r\nX-3: c\r\n\r\n".to_vec()).unwrap_err(),
            E::MalformedTrailer
        );
    }
}
