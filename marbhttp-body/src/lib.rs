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
use {BodyError as BE, ChunkPullState as PS};
type R<T> = Result<T, BodyError>;

const HEX_LUT: [u8; 256] = {
    let (mut t, mut i) = ([0xFFu8; 256], 0usize);
    while i < 256 {
        t[i] = match i as u8 {
            b'0'..=b'9' => i as u8 - b'0',
            b'a'..=b'f' => i as u8 - b'a' + 10,
            b'A'..=b'F' => i as u8 - b'A' + 10,
            _ => 0xFF,
        };
        i += 1;
    }
    t
};
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_LT_0E: u64 = 0x0E0E_0E0E_0E0E_0E0E;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_COLON: u64 = 0x3A3A_3A3A_3A3A_3A3A;

macro_rules! ensure {
    ($c:expr, $e:expr) => {
        if !($c) {
            return Err($e);
        }
    };
}
macro_rules! check_ov {
    ($chk:expr, $r:expr, $d:expr) => {
        if $chk && overhead_exceeded($r, $d) {
            return Err(E::from(BE::OverheadTooLarge));
        }
    };
}
macro_rules! check_seen {
    ($s:expr, $t:expr) => {
        if $s >= 102_400 && overhead_exceeded_slow($s, $t) {
            return Err(E::from(BE::OverheadTooLarge));
        }
    };
}

/// Leaf SWAR 8-byte scan for first `\r`/`\n` and (when `FIND_COLON`) first preceding `:`.
#[inline(never)]
fn scan_eol_and_colon<const FIND_COLON: bool>(s: &[u8]) -> (usize, usize) {
    let (mut col, (chunks, rem), mut idx) = (usize::MAX, s.as_chunks::<8>(), 0usize);
    if FIND_COLON {
        while idx < chunks.len() {
            let w = u64::from_le_bytes(chunks[idx]);
            let (x, lt0e) = (w ^ SWAR_COLON, w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI);
            let hit = lt0e | (x.wrapping_sub(SWAR_LO) & !x & SWAR_HI);
            if hit != 0 {
                let mut j = (hit.trailing_zeros() >> 3) as usize;
                while j < 8 {
                    let c = chunks[idx][j];
                    if c == b'\r' || c == b'\n' {
                        return (idx * 8 + j, col);
                    }
                    if col == usize::MAX && c == b':' {
                        col = idx * 8 + j;
                        if lt0e == 0 {
                            break;
                        }
                    }
                    j += 1;
                }
                if col != usize::MAX {
                    idx += 1;
                    break;
                }
            }
            idx += 1;
        }
    }
    while idx < chunks.len() {
        let w = u64::from_le_bytes(chunks[idx]);
        let lt0e = w.wrapping_sub(SWAR_LT_0E) & !w & SWAR_HI;
        if lt0e != 0 {
            let mut j = (lt0e.trailing_zeros() >> 3) as usize;
            while j < 8 {
                let c = chunks[idx][j];
                if c == b'\r' || c == b'\n' {
                    return (idx * 8 + j, col);
                }
                j += 1;
            }
        }
        idx += 1;
    }
    for (i, &b) in rem.iter().enumerate() {
        if b == b'\r' || b == b'\n' {
            return (chunks.len() * 8 + i, col);
        }
        if FIND_COLON && col == usize::MAX && b == b':' {
            col = chunks.len() * 8 + i;
        }
    }
    (usize::MAX, col)
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_error {
    ($(#[$doc:meta])* $ty:ident { $($var:ident => $msg:literal),* $(,)? } $(from $src:ty { $($fv:ident),* $(,)? })?) => {
        $(#[$doc])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum $ty { $($var),* }
        impl core::fmt::Display for $ty { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(match *self { $($ty::$var => $msg),* }) } }
        impl core::error::Error for $ty {}
        $(impl From<$src> for $ty { #[inline(always)] fn from(e: $src) -> Self { match e { $(<$src>::$fv => Self::$fv),* } } })?
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! _define_enum {
    ($(#[$doc:meta])* $vis:vis enum $name:ident $(<$lt:lifetime>)? { $($var:ident $(($($t:ty),*))? $({ $($f:ident: $ft:ty),* })?),* $(,)? }) => {
        $(#[$doc])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] $vis enum $name $(<$lt>)? { $($var $(($($t),*))? $({ $($f: $ft),* })*),* }
    };
}
#[doc(hidden)]
#[macro_export]
macro_rules! _define_config {
    ($(#[$doc:meta])* $name:ident { $($field:ident: $ty:ty = $def:expr => $setter:ident),* $(,)? }) => {
        $(#[$doc])* #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct $name { $(pub $field: $ty),* }
        impl $name {
            #[inline(always)] pub const fn new() -> Self { Self { $($field: $def),* } }
            $(#[inline(always)] pub const fn $setter(mut self, $field: $ty) -> Self { self.$field = $field; self })*
        }
        impl Default for $name { #[inline(always)] fn default() -> Self { Self::new() } }
    };
}

_define_error! { /// Errors returned by the syntax-level HTTP body decoders.
    BodyError {
        Incomplete => "incomplete HTTP body", MalformedChunkSize => "malformed chunk size", ChunkSizeOverflow => "chunk size overflow",
        MalformedChunkExtension => "malformed chunk extension", MissingChunkTerminator => "missing chunk terminator", MalformedTrailer => "malformed trailer",
        BodyTooLarge => "body exceeds configured maximum size", MalformedContentLength => "malformed Content-Length header",
        FramingConflict => "conflicting HTTP body framing headers", OverheadTooLarge => "chunked framing overhead exceeds limit",
    }
}
_define_enum! { /// HTTP request method category relevant to RFC 9112 §6.3 response framing.
pub enum RequestMethod { Other, Head, Connect } }
impl RequestMethod {
    #[inline(always)]
    pub const fn from_bytes(m: &[u8]) -> Self {
        match m {
            b"HEAD" => Self::Head,
            b"CONNECT" => Self::Connect,
            _ => Self::Other,
        }
    }
}
_define_enum! { /// Framing decided from an already-parsed HTTP head without re-parsing.
pub enum Framing { NoBody, ContentLength(u64), Chunked, CloseDelimited } }
_define_config! { /// Secure-by-default limits for body decoding.
BodyConfig { max_body: u64 = 16 * 1024 * 1024 => with_max_body, max_extension: usize = 1024 => with_max_extension, strict_crlf: bool = true => with_strict_crlf, max_trailers: usize = 64 => with_max_trailers, max_trailer_line: usize = 8192 => with_max_trailer_line } }
_define_enum! { /// One body frame from the pull API (`Data` slice or `End` with raw trailers).
pub enum Frame<'a> { Data(&'a [u8]), End { trailers: &'a [u8] } } }
_define_enum! { /// One step from the explicit-advance pull API (`step()`), carrying exact `consumed` input bytes.
#[must_use] pub enum Step<'a> { Data { data: &'a [u8], consumed: usize }, End { trailers: &'a [u8], consumed: usize }, Incomplete { consumed: usize } } }
_define_error! { /// Error returned by [`consume_crlf`] when a line terminator is missing or malformed.
CrlfError { Incomplete => "incomplete CRLF line terminator", Invalid => "invalid CRLF line terminator" } }

#[cold]
#[inline(never)]
fn consume_crlf_slow(s: &[u8], st: bool) -> Result<&[u8], CrlfError> {
    match s.first() {
        None => Err(CrlfError::Incomplete),
        Some(&b'\r') => Err(if s.len() < 2 { CrlfError::Incomplete } else { CrlfError::Invalid }),
        Some(&b'\n') if !st => Ok(&s[1..]),
        _ => Err(CrlfError::Invalid),
    }
}
/// Shared CRLF / non-strict LF terminator helper returning the remaining unconsumed slice.
#[inline(always)]
pub fn consume_crlf(s: &[u8], st: bool) -> Result<&[u8], CrlfError> {
    if s.len() >= 2 && s[0] == b'\r' && s[1] == b'\n' {
        Ok(&s[2..])
    } else {
        consume_crlf_slow(s, st)
    }
}
/// Buffered Content-Length decode: returns the first `content_length` bytes without copying.
#[inline(always)]
pub fn decode_cl<'a>(buf: &'a [u8], cl: u64, cfg: &BodyConfig) -> R<&'a [u8]> {
    ensure!(cl <= cfg.max_body, BE::BodyTooLarge);
    buf.get(..usize::try_from(cl).map_err(|_| BE::BodyTooLarge)?).ok_or(BE::Incomplete)
}

#[inline(never)]
fn parse_chunk_size_after_hex(s: &[u8], i: usize, sz: u64, me: usize, st: bool) -> R<(u64, &[u8])> {
    use marbhttp_header::ChunkExtError as CE;
    let eol = marbhttp_header::validate_chunk_ext(s, i, Some(me)).map_err(|e| match e {
        CE::Incomplete => BE::Incomplete,
        CE::MalformedSize => BE::MalformedChunkSize,
        CE::MalformedExt => BE::MalformedChunkExtension,
    })?;
    consume_crlf(&s[eol..], st).map(|r| (sz, r)).map_err(|e| {
        if e == CrlfError::Incomplete {
            BE::Incomplete
        } else {
            BE::MalformedChunkSize
        }
    })
}
#[inline(never)]
fn parse_size_cont(s: &[u8], mut i: usize, mut sz: u64, me: usize, st: bool) -> R<(u64, &[u8])> {
    let lim = s.len().min(17);
    while i < lim {
        let b = s[i];
        let d = HEX_LUT[b as usize];
        if d != 0xFF {
            ensure!(i < 16, BE::ChunkSizeOverflow);
            (sz, i) = ((sz << 4) | d as u64, i + 1);
            continue;
        }
        return if b == b'\r' {
            match s.get(i + 1) {
                Some(&b'\n') => Ok((sz, &s[i + 2..])),
                None => Err(BE::Incomplete),
                Some(_) => Err(BE::MalformedChunkSize),
            }
        } else {
            parse_chunk_size_after_hex(s, i, sz, me, st)
        };
    }
    Err(BE::Incomplete)
}
#[cold]
#[inline(never)]
fn parse_chunk_size_slice_short(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    let d0 = HEX_LUT[*s.first().ok_or(BE::Incomplete)? as usize];
    ensure!(d0 != 0xFF, BE::MalformedChunkSize);
    parse_size_cont(s, 1, d0 as u64, me, st)
}
#[inline(always)]
fn parse_chunk_size_slice(s: &[u8], me: usize, st: bool) -> R<(u64, &[u8])> {
    if s.len() < 5 {
        return parse_chunk_size_slice_short(s, me, st);
    }
    let d0 = HEX_LUT[s[0] as usize];
    ensure!(d0 != 0xFF, BE::MalformedChunkSize);
    macro_rules! h {
        ($i:literal, $p:expr, $c:expr) => {{
            let b = s[$i];
            let d = HEX_LUT[b as usize];
            if d == 0xFF {
                if b == b'\r' && $c && s[$i + 1] == b'\n' {
                    return Ok(($p, &s[$i + 2..]));
                }
                return parse_chunk_size_after_hex(s, $i, $p, me, st);
            }
            ($p << 4) | d as u64
        }};
    }
    let (v1, v2, v3, v4);
    v1 = h!(1, d0 as u64, true);
    v2 = h!(2, v1, true);
    v3 = h!(3, v2, true);
    v4 = h!(4, v3, s.len() >= 6);
    parse_size_cont(s, 5, v4, me, st)
}
/// Parses one chunk-size line from `buf[pos..]`, returning `(size, data_start)`.
#[inline(always)]
pub fn parse_chunk_size_line(buf: &[u8], pos: usize, cfg: &BodyConfig) -> R<(u64, usize)> {
    let s = buf.get(pos..).ok_or(BE::Incomplete)?;
    let (sz, rest) = parse_chunk_size_slice(s, cfg.max_extension, cfg.strict_crlf)?;
    Ok((sz, pos + s.len() - rest.len()))
}

#[inline]
pub fn line_end(buf: &[u8], pos: usize, strict: bool) -> R<Option<usize>> {
    let Some(s) = buf.get(pos..) else { return Ok(None) };
    let (rel, _) = scan_eol_and_colon::<false>(s);
    if rel == usize::MAX {
        return Ok(None);
    }
    match consume_crlf(&s[rel..], strict) {
        Ok(r) => Ok(Some(buf.len() - r.len())),
        Err(CrlfError::Incomplete) => Ok(None),
        Err(CrlfError::Invalid) => Err(BE::MalformedTrailer),
    }
}
/// Offsets of one parsed trailer line (`after` = next line, `eol` = before terminator, `colon` = relative offset).
#[derive(Clone, Debug)]
pub struct TrailerStep {
    pub after: usize,
    pub eol: usize,
    pub colon: usize,
}
#[doc(hidden)]
#[inline(always)]
pub fn trailer_step_parts(b: &[u8], p: usize, st: bool, ml: usize) -> R<Option<TrailerStep>> {
    let Some(s) = b.get(p..) else { return Ok(None) };
    let (er, colon) = scan_eol_and_colon::<true>(&s[..s.len().min(ml.saturating_add(1))]);
    if er == usize::MAX {
        return if s.len() > ml { Err(BE::MalformedTrailer) } else { Ok(None) };
    }
    let after = match consume_crlf(&s[er..], st) {
        Ok(r) => b.len() - r.len(),
        Err(CrlfError::Incomplete) => return Ok(None),
        Err(CrlfError::Invalid) => return Err(BE::MalformedTrailer),
    };
    ensure!(colon != usize::MAX && colon != 0, BE::MalformedTrailer);
    Ok(Some(TrailerStep { after, eol: p + er, colon }))
}
#[inline(always)]
pub fn trailer_step(buf: &[u8], pos: usize, cfg: &BodyConfig) -> R<Option<TrailerStep>> {
    trailer_step_parts(buf, pos, cfg.strict_crlf, cfg.max_trailer_line)
}
pub fn for_each_trailer_line<F: FnMut(usize, usize, usize, usize)>(
    raw: &[u8],
    c: &BodyConfig,
    mut f: F,
) -> R<()> {
    let (mut pos, mut count) = (0usize, 0usize);
    while pos < raw.len() {
        let st = trailer_step(raw, pos, c)?.ok_or(BE::MalformedTrailer)?;
        count += 1;
        ensure!(count <= c.max_trailers, BE::MalformedTrailer);
        f(pos, st.colon, pos + st.colon + 1, st.eol - pos - st.colon - 1);
        pos = st.after;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedChunked<'a> {
    pub consumed: usize,
    pub trailers: &'a [u8],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trailer<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}
#[doc(hidden)]
#[inline(always)]
pub fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b' ' | &b'\t') = s.first() {
        s = &s[1..];
    }
    while let Some(&b' ' | &b'\t') = s.last() {
        s = &s[..s.len() - 1];
    }
    s
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_trailer_iter {
    ($(#[$doc:meta])* $name:ident, $cfg:ty, $err:ty, |$raw:ident, $pos:ident, $count:ident, $config:ident| $step:block) => {
        $(#[$doc])* #[derive(Clone, Debug)] pub struct $name<'a> { raw: &'a [u8], pos: usize, count: usize, config: $cfg, done: bool }
        impl<'a> $name<'a> { #[inline(always)] pub const fn new(raw: &'a [u8], config: $cfg) -> Self { Self { raw, pos: 0, count: 0, config, done: false } } }
        impl<'a> core::iter::Iterator for $name<'a> {
            type Item = core::result::Result<$crate::Trailer<'a>, $err>;
            #[inline] fn next(&mut self) -> core::option::Option<Self::Item> {
                if self.done || self.pos >= self.raw.len() { self.done = true; return None; }
                let ($raw, $pos, $count, $config) = (self.raw, self.pos, self.count, &self.config);
                match (|| -> core::result::Result<(&'a [u8], &'a [u8], usize), $err> { $step })() {
                    Ok((name, value, np)) => { self.count += 1; self.pos = np; Some(Ok($crate::Trailer { name, value })) }
                    Err(e) => { self.done = true; Some(Err(e)) }
                }
            }
            #[inline] fn fold<B, F: FnMut(B, Self::Item) -> B>(self, mut init: B, mut f: F) -> B {
                if self.done { return init; }
                let ($raw, mut $pos, mut $count, $config) = (self.raw, self.pos, self.count, &self.config);
                while $pos < $raw.len() { match (|| -> core::result::Result<(&'a [u8], &'a [u8], usize), $err> { $step })() { Ok((name, value, np)) => { $count += 1; $pos = np; init = f(init, Ok($crate::Trailer { name, value })); } Err(e) => return f(init, Err(e)) } }
                init
            }
        }
        impl core::iter::FusedIterator for $name<'_> {}
    };
}
_define_trailer_iter! { /// Zero-allocation iterator over a raw HTTP trailer block enforcing [`BodyConfig`] limits and OWS trimming.
TrailerIter, BodyConfig, BodyError, |raw, pos, count, cfg| { let st = trailer_step(raw, pos, cfg)?.ok_or(BE::MalformedTrailer)?; ensure!(count < cfg.max_trailers, BE::MalformedTrailer); Ok((&raw[pos..pos + st.colon], trim_ows(&raw[pos + st.colon + 1..st.eol]), st.after)) } }

/// Shared chunked overhead guard: rejects streams with >= 100 KiB overhead and `< 25%` decoded payload.
#[inline(always)]
pub fn overhead_exceeded(r: u64, d: u64) -> bool {
    r >= 102_400 && r.saturating_sub(d) >= 102_400 && d < r / 4
}
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn overhead_exceeded_slow(r: u64, d: u64) -> bool {
    overhead_exceeded(r, d)
}
#[doc(hidden)]
#[inline(always)]
pub fn trailer_overhead_limit(s: u64, t: u64, base: u64) -> usize {
    if s >= 102_400 && overhead_exceeded(s, t) {
        t.saturating_add(102_400).max(t.saturating_add(1).saturating_mul(4)).saturating_sub(base)
            as usize
    } else {
        usize::MAX
    }
}
_define_enum! { #[doc(hidden)] pub enum TrailerBlockOutcome { Done(usize, usize), Inc(usize, usize) } }
_define_enum! { #[doc(hidden)] pub enum TrailerPullResult<'a> { Done(&'a [u8], usize, u64), Inc(usize, usize, usize, u64) } }
#[doc(hidden)]
#[inline(always)]
pub fn scan_trailer_block<E: From<BE>>(
    buf: &[u8],
    mut p: usize,
    mut cnt: usize,
    st: bool,
    lim: usize,
    mut step: impl FnMut(usize, usize) -> Result<Option<usize>, E>,
) -> Result<TrailerBlockOutcome, E> {
    use TrailerBlockOutcome as T;
    while p < buf.len() {
        if buf[p] == b'\r' || buf[p] == b'\n' {
            return match consume_crlf(&buf[p..], st) {
                Ok(r) => Ok(T::Done(p, buf.len() - r.len())),
                Err(CrlfError::Incomplete) => Ok(T::Inc(p, cnt)),
                Err(CrlfError::Invalid) => Err(E::from(BE::MalformedTrailer)),
            };
        }
        match step(p, cnt + 1)? {
            Some(np) if np >= lim => return Err(E::from(BE::OverheadTooLarge)),
            Some(np) => (cnt, p) = (cnt + 1, np),
            None => break,
        }
    }
    Ok(T::Inc(p, cnt))
}

#[doc(hidden)]
pub trait BodyPolicy<E: From<BE>> {
    fn limits(&self) -> (u64, usize, bool);
    fn scan_trailers(
        &self,
        b: &[u8],
        p: usize,
        c: usize,
        l: usize,
    ) -> Result<TrailerBlockOutcome, E>;
    #[inline(never)]
    fn trailers_slice<'a>(&self, b: &'a [u8], p: usize, tot: u64) -> Result<DecodedChunked<'a>, E> {
        let lim = trailer_overhead_limit(b.len() as u64, tot, 0);
        match self.scan_trailers(b, p, 0, lim)? {
            TrailerBlockOutcome::Done(_, c) if c >= lim => Err(E::from(BE::OverheadTooLarge)),
            TrailerBlockOutcome::Done(te, consumed) => {
                Ok(DecodedChunked { consumed, trailers: &b[p..te] })
            }
            TrailerBlockOutcome::Inc(..) => {
                Err(E::from(if lim != usize::MAX { BE::OverheadTooLarge } else { BE::Incomplete }))
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn trailers_pull<'a>(
        &self,
        (cur, cnt, read, tot): (usize, usize, u64, u64),
        b: &'a [u8],
        ts: usize,
    ) -> Result<TrailerPullResult<'a>, E> {
        let lim = trailer_overhead_limit(read.saturating_add(b.len() as u64), tot, read);
        match self.scan_trailers(b, ts.saturating_add(cur), cnt, lim)? {
            TrailerBlockOutcome::Done(te, c) => {
                let nr = read + c as u64;
                check_seen!(nr, tot);
                Ok(TrailerPullResult::Done(&b[ts..te], c, nr))
            }
            TrailerBlockOutcome::Inc(p, c) => {
                let nr = read + ts as u64;
                check_seen!(nr.saturating_add((b.len() - ts) as u64), tot);
                Ok(TrailerPullResult::Inc(p - ts, c, ts, nr))
            }
        }
    }
}
impl BodyPolicy<BE> for BodyConfig {
    #[inline(always)]
    fn limits(&self) -> (u64, usize, bool) {
        (self.max_body, self.max_extension, self.strict_crlf)
    }
    #[inline(always)]
    fn scan_trailers(&self, b: &[u8], p: usize, c: usize, l: usize) -> R<TrailerBlockOutcome> {
        scan_trailer_block(b, p, c, self.strict_crlf, l, |pos, nc| {
            ensure!(nc <= self.max_trailers, BE::MalformedTrailer);
            Ok(trailer_step_parts(b, pos, self.strict_crlf, self.max_trailer_line)?
                .map(|s| s.after))
        })
    }
}

#[doc(hidden)]
#[inline(always)]
pub fn decode_chunked_driver_parts<'a, const CHK: bool, Out, E: From<BE>>(
    buf: &'a [u8],
    (mb, me, st): (u64, usize, bool),
    mut on_data: impl FnMut(&'a [u8]),
    mut on_empty: impl FnMut(usize) -> Out,
    mut on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    let (mut rem, mut rem_max) = (buf, mb);
    loop {
        check_ov!(CHK, (buf.len() - rem.len()) as u64, mb - rem_max);
        let (sz, after) = match parse_chunk_size_slice(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                check_ov!(CHK, buf.len() as u64, mb - rem_max);
                return Err(E::from(BE::Incomplete));
            }
            Err(e) => return Err(E::from(e)),
        };
        ensure!(sz <= rem_max, E::from(BE::BodyTooLarge));
        rem = after;
        if sz == 0 {
            if rem.len() >= 2 && rem[0] == b'\r' && rem[1] == b'\n' {
                let end = buf.len() - rem.len() + 2;
                check_ov!(CHK, end as u64, mb - rem_max);
                return Ok(on_empty(end));
            }
            return on_trl(buf, buf.len() - rem.len(), mb - rem_max);
        }
        rem_max -= sz;
        if sz > rem.len() as u64 {
            ensure!(usize::try_from(sz).is_ok(), E::from(BE::ChunkSizeOverflow));
            check_ov!(CHK, (buf.len() - rem.len()) as u64, mb - rem_max - sz);
            return Err(E::from(BE::Incomplete));
        }
        let (data, after_data) = rem.split_at(sz as usize);
        on_data(data);
        match consume_crlf(after_data, st) {
            Ok(next) => rem = next,
            Err(CrlfError::Incomplete) => {
                check_ov!(CHK, buf.len() as u64, mb - rem_max);
                return Err(E::from(BE::Incomplete));
            }
            Err(CrlfError::Invalid) => return Err(E::from(BE::MissingChunkTerminator)),
        }
    }
}
#[doc(hidden)]
#[inline(never)]
pub fn decode_chunked_driver_parts_checked<'a, Out, E: From<BE>>(
    buf: &'a [u8],
    lim: (u64, usize, bool),
    on_data: impl FnMut(&'a [u8]),
    on_empty: impl FnMut(usize) -> Out,
    on_trl: impl FnMut(&'a [u8], usize, u64) -> Result<Out, E>,
) -> Result<Out, E> {
    decode_chunked_driver_parts::<true, Out, E>(buf, lim, on_data, on_empty, on_trl)
}
#[doc(hidden)]
#[deprecated(
    since = "0.1.1",
    note = "use decode_chunked_with() or decode_chunked_with_trailers() instead"
)]
#[inline(always)]
pub fn decode_chunked_driver<E: From<BE>>(
    buf: &[u8],
    c: &BodyConfig,
    on_data: impl FnMut(&[u8]),
    on_trl: impl FnMut(&[u8], usize, u64) -> Result<usize, E>,
) -> Result<usize, E> {
    _define_body_api!(@disp buf, c, on_data, |e| e, on_trl)
}

_define_enum! { #[doc(hidden)] pub enum ChunkPullState { Size, Data, DataCrlf, Trailers, Done } }
macro_rules! ip_inc {
    ($w:expr, $c:expr) => {
        InPlaceStep::Incomplete { written: $w, consumed: $c }
    };
}
macro_rules! ip_end {
    ($w:expr, $c:expr, $ts:expr, $te:expr) => {
        InPlaceStep::End { written: $w, consumed: $c, trailers_start: $ts, trailers_end: $te }
    };
}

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
            state: PS::Size,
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
        self.state == PS::Done
    }
    #[inline(always)]
    pub fn commit_advance(&mut self, adv: usize) -> R<usize> {
        (self.advance, self.read) = (adv, self.read + adv as u64);
        ensure!(
            !(self.read >= 102_400 && overhead_exceeded_slow(self.read, self.total)),
            BE::OverheadTooLarge
        );
        Ok(adv)
    }
    #[inline(always)]
    fn finish_crlf(&mut self, base: usize, after: &[u8]) -> usize {
        if after.len() >= 2 && after[0] == b'\r' && after[1] == b'\n' {
            self.state = PS::Size;
            base + 2
        } else {
            self.state = PS::DataCrlf;
            base
        }
    }
    #[inline(always)]
    fn apply_trailer<'a>(&mut self, res: TrailerPullResult<'a>) -> Step<'a> {
        match res {
            TrailerPullResult::Done(trailers, consumed, nr) => {
                (self.trailer_cursor, self.trailer_count, self.advance, self.read, self.state) =
                    (0, 0, consumed, nr, PS::Done);
                Step::End { trailers, consumed }
            }
            TrailerPullResult::Inc(cur, cnt, advance, nr) => {
                (self.trailer_cursor, self.trailer_count, self.advance, self.read) =
                    (cur, cnt, advance, nr);
                Step::Incomplete { consumed: advance }
            }
        }
    }
    #[doc(hidden)]
    #[inline]
    pub fn step_slow_with<'a, E: From<BE>>(
        &mut self,
        buf: &'a [u8],
        tp: &impl BodyPolicy<E>,
    ) -> Result<Step<'a>, E> {
        let (mb, me, st) = tp.limits();
        let rem = match self.state {
            PS::Data => {
                if buf.is_empty() {
                    self.advance = 0;
                    return Ok(Step::Incomplete { consumed: 0 });
                }
                let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r));
                let (data, after) = buf.split_at(take);
                (self.remaining, self.total) =
                    (self.remaining - take as u64, self.total + take as u64);
                let adv = if self.remaining != 0 { take } else { self.finish_crlf(take, after) };
                return Ok(Step::Data {
                    data,
                    consumed: self.commit_advance(adv).map_err(E::from)?,
                });
            }
            PS::Size => buf,
            PS::DataCrlf => match consume_crlf(buf, st) {
                Ok(rest) => {
                    self.state = PS::Size;
                    rest
                }
                Err(CrlfError::Incomplete) => {
                    self.advance = 0;
                    check_seen!(self.read.saturating_add(buf.len() as u64), self.total);
                    return Ok(Step::Incomplete { consumed: 0 });
                }
                Err(CrlfError::Invalid) => return Err(E::from(BE::MissingChunkTerminator)),
            },
            PS::Trailers => {
                return Ok(self.apply_trailer(tp.trailers_pull(
                    (self.trailer_cursor, self.trailer_count, self.read, self.total),
                    buf,
                    0,
                )?))
            }
            PS::Done => {
                self.advance = 0;
                return Ok(Step::End { trailers: &[], consumed: 0 });
            }
        };
        let (sz, after_hdr) = match parse_chunk_size_slice(rem, me, st) {
            Ok(v) => v,
            Err(BE::Incomplete) => {
                let pos = buf.len() - rem.len();
                (self.advance, self.read) = (pos, self.read + pos as u64);
                check_seen!(self.read.saturating_add(rem.len() as u64), self.total);
                return Ok(Step::Incomplete { consumed: pos });
            }
            Err(e) => return Err(E::from(e)),
        };
        ensure!(sz <= mb - self.total, E::from(BE::BodyTooLarge));
        let hdr = buf.len() - after_hdr.len();
        if sz == 0 {
            (self.trailer_cursor, self.trailer_count) = (0, 0);
            if after_hdr.len() >= 2 && after_hdr[0] == b'\r' && after_hdr[1] == b'\n' {
                let c = self.commit_advance(hdr + 2).map_err(E::from)?;
                self.state = PS::Done;
                return Ok(Step::End { trailers: &[], consumed: c });
            }
            self.state = PS::Trailers;
            return Ok(self.apply_trailer(tp.trailers_pull(
                (0, 0, self.read, self.total),
                buf,
                hdr,
            )?));
        }
        let (data, adv) = if sz > after_hdr.len() as u64 {
            let av = after_hdr.len();
            if av == 0 {
                (self.remaining, self.state) = (sz, PS::Data);
                return Ok(Step::Incomplete {
                    consumed: self.commit_advance(buf.len()).map_err(E::from)?,
                });
            }
            (self.remaining, self.state, self.total) =
                (sz - av as u64, PS::Data, self.total + av as u64);
            (after_hdr, buf.len())
        } else {
            let (rsz, (data, after_data)) = (sz as usize, after_hdr.split_at(sz as usize));
            (self.remaining, self.total) = (0, self.total + rsz as u64);
            (data, self.finish_crlf(hdr + rsz, after_data))
        };
        Ok(Step::Data { data, consumed: self.commit_advance(adv).map_err(E::from)? })
    }
    #[inline(always)]
    pub fn step_fast_data<'a>(&mut self, s: &'a [u8], mb: u64) -> Option<(&'a [u8], usize)> {
        if self.state != PS::Size || s.len() < 5 {
            return None;
        }
        let d0 = HEX_LUT[s[0] as usize];
        if d0 == 0xFF {
            return None;
        }
        let (mut v, (b1, d1)) = (d0 as u64, (s[1], HEX_LUT[s[1] as usize]));
        let (sz, hdr) = if d1 == 0xFF {
            (b1 == b'\r' && s[2] == b'\n').then_some((v, 3))?
        } else {
            v = (v << 4) | d1 as u64;
            let (b2, d2) = (s[2], HEX_LUT[s[2] as usize]);
            if d2 == 0xFF {
                (b2 == b'\r' && s[3] == b'\n').then_some((v, 4))?
            } else {
                v = (v << 4) | d2 as u64;
                let (b3, d3) = (s[3], HEX_LUT[s[3] as usize]);
                (d3 == 0xFF && b3 == b'\r' && s[4] == b'\n').then_some((v, 5))?
            }
        };
        if sz == 0 || sz > mb - self.total {
            return None;
        }
        let (after, rsz) = (&s[hdr..], sz as usize);
        let adv = hdr + rsz + 2;
        if sz + 2 > after.len() as u64
            || after[rsz] != b'\r'
            || after[rsz + 1] != b'\n'
            || self.read + adv as u64 >= 102_400
        {
            return None;
        }
        (self.total, self.advance, self.read) = (self.total + sz, adv, self.read + adv as u64);
        Some((&after[..rsz], adv))
    }
    #[cold]
    #[inline(never)]
    fn in_place_enter_non_size<E: From<BE>>(
        &mut self,
        b: &[u8],
        tp: &impl BodyPolicy<E>,
    ) -> Result<Result<(usize, usize), InPlaceStep>, E> {
        let (mut read, mut w) = (0usize, 0usize);
        if self.state != PS::DataCrlf {
            match self.step_slow_with(b, tp)? {
                Step::End { trailers, consumed } => {
                    return Ok(Err(ip_end!(0, consumed, 0, trailers.len())))
                }
                Step::Incomplete { consumed } => return Ok(Err(ip_inc!(0, consumed))),
                Step::Data { data, consumed } => {
                    (w, read) = (data.len(), consumed);
                    if self.state == PS::Size {
                        return Ok(Ok((read, w)));
                    }
                    if self.state == PS::Data {
                        return Ok(Err(ip_inc!(w, read)));
                    }
                }
            }
        }
        match consume_crlf(&b[read..], tp.limits().2) {
            Ok(rest) => {
                let n = b.len() - read - rest.len();
                self.commit_advance(n).map_err(E::from)?;
                self.state = PS::Size;
                Ok(Ok((read + n, w)))
            }
            Err(CrlfError::Incomplete) => {
                self.advance = 0;
                check_seen!(self.read.saturating_add((b.len() - read) as u64), self.total);
                Ok(Err(ip_inc!(w, read)))
            }
            Err(CrlfError::Invalid) => Err(E::from(BE::MissingChunkTerminator)),
        }
    }
    #[inline(always)]
    pub fn in_place_size_loop<const CHK: bool, const ONESHOT: bool, E: From<BE>>(
        &mut self,
        buf: &mut [u8],
        (sr, sw): (usize, usize),
        tp: &impl BodyPolicy<E>,
    ) -> Result<InPlaceStep, E> {
        let (mb, me, st) = tp.limits();
        let (len, base, mut read, mut w, mut rem_max) = (
            buf.len(),
            if ONESHOT { 0 } else { self.read - sr as u64 },
            sr,
            sw,
            if ONESHOT { mb } else { mb - self.total },
        );
        macro_rules! set { ($($f:ident = $v:expr),*) => { if !ONESHOT { $(self.$f = $v;)* } }; }
        loop {
            let (sz, ds) = match parse_chunk_size_slice(&buf[read..], me, st) {
                Ok((sz, after)) => (sz, len - after.len()),
                Err(e) => {
                    set!(read = base + read as u64, total = mb - rem_max);
                    ensure!(e == BE::Incomplete, E::from(e));
                    check_ov!(CHK, base + len as u64, mb - rem_max);
                    ensure!(!ONESHOT, E::from(BE::Incomplete));
                    self.advance = 0;
                    return Ok(ip_inc!(w, read));
                }
            };
            if sz > rem_max {
                set!(read = base + read as u64, total = mb - rem_max);
                return Err(E::from(BE::BodyTooLarge));
            }
            if sz == 0 {
                let tot = mb - rem_max;
                if ds + 1 < len && buf[ds] == b'\r' && buf[ds + 1] == b'\n' {
                    let end = ds + 2;
                    check_ov!(CHK, base + end as u64, tot);
                    set!(
                        advance = end - read,
                        read = base + end as u64,
                        total = tot,
                        state = PS::Done
                    );
                    return Ok(ip_end!(w, end, ds, ds));
                }
                if ONESHOT {
                    let d = tp.trailers_slice(buf, ds, tot)?;
                    return Ok(ip_end!(w, d.consumed, ds, ds + d.trailers.len()));
                }
                set!(
                    read = base + read as u64,
                    total = tot,
                    trailer_cursor = 0,
                    trailer_count = 0,
                    state = PS::Trailers
                );
                let r = tp.trailers_pull((0, 0, self.read, tot), &buf[read..], ds - read)?;
                return Ok(match self.apply_trailer(r) {
                    Step::End { trailers, consumed } => {
                        ip_end!(w, read + consumed, ds, ds + trailers.len())
                    }
                    Step::Incomplete { consumed } => ip_inc!(w, read + consumed),
                    Step::Data { .. } => unreachable!(),
                });
            }
            let av = len - ds;
            if sz > av as u64 {
                ensure!(usize::try_from(sz).is_ok(), E::from(BE::ChunkSizeOverflow));
                if ONESHOT {
                    check_ov!(CHK, ds as u64, mb - rem_max);
                    return Err(E::from(BE::Incomplete));
                }
                if av > 0 {
                    if ds != w {
                        buf.copy_within(ds..len, w);
                    }
                    (w, rem_max) = (w + av, rem_max - av as u64);
                }
                set!(
                    read = base + len as u64,
                    total = mb - rem_max,
                    remaining = sz - av as u64,
                    state = PS::Data,
                    advance = len - read
                );
                check_ov!(CHK, self.read, self.total);
                return Ok(ip_inc!(w, len));
            }
            let (szu, de) = (sz as usize, ds + sz as usize);
            if ds != w {
                buf.copy_within(ds..de, w);
            }
            (w, rem_max) = (w + szu, rem_max - sz);
            if de + 1 < len && buf[de] == b'\r' && buf[de + 1] == b'\n' {
                read = de + 2;
                if CHK && overhead_exceeded(base + read as u64, mb - rem_max) {
                    set!(read = base + read as u64, total = mb - rem_max);
                    return Err(E::from(BE::OverheadTooLarge));
                }
                continue;
            }
            let tot = mb - rem_max;
            set!(remaining = 0, read = base + de as u64, total = tot, state = PS::DataCrlf);
            check_ov!(CHK, base + de as u64, tot);
            match consume_crlf(&buf[de..], st) {
                Ok(next) => {
                    read = len - next.len();
                    set!(state = PS::Size);
                    if CHK && overhead_exceeded(base + read as u64, tot) {
                        set!(read = base + read as u64);
                        return Err(E::from(BE::OverheadTooLarge));
                    }
                }
                Err(CrlfError::Incomplete) => {
                    check_ov!(CHK, base + len as u64, tot);
                    ensure!(!ONESHOT, E::from(BE::Incomplete));
                    self.advance = 0;
                    return Ok(ip_inc!(w, de));
                }
                Err(CrlfError::Invalid) => return Err(E::from(BE::MissingChunkTerminator)),
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub fn in_place_size_loop_checked<const ONESHOT: bool, E: From<BE>>(
        &mut self,
        b: &mut [u8],
        rw: (usize, usize),
        tp: &impl BodyPolicy<E>,
    ) -> Result<InPlaceStep, E> {
        self.in_place_size_loop::<true, ONESHOT, E>(b, rw, tp)
    }
    #[inline]
    pub fn in_place_step_with<E: From<BE>>(
        &mut self,
        b: &mut [u8],
        tp: &impl BodyPolicy<E>,
    ) -> Result<InPlaceStep, E> {
        let rw = if self.state == PS::Size {
            (0, 0)
        } else {
            match self.in_place_enter_non_size(b, tp)? {
                Ok(rw) => rw,
                Err(s) => return Ok(s),
            }
        };
        if self.read.saturating_add((b.len() - rw.0) as u64) < 102_400 {
            self.in_place_size_loop::<false, false, E>(b, rw, tp)
        } else {
            self.in_place_size_loop_checked::<false, E>(b, rw, tp)
        }
    }
}

_define_enum! { /// One step from [`InPlaceChunkedDecoder::step`] or `SecureInPlaceChunkedDecoder::step`.
#[must_use] pub enum InPlaceStep { Incomplete { written: usize, consumed: usize }, End { written: usize, consumed: usize, trailers_start: usize, trailers_end: usize } } }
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
    pub fn body<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[..self.decoded_len]
    }
    #[inline(always)]
    pub fn trailers<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.trailers_start..self.trailers_end]
    }
    #[inline(always)]
    pub fn remaining<'a>(&self, b: &'a [u8]) -> &'a [u8] {
        &b[self.consumed..]
    }
}

#[inline]
fn framing_from_headers(
    b: &[u8],
    hs: &[marbhttp_header::span::Header],
    v: u8,
    d: Framing,
) -> R<Framing> {
    let (mut cl, mut te) = (None, false);
    for h in hs {
        let (no, nl, vo, vl) =
            (h.name.off as usize, h.name.len as usize, h.value.off as usize, h.value.len as usize);
        if nl == 14 && is_content_length_14(&b[no..no + 14]) {
            ensure!(cl.is_none(), BE::FramingConflict);
            cl = Some(
                marbhttp_header_secure::parse_content_length(&b[vo..vo + vl])
                    .ok_or(BE::MalformedContentLength)?,
            );
        } else if nl == 17 && is_transfer_encoding_17(&b[no..no + 17]) {
            ensure!(
                v != 0 && !te && marbhttp_header_secure::te_chunked(&b[vo..vo + vl], false),
                BE::FramingConflict
            );
            te = true;
        }
    }
    match (te, cl) {
        (true, Some(_)) => Err(BE::FramingConflict),
        (true, None) => Ok(Framing::Chunked),
        (false, c) => Ok(c.map_or(d, Framing::ContentLength)),
    }
}
pub fn framing_from_request<const N: usize>(b: &[u8], r: &RequestN<N>) -> R<Framing> {
    framing_from_headers(b, &r.headers[..r.count], r.version, Framing::NoBody)
}
pub fn framing_from_response<const N: usize>(
    b: &[u8],
    r: &ResponseN<N>,
    m: RequestMethod,
) -> R<Framing> {
    if m == RequestMethod::Head
        || (m == RequestMethod::Connect && (200..300).contains(&r.code))
        || (100..200).contains(&r.code)
        || matches!(r.code, 204 | 304)
    {
        Ok(Framing::NoBody)
    } else {
        framing_from_headers(b, &r.headers[..r.count], r.version, Framing::CloseDelimited)
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! _define_body_api {
    (@disp $buf:expr, $c:expr, $on_data:expr, $on_empty:expr, $on_trl:expr) => {{ let (buf, lim) = ($buf, ($c.max_body, $c.max_extension, $c.strict_crlf)); if buf.len() < 102_400 { $crate::decode_chunked_driver_parts::<false, _, _>(buf, lim, $on_data, $on_empty, $on_trl) } else { $crate::decode_chunked_driver_parts_checked(buf, lim, $on_data, $on_empty, $on_trl) } }};
    (@ch_common $cfg:ty, $err:ty) => {
        #[inline(always)] pub fn new(config: $cfg) -> Self { Self { config, core: $crate::ChunkedPullCore::new() } } #[inline(always)] pub fn reset(&mut self) { self.core.reset(); }
        #[inline(always)] pub fn total_decoded(&self) -> u64 { self.core.total } #[inline(always)] pub fn total_read(&self) -> u64 { self.core.read }
        #[inline(always)] pub fn is_done(&self) -> bool { self.core.is_done() } #[inline(always)] pub fn finish_eof(&self) -> core::result::Result<(), $err> { if self.is_done() { Ok(()) } else { Err(<$err>::Incomplete) } }
    };
    ($cfg:ty, $err:ty, $framing:ident; $(#[$d1:meta])* $fn_with:ident, $(#[$d2:meta])* $fn_trailers:ident, $(#[$d3:meta])* $fn_in_place:ident; $(#[$cdoc:meta])* $chunked:ident, $(#[$idoc:meta])* $inplace:ident; $(#[$cldoc:meta])* $cl:ident, $(#[$clcdoc:meta])* $close:ident; $(#[$udoc:meta])* $uni:ident, $uinner:ident) => {
        $(#[$d1])* #[inline(always)] pub fn $fn_with<F: FnMut(&[u8])>(buf: &[u8], c: &$cfg, f: F) -> core::result::Result<usize, $err> { $crate::_define_body_api!(@disp buf, c, f, |e| e, |b, pos, tot| $crate::BodyPolicy::<$err>::trailers_slice(c, b, pos, tot).map(|d| d.consumed)) }
        $(#[$d2])* #[inline(always)] pub fn $fn_trailers<'a, F: FnMut(&'a [u8])>(buf: &'a [u8], c: &$cfg, f: F) -> core::result::Result<$crate::DecodedChunked<'a>, $err> { $crate::_define_body_api!(@disp buf, c, f, |e| $crate::DecodedChunked { consumed: e, trailers: &[] }, |b, pos, tot| $crate::BodyPolicy::<$err>::trailers_slice(c, b, pos, tot)) }
        $(#[$d3])* #[inline(always)] pub fn $fn_in_place(buf: &mut [u8], c: &$cfg) -> core::result::Result<$crate::InPlaceDecoded, $err> {
            let mut core = $crate::ChunkedPullCore::new();
            let step = if buf.len() < 102_400 { core.in_place_size_loop::<false, true, $err>(buf, (0, 0), c)? } else { core.in_place_size_loop_checked::<true, $err>(buf, (0, 0), c)? };
            match step { $crate::InPlaceStep::End { written, consumed, trailers_start, trailers_end } => Ok($crate::InPlaceDecoded { decoded_len: written, consumed, trailers_start, trailers_end }), $crate::InPlaceStep::Incomplete { .. } => Err(<$err>::Incomplete) }
        }
        $(#[$cdoc])* #[derive(Clone, Debug)] pub struct $chunked { config: $cfg, core: $crate::ChunkedPullCore }
        impl $chunked {
            $crate::_define_body_api!(@ch_common $cfg, $err);
            #[deprecated(since = "0.1.1", note = "use step() instead")] #[inline(always)] pub fn last_advance(&self) -> usize { self.core.advance }
            #[inline(never)] fn step_slow<'a>(core: &mut $crate::ChunkedPullCore, c: &$cfg, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { core.step_slow_with(buf, c) }
            #[inline(always)] fn step_core_with<'a>(core: &mut $crate::ChunkedPullCore, c: &$cfg, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { if let Some((data, consumed)) = core.step_fast_data(buf, c.max_body) { return Ok($crate::Step::Data { data, consumed }); } Self::step_slow(core, c, buf) }
            #[deprecated(since = "0.1.1", note = "use step() instead")] #[inline(always)] pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Frame<'a>, $err> { if let Some((d, _)) = self.core.step_fast_data(buf, self.config.max_body) { return Ok($crate::Frame::Data(d)); } match Self::step_slow(&mut self.core, &self.config, buf)? { $crate::Step::Data { data, .. } => Ok($crate::Frame::Data(data)), $crate::Step::End { trailers, .. } => Ok($crate::Frame::End { trailers }), $crate::Step::Incomplete { .. } => Err(<$err>::Incomplete) } }
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { Self::step_core_with(&mut self.core, &self.config, buf) }
        }
        $(#[$idoc])* #[derive(Clone, Debug)] pub struct $inplace { config: $cfg, core: $crate::ChunkedPullCore }
        impl $inplace { $crate::_define_body_api!(@ch_common $cfg, $err); #[inline] pub fn step(&mut self, buf: &mut [u8]) -> core::result::Result<$crate::InPlaceStep, $err> { self.core.in_place_step_with(buf, &self.config) } }
        $(#[$cldoc])* #[derive(Clone, Debug)] pub struct $cl { remaining: u64, total: u64, advance: usize }
        impl $cl {
            #[inline(always)] pub fn new(cl: u64, c: $cfg) -> core::result::Result<Self, $err> { let mut d = Self { remaining: 0, total: 0, advance: 0 }; d.reset(cl, c)?; Ok(d) }
            #[inline(always)] pub fn reset(&mut self, cl: u64, c: $cfg) -> core::result::Result<(), $err> { *self = Self { remaining: 0, total: 0, advance: 0 }; if cl > c.max_body { Err(<$err>::BodyTooLarge) } else { self.remaining = cl; Ok(()) } }
            #[inline(always)] pub fn remaining(&self) -> u64 { self.remaining } #[inline(always)] pub fn total_decoded(&self) -> u64 { self.total } #[inline(always)] pub fn is_done(&self) -> bool { self.remaining == 0 }
            #[inline(always)] pub fn finish_eof(&self) -> core::result::Result<(), $err> { if self.is_done() { Ok(()) } else { Err(<$err>::Incomplete) } }
            #[doc(hidden)] #[inline(always)] pub fn advance_len(&self) -> usize { self.advance } #[deprecated(since = "0.1.1", note = "use step() instead")] #[inline(always)] pub fn last_advance(&self) -> usize { self.advance }
            #[doc(hidden)] #[inline(always)] pub fn next_frame_inner<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Frame<'a>, $err> { self.advance = 0; if self.remaining == 0 { return Ok($crate::Frame::End { trailers: &[] }); } if buf.is_empty() { return Err(<$err>::Incomplete); } let take = usize::try_from(self.remaining).map_or(buf.len(), |r| buf.len().min(r)); (self.remaining, self.total, self.advance) = (self.remaining - take as u64, self.total + take as u64, take); Ok($crate::Frame::Data(&buf[..take])) }
            #[deprecated(since = "0.1.1", note = "use step() instead")] #[inline(always)] pub fn next_frame<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Frame<'a>, $err> { self.next_frame_inner(buf) }
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { match self.next_frame_inner(buf) { Ok($crate::Frame::Data(data)) => Ok($crate::Step::Data { data, consumed: self.advance }), Ok($crate::Frame::End { trailers }) => Ok($crate::Step::End { trailers, consumed: self.advance }), Err(<$err>::Incomplete) => Ok($crate::Step::Incomplete { consumed: self.advance }), Err(e) => Err(e) } }
        }
        $(#[$clcdoc])* #[derive(Clone, Debug)] pub struct $close { max_body: u64, total: u64, done: bool }
        impl $close {
            #[inline(always)] pub const fn new(c: $cfg) -> Self { Self { max_body: c.max_body, total: 0, done: false } } #[inline(always)] pub fn reset(&mut self) { (self.total, self.done) = (0, false); }
            #[inline(always)] pub const fn total_decoded(&self) -> u64 { self.total } #[inline(always)] pub const fn is_done(&self) -> bool { self.done } #[inline(always)] pub fn finish_eof(&mut self) -> core::result::Result<(), $err> { self.done = true; Ok(()) }
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { if self.done { return Ok($crate::Step::End { trailers: &[], consumed: 0 }); } if buf.is_empty() { return Ok($crate::Step::Incomplete { consumed: 0 }); } let len = buf.len() as u64; if len > self.max_body - self.total { return Err(<$err>::BodyTooLarge); } self.total += len; Ok($crate::Step::Data { data: buf, consumed: buf.len() }) }
        }
        #[derive(Clone, Debug)] enum $uinner { NoBody, ContentLength { remaining: u64, total: u64 }, Chunked($crate::ChunkedPullCore), CloseDelimited { total: u64, done: bool } }
        $(#[$udoc])* #[derive(Clone, Debug)] pub struct $uni { config: $cfg, inner: $uinner }
        impl $uni {
            #[inline(always)] pub fn new(framing: $framing, config: $cfg) -> core::result::Result<Self, $err> { let mut d = Self { config, inner: $uinner::NoBody }; d.reset(framing)?; Ok(d) }
            #[inline(never)] fn step_chunked<'a>(core: &mut $crate::ChunkedPullCore, config: &$cfg, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> { $chunked::step_core_with(core, config, buf) }
            #[inline(always)] pub fn step<'a>(&mut self, buf: &'a [u8]) -> core::result::Result<$crate::Step<'a>, $err> {
                if let $uinner::ContentLength { remaining, total } = &mut self.inner { if *remaining == 0 { return Ok($crate::Step::End { trailers: &[], consumed: 0 }); } if buf.is_empty() { return Ok($crate::Step::Incomplete { consumed: 0 }); } let take = usize::try_from(*remaining).map_or(buf.len(), |r| buf.len().min(r)); (*remaining, *total) = (*remaining - take as u64, *total + take as u64); return Ok($crate::Step::Data { data: &buf[..take], consumed: take }); }
                if let $uinner::CloseDelimited { total, done } = &mut self.inner { if *done { return Ok($crate::Step::End { trailers: &[], consumed: 0 }); } if buf.is_empty() { return Ok($crate::Step::Incomplete { consumed: 0 }); } let len = buf.len() as u64; if len > self.config.max_body - *total { return Err(<$err>::BodyTooLarge); } *total += len; return Ok($crate::Step::Data { data: buf, consumed: buf.len() }); }
                if let $uinner::Chunked(core) = &mut self.inner { return Self::step_chunked(core, &self.config, buf); }
                Ok($crate::Step::End { trailers: &[], consumed: 0 })
            }
            #[inline(always)] pub fn finish_eof(&mut self) -> core::result::Result<(), $err> { match &mut self.inner { $uinner::ContentLength { remaining, .. } if *remaining != 0 => Err(<$err>::Incomplete), $uinner::CloseDelimited { done, .. } => { *done = true; Ok(()) } $uinner::Chunked(c) if !c.is_done() => Err(<$err>::Incomplete), _ => Ok(()) } }
            #[inline(always)] pub fn is_done(&self) -> bool { match &self.inner { $uinner::NoBody => true, $uinner::ContentLength { remaining, .. } => *remaining == 0, $uinner::Chunked(c) => c.is_done(), $uinner::CloseDelimited { done, .. } => *done } }
            #[inline(always)] pub fn total_decoded(&self) -> u64 { match &self.inner { $uinner::NoBody => 0, $uinner::ContentLength { total, .. } | $uinner::CloseDelimited { total, .. } => *total, $uinner::Chunked(c) => c.total } }
            #[inline(always)] pub fn framing(&self) -> $framing { match &self.inner { $uinner::NoBody => $framing::NoBody, $uinner::ContentLength { remaining, total } => $framing::ContentLength(*total + *remaining), $uinner::Chunked(_) => $framing::Chunked, $uinner::CloseDelimited { .. } => $framing::CloseDelimited } }
            #[inline(always)] pub const fn config(&self) -> $cfg { self.config }
            #[inline(always)] pub fn reset(&mut self, framing: $framing) -> core::result::Result<(), $err> { match framing { $framing::NoBody => { self.inner = $uinner::NoBody; Ok(()) } $framing::ContentLength(remaining) => if remaining > self.config.max_body { self.inner = $uinner::NoBody; Err(<$err>::BodyTooLarge) } else { self.inner = $uinner::ContentLength { remaining, total: 0 }; Ok(()) }, $framing::Chunked => { if let $uinner::Chunked(core) = &mut self.inner { core.reset(); } else { self.inner = $uinner::Chunked($crate::ChunkedPullCore::new()); } Ok(()) } $framing::CloseDelimited => { self.inner = $uinner::CloseDelimited { total: 0, done: false }; Ok(()) } } }
        }
    };
}
_define_body_api! {
    BodyConfig, BodyError, Framing;
    /// Buffered chunked decode: invokes `f` per chunk slice and returns total consumed bytes.
    decode_chunked_with,
    /// Buffered chunked decode returning total `consumed` bytes and raw `trailers` slice.
    decode_chunked_with_trailers,
    /// One-shot in-place chunked decoder compacting payloads into `&buf[..decoded_len]` while preserving trailers and pipelined bytes.
    decode_chunked_in_place;
    /// Zero-copy streaming / pull chunked decoder; pass `&buf[cursor..]` to [`Self::step()`] and advance by `consumed`.
    ChunkedDecoder,
    /// Stateful, zero-allocation, safe in-place chunked decoder compacting payloads to `&buf[..written]`.
    InPlaceChunkedDecoder;
    /// Zero-copy streaming / pull Content-Length decoder.
    ClDecoder,
    /// Zero-copy streaming decoder for close-delimited HTTP response bodies ([`Framing::CloseDelimited`]).
    CloseDelimitedDecoder;
    /// Unified, stack-allocated streaming HTTP/1.1 body decoder with config-preserving [`Self::reset`].
    BodyDecoder, BodyDecoderInner
}
impl BodyDecoder {
    #[inline]
    pub fn from_request<const N: usize>(buf: &[u8], req: &RequestN<N>, cfg: BodyConfig) -> R<Self> {
        Self::new(framing_from_request(buf, req)?, cfg)
    }
    #[inline]
    pub fn from_response<const N: usize>(
        b: &[u8],
        r: &ResponseN<N>,
        m: RequestMethod,
        c: BodyConfig,
    ) -> R<Self> {
        Self::new(framing_from_response(b, r, m)?, c)
    }
}
/// Alias for [`decode_cl`].
pub use self::decode_cl as cl_slice;

#[doc(hidden)]
#[macro_export]
macro_rules! _body_test_harness {
    (@eq $($a:expr => $b:expr);* $(;)?) => { $(assert_eq!($a, $b);)* };
    (@all $f:ident, $e:ty; $($w:literal, $c:expr => $v:ident);* $(;)?) => { $($f($w, $c, <$e>::$v);)* };
    (@disp $e:ty; $($v:ident);*) => { for e in [$(<$e>::$v),*] { let s = format!("{e}"); assert!(!s.is_empty() && s != format!("{e:?}")); } };
    ($cfg:ty, $err:ty, $framing:ident, $cl:ident, $close:ident, $ch:ident, $ip:ident, $uni:ident, $iter:ident, $ecl:ident, $ew:ident, $et:ident, $eip:ident) => {
        type Run = (Vec<u8>, usize, Vec<u8>);
        fn abusive(n: usize, term: bool) -> Vec<u8> { let mut b: Vec<u8> = (0..n).flat_map(|_| [b"1;".as_slice(), &[b'e'; 1024], b"\r\nX\r\n"].concat()).collect(); if term { b.extend_from_slice(b"0\r\n\r\n"); } b }
        fn pad_trl(n: usize) -> Vec<u8> { [b"X-Pad: ".as_slice(), &vec![b'a'; n], b"\r\n"].concat() }
        fn drive<D>(d: &mut D, w: &[u8], rs: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<$crate::Step<'a>, $err>, mut eof: impl FnMut(&mut D) -> Result<(), $err>) -> Result<Run, $err> {
            let (mut cur, mut avail, mut body) = (0, if rs == 1 { 0 } else { rs.min(w.len()) }, Vec::new());
            loop { match step(d, &w[cur..avail])? { $crate::Step::Data { data, consumed } => { body.extend_from_slice(data); cur += consumed; avail = avail.max(cur); } $crate::Step::End { trailers, consumed } => return Ok((body, cur + consumed, trailers.to_vec())), $crate::Step::Incomplete { consumed } => { cur += consumed; avail = avail.max(cur); if consumed == 0 { if avail >= w.len() { eof(d)?; return Ok((body, cur, Vec::new())); } avail = avail.saturating_add(rs).min(w.len()); } } } }
        }
        fn drive_ch(w: &[u8], c: $cfg, rs: usize) -> Result<Run, $err> { let mut d = $ch::new(c); let r = drive(&mut d, w, rs, $ch::step, |_| Err(<$err>::Incomplete))?; assert!(d.is_done() && d.total_read() == r.1 as u64 && d.finish_eof() == Ok(())); Ok(r) }
        fn drive_uni(d: &mut $uni, w: &[u8], rs: usize, eof: bool) -> Result<Run, $err> { let r = drive(d, w, rs, $uni::step, |d| if eof { d.finish_eof() } else { Err(<$err>::Incomplete) })?; assert!(d.is_done() && d.total_decoded() == r.0.len() as u64 && d.finish_eof() == Ok(())); Ok(r) }
        fn drive_ip(w: &[u8], c: $cfg, rs: usize) -> Result<Run, $err> {
            let (mut d, mut work, mut body, mut src, mut tot) = ($ip::new(c), Vec::new(), Vec::new(), 0, 0);
            loop {
                if src < w.len() { let n = (src + rs).min(w.len()); work.extend_from_slice(&w[src..n]); src = n; }
                match d.step(&mut work)? { $crate::InPlaceStep::Incomplete { written, consumed } => { assert!(written <= consumed); body.extend_from_slice(&work[..written]); work.drain(..consumed); tot += consumed; if src >= w.len() && consumed == 0 { return Err(<$err>::Incomplete); } } $crate::InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => { assert!(written <= ts && ts <= te && te <= consumed && d.is_done() && d.finish_eof() == Ok(())); body.extend_from_slice(&work[..written]); return Ok((body, tot + consumed, work[ts..te].to_vec())); } }
            }
        }
        fn all_err(w: &[u8], c: $cfg, e: $err) { let mut u = $uni::new($framing::Chunked, c).unwrap(); assert_eq!([$ew(w, &c, |_| {}).unwrap_err(), $et(w, &c, |_| {}).unwrap_err(), drive_ch(w, c, usize::MAX).unwrap_err(), drive_ch(w, c, 1).unwrap_err(), $eip(&mut w.to_vec(), &c).unwrap_err(), drive_uni(&mut u, w, usize::MAX, false).unwrap_err()], [e; 6]); }
        fn check_iter_fold(cases: &[(&[u8], $cfg)]) { for &(raw, conf) in cases { let (mut it, mut f_out) = ($iter::new(raw, conf), Vec::new()); let n_out: Vec<_> = it.by_ref().collect(); $iter::new(raw, conf).for_each(|v| f_out.push(v)); assert_eq!((f_out, it.next()), (n_out, None)); } }
        fn test_shared_streaming_dos_and_resets(c: $cfg, c4m: $cfg, cr: $cfg) {
            for &(w, e) in &[(b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), <$err>::MalformedChunkSize), (b"+5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b" 5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"\t5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"0x5\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"\r\n", <$err>::MalformedChunkSize), (b";ext\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"5   \r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkSize), (b"5\nhello\n0\n\n", <$err>::MalformedChunkSize), (b"10000000000000000\r\n", <$err>::ChunkSizeOverflow), (b"00000000000000001\r\n", <$err>::ChunkSizeOverflow), (b"5\r\nhello0\r\n\r\n", <$err>::MissingChunkTerminator), (b"5\r\nhello\n0\r\n\r\n", <$err>::MissingChunkTerminator), (b"5\r\nhello\rX0\r\n\r\n", <$err>::MissingChunkTerminator), (b"1;a\x00b\r\nx\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"1;a\x7fb\r\nx\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;====\"unterm\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;=v\r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5;a=1 \r\nhello\r\n0\r\n\r\n", <$err>::MalformedChunkExtension), (b"5\r\nhello\r\n0\r\nX-T: v\n\r\n", <$err>::MalformedTrailer), (b"5\r\nhello\r\n0\r\nX-T: v\r\n\n", <$err>::MalformedTrailer), (b"5\r\nhel", <$err>::Incomplete)] { all_err(w, c, e); }
            let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
            let exp = (b"hello0123456789abcdef!".to_vec(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
            for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
                assert_eq!((drive_ch(ch_w, c, win).unwrap(), drive_ip(ch_w, c, win).unwrap(), drive_uni(&mut $uni::new($framing::Chunked, c).unwrap(), ch_w, win, false).unwrap()), (exp.clone(), exp.clone(), exp.clone()));
                assert_eq!((drive_uni(&mut $uni::new($framing::ContentLength(10), c).unwrap(), b"0123456789TAIL", win, false).unwrap().0, drive_uni(&mut $uni::new($framing::CloseDelimited, c).unwrap(), b"close-stream-payload", win, true).unwrap().0), (b"0123456789".to_vec(), b"close-stream-payload".to_vec()));
            }
            for &(hex, sz, win) in &[(b"10000".as_slice(), 0x10000usize, 4096usize), (b"40000", 0x40000, 16384), (b"00010000", 0x10000, 7919)] {
                let pay: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
                let wire = [hex, b"\r\n", &pay, b"\r\n0\r\nX-Sz: ok\r\n\r\n"].concat();
                let (mut eo, mut ip) = (Vec::with_capacity(sz), wire.clone());
                let (dec, ipr) = ($et(&wire, &c4m, |s| eo.extend_from_slice(s)).unwrap(), $eip(&mut ip, &c4m).unwrap());
                assert_eq!((dec.consumed, dec.trailers, eo.as_slice(), ipr.body(&ip), drive_ch(&wire, c4m, win).unwrap().0.as_slice()), (wire.len(), b"X-Sz: ok\r\n".as_slice(), pay.as_slice(), pay.as_slice(), pay.as_slice()));
            }
            let p6000 = pad_trl(6000);
            assert!($ew(&abusive(90, true), &c, |_| {}).is_ok());
            for case in [&abusive(150, true), &[abusive(99, false).as_slice(), b"0\r\nX-P: ", &[b'p'; 600]].concat(), &[b"0\r\n".as_slice(), &p6000.repeat(17), b"X-Tail: ", &[b't'; 400]].concat(), &[b"0\r\n".as_slice(), &p6000.repeat(18)].concat()] {
                assert_eq!([$ew(case, &c, |_| {}).unwrap_err(), $et(case, &c, |_| {}).unwrap_err(), $eip(&mut case.clone(), &c).unwrap_err()], [<$err>::OverheadTooLarge; 3]);
                let (mut d, mut cur) = ($ch::new(c), 0);
                let err = loop { match d.step(&case[cur..]) { Ok($crate::Step::Data { consumed, .. } | $crate::Step::Incomplete { consumed }) => cur += consumed, Err(e) => break e, Ok($crate::Step::End { .. }) => panic!() } };
                assert!(err == <$err>::OverheadTooLarge && !d.is_done());
            }
            assert_eq!(($ecl(b"hello!", 5, &cr), $ecl(b"hi", 5, &cr), $ecl(b"a", 33, &cr)), (Ok(b"hello".as_slice()), Err(<$err>::Incomplete), Err(<$err>::BodyTooLarge)));
            let (mut cl, mut cd) = ($cl::new(5, cr).unwrap(), $close::new(cr.with_max_body(5)));
            assert_eq!((cl.finish_eof(), cl.step(b"hel"), cl.reset(33, cr), cl.is_done(), cl.step(b"x"), cd.step(b"12345"), cd.step(b"6"), cd.finish_eof(), cd.step(b"x")), (Err(<$err>::Incomplete), Ok($crate::Step::Data { data: b"hel", consumed: 3 }), Err(<$err>::BodyTooLarge), true, Ok($crate::Step::End { trailers: &[], consumed: 0 }), Ok($crate::Step::Data { data: b"12345", consumed: 5 }), Err(<$err>::BodyTooLarge), Ok(()), Ok($crate::Step::End { trailers: &[], consumed: 0 })));
            cd.reset();
            let modes = [$framing::NoBody, $framing::ContentLength(5), $framing::Chunked, $framing::CloseDelimited];
            let run = |d: &mut $uni, f: $framing| {
                assert_eq!((d.framing(), d.config(), d.total_decoded()), (f, cr, 0));
                match f { $framing::NoBody => assert!(d.is_done() && d.step(b"X") == Ok($crate::Step::End { trailers: &[], consumed: 0 })), $framing::ContentLength(5) => assert_eq!(drive_uni(d, b"helloX", 2, false).unwrap().0, b"hello"), $framing::Chunked => assert_eq!(drive_uni(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n", 3, false).unwrap(), (b"abc".to_vec(), 21, b"X-T: 1\r\n".to_vec())), $framing::CloseDelimited => assert_eq!(drive_uni(d, b"close", 2, true).unwrap().0, b"close"), _ => unreachable!() }
            };
            for &from in &modes { for &to in &modes { let mut d = $uni::new(from, cr).unwrap(); run(&mut d, from); d.reset(to).unwrap(); run(&mut d, to); } }
            let mut st = 0x12345678u64;
            let mut next = || { st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); st >> 33 };
            for _ in 0..200 {
                let mut full = Vec::new();
                for _ in 0..(next() % 4) { let sz = (next() % 13) as usize; full.extend_from_slice(&[format!("{sz:x}").as_bytes(), [b"".as_slice(), b";ext", b";\x01bad"][(next() % 3) as usize], b"\r\n", &vec![b'a'; sz], [b"\r\n".as_slice(), b"XX", b"\n", b"\r\n"][(next() % 4) as usize]].concat()); }
                full.extend_from_slice(&[b"0\r\n".as_slice(), [b"".as_slice(), b"X-T: v\r\n", b"bad\r\n"][(next() % 3) as usize], b"\r\n"].concat());
                let (inp, mut b) = (&full[..(next() % (full.len() as u64 + 1)) as usize], Vec::new());
                assert_eq!($ew(inp, &c, |s| b.extend_from_slice(s)).map(|n| (b, n)), drive_ch(inp, c, usize::MAX).map(|(b, n, _)| (b, n)));
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use {BodyError as E, Framing as F, RequestMethod as M};
    _body_test_harness! { BodyConfig, BodyError, F, ClDecoder, CloseDelimitedDecoder, ChunkedDecoder, InPlaceChunkedDecoder, BodyDecoder, TrailerIter, decode_cl, decode_chunked_with, decode_chunked_with_trailers, decode_chunked_in_place }
    macro_rules! sz { ($c:ident; $($w:literal => $sz:expr, $p:expr);* $(;)?) => { $(assert_eq!(parse_chunk_size_line($w, 0, &$c), Ok(($sz, $p)));)* }; ($($w:literal, $cf:expr => $e:ident);* $(;)?) => { $(assert_eq!(parse_chunk_size_line($w, 0, &$cf), Err(E::$e));)* }; }
    macro_rules! req_f { ($($r:literal => $e:expr);* $(;)?) => { $({ let mut q = marbhttp_header::span::Request::default(); marbhttp_header::span::parse_request($r, &mut q).unwrap(); assert_eq!(framing_from_request($r, &q), $e); })* }; }
    macro_rules! resp_f { ($($r:literal, $m:ident => $e:expr);* $(;)?) => { $({ let mut q = marbhttp_header::span::Response::default(); marbhttp_header::span::parse_response($r, &mut q).unwrap(); assert_eq!(framing_from_response($r, &q, M::$m), $e); })* }; }

    #[test]
    fn chunk_size_extensions_cwe444_and_nonstrict_matrix() {
        let (c, ns, c4, b8) = (
            BodyConfig::default(),
            BodyConfig::default().with_strict_crlf(false),
            BodyConfig::default().with_max_extension(4),
            BodyConfig::default().with_max_extension(8),
        );
        sz!(c; b"0\r\n" => 0, 3; b"f\r\n" => 15, 3; b"40\r\n" => 64, 4; b"400\r\n" => 1024, 5; b"ffff\r\nXX" => 0xffff, 6; b"10000\r\n" => 0x10000, 7; b"40000\r\nP" => 0x40000, 7; b"100000\r\n" => 0x100000, 8; b"1234567\r\n" => 0x1234567, 9; b"DeAdBeEf\r\n" => 0xdead_beef, 10; b"ffffffffffffffff\r\n" => u64::MAX, 18; b"5 ;ext\r\n" => 5, 8; b"5\t;e\r\n" => 5, 6; b"10000 \t;e\r\n" => 0x10000, 11);
        sz!(b"", c => Incomplete; b"a", c => Incomplete; b"ffff\r", c => Incomplete; b"10000\r", c => Incomplete; b"ffffffffffffffff", c => Incomplete; b"5 ", c => Incomplete; b"5 \r\n", c => MalformedChunkSize; b"5 x\r\n", c => MalformedChunkSize; b"5     \r\n", c4 => MalformedChunkSize; b"10000\rX", c => MalformedChunkSize; b"10000000000000000\r\n", c => ChunkSizeOverflow; b"00000000000000001\r\n", c => ChunkSizeOverflow; b"5;123456789", b8 => MalformedChunkExtension);
        assert!(matches!(
            marbhttp_header::parse_chunk_size(b"5 ;ext\r\n").unwrap(),
            marbhttp_header::Status::Complete((8, 5))
        ));
        _body_test_harness!(@eq parse_chunk_size_line(b"10000\nD", 0, &c) => Err(E::MalformedChunkSize); parse_chunk_size_line(b"10000\nD", 0, &ns) => Ok((0x10000, 6)));
        for w in [
            b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5;ext=\"a;b\"\r\nhello\r\n0\r\n\r\n",
            b"5 ;a=1;b=2;flag\r\nhello\r\n0\r\n\r\n",
            b"5\t;ext=\tval\r\nhello\r\n0;final=yes\r\n\r\n",
            b"000000005\r\nhello\r\n0\r\n\r\n",
        ] {
            let (mut out, mut ip) = (Vec::new(), w.to_vec());
            _body_test_harness!(@eq decode_chunked_with(w, &c, |s| out.extend_from_slice(s)) => Ok(w.len()); out.as_slice() => b"hello"; drive_ch(w, c, 3).unwrap().0.as_slice() => b"hello"; decode_chunked_in_place(&mut ip, &c).unwrap().body(&ip) => b"hello");
        }
        _body_test_harness!(@all all_err, E; b"1;123456789\r\nx\r\n0\r\n\r\n", b8 => MalformedChunkExtension; b"5\r\nhello\r\n0\r\n\r\n", c.with_max_body(4) => BodyTooLarge; b"0\r\nbadline\r\n\r\n", c => MalformedTrailer; b"0\r\nX-1: a\r\nX-2: b\r\nX-3: c", c.with_max_trailers(2) => MalformedTrailer);
        let (lf, mut ip) =
            (b"5\nhello\n0\nX-T: v\nX-U: w\n\n", b"5\nhello\n0\nX-T: v\nX-U: w\n\n".to_vec());
        let (dec, ipr) = (
            decode_chunked_with_trailers(lf, &ns, |_| {}).unwrap(),
            decode_chunked_in_place(&mut ip, &ns).unwrap(),
        );
        _body_test_harness!(@eq dec.consumed => lf.len(); dec.trailers => b"X-T: v\nX-U: w\n"; ipr.body(&ip) => b"hello"; ipr.trailers(&ip) => b"X-T: v\nX-U: w\n"; drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()); TrailerIter::new(dec.trailers, ns).map(Result::unwrap).collect::<Vec<_>>() => vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]);
    }

    #[test]
    fn streaming_dos_trailers_framing_resets_and_diff() {
        let (c, ns, c8, cr) = (
            BodyConfig::default(),
            BodyConfig::default().with_strict_crlf(false),
            BodyConfig::default().with_max_trailer_line(8),
            BodyConfig::new().with_max_body(32).with_max_extension(8),
        );
        test_shared_streaming_dos_and_resets(
            c,
            BodyConfig::new().with_max_body(4 * 1024 * 1024),
            cr,
        );
        let (p6000, mut piped) = (pad_trl(6000), b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\n".to_vec());
        let piped_n = piped.len();
        piped.resize(110_000, b'P');
        let ratio = |t: usize| {
            let mut v =
                [format!("{:x}\r\n", 34_133usize).as_bytes(), &vec![b'a'; 34_133], b"\r\n0\r\n"]
                    .concat();
            while v.len() + p6000.len() + 11 <= t {
                v.extend_from_slice(&p6000);
            }
            let rem = t - 11 - v.len();
            [v, pad_trl(rem), b"\r\n".to_vec()].concat()
        };
        _body_test_harness!(@eq decode_chunked_with(&piped, &c, |_| {}) => Ok(piped_n); decode_chunked_in_place(&mut piped.clone(), &c).unwrap().consumed => piped_n; decode_chunked_with(&ratio(136_535), &c, |_| {}) => Ok(136_535); decode_chunked_with(&ratio(136_536), &c, |_| {}) => Err(E::OverheadTooLarge));
        for pad in 0..=24 {
            let mk = |s: &[u8]| [vec![b'x'; pad].as_slice(), s].concat();
            _body_test_harness!(@eq line_end(&mk(b"\r\n"), 0, true) => Ok(Some(pad + 2)); line_end(&mk(b"\n"), 0, true) => Err(E::MalformedTrailer); line_end(&mk(b"\n"), 0, false) => Ok(Some(pad + 1)); line_end(&mk(b"\rX"), 0, false) => Err(E::MalformedTrailer); line_end(&mk(b"\r"), 0, true) => Ok(None));
        }
        for n in 1..=20 {
            for v in 0..=20 {
                let b = [vec![b'N'; n].as_slice(), b":", &vec![b'v'; v], b"\r\n"].concat();
                let s = trailer_step(&b, 0, &c).unwrap().unwrap();
                assert_eq!((s.colon, s.eol, s.after), (n, n + 1 + v, n + 3 + v));
            }
        }
        let mut seen = Vec::new();
        for_each_trailer_line(b"X-T: v\nX-U: w\n", &ns, |a, b, c, d| seen.push((a, b, c, d)))
            .unwrap();
        _body_test_harness!(@eq scan_eol_and_colon::<true>(b"a\tb:v\r\n") => (5, 3); scan_eol_and_colon::<true>(b"a\x00b:v\r\n") => (5, 3); scan_eol_and_colon::<true>(b"a:\x80\xff\r\n") => (4, 1); seen => vec![(0, 3, 4, 2), (7, 3, 11, 2)]);
        check_iter_fold(&[
            (b"", c),
            (b"X-A: \t 1 \r\nX-B: 2\r\n", c),
            (b"X-A: 1\r\nbad\r\nX-C: 3\r\n", c),
            (b"X-A: 1\r\nX-B: 2\r\n", c.with_max_trailers(1)),
            (b"X-A: 123456\r\n", c8),
        ]);
        req_f!(b"POST /x HTTP/1.1\r\nContent-Length: 7\r\n\r\n" => Ok(F::ContentLength(7)); b"POST /x HTTP/1.1\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n" => Err(E::FramingConflict); b"POST /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n" => Err(E::FramingConflict); b"POST /x HTTP/1.1\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n" => Ok(F::Chunked));
        resp_f!(b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n", Other => Ok(F::NoBody); b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", Other => Ok(F::NoBody); b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", Other => Ok(F::NoBody); b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", Head => Ok(F::NoBody); b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n", Connect => Ok(F::NoBody); b"HTTP/1.1 407 Proxy\r\nContent-Length: 15\r\n\r\n", Connect => Ok(F::ContentLength(15)); b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", Other => Ok(F::Chunked); b"HTTP/1.1 200 OK\r\n\r\n", Other => Ok(F::CloseDelimited); b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n", Other => Err(E::MalformedContentLength); b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", Other => Err(E::FramingConflict));
        let (mut d, req_raw, resp_raw) = (
            BodyDecoder::new(F::Chunked, cr).unwrap(),
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        );
        let (mut req, mut resp) =
            (marbhttp_header::span::Request::default(), marbhttp_header::span::Response::default());
        let (hl, rhl) = (
            marbhttp_header::span::parse_request(req_raw, &mut req).unwrap(),
            marbhttp_header::span::parse_response(resp_raw, &mut resp).unwrap(),
        );
        _body_test_harness!(@eq M::from_bytes(b"HEAD") => M::Head; M::from_bytes(b"CONNECT") => M::Connect; M::from_bytes(b"head") => M::Other; d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); d.framing() => F::NoBody; d.is_done() => true; drive_uni(&mut BodyDecoder::from_request(req_raw, &req, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"hello"; drive_uni(&mut BodyDecoder::from_response(resp_raw, &resp, M::Other, cr).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0 => b"abc");
        _body_test_harness!(@disp E; Incomplete; MalformedChunkSize; ChunkSizeOverflow; MalformedChunkExtension; MissingChunkTerminator; MalformedTrailer; BodyTooLarge; MalformedContentLength; FramingConflict; OverheadTooLarge);
        assert!(
            !format!("{}{}", CrlfError::Incomplete, CrlfError::Invalid).is_empty()
                && core::mem::size_of::<BodyDecoder>() < 136
        );
    }
}
