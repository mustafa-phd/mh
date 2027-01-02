//! Zero-allocation, `#![forbid(unsafe_code)]`, `no_std` RFC 9110 §14.4 `Content-Range` parser and formatter.
//!
//! ```
//! use marbhttp_header_secure::range::ContentRange;
//! let cr = ContentRange::parse(b"bytes 0-499/1234").unwrap();
//! assert_eq!(cr, ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) });
//! let mut buf = [0u8; 32];
//! assert_eq!(cr.format_into(&mut buf).unwrap(), "bytes 0-499/1234");
//! ```

use core::fmt;

use crate::{doc_err_enum, ensure, eq_ascii_4, read_le_u32, read_le_u64, trim_ows, ByteSink, SinkOverflow};

doc_err_enum! { /// Errors returned when parsing or resolving an HTTP `Range`, `Content-Range`, or `If-Range` header.
#[non_exhaustive] #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)] pub enum RangeError {
    InvalidUnit => "invalid range unit"; InvalidSyntax => "invalid byte range syntax"; Overflow => "byte range integer overflow";
    InvalidBounds => "byte range start exceeds end"; Empty => "empty range set"; TooManyRanges => "too many byte ranges"; TooManyOverlaps => "too many overlapping byte ranges";
} }
crate::doc_struct! {
    #[doc = "Inclusive `[start, end]` byte range resolved against an entity length."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct ResolvedByteRange {
        start: u64 => "Inclusive start byte offset.";
        end: u64 => "Inclusive end byte offset.";
    }
}
impl ResolvedByteRange {
    crate::pub_getters! {
        #[inline] const is_empty(self) -> bool => self.end < self.start, "Returns `true` only if `end < start` (always `false` for valid resolved ranges).";
        #[inline] const fn content_range(self, complete_len: Option<u64>) -> ContentRange => ContentRange::bytes(self, complete_len), "Builds a `206 Partial Content` [`ContentRange`] header value for this resolved byte range.";
        #[inline] const fn len(self) -> u64 =>
            if self.end < self.start { 0 } else { (self.end - self.start).saturating_add(1) }, "Number of bytes covered by this inclusive range (saturating at `u64::MAX`, `0` if `end < start`).";
    }
}
#[doc = "RFC 9110 §14.4 `Content-Range` header value for `206 Partial Content` or `416 Range Not Satisfiable`."]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ContentRange {
    #[doc = "Satisfied byte range: `bytes <start>-<end>/<complete_len|*>` (`206 Partial Content`)."]
    Bytes {
        #[doc = "Inclusive start byte offset."]
        start: u64,
        #[doc = "Inclusive end byte offset."]
        end: u64,
        #[doc = "Complete representation length, or `None` for `*`."]
        complete_len: Option<u64>,
    },
    #[doc = "Unsatisfied range: `bytes */<complete_len>` (`416 Range Not Satisfiable`)."]
    Unsatisfied {
        #[doc = "Complete representation length."]
        complete_len: u64,
    },
}
#[inline(always)]
fn write_lit(dst: &mut [u8], pos: &mut usize, lit: &[u8]) {
    dst[*pos..*pos + lit.len()].copy_from_slice(lit);
    *pos += lit.len();
}
#[inline]
pub(crate) fn write_u64_dec_sink<S: ByteSink + ?Sized>(v: u64, out: &mut S) -> Result<usize, SinkOverflow> {
    let b = out.len();
    crate::_swar::write_u64_sink(v, out)?;
    Ok(out.len() - b)
}
#[inline(always)]
fn is_bytes_unit(p: &[u8]) -> bool {
    eq_ascii_4(p, 0, b"byte") && (p[4] | 0x20) == b's'
}
impl ContentRange {
    crate::pub_getters! {
    #[inline] const fn bytes(range: ResolvedByteRange, complete_len: Option<u64>) -> Self => Self::Bytes { start: range.start, end: range.end, complete_len }, "Creates a `206 Partial Content` `Content-Range` from `range` and optional `complete_len`.";
    #[inline] const fn unsatisfied(complete_len: u64) -> Self => Self::Unsatisfied { complete_len }, "Creates a `416 Range Not Satisfiable` `Content-Range` (`bytes */<complete_len>`).";
    #[inline] fn parse(input: &[u8]) -> Result<Self, RangeError> => parse_content_range(input), "Parses an RFC 9110 §14.4 `Content-Range` header value.";
    }
    crate::pub_getters! {
        #[inline] fn encode[S: crate::ByteSink + ?Sized](&self, out: &mut S) -> Result<usize, SinkOverflow> => self.encode_dyn(&mut crate::sink::DynSinkRef(out)), "Encodes this `Content-Range` value into `out` without allocation, returning `Err(SinkOverflow)` if `self` has invalid bounds or `out` overflows.";
    }
    #[doc = "Formats this `Content-Range` value into `buf` without allocation, returning `None` if `self` has invalid bounds or `buf` is too small."]
    #[inline]
    pub fn format_into<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
        crate::ret_if!(!self.is_valid(), None);
        let n = self.write_into_slice(buf)?;
        core::str::from_utf8(&buf[..n]).ok()
    }
    #[inline(always)]
    const fn is_valid(self) -> bool {
        match self {
            Self::Bytes { start, end, complete_len: Some(len) } => start <= end && end < len,
            Self::Bytes { start, end, complete_len: None } => start <= end,
            Self::Unsatisfied { .. } => true,
        }
    }
    #[inline(never)]
    fn encode_dyn(&self, out: &mut dyn ByteSink) -> Result<usize, SinkOverflow> {
        crate::bail_if!(!self.is_valid(), SinkOverflow);
        let needed = self.encoded_len();
        if let Some(dst) = out.try_claim_slice(needed) {
            let _ = self.write_into_slice(dst);
            return Ok(needed);
        }
        let mut buf = [0u8; 72];
        let n = self.write_into_slice(&mut buf).ok_or(SinkOverflow)?;
        out.try_extend_from_slice(&buf[..n])?;
        Ok(n)
    }
    #[inline(always)]
    fn encoded_len(&self) -> usize {
        match *self {
            Self::Bytes { start, end, complete_len } => 8 + crate::_swar::u64_dec_len_rt(start) + crate::_swar::u64_dec_len_rt(end) + complete_len.map_or(1, crate::_swar::u64_dec_len_rt),
            Self::Unsatisfied { complete_len } => 8 + crate::_swar::u64_dec_len_rt(complete_len),
        }
    }
    #[inline]
    fn write_into_slice(&self, dst: &mut [u8]) -> Option<usize> {
        #[inline(always)]
        fn put_u64(buf: &mut [u8], pos: &mut usize, v: u64, n: usize) {
            crate::fmt_u64_back(v, &mut buf[*pos..*pos + n]);
            *pos += n;
        }
        let mut pos = 0usize;
        match *self {
            Self::Bytes { start, end, complete_len } => {
                let (ns, ne, nc) = (crate::_swar::u64_dec_len_rt(start), crate::_swar::u64_dec_len_rt(end), complete_len.map_or(1, crate::_swar::u64_dec_len_rt));
                let needed = 8 + ns + ne + nc;
                crate::ret_if!(dst.len() < needed, None);
                write_lit(dst, &mut pos, b"bytes ");
                put_u64(dst, &mut pos, start, ns);
                dst[pos] = b'-';
                pos += 1;
                put_u64(dst, &mut pos, end, ne);
                dst[pos] = b'/';
                pos += 1;
                if let Some(len) = complete_len {
                    put_u64(dst, &mut pos, len, nc);
                } else {
                    dst[pos] = b'*';
                    pos += 1;
                }
            }
            Self::Unsatisfied { complete_len } => {
                let nc = crate::_swar::u64_dec_len_rt(complete_len);
                crate::ret_if!(dst.len() < 8 + nc, None);
                write_lit(dst, &mut pos, b"bytes */");
                put_u64(dst, &mut pos, complete_len, nc);
            }
        }
        Some(pos)
    }
}
impl fmt::Display for ContentRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 72];
        f.write_str(self.format_into(&mut buf).ok_or(fmt::Error)?)
    }
}
crate::pub_getters! {
    #[inline] fn format_content_range(range: ResolvedByteRange, complete_len: Option<u64>, buf: &mut [u8]) -> Option<&str> => ContentRange::bytes(range, complete_len).format_into(buf), "Formats a `206 Partial Content` `Content-Range` header value into `buf` without allocation.";
    #[inline] fn format_unsatisfied_content_range(complete_len: u64, buf: &mut [u8]) -> Option<&str> => ContentRange::unsatisfied(complete_len).format_into(buf), "Formats a `416 Range Not Satisfiable` `Content-Range` header value (`bytes */<complete_len>`) into `buf`.";
}
#[cold]
#[inline(never)]
fn parse_digits_slow(b: &[u8], mut i: usize, mut val: u64, need_one: bool) -> Result<(u64, usize), RangeError> {
    let start = i;
    while i < b.len() {
        let d = b[i].wrapping_sub(b'0');
        crate::brk_if!(d > 9);
        val = val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)?;
        i += 1;
    }
    ensure!(!need_one || i > start, RangeError::InvalidSyntax);
    Ok((val, i))
}
#[doc = "SWAR 8-digit little-endian decimal decoder (internal shared helper)."]
#[doc(hidden)]
#[inline(always)]
pub const fn _swar_dec8_le(d: u64) -> u64 {
    let t = (d.wrapping_mul(0x0a01) >> 8) & 0x00ff_00ff_00ff_00ff;
    let q = (t.wrapping_mul(0x0064_0001) >> 16) & 0x0000_ffff_0000_ffff;
    q.wrapping_mul(0x0000_2710_0000_0001) >> 32
}
#[doc = "Parses a base-10 `u64` starting at `b[i]` with SWAR acceleration (internal shared helper)."]
#[doc(hidden)]
#[inline]
pub fn _parse_digits(b: &[u8], mut i: usize) -> Result<(u64, usize), RangeError> {
    let (len, start, mut val, lim) = (b.len(), i, 0u64, b.len().min(i + 18));
    while i + 8 <= lim {
        let d = read_le_u64(b, i) ^ 0x3030_3030_3030_3030;
        let non_dig = (d.wrapping_add(0x7676_7676_7676_7676) | d) & 0x8080_8080_8080_8080;
        if non_dig != 0 {
            let n = (non_dig.trailing_zeros() as usize) >> 3;
            crate::ret_if!(n == 0, if i == start { Err(RangeError::InvalidSyntax) } else { Ok((val, i)) });
            crate::ret_if!(val == 0, Ok((_swar_dec8_le(d << ((8 - n) << 3)), i + n)));
            break;
        }
        (val, i) = (val * 100_000_000 + _swar_dec8_le(d), i + 8);
    }
    while i < lim {
        let d = b[i].wrapping_sub(b'0');
        crate::brk_if!(d > 9);
        (val, i) = (val * 10 + d as u64, i + 1);
    }
    crate::ret_if!(i == lim && i < len && b[i].is_ascii_digit(), parse_digits_slow(b, i, val, false));
    ensure!(i > start, RangeError::InvalidSyntax);
    Ok((val, i))
}
#[doc = "Parses an RFC 9110 §14.4 `Content-Range` header value (`bytes start-end/len|*` or `bytes */len`)."]
#[inline]
pub fn parse_content_range(input: &[u8]) -> Result<ContentRange, RangeError> {
    let b = trim_ows(input);
    let p = b.get(..6).ok_or(RangeError::InvalidUnit)?;
    ensure!(eq_ascii_4(p, 0, b"byte") && (p[4] | 0x20) == b's' && p[5] == b' ', RangeError::InvalidUnit);
    let r = &b[6..];
    ensure!(!r.is_empty(), RangeError::InvalidSyntax);
    if r.starts_with(b"*/") {
        let (complete_len, ni) = _parse_digits(r, 2)?;
        ensure!(ni == r.len(), RangeError::InvalidSyntax);
        return Ok(ContentRange::Unsatisfied { complete_len });
    }
    let (start, i) = _parse_digits(r, 0)?;
    ensure!(r.get(i) == Some(&b'-'), RangeError::InvalidSyntax);
    let (end, i) = _parse_digits(r, i + 1)?;
    ensure!(start <= end, RangeError::InvalidBounds);
    ensure!(r.get(i) == Some(&b'/'), RangeError::InvalidSyntax);
    let tail = &r[i + 1..];
    crate::ret_if!(tail == b"*", Ok(ContentRange::Bytes { start, end, complete_len: None }));
    let (len, ni) = _parse_digits(tail, 0)?;
    ensure!(ni == tail.len(), RangeError::InvalidSyntax);
    ensure!(end < len, RangeError::InvalidBounds);
    Ok(ContentRange::Bytes { start, end, complete_len: Some(len) })
}
crate::doc_enum! {
    #[doc = "Parsed RFC 9110 byte-range-spec (`start-end`, `start-`, or `-suffix`)."]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ByteRangeSpec {
        FromTo(u64, u64) => "Closed inclusive range `start-end`.";
        From(u64) => "Open-ended range `start-`.";
        Suffix(u64) => "Suffix-length range `-suffix`.";
    }
}
#[doc = "Parsed RFC 9110 §13.1.5 `If-Range` header value (strong entity-tag or HTTP-date)."]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IfRange<'a> {
    #[doc = "Strong entity-tag (`\"...\"`)."]
    EntityTag(&'a [u8]),
    #[doc = "Raw HTTP-date value (e.g. `Wed, 21 Oct 2015 07:28:00 GMT`)."]
    HttpDate(&'a [u8]),
}
impl<'a> IfRange<'a> {
    crate::pub_getters! {
        #[inline] fn parse(input: &'a [u8]) -> Result<Self, RangeError> => parse_if_range(input), "Parses an RFC 9110 §13.1.5 `If-Range` header value.";
    }
    #[doc = "Encodes this `If-Range` value into `out` without allocation."]
    #[inline]
    pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
        let b = match *self {
            Self::EntityTag(v) | Self::HttpDate(v) => v,
        };
        crate::bail_if!(b.is_empty() || b.iter().any(|&c| c < 0x20 || c == 0x7f), SinkOverflow);
        out.try_extend_from_slice(b)?;
        Ok(b.len())
    }
}
crate::impl_typed_headers! {
    IfRange<'a> => (crate::TypedHeaderName::Known(crate::KnownHeader::IfRange), RangeError, crate::SinkOverflow, Self::parse, Self::encode);
}
pub(crate) use crate::_swar::write_u64_slice as write_u64_dec;
impl ByteRangeSpec {
    #[doc = "Resolves this range spec against `entity_len`, returning `None` if unsatisfiable or inverted."]
    #[inline]
    pub const fn resolve(self, entity_len: u64) -> Option<ResolvedByteRange> {
        crate::ret_if!(entity_len == 0, None);
        let last = entity_len - 1;
        let (start, end) = match self {
            Self::FromTo(s, e) if s <= e && s < entity_len => (s, if e < last { e } else { last }),
            Self::From(s) if s < entity_len => (s, last),
            Self::Suffix(n) if n > 0 => (entity_len.saturating_sub(n), last),
            _ => return None,
        };
        Some(ResolvedByteRange { start, end })
    }
}
#[doc = "SWAR 4-digit little-endian decimal decoder (internal shared helper)."]
#[doc(hidden)]
#[inline(always)]
pub const fn _swar_dec4_le(d: u32) -> u64 {
    let t = (d.wrapping_mul(0x0a01) >> 8) & 0x00ff_00ff;
    (t.wrapping_mul(0x0064_0001) >> 16) as u64
}
#[inline(always)]
fn parse_prefix(input: &[u8]) -> Result<usize, RangeError> {
    let i = crate::_swar::skip_ows(input, 0);
    let p = input.get(i..i + 6).ok_or(RangeError::InvalidUnit)?;
    ensure!(is_bytes_unit(p) && p[5] == b'=', RangeError::InvalidUnit);
    let i = crate::_swar::skip_ows(input, i + 6);
    ensure!(i < input.len(), RangeError::Empty);
    Ok(i)
}
#[cold]
#[inline(never)]
fn parse_one_at(b: &[u8], mut i: usize) -> Result<(ByteRangeSpec, Option<usize>), RangeError> {
    let len = b.len();
    ensure!(i < len, RangeError::InvalidSyntax);
    let spec = if b[i] == b'-' {
        let (v, ni) = _parse_digits(b, i + 1)?;
        i = ni;
        ByteRangeSpec::Suffix(v)
    } else {
        let (start, ni) = _parse_digits(b, i)?;
        ensure!(ni < len && b[ni] == b'-', RangeError::InvalidSyntax);
        i = ni + 1;
        if i < len && b[i].is_ascii_digit() {
            let (end, ni) = _parse_digits(b, i)?;
            i = ni;
            ensure!(start <= end, RangeError::InvalidBounds);
            ByteRangeSpec::FromTo(start, end)
        } else {
            ByteRangeSpec::From(start)
        }
    };
    i = crate::_swar::skip_ows(b, i);
    if i == len {
        Ok((spec, None))
    } else {
        ensure!(b[i] == b',', RangeError::InvalidSyntax);
        Ok((spec, Some(crate::_swar::skip_ows(b, i + 1))))
    }
}
#[doc = "Streaming iterator over byte range specs in a `Range` header value."]
#[derive(Clone, Debug)]
pub struct ByteRangeIter<'a> {
    rest: &'a [u8],
    done: bool,
}
#[inline]
fn scan_u64_fast(b: &[u8], i: &mut usize) -> Option<u64> {
    let (len, start) = (b.len(), *i);
    let rem = len - start;
    crate::ret_if!(rem == 0, None);
    if rem >= 8 {
        let w = read_le_u64(b, start);
        let d = w.wrapping_sub(0x3030_3030_3030_3030);
        let bad = (d | d.wrapping_add(0x0606_0606_0606_0606)) & 0xF0F0_F0F0_F0F0_F0F0;
        if bad != 0 {
            let n = (bad.trailing_zeros() >> 3) as usize;
            crate::ret_if!(n == 0, None);
            *i = start + n;
            return Some(if n <= 4 { _swar_dec4_le((d as u32) << ((4 - n) << 3)) } else { _swar_dec8_le(d << ((8 - n) << 3)) });
        }
        let (mut v, mut p, lim) = (_swar_dec8_le(d), start + 8, len.min(start + 18));
        if p + 8 <= lim {
            let w2 = read_le_u64(b, p);
            let d2 = w2.wrapping_sub(0x3030_3030_3030_3030);
            let bad2 = (d2 | d2.wrapping_add(0x0606_0606_0606_0606)) & 0xF0F0_F0F0_F0F0_F0F0;
            if bad2 == 0 {
                v = v * 100_000_000 + _swar_dec8_le(d2);
                p += 8;
            }
        }
        let (v, p) = scan_digits(b, p, lim, v);
        crate::ret_if!(p == lim && p < len && b[p].is_ascii_digit(), None);
        *i = p;
        return Some(v);
    }
    if rem >= 4 {
        let w = read_le_u32(b, start);
        let d = w.wrapping_sub(0x3030_3030);
        let bad = (d | d.wrapping_add(0x0606_0606)) & 0xF0F0_F0F0;
        if bad != 0 {
            let n = (bad.trailing_zeros() >> 3) as usize;
            crate::ret_if!(n == 0, None);
            *i = start + n;
            return Some(_swar_dec4_le(d << ((4 - n) << 3)));
        }
        let (v, p) = scan_digits(b, start + 4, len, _swar_dec4_le(d));
        *i = p;
        return Some(v);
    }
    let d0 = b[start].wrapping_sub(b'0');
    crate::ret_if!(d0 > 9, None);
    let (v, p) = scan_digits(b, start + 1, len, d0 as u64);
    *i = p;
    Some(v)
}
#[inline(always)]
fn scan_digits(b: &[u8], mut p: usize, lim: usize, mut v: u64) -> (u64, usize) {
    while p < lim {
        let dg = b[p].wrapping_sub(b'0');
        crate::brk_if!(dg > 9);
        v = v * 10 + dg as u64;
        p += 1;
    }
    (v, p)
}
#[inline]
fn parse_one_spec_fast(b: &[u8], mut i: usize) -> Option<(ByteRangeSpec, usize)> {
    let len = b.len();
    crate::ret_if!(i >= len, None);
    let spec = if b[i] == b'-' {
        i += 1;
        ByteRangeSpec::Suffix(scan_u64_fast(b, &mut i)?)
    } else {
        let a = scan_u64_fast(b, &mut i)?;
        crate::ret_if!(i >= len || b[i] != b'-', None);
        i += 1;
        if i < len && b[i].wrapping_sub(b'0') <= 9 {
            let z = scan_u64_fast(b, &mut i)?;
            crate::ret_if!(a > z, None);
            ByteRangeSpec::FromTo(a, z)
        } else {
            ByteRangeSpec::From(a)
        }
    };
    Some((spec, i))
}
#[inline(always)]
fn parse_one_fast(b: &[u8]) -> Option<(ByteRangeSpec, Option<usize>)> {
    let (spec, i) = parse_one_spec_fast(b, 0)?;
    let i = crate::_swar::skip_ows(b, i);
    crate::ret_if!(i == b.len(), Some((spec, None)));
    crate::ret_if!(b[i] != b',', None);
    Some((spec, Some(crate::_swar::skip_ows(b, i + 1))))
}
impl Iterator for ByteRangeIter<'_> {
    type Item = Result<ByteRangeSpec, RangeError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        crate::ret_if!(self.done, None);
        let res = parse_one_fast(self.rest).map_or_else(|| parse_one_at(self.rest, 0), Ok);
        Some(match res {
            Ok((spec, None)) => {
                (self.done, self.rest) = (true, b"");
                Ok(spec)
            }
            Ok((spec, Some(ni))) => {
                self.rest = &self.rest[ni..];
                Ok(spec)
            }
            Err(e) => {
                self.done = true;
                Err(e)
            }
        })
    }
}
impl core::iter::FusedIterator for ByteRangeIter<'_> {}
crate::pub_getters! {
    #[inline(always)] #[doc(hidden)] fn _has_bytes_eq_fast(input: &[u8]) -> bool => input.len() >= 8 && ((read_le_u64(input, 0) & 0x0000_FFFF_FFFF_FFFF) | 0x0000_0020_2020_2020) == u64::from_le_bytes(*b"bytes=\0\0"), "Returns `true` if `input` has at least 8 bytes and starts with an ASCII case-insensitive `\"bytes=\"` prefix.";
}
#[doc = "Parses a `Range` header value (`bytes=...`) into a zero-allocation iterator of specs."]
#[inline(always)]
pub fn parse_range_header(input: &[u8]) -> Result<ByteRangeIter<'_>, RangeError> {
    if _has_bytes_eq_fast(input) {
        let start = crate::_swar::skip_ows(input, 6);
        crate::ret_if!(start < input.len(), Ok(ByteRangeIter { rest: &input[start..], done: false }));
    } else if input.first().is_some_and(|&b| matches!(b, b' ' | b'\t')) {
        let s = &input[crate::_swar::skip_ows(input, 0)..];
        if _has_bytes_eq_fast(s) {
            let start = crate::_swar::skip_ows(s, 6);
            crate::ret_if!(start < s.len(), Ok(ByteRangeIter { rest: &s[start..], done: false }));
        }
    }
    Ok(ByteRangeIter { rest: &input[parse_prefix(input)?..], done: false })
}
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn _parse_byte_ranges_slow(input: &[u8], mut i: usize, mut count: usize, out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
    i = if count == 0 { parse_prefix(input)? } else { crate::_swar::skip_ows(input, i) };
    loop {
        let (spec, next) = parse_one_at(input, i)?;
        ensure!(count < out.len(), RangeError::TooManyRanges);
        out[count] = spec;
        count += 1;
        match next {
            Some(ni) => i = ni,
            None => return Ok(count),
        }
    }
}
#[inline]
fn parse_byte_ranges_short(b: &[u8], out: &mut [ByteRangeSpec]) -> Result<Result<usize, RangeError>, (usize, usize)> {
    let len = b.len();
    let mut i = if len > 6 && !matches!(b[6], b' ' | b'\t') { 6 } else { crate::_swar::skip_ows(b, 6) };
    crate::ret_if!(i >= len || out.is_empty(), Err((i, 0)));
    let mut count = 0usize;
    loop {
        crate::ret_if!(count >= out.len(), Err((i, count)));
        let Some((spec, next_i)) = parse_one_spec_fast(b, i) else {
            return Err((i, count));
        };
        out[count] = spec;
        count += 1;
        i = next_i;
        crate::ret_if!(i == len, Ok(Ok(count)));
        if b[i] == b',' {
            i += 1;
            if i < len && b[i] == b' ' {
                i += 1;
            }
            if i < len && matches!(b[i], b' ' | b'\t') {
                i = crate::_swar::skip_ows(b, i);
            }
            crate::ret_if!(i >= len, Ok(Err(RangeError::InvalidSyntax)));
        } else {
            i = crate::_swar::skip_ows(b, i);
            crate::ret_if!(i == len, Ok(Ok(count)));
            crate::ret_if!(b[i] != b',', Ok(Err(RangeError::InvalidSyntax)));
            i = crate::_swar::skip_ows(b, i + 1);
            crate::ret_if!(i >= len, Ok(Err(RangeError::InvalidSyntax)));
        }
    }
}
#[doc = "Parses a `Range` header value into `out`, returning the number of specs written."]
#[inline]
pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
    if _has_bytes_eq_fast(input) {
        return match parse_byte_ranges_short(input, out) {
            Ok(res) => res,
            Err((i, count)) => _parse_byte_ranges_slow(input, i, count, out),
        };
    } else if input.first().is_some_and(|&b| matches!(b, b' ' | b'\t')) {
        let lead = crate::_swar::skip_ows(input, 0);
        let s = &input[lead..];
        if _has_bytes_eq_fast(s) {
            return match parse_byte_ranges_short(s, out) {
                Ok(res) => res,
                Err((i, count)) => _parse_byte_ranges_slow(input, lead + i, count, out),
            };
        }
    }
    _parse_byte_ranges_slow(input, 0, 0, out)
}
#[doc = "Parses an RFC 9110 §13.1.5 `If-Range` header value (strong entity-tag or HTTP-date)."]
#[inline]
pub fn parse_if_range(input: &[u8]) -> Result<IfRange<'_>, RangeError> {
    let b = trim_ows(input);
    ensure!(!b.is_empty(), RangeError::Empty);
    if b[0] == b'"' {
        let et = crate::cond::parse_etag(b).map_err(|_| RangeError::InvalidSyntax)?;
        ensure!(!et.weak, RangeError::InvalidSyntax);
        return Ok(IfRange::EntityTag(b));
    }
    crate::cond::parse_http_date(b).map_err(|_| RangeError::InvalidSyntax)?;
    Ok(IfRange::HttpDate(b))
}
#[doc = "Resolves parsed `specs` against `entity_len` into `out`, returning the satisfiable count."]
#[inline]
pub fn resolve_byte_ranges(specs: &[ByteRangeSpec], entity_len: u64, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
    let mut n = 0;
    for &spec in specs {
        if let Some(r) = spec.resolve(entity_len) {
            ensure!(n < out.len(), RangeError::TooManyRanges);
            out[n] = r;
            n += 1;
        }
    }
    Ok(n)
}
#[inline]
fn coalesce_sorted(s: &mut [ResolvedByteRange], max_overlaps: Option<usize>) -> Result<usize, RangeError> {
    crate::ret_if!(s.len() <= 1, Ok(s.len()));
    if !s.windows(2).all(|w| (w[0].start, w[0].end) <= (w[1].start, w[1].end)) {
        s.sort_unstable_by_key(|r| (r.start, r.end));
    }
    let (mut w, mut overlaps) = (0usize, 0usize);
    for i in 1..s.len() {
        let r = s[i];
        if r.start <= s[w].end {
            if let Some(lim) = max_overlaps {
                overlaps += 1;
                ensure!(overlaps <= lim, RangeError::TooManyOverlaps);
            }
            s[w].end = s[w].end.max(r.end);
        } else if r.start == s[w].end.saturating_add(1) {
            s[w].end = r.end;
        } else {
            w += 1;
            s[w] = r;
        }
    }
    Ok(w + 1)
}
#[doc = "Sorts and coalesces overlapping or adjacent resolved byte ranges in place (dropping empty/inverted ranges)."]
pub fn coalesce_byte_ranges(ranges: &mut [ResolvedByteRange]) -> usize {
    let mut v = 0usize;
    for i in 0..ranges.len() {
        if !ranges[i].is_empty() {
            ranges[v] = ranges[i];
            v += 1;
        }
    }
    coalesce_sorted(&mut ranges[..v], None).unwrap_or(v)
}
#[doc = "Resolves and coalesces `specs` against `entity_len` into `out`, rejecting when overlapping ranges exceed `max_overlaps`."]
pub fn resolve_byte_ranges_coalesced(specs: &[ByteRangeSpec], entity_len: u64, max_overlaps: usize, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
    let n = resolve_byte_ranges(specs, entity_len, out)?;
    coalesce_sorted(&mut out[..n], Some(max_overlaps))
}
