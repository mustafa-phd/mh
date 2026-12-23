//! Zero-allocation `no_std` RFC 9110 §14.1.2 HTTP `Range` header parser.
//!
//! ```
//! use marbhttp_header::range::{parse_byte_ranges_into, resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange};
//! let mut specs = [ByteRangeSpec::From(0); 4];
//! let n = parse_byte_ranges_into(b"bytes=0-9, -5", &mut specs).unwrap();
//! let mut out = [ResolvedByteRange { start: 0, end: 0 }; 4];
//! let m = resolve_byte_ranges(&specs[..n], 100, &mut out).unwrap();
//! assert_eq!((m, out[0].start, out[0].end, out[1].start, out[1].end), (2, 0, 9, 95, 99));
//! ```

use crate::{def_err_enum, def_items, ensure};
use core::fmt;

def_items! {
    /// Parsed RFC 9110 byte-range-spec (`start-end`, `start-`, or `-suffix`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub enum ByteRangeSpec { FromTo(u64, u64), From(u64), Suffix(u64) }
    /// Inclusive `[start, end]` byte range resolved against an entity length.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct ResolvedByteRange { pub start: u64, pub end: u64 }
    impl ResolvedByteRange {
        /// Number of bytes covered by this inclusive range.
        #[inline] pub const fn len(self) -> u64 { self.end - self.start + 1 }
        /// Always `false` because a resolved range covers at least one byte.
        #[inline] pub const fn is_empty(self) -> bool { false }
    }
    impl ByteRangeSpec {
        /// Resolves this range spec against `entity_len`, returning `None` if unsatisfiable.
        #[inline] pub const fn resolve(self, entity_len: u64) -> Option<ResolvedByteRange> {
            if entity_len == 0 { return None; }
            let last = entity_len - 1;
            let (start, end) = match self { Self::FromTo(s, e) if s < entity_len => (s, if e < last { e } else { last }), Self::From(s) if s < entity_len => (s, last), Self::Suffix(n) if n > 0 => (entity_len.saturating_sub(n), last), _ => return None };
            Some(ResolvedByteRange { start, end })
        }
    }
    #[inline(always)] fn skip_ows(b: &[u8], mut i: usize) -> usize {
        while i < b.len() && matches!(b[i], b' ' | b'\t') { i += 1; }
        i
    }
    #[inline(always)] fn parse_digits(b: &[u8], i: &mut usize) -> Result<u64, RangeError> {
        const SAFE_MAX: u64 = (u64::MAX - 9) / 10;
        let (start, len, mut val) = (*i, b.len(), 0u64);
        while *i < len {
            let d = b[*i].wrapping_sub(b'0');
            if d > 9 { break; }
            val = if val <= SAFE_MAX { val * 10 + d as u64 } else { val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)? };
            *i += 1;
        }
        ensure!(*i > start, RangeError::InvalidSyntax);
        Ok(val)
    }
    /// Streaming iterator over byte range specs in a `Range` header value.
    #[derive(Clone, Debug)] pub struct ByteRangeIter<'a> { rest: &'a [u8], done: bool }
    impl Iterator for ByteRangeIter<'_> {
        type Item = Result<ByteRangeSpec, RangeError>;
        #[inline] fn next(&mut self) -> Option<Self::Item> {
            if self.done { return None; }
            let (b, len) = (self.rest, self.rest.len());
            let mut i = skip_ows(b, 0);
            if i >= len { self.done = true; return Some(Err(RangeError::InvalidSyntax)); }
            let spec = if b[i] == b'-' {
                i += 1;
                match parse_digits(b, &mut i) { Ok(n) => ByteRangeSpec::Suffix(n), Err(e) => { self.done = true; return Some(Err(e)); } }
            } else {
                let start = match parse_digits(b, &mut i) { Ok(v) => v, Err(e) => { self.done = true; return Some(Err(e)); } };
                if i >= len || b[i] != b'-' { self.done = true; return Some(Err(RangeError::InvalidSyntax)); }
                i += 1;
                if i < len && b[i].is_ascii_digit() {
                    let end = match parse_digits(b, &mut i) { Ok(v) => v, Err(e) => { self.done = true; return Some(Err(e)); } };
                    if start > end { self.done = true; return Some(Err(RangeError::InvalidBounds)); }
                    ByteRangeSpec::FromTo(start, end)
                } else { ByteRangeSpec::From(start) }
            };
            i = skip_ows(b, i);
            if i == len { self.done = true; self.rest = b""; Some(Ok(spec)) }
            else if b[i] == b',' { self.rest = &b[i + 1..]; Some(Ok(spec)) }
            else { self.done = true; Some(Err(RangeError::InvalidSyntax)) }
        }
    }
    impl core::iter::FusedIterator for ByteRangeIter<'_> {}
    /// Parses a `Range` header value (`bytes=...`) into a zero-allocation iterator of specs.
    #[inline] pub fn parse_range_header(input: &[u8]) -> Result<ByteRangeIter<'_>, RangeError> {
        let mut i = skip_ows(input, 0);
        ensure!(input.len() - i >= 6 && (u32::from_le_bytes([input[i], input[i + 1], input[i + 2], input[i + 3]]) | 0x2020_2020) == u32::from_le_bytes(*b"byte") && (input[i + 4] | 0x20) == b's' && input[i + 5] == b'=', RangeError::InvalidUnit);
        i = skip_ows(input, i + 6);
        ensure!(i < input.len(), RangeError::Empty);
        Ok(ByteRangeIter { rest: &input[i..], done: false })
    }
    /// Parses a `Range` header value into `out`, returning the number of specs written.
    #[inline] pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
        let mut count = 0usize;
        for item in parse_range_header(input)? { let spec = item?; ensure!(count < out.len(), RangeError::TooManyRanges); out[count] = spec; count += 1; }
        Ok(count)
    }
    /// Resolves parsed `specs` against `entity_len` into `out`, returning the satisfiable count.
    #[inline] pub fn resolve_byte_ranges(specs: &[ByteRangeSpec], entity_len: u64, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
        let mut n = 0;
        for &spec in specs { if let Some(r) = spec.resolve(entity_len) { ensure!(n < out.len(), RangeError::TooManyRanges); out[n] = r; n += 1; } }
        Ok(n)
    }
}
def_err_enum!(
    /// Errors returned when parsing or resolving an HTTP `Range` header.
    pub enum RangeError {
        InvalidUnit => "invalid range unit", InvalidSyntax => "invalid byte range syntax", Overflow => "byte range integer overflow",
        InvalidBounds => "byte range start exceeds end", Empty => "empty range set", TooManyRanges => "too many byte ranges",
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use {ByteRangeSpec as S, RangeError as E};
    crate::def_items! {
        #[test] fn range_matrix() {
            let mut buf = [S::From(0); 8];
            for &(inp, exp) in &[
                (&b"bytes=0-499"[..], &[S::FromTo(0, 499)][..]), (b"BYTES=0-0", &[S::FromTo(0, 0)]),
                (b" \tByTeS= 500-999 , 1000- , -500 \t", &[S::FromTo(500, 999), S::From(1000), S::Suffix(500)]),
                (b"bytes=0-18446744073709551615", &[S::FromTo(0, u64::MAX)]), (b"bytes=18446744073709551615-", &[S::From(u64::MAX)]),
                (b"bytes=-18446744073709551615", &[S::Suffix(u64::MAX)]), (b"bytes=0000000123456789-999999999999999999", &[S::FromTo(123_456_789, 999_999_999_999_999_999)]),
            ] {
                let n = parse_byte_ranges_into(inp, &mut buf).unwrap();
                let it: Vec<_> = parse_range_header(inp).unwrap().map(Result::unwrap).collect();
                assert_eq!((&buf[..n], it.as_slice()), (exp, exp));
            }
            for (err, cases) in [
                (E::InvalidUnit, "|items=0-1|bytes =0-1"), (E::Empty, "bytes=|bytes= \t "),
                (E::InvalidSyntax, "bytes=-|bytes=0 -1|bytes=0-1,|bytes=,0-1|bytes=0-1,,2-3|bytes=abc-1|bytes=0-1-2"),
                (E::InvalidBounds, "bytes=10-5"), (E::Overflow, "bytes=18446744073709551616-|bytes=0-18446744073709551616|bytes=-99999999999999999999"),
            ] {
                assert!(!format!("{err}").is_empty());
                for inp in cases.split('|') {
                    assert_eq!(parse_byte_ranges_into(inp.as_bytes(), &mut buf[..4]), Err(err));
                    assert_eq!(parse_range_header(inp.as_bytes()).map(|mut it| { let e = it.find_map(Result::err).unwrap(); assert_eq!(it.next(), None); e }).unwrap_or_else(|e| e), err);
                }
            }
            assert!(!format!("{}", E::TooManyRanges).is_empty());
            assert_eq!((parse_byte_ranges_into(b"bytes=00000000\x80-1", &mut buf[..4]), parse_byte_ranges_into(b"bytes=0-1,2-3", &mut buf[..1])), (Err(E::InvalidSyntax), Err(E::TooManyRanges)));
            for (sp, len, exp) in [(S::FromTo(0, 10), 0, None), (S::FromTo(10, 20), 10, None), (S::FromTo(5, 99), 10, Some((5, 9))), (S::From(5), 10, Some((5, 9))), (S::Suffix(0), 10, None), (S::Suffix(3), 10, Some((7, 9))), (S::Suffix(50), 10, Some((0, 9)))] {
                assert_eq!(sp.resolve(len), exp.map(|(start, end)| ResolvedByteRange { start, end }));
            }
            let (r, mut out) = (S::FromTo(2, 5).resolve(10).unwrap(), [ResolvedByteRange { start: 0, end: 0 }; 2]);
            assert_eq!((r.len(), r.is_empty(), resolve_byte_ranges(&[S::FromTo(0, 1), S::Suffix(0), S::From(8)], 10, &mut out), resolve_byte_ranges(&[S::FromTo(0, 1), S::From(8)], 10, &mut out[..1])), (4, false, Ok(2), Err(E::TooManyRanges)));
            for b in 0u8..=255 { let mut i = 0; assert_eq!(parse_digits(&[b], &mut i).is_ok(), b.is_ascii_digit()); }
        }
    }
}
