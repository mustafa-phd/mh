//! Zero-allocation `no_std` RFC 9110 §14.1.2 HTTP `Range` header parser.
//!
//! ```
//! use marbhttp_header::range::{parse_byte_ranges_into, resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange};
//! let (mut specs, mut out) = ([ByteRangeSpec::From(0); 4], [ResolvedByteRange { start: 0, end: 0 }; 4]);
//! let n = parse_byte_ranges_into(b"bytes=0-9, -5", &mut specs).unwrap();
//! assert_eq!((resolve_byte_ranges(&specs[..n], 100, &mut out).unwrap(), out[0], out[1]), (2, ResolvedByteRange { start: 0, end: 9 }, ResolvedByteRange { start: 95, end: 99 }));
//! ```

use crate::{def_err_enum, def_items, ensure};
use core::fmt;

def_items! {
    /// Parsed RFC 9110 byte-range-spec (`start-end`, `start-`, or `-suffix`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ByteRangeSpec {
        /// Closed inclusive range `start-end`.
        FromTo(u64, u64),
        /// Open-ended range `start-`.
        From(u64),
        /// Suffix-length range `-suffix`.
        Suffix(u64),
    }
    /// Inclusive `[start, end]` byte range resolved against an entity length.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct ResolvedByteRange {
        /// Inclusive start byte offset.
        pub start: u64,
        /// Inclusive end byte offset.
        pub end: u64,
    }
    impl ResolvedByteRange {
        /// Number of bytes covered by this inclusive range (saturating at `u64::MAX`, `0` if `end < start`).
        #[inline] pub const fn len(self) -> u64 { if self.end < self.start { 0 } else { (self.end - self.start).saturating_add(1) } }
        /// Returns `true` only if `end < start` (always `false` for valid resolved ranges).
        #[inline] pub const fn is_empty(self) -> bool { self.end < self.start }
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
    #[inline(always)] fn skip_ows(b: &[u8], mut i: usize) -> usize { while i < b.len() && matches!(b[i], b' ' | b'\t') { i += 1; } i }
    #[cold] #[inline(never)] fn parse_digits_overflow(b: &[u8], i: &mut usize, mut val: u64) -> Result<u64, RangeError> {
        let len = b.len();
        while *i < len {
            let d = b[*i].wrapping_sub(b'0');
            if d > 9 { break; }
            val = val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)?;
            *i += 1;
        }
        Ok(val)
    }
    #[inline(always)] fn parse_digits(b: &[u8], i: &mut usize) -> Result<u64, RangeError> {
        let (start, len, mut val) = (*i, b.len(), 0u64);
        let fast_end = len.min(start + 19);
        while *i < fast_end {
            let d = b[*i].wrapping_sub(b'0');
            if d > 9 { break; }
            val = val * 10 + d as u64;
            *i += 1;
        }
        if *i == fast_end && *i < len && b[*i].is_ascii_digit() { return parse_digits_overflow(b, i, val); }
        ensure!(*i > start, RangeError::InvalidSyntax);
        Ok(val)
    }
    /// Streaming iterator over byte range specs in a `Range` header value.
    #[derive(Clone, Debug)] pub struct ByteRangeIter<'a> { rest: &'a [u8], done: bool }
    impl ByteRangeIter<'_> {
        #[inline(always)] fn parse_one(&mut self) -> Result<ByteRangeSpec, RangeError> {
            let (b, len) = (self.rest, self.rest.len());
            let mut i = skip_ows(b, 0);
            ensure!(i < len, RangeError::InvalidSyntax);
            let spec = if b[i] == b'-' { i += 1; ByteRangeSpec::Suffix(parse_digits(b, &mut i)?) } else {
                let start = parse_digits(b, &mut i)?;
                ensure!(i < len && b[i] == b'-', RangeError::InvalidSyntax);
                i += 1;
                if i < len && b[i].is_ascii_digit() { let end = parse_digits(b, &mut i)?; ensure!(start <= end, RangeError::InvalidBounds); ByteRangeSpec::FromTo(start, end) } else { ByteRangeSpec::From(start) }
            };
            i = skip_ows(b, i);
            if i == len { self.done = true; self.rest = b""; } else { ensure!(b[i] == b',', RangeError::InvalidSyntax); self.rest = &b[i + 1..]; }
            Ok(spec)
        }
    }
    impl Iterator for ByteRangeIter<'_> {
        type Item = Result<ByteRangeSpec, RangeError>;
        #[inline(always)] fn next(&mut self) -> Option<Self::Item> { (!self.done).then(|| self.parse_one().inspect_err(|_| self.done = true)) }
    }
    impl core::iter::FusedIterator for ByteRangeIter<'_> {}
    /// Parses a `Range` header value (`bytes=...`) into a zero-allocation iterator of specs.
    #[inline(always)] pub fn parse_range_header(input: &[u8]) -> Result<ByteRangeIter<'_>, RangeError> {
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
