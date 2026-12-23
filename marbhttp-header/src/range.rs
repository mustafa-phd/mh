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
        /// Builds a `206 Partial Content` [`ContentRange`] header value for this resolved byte range.
        #[inline] pub const fn content_range(self, complete_len: Option<u64>) -> ContentRange { ContentRange::bytes(self, complete_len) }
    }
    /// RFC 9110 §14.4 `Content-Range` header value for `206 Partial Content` or `416 Range Not Satisfiable`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum ContentRange {
        /// Satisfied byte range: `bytes <start>-<end>/<complete_len|*>` (`206 Partial Content`).
        Bytes {
            /// Inclusive start byte offset.
            start: u64,
            /// Inclusive end byte offset.
            end: u64,
            /// Complete representation length, or `None` for `*`.
            complete_len: Option<u64>,
        },
        /// Unsatisfied range: `bytes */<complete_len>` (`416 Range Not Satisfiable`).
        Unsatisfied {
            /// Complete representation length.
            complete_len: u64,
        },
    }
    #[inline] fn write_u64_dec(mut v: u64, dst: &mut [u8]) -> Option<usize> {
        let (mut tmp, mut k) = ([0u8; 20], 20usize);
        loop { k -= 1; tmp[k] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
        let n = 20 - k;
        if dst.len() < n { return None; }
        dst[..n].copy_from_slice(&tmp[k..]);
        Some(n)
    }
    #[inline] fn write_bytes(src: &[u8], dst: &mut [u8]) -> Option<usize> {
        if dst.len() < src.len() { return None; }
        dst[..src.len()].copy_from_slice(src);
        Some(src.len())
    }
    impl ContentRange {
        /// Creates a `206 Partial Content` `Content-Range` from `range` and optional `complete_len`.
        #[inline] pub const fn bytes(range: ResolvedByteRange, complete_len: Option<u64>) -> Self { Self::Bytes { start: range.start, end: range.end, complete_len } }
        /// Creates a `416 Range Not Satisfiable` `Content-Range` (`bytes */<complete_len>`).
        #[inline] pub const fn unsatisfied(complete_len: u64) -> Self { Self::Unsatisfied { complete_len } }
        /// Formats this `Content-Range` value into `buf` without allocation, returning `None` if `buf` is too small.
        #[inline] pub fn format_into<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
            let mut n = write_bytes(b"bytes ", buf)?;
            match *self {
                Self::Bytes { start, end, complete_len } => {
                    n += write_u64_dec(start, &mut buf[n..])?;
                    n += write_bytes(b"-", &mut buf[n..])?;
                    n += write_u64_dec(end, &mut buf[n..])?;
                    n += write_bytes(b"/", &mut buf[n..])?;
                    if let Some(len) = complete_len { n += write_u64_dec(len, &mut buf[n..])?; } else { n += write_bytes(b"*", &mut buf[n..])?; }
                }
                Self::Unsatisfied { complete_len } => {
                    n += write_bytes(b"*/", &mut buf[n..])?;
                    n += write_u64_dec(complete_len, &mut buf[n..])?;
                }
            }
            // SAFETY: only ASCII bytes (`"bytes "`, digits, `-`, `/`, `*`) were written to `buf[..n]`.
            Some(unsafe { core::str::from_utf8_unchecked(&buf[..n]) })
        }
    }
    impl fmt::Display for ContentRange {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match *self {
                Self::Bytes { start, end, complete_len: Some(len) } => write!(f, "bytes {start}-{end}/{len}"),
                Self::Bytes { start, end, complete_len: None } => write!(f, "bytes {start}-{end}/*"),
                Self::Unsatisfied { complete_len } => write!(f, "bytes */{complete_len}"),
            }
        }
    }
    /// Formats a `206 Partial Content` `Content-Range` header value into `buf` without allocation.
    #[inline] pub fn format_content_range(range: ResolvedByteRange, complete_len: Option<u64>, buf: &mut [u8]) -> Option<&str> {
        ContentRange::bytes(range, complete_len).format_into(buf)
    }
    /// Formats a `416 Range Not Satisfiable` `Content-Range` header value (`bytes */<complete_len>`) into `buf`.
    #[inline] pub fn format_unsatisfied_content_range(complete_len: u64, buf: &mut [u8]) -> Option<&str> {
        ContentRange::unsatisfied(complete_len).format_into(buf)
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
    #[cold] #[inline(never)] fn parse_digits_overflow(b: &[u8], mut i: usize, mut val: u64) -> Result<(u64, usize), RangeError> {
        let len = b.len();
        while i < len {
            let d = b[i].wrapping_sub(b'0');
            if d > 9 { break; }
            val = val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)?;
            i += 1;
        }
        Ok((val, i))
    }
    #[inline(always)] fn parse_digits(b: &[u8], mut i: usize) -> Result<(u64, usize), RangeError> {
        let (start, len, mut val) = (i, b.len(), 0u64);
        let fast_end = len.min(start + 19);
        while i < fast_end {
            let d = b[i].wrapping_sub(b'0');
            if d > 9 { break; }
            val = val * 10 + d as u64;
            i += 1;
        }
        if i == fast_end && i < len && b[i].is_ascii_digit() { return parse_digits_overflow(b, i, val); }
        ensure!(i > start, RangeError::InvalidSyntax);
        Ok((val, i))
    }
    #[inline(always)] fn parse_prefix(input: &[u8]) -> Result<usize, RangeError> {
        let i = skip_ows(input, 0);
        let Some(p) = input.get(i..i + 6) else { return Err(RangeError::InvalidUnit); };
        ensure!(p[..5].eq_ignore_ascii_case(b"bytes") && p[5] == b'=', RangeError::InvalidUnit);
        let i = skip_ows(input, i + 6);
        ensure!(i < input.len(), RangeError::Empty);
        Ok(i)
    }
    #[inline(always)] fn parse_one_at(b: &[u8], mut i: usize) -> Result<(ByteRangeSpec, Option<usize>), RangeError> {
        let len = b.len();
        ensure!(i < len, RangeError::InvalidSyntax);
        let spec = if b[i] == b'-' {
            let (suf, ni) = parse_digits(b, i + 1)?;
            i = ni;
            ByteRangeSpec::Suffix(suf)
        } else {
            let (start, ni) = parse_digits(b, i)?;
            i = ni;
            ensure!(i < len && b[i] == b'-', RangeError::InvalidSyntax);
            i += 1;
            if i < len && b[i].is_ascii_digit() {
                let (end, ni) = parse_digits(b, i)?;
                i = ni;
                ensure!(start <= end, RangeError::InvalidBounds);
                ByteRangeSpec::FromTo(start, end)
            } else { ByteRangeSpec::From(start) }
        };
        i = skip_ows(b, i);
        if i == len { Ok((spec, None)) } else { ensure!(b[i] == b',', RangeError::InvalidSyntax); Ok((spec, Some(skip_ows(b, i + 1)))) }
    }
    /// Streaming iterator over byte range specs in a `Range` header value.
    #[derive(Clone, Debug)] pub struct ByteRangeIter<'a> { rest: &'a [u8], done: bool }
    impl ByteRangeIter<'_> {
        #[inline(always)] fn parse_one(&mut self) -> Result<ByteRangeSpec, RangeError> {
            let (spec, next) = parse_one_at(self.rest, 0)?;
            match next { None => { self.done = true; self.rest = b""; } Some(ni) => { self.rest = &self.rest[ni..]; } }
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
        let i = parse_prefix(input)?;
        Ok(ByteRangeIter { rest: &input[i..], done: false })
    }
    /// Parses a `Range` header value into `out`, returning the number of specs written.
    #[inline] pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
        let (mut i, mut count) = (parse_prefix(input)?, 0usize);
        loop {
            let (spec, next) = parse_one_at(input, i)?;
            ensure!(count < out.len(), RangeError::TooManyRanges);
            out[count] = spec;
            count += 1;
            match next { Some(ni) => i = ni, None => return Ok(count) }
        }
    }
    /// Resolves parsed `specs` against `entity_len` into `out`, returning the satisfiable count.
    #[inline] pub fn resolve_byte_ranges(specs: &[ByteRangeSpec], entity_len: u64, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
        let mut n = 0;
        for &spec in specs { if let Some(r) = spec.resolve(entity_len) { ensure!(n < out.len(), RangeError::TooManyRanges); out[n] = r; n += 1; } }
        Ok(n)
    }
    /// Sorts and coalesces overlapping or adjacent resolved byte ranges in place (dropping empty/inverted ranges).
    pub fn coalesce_byte_ranges(ranges: &mut [ResolvedByteRange]) -> usize {
        let mut valid = 0usize;
        for i in 0..ranges.len() { if !ranges[i].is_empty() { ranges[valid] = ranges[i]; valid += 1; } }
        if valid <= 1 { return valid; }
        ranges[..valid].sort_unstable_by_key(|r| (r.start, r.end));
        let mut w = 0usize;
        for i in 1..valid {
            let r = ranges[i];
            if r.start <= ranges[w].end.saturating_add(1) { if r.end > ranges[w].end { ranges[w].end = r.end; } } else { w += 1; ranges[w] = r; }
        }
        w + 1
    }
    /// Resolves and coalesces `specs` against `entity_len` into `out`, rejecting when overlapping ranges exceed `max_overlaps`.
    pub fn resolve_byte_ranges_coalesced(specs: &[ByteRangeSpec], entity_len: u64, max_overlaps: usize, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
        let n = resolve_byte_ranges(specs, entity_len, out)?;
        if n <= 1 { return Ok(n); }
        out[..n].sort_unstable_by_key(|r| (r.start, r.end));
        let (mut w, mut overlaps) = (0usize, 0usize);
        for i in 1..n {
            let r = out[i];
            if r.start <= out[w].end {
                overlaps += 1;
                ensure!(overlaps <= max_overlaps, RangeError::TooManyOverlaps);
                if r.end > out[w].end { out[w].end = r.end; }
            } else if r.start == out[w].end.saturating_add(1) {
                out[w].end = r.end;
            } else {
                w += 1;
                out[w] = r;
            }
        }
        Ok(w + 1)
    }
}
def_err_enum!(
    /// Errors returned when parsing or resolving an HTTP `Range` header.
    pub enum RangeError {
        InvalidUnit => "invalid range unit", InvalidSyntax => "invalid byte range syntax", Overflow => "byte range integer overflow",
        InvalidBounds => "byte range start exceeds end", Empty => "empty range set", TooManyRanges => "too many byte ranges",
        TooManyOverlaps => "too many overlapping byte ranges",
    }
);
