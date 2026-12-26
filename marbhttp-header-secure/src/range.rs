//! Zero-allocation, `#![forbid(unsafe_code)]`, `no_std` RFC 9110 §14.4 `Content-Range` parser and formatter.
//!
//! ```
//! use marbhttp_header_secure::range::ContentRange;
//!
//! let cr = ContentRange::parse(b"bytes 0-499/1234").unwrap();
//! assert_eq!(cr, ContentRange::Bytes { start: 0, end: 499, complete_len: Some(1234) });
//! let mut buf = [0u8; 32];
//! assert_eq!(cr.format_into(&mut buf).unwrap(), "bytes 0-499/1234");
//! ```

use core::fmt;

use crate::{compact_items, doc_enum, ensure, eq_ascii_4, impl_error_display, read_le_u64, trim_ows, ByteSink, KnownHeader, SinkOverflow, TypedHeader, TypedHeaderName};

compact_items! {
    doc_enum! { /// Errors returned when parsing or resolving an HTTP `Range`, `Content-Range`, or `If-Range` header.
        #[non_exhaustive] #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)] pub enum RangeError {
            InvalidUnit => "invalid range unit";
            InvalidSyntax => "invalid byte range syntax";
            Overflow => "byte range integer overflow";
            InvalidBounds => "byte range start exceeds end";
            Empty => "empty range set";
            TooManyRanges => "too many byte ranges";
            TooManyOverlaps => "too many overlapping byte ranges";
        } }
    impl_error_display!(RangeError {
        InvalidUnit => "invalid range unit",
        InvalidSyntax => "invalid byte range syntax",
        Overflow => "byte range integer overflow",
        InvalidBounds => "byte range start exceeds end",
        Empty => "empty range set",
        TooManyRanges => "too many byte ranges",
        TooManyOverlaps => "too many overlapping byte ranges"
    });
    /// Inclusive `[start, end]` byte range resolved against an entity length.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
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
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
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
    #[inline(always)] fn write_lit(buf: &mut [u8], pos: &mut usize, lit: &[u8]) -> Option<()> {
        buf.get_mut(*pos..*pos + lit.len())?.copy_from_slice(lit);
        *pos += lit.len();
        Some(()) }
    impl ContentRange {
        /// Creates a `206 Partial Content` `Content-Range` from `range` and optional `complete_len`.
        #[inline] pub const fn bytes(range: ResolvedByteRange, complete_len: Option<u64>) -> Self { Self::Bytes { start: range.start, end: range.end, complete_len } }
        /// Creates a `416 Range Not Satisfiable` `Content-Range` (`bytes */<complete_len>`).
        #[inline] pub const fn unsatisfied(complete_len: u64) -> Self { Self::Unsatisfied { complete_len } }
        /// Parses an RFC 9110 §14.4 `Content-Range` header value.
        #[inline] pub fn parse(input: &[u8]) -> Result<Self, RangeError> { parse_content_range(input) }
        #[inline(always)] const fn is_valid(self) -> bool {
            match self {
                Self::Bytes { start, end, complete_len: Some(len) } => start <= end && end < len,
                Self::Bytes { start, end, complete_len: None } => start <= end,
                Self::Unsatisfied { .. } => true,
            } }
        #[inline(always)] const fn encoded_len(self) -> usize {
            match self {
                Self::Bytes { start, end, complete_len } => 8 + crate::_swar::u64_dec_len(start) as usize + crate::_swar::u64_dec_len(end) as usize + match complete_len { Some(len) => crate::_swar::u64_dec_len(len) as usize, None => 1 },
                Self::Unsatisfied { complete_len } => 8 + crate::_swar::u64_dec_len(complete_len) as usize,
            } }
        #[inline(always)] fn write_into_bytes(&self, buf: &mut [u8]) -> Option<usize> {
            if !self.is_valid() { return None; }
            let mut pos = 0usize;
            match *self {
                Self::Bytes { start, end, complete_len } => {
                    write_lit(buf, &mut pos, b"bytes ")?;
                    pos += crate::_swar::write_u64_slice(start, buf.get_mut(pos..)?)?;
                    write_lit(buf, &mut pos, b"-")?;
                    pos += crate::_swar::write_u64_slice(end, buf.get_mut(pos..)?)?;
                    write_lit(buf, &mut pos, b"/")?;
                    if let Some(len) = complete_len { pos += crate::_swar::write_u64_slice(len, buf.get_mut(pos..)?)?; } else { write_lit(buf, &mut pos, b"*")?; }
                }
                Self::Unsatisfied { complete_len } => {
                    write_lit(buf, &mut pos, b"bytes */")?;
                    pos += crate::_swar::write_u64_slice(complete_len, buf.get_mut(pos..)?)?;
                }
            }
            Some(pos) }
        /// Encodes this `Content-Range` value into `out` without allocation, returning `Err(SinkOverflow)` if `self` has invalid bounds or `out` overflows.
        #[inline] pub fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, SinkOverflow> {
            if !self.is_valid() { return Err(SinkOverflow); }
            let n = self.encoded_len();
            if let Some(dst) = out.try_claim_slice(n) { return self.write_into_bytes(dst).ok_or(SinkOverflow); }
            let mut buf = [0u8; 72];
            let written = self.write_into_bytes(&mut buf).ok_or(SinkOverflow)?;
            out.try_extend_from_slice(&buf[..written])?;
            Ok(written) }
        /// Formats this `Content-Range` value into `buf` without allocation, returning `None` if `self` has invalid bounds or `buf` is too small.
        #[inline] pub fn format_into<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> { let n = self.write_into_bytes(buf)?; core::str::from_utf8(&buf[..n]).ok() }
    }
    impl<'a> TypedHeader<'a> for ContentRange {
        type DecodeError = RangeError;
        type EncodeError = SinkOverflow;
        const NAME: TypedHeaderName = TypedHeaderName::Known(KnownHeader::ContentRange);
        #[inline] fn decode(value: &'a [u8]) -> Result<Self, Self::DecodeError> { Self::parse(value) }
        #[inline] fn encode<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<usize, Self::EncodeError> { Self::encode(self, out) }
    }
    impl fmt::Display for ContentRange {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let mut buf = [0u8; 72];
            f.write_str(self.format_into(&mut buf).ok_or(fmt::Error)?) }
    }
    /// Formats a `206 Partial Content` `Content-Range` header value into `buf` without allocation.
    #[inline] pub fn format_content_range(range: ResolvedByteRange, complete_len: Option<u64>, buf: &mut [u8]) -> Option<&str> { ContentRange::bytes(range, complete_len).format_into(buf) }
    /// Formats a `416 Range Not Satisfiable` `Content-Range` header value (`bytes */<complete_len>`) into `buf`.
    #[inline] pub fn format_unsatisfied_content_range(complete_len: u64, buf: &mut [u8]) -> Option<&str> { ContentRange::unsatisfied(complete_len).format_into(buf) }
    #[cold] #[inline(never)] fn parse_digits_slow(b: &[u8], mut i: usize, mut val: u64, need_one: bool) -> Result<(u64, usize), RangeError> {
        let start = i;
        while i < b.len() {
            let d = b[i].wrapping_sub(b'0');
            if d > 9 { break; }
            val = val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)?;
            i += 1;
        }
        ensure!(!need_one || i > start, RangeError::InvalidSyntax);
        Ok((val, i)) }
    /// SWAR 8-digit little-endian decimal decoder (internal shared helper).
    #[doc(hidden)] #[inline(always)] pub const fn _swar_dec8_le(d: u64) -> u64 {
        let t = (d.wrapping_mul(0x0a01) >> 8) & 0x00ff_00ff_00ff_00ff;
        let q = (t.wrapping_mul(0x0064_0001) >> 16) & 0x0000_ffff_0000_ffff;
        q.wrapping_mul(0x0000_2710_0000_0001) >> 32 }
    /// Parses a base-10 `u64` starting at `b[i]` with SWAR acceleration (internal shared helper).
    #[doc(hidden)] #[inline(always)] pub fn _parse_digits(b: &[u8], mut i: usize) -> Result<(u64, usize), RangeError> {
        let (len, start, mut val, lim) = (b.len(), i, 0u64, b.len().min(i + 18));
        while i + 8 <= lim {
            let d = read_le_u64(b, i) ^ 0x3030_3030_3030_3030;
            let non_dig = (d.wrapping_add(0x7676_7676_7676_7676) | d) & 0x8080_8080_8080_8080;
            if non_dig != 0 {
                let n = (non_dig.trailing_zeros() as usize) >> 3;
                if n == 0 { return if i == start { Err(RangeError::InvalidSyntax) } else { Ok((val, i)) }; }
                if val == 0 { return Ok((_swar_dec8_le(d << ((8 - n) << 3)), i + n)); }
                break;
            }
            val = val * 100_000_000 + _swar_dec8_le(d);
            i += 8;
        }
        while i < lim {
            let d = b[i].wrapping_sub(b'0');
            if d > 9 { break; }
            val = val * 10 + d as u64;
            i += 1;
        }
        if i == lim && i < len && b[i].is_ascii_digit() { return parse_digits_slow(b, i, val, false); }
        ensure!(i > start, RangeError::InvalidSyntax);
        Ok((val, i)) }
    #[inline(always)] fn parse_digits(b: &[u8], i: usize) -> Result<(u64, usize), RangeError> { _parse_digits(b, i) }
    #[inline(always)] fn is_bytes_unit(p: &[u8]) -> bool { eq_ascii_4(p, 0, b"byte") && (p[4] | 0x20) == b's' }
    /// Parses an RFC 9110 §14.4 `Content-Range` header value (`bytes start-end/len|*` or `bytes */len`).
    #[inline] pub fn parse_content_range(input: &[u8]) -> Result<ContentRange, RangeError> {
        let b = trim_ows(input);
        let p = b.get(..6).ok_or(RangeError::InvalidUnit)?;
        ensure!(is_bytes_unit(p) && p[5] == b' ', RangeError::InvalidUnit);
        let r = &b[6..];
        ensure!(!r.is_empty(), RangeError::InvalidSyntax);
        if r.starts_with(b"*/") {
            let (complete_len, ni) = parse_digits(r, 2)?;
            ensure!(ni == r.len(), RangeError::InvalidSyntax);
            return Ok(ContentRange::Unsatisfied { complete_len });
        }
        let (start, i) = parse_digits(r, 0)?;
        ensure!(r.get(i) == Some(&b'-'), RangeError::InvalidSyntax);
        let (end, i) = parse_digits(r, i + 1)?;
        ensure!(start <= end, RangeError::InvalidBounds);
        ensure!(r.get(i) == Some(&b'/'), RangeError::InvalidSyntax);
        let tail = &r[i + 1..];
        if tail == b"*" { return Ok(ContentRange::Bytes { start, end, complete_len: None }); }
        let (len, ni) = parse_digits(tail, 0)?;
        ensure!(ni == tail.len(), RangeError::InvalidSyntax);
        ensure!(end < len, RangeError::InvalidBounds);
        Ok(ContentRange::Bytes { start, end, complete_len: Some(len) }) }
}
