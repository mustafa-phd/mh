//! Zero-allocation `no_std` RFC 9110 §14.1.2 HTTP `Range` header parser.
//!
//! ```
//! use marbhttp_header::range::{
//!     parse_byte_ranges_into, resolve_byte_ranges, ByteRangeSpec, ResolvedByteRange,
//! };
//!
//! let mut specs = [ByteRangeSpec::From(0); 4];
//! let n = parse_byte_ranges_into(b"bytes=0-9, -5", &mut specs).unwrap();
//! let mut out = [ResolvedByteRange { start: 0, end: 0 }; 4];
//! let m = resolve_byte_ranges(&specs[..n], 100, &mut out).unwrap();
//! assert_eq!((m, out[0].start, out[0].end, out[1].start, out[1].end), (2, 0, 9, 95, 99));
//! ```

use core::fmt;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ByteRangeSpec {
    FromTo(u64, u64),
    From(u64),
    Suffix(u64),
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ResolvedByteRange {
    pub start: u64,
    pub end: u64,
}
impl ResolvedByteRange {
    #[inline]
    pub const fn len(self) -> u64 {
        self.end - self.start + 1
    }
    #[inline]
    pub const fn is_empty(self) -> bool {
        false
    }
}
impl ByteRangeSpec {
    #[inline]
    pub const fn resolve(self, entity_len: u64) -> Option<ResolvedByteRange> {
        if entity_len == 0 {
            return None;
        }
        let last = entity_len - 1;
        let (start, end) = match self {
            Self::FromTo(s, e) if s < entity_len => (s, if e < last { e } else { last }),
            Self::From(s) if s < entity_len => (s, last),
            Self::Suffix(n) if n > 0 => (entity_len.saturating_sub(n), last),
            _ => return None,
        };
        Some(ResolvedByteRange { start, end })
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RangeError {
    InvalidUnit,
    InvalidSyntax,
    Overflow,
    InvalidBounds,
    Empty,
    TooManyRanges,
}
impl fmt::Display for RangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MSGS: [&str; 6] = ["invalid range unit", "invalid byte range syntax", "byte range integer overflow", "byte range start exceeds end", "empty range set", "too many byte ranges"];
        f.write_str(MSGS[*self as usize])
    }
}
impl core::error::Error for RangeError {}

#[inline(always)]
fn trim_ows(mut s: &[u8]) -> &[u8] {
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

#[inline(always)]
fn swar_parse_8_digits(chunk: [u8; 8]) -> Option<u64> {
    let v = u64::from_le_bytes(chunk);
    let lo = v.wrapping_sub(0x3030_3030_3030_3030);
    if ((lo | v.wrapping_add(0x4646_4646_4646_4646)) & 0x8080_8080_8080_8080) != 0 {
        return None;
    }
    let a = ((lo & 0x00ff_00ff_00ff_00ff).wrapping_mul(10)) + ((lo >> 8) & 0x00ff_00ff_00ff_00ff);
    let b = ((a & 0x0000_ffff_0000_ffff).wrapping_mul(100)) + ((a >> 16) & 0x0000_ffff_0000_ffff);
    Some(((b & 0x0000_0000_ffff_ffff).wrapping_mul(10_000)) + (b >> 32))
}

#[inline(always)]
fn parse_u64_ascii(s: &[u8]) -> Result<u64, RangeError> {
    if s.is_empty() {
        return Err(RangeError::InvalidSyntax);
    }
    let (mut val, mut i) = (0u64, 0usize);
    while i + 8 <= s.len() {
        let p = &s[i..i + 8];
        let d8 = swar_parse_8_digits([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]).ok_or(RangeError::InvalidSyntax)?;
        val = val.checked_mul(100_000_000).and_then(|v| v.checked_add(d8)).ok_or(RangeError::Overflow)?;
        i += 8;
    }
    while i < s.len() {
        let d = s[i].wrapping_sub(b'0');
        if d > 9 {
            return Err(RangeError::InvalidSyntax);
        }
        val = val.checked_mul(10).and_then(|v| v.checked_add(d as u64)).ok_or(RangeError::Overflow)?;
        i += 1;
    }
    Ok(val)
}

#[inline(always)]
fn parse_single_spec(tok: &[u8]) -> Result<ByteRangeSpec, RangeError> {
    let d = tok.iter().position(|&b| b == b'-').ok_or(RangeError::InvalidSyntax)?;
    match (&tok[..d], &tok[d + 1..]) {
        (b"", b"") => Err(RangeError::InvalidSyntax),
        (b"", r) => Ok(ByteRangeSpec::Suffix(parse_u64_ascii(r)?)),
        (l, b"") => Ok(ByteRangeSpec::From(parse_u64_ascii(l)?)),
        (l, r) => {
            let (s, e) = (parse_u64_ascii(l)?, parse_u64_ascii(r)?);
            if s > e {
                Err(RangeError::InvalidBounds)
            } else {
                Ok(ByteRangeSpec::FromTo(s, e))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct ByteRangeIter<'a> {
    rest: &'a [u8],
    done: bool,
}

impl Iterator for ByteRangeIter<'_> {
    type Item = Result<ByteRangeSpec, RangeError>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let s = trim_ows(self.rest);
        if s.is_empty() {
            self.done = true;
            return Some(Err(RangeError::InvalidSyntax));
        }
        let tok = match s.iter().position(|&b| b == b',') {
            Some(c) => {
                self.rest = &s[c + 1..];
                trim_ows(&s[..c])
            }
            None => {
                self.done = true;
                s
            }
        };
        if tok.is_empty() {
            self.done = true;
            return Some(Err(RangeError::InvalidSyntax));
        }
        let res = parse_single_spec(tok);
        if res.is_err() {
            self.done = true;
        }
        Some(res)
    }
}
impl core::iter::FusedIterator for ByteRangeIter<'_> {}

#[inline]
pub fn parse_range_header(input: &[u8]) -> Result<ByteRangeIter<'_>, RangeError> {
    let s = trim_ows(input);
    if s.len() < 6 || !s[..5].eq_ignore_ascii_case(b"bytes") || s[5] != b'=' {
        return Err(RangeError::InvalidUnit);
    }
    let rest = trim_ows(&s[6..]);
    if rest.is_empty() {
        return Err(RangeError::Empty);
    }
    Ok(ByteRangeIter { rest, done: false })
}

#[inline]
pub fn parse_byte_ranges_into(input: &[u8], out: &mut [ByteRangeSpec]) -> Result<usize, RangeError> {
    let mut count = 0usize;
    for item in parse_range_header(input)? {
        let spec = item?;
        if count >= out.len() {
            return Err(RangeError::TooManyRanges);
        }
        out[count] = spec;
        count += 1;
    }
    Ok(count)
}

#[inline]
pub fn resolve_byte_ranges(specs: &[ByteRangeSpec], entity_len: u64, out: &mut [ResolvedByteRange]) -> Result<usize, RangeError> {
    let mut n = 0;
    for &spec in specs {
        if let Some(r) = spec.resolve(entity_len) {
            if n >= out.len() {
                return Err(RangeError::TooManyRanges);
            }
            out[n] = r;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use {ByteRangeSpec as S, RangeError as E};
    macro_rules! def_range_tests {
        () => {
            #[test]
            fn range_matrix() {
                let mut buf = [S::From(0); 8];
                for &(inp, exp) in &[
                    (&b"bytes=0-499"[..], &[S::FromTo(0, 499)][..]),
                    (b"BYTES=0-0", &[S::FromTo(0, 0)]),
                    (b" \tByTeS= 500-999 , 1000- , -500 \t", &[S::FromTo(500, 999), S::From(1000), S::Suffix(500)]),
                    (b"bytes=0-18446744073709551615", &[S::FromTo(0, u64::MAX)]),
                    (b"bytes=18446744073709551615-", &[S::From(u64::MAX)]),
                    (b"bytes=-18446744073709551615", &[S::Suffix(u64::MAX)]),
                    (b"bytes=0000000123456789-999999999999999999", &[S::FromTo(123_456_789, 999_999_999_999_999_999)]),
                ] {
                    let n = parse_byte_ranges_into(inp, &mut buf).unwrap();
                    let it: Vec<_> = parse_range_header(inp).unwrap().map(Result::unwrap).collect();
                    assert_eq!((&buf[..n], it.as_slice()), (exp, exp));
                }
                for (err, cases) in [
                    (E::InvalidUnit, "|items=0-1|bytes =0-1"),
                    (E::Empty, "bytes=|bytes= \t "),
                    (E::InvalidSyntax, "bytes=-|bytes=0 -1|bytes=0-1,|bytes=,0-1|bytes=0-1,,2-3|bytes=abc-1|bytes=0-1-2"),
                    (E::InvalidBounds, "bytes=10-5"),
                    (E::Overflow, "bytes=18446744073709551616-|bytes=0-18446744073709551616|bytes=-99999999999999999999"),
                ] {
                    assert!(!format!("{err}").is_empty());
                    for inp in cases.split('|') {
                        assert_eq!(parse_byte_ranges_into(inp.as_bytes(), &mut buf[..4]), Err(err));
                        let got = parse_range_header(inp.as_bytes()).map(|mut it| {
                            let e = it.find_map(Result::err).unwrap();
                            assert_eq!(it.next(), None);
                            e
                        });
                        assert_eq!(got.unwrap_or_else(|e| e), err);
                    }
                }
                assert!(!format!("{}", E::TooManyRanges).is_empty());
                assert_eq!(parse_byte_ranges_into(b"bytes=00000000\x80-1", &mut buf[..4]), Err(E::InvalidSyntax));
                assert_eq!(parse_byte_ranges_into(b"bytes=0-1,2-3", &mut buf[..1]), Err(E::TooManyRanges));
                for (sp, len, exp) in [
                    (S::FromTo(0, 10), 0, None),
                    (S::FromTo(10, 20), 10, None),
                    (S::FromTo(5, 99), 10, Some((5, 9))),
                    (S::From(5), 10, Some((5, 9))),
                    (S::Suffix(0), 10, None),
                    (S::Suffix(3), 10, Some((7, 9))),
                    (S::Suffix(50), 10, Some((0, 9))),
                ] {
                    assert_eq!(sp.resolve(len), exp.map(|(start, end)| ResolvedByteRange { start, end }));
                }
                let r = S::FromTo(2, 5).resolve(10).unwrap();
                assert_eq!((r.len(), r.is_empty()), (4, false));
                let mut out = [ResolvedByteRange { start: 0, end: 0 }; 2];
                assert_eq!(resolve_byte_ranges(&[S::FromTo(0, 1), S::Suffix(0), S::From(8)], 10, &mut out), Ok(2));
                assert_eq!(resolve_byte_ranges(&[S::FromTo(0, 1), S::From(8)], 10, &mut out[..1]), Err(E::TooManyRanges));
                for b in 0u8..=255 {
                    assert_eq!(swar_parse_8_digits([b'1', b'2', b'3', b, b'5', b'6', b'7', b'8']).is_some(), b.is_ascii_digit());
                }
            }
        };
    }
    def_range_tests!();
}
