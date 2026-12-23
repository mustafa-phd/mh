//! Shared RFC 7541 §5.1 / RFC 9204 §4.1.1 variable-length prefixed integer codec.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::{ByteSink, SinkOverflow};

/// Error returned when decoding a variable-length prefixed integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixedIntError {
    /// Input ended before the integer's terminating byte.
    Incomplete,
    /// Decoded integer exceeded `u64::MAX` or `prefix_bits` was outside `1..=8`.
    Overflow,
}

impl core::fmt::Display for PrefixedIntError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match *self {
            Self::Incomplete => "incomplete prefixed integer",
            Self::Overflow => "prefixed integer overflow",
        })
    }
}

impl core::error::Error for PrefixedIntError {}

#[cold]
#[inline(never)]
fn decode_multi(buf: &[u8], mut val: u64) -> Result<(u64, usize), PrefixedIntError> {
    let (mut shift, mut pos) = (0u32, 1usize);
    loop {
        let &b = buf.get(pos).ok_or(PrefixedIntError::Incomplete)?;
        pos += 1;
        let chunk = (b & 0x7f) as u64;
        if shift >= 64 || (shift >= 57 && (chunk >> (64 - shift)) != 0) {
            return Err(PrefixedIntError::Overflow);
        }
        val = val.checked_add(chunk << shift).ok_or(PrefixedIntError::Overflow)?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
}

/// Decodes an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits` in `1..=8`,
/// returning `(value, bytes_consumed)`.
#[inline(always)]
pub fn decode(buf: &[u8], prefix_bits: u8) -> Result<(u64, usize), PrefixedIntError> {
    if prefix_bits == 0 || prefix_bits > 8 {
        return Err(PrefixedIntError::Overflow);
    }
    let &first = buf.first().ok_or(PrefixedIntError::Incomplete)?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let initial = (first & mask) as u64;
    if initial < mask as u64 {
        Ok((initial, 1))
    } else {
        decode_multi(buf, initial)
    }
}

#[cold]
#[inline(never)]
fn encode_multi_into<S: ByteSink + ?Sized>(mut rem: u64, out: &mut S) -> Result<(), SinkOverflow> {
    while rem >= 128 {
        out.try_push(((rem & 0x7f) as u8) | 0x80)?;
        rem >>= 7;
    }
    out.try_push(rem as u8)
}

/// Encodes `value` into any [`ByteSink`] using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer
/// with `prefix_bits` in `1..=8` and high-bit `first_byte_prefix`.
#[inline(always)]
pub fn encode_into<S: ByteSink + ?Sized>(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut S) -> Result<(), SinkOverflow> {
    debug_assert!((1..=8).contains(&prefix_bits));
    let mask = ((1u16 << prefix_bits) - 1) as u64;
    if value < mask {
        return out.try_push(first_byte_prefix | (value as u8));
    }
    out.try_push(first_byte_prefix | (mask as u8))?;
    encode_multi_into(value - mask, out)
}

/// Encodes `value` using an RFC 7541 §5.1 / RFC 9204 §4.1.1 prefixed integer with `prefix_bits`
/// in `1..=8` and high-bit `first_byte_prefix`.
#[cfg(feature = "alloc")]
#[inline(always)]
pub fn encode(value: u64, prefix_bits: u8, first_byte_prefix: u8, out: &mut Vec<u8>) {
    let _ = encode_into(value, prefix_bits, first_byte_prefix, out);
}

/// Returns the encoded byte length of `value` for `prefix_bits` in `1..=8`.
#[inline(always)]
pub const fn encoded_len(value: u64, prefix_bits: u8) -> usize {
    debug_assert!(prefix_bits >= 1 && prefix_bits <= 8);
    let mask = ((1u16 << prefix_bits) - 1) as u64;
    if value < mask {
        return 1;
    }
    let mut rem = value - mask;
    let mut len = 2usize;
    while rem >= 128 {
        rem >>= 7;
        len += 1;
    }
    len
}
