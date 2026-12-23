//! RFC 9000 §16 QUIC variable-length integer (`u64` up to `2^62 - 1`) codec.

use alloc::vec::Vec;

use crate::error::H3Error;

/// Maximum representable QUIC variable-length integer (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Maximum value representable in a 1-byte QUIC VarInt (`2^6 - 1 = 63`).
pub const MAX_VARINT_1B: u64 = 63;

/// Maximum value representable in a 2-byte QUIC VarInt (`2^14 - 1 = 16_383`).
pub const MAX_VARINT_2B: u64 = 16_383;

/// Maximum value representable in a 4-byte QUIC VarInt (`2^30 - 1 = 1_073_741_823`).
pub const MAX_VARINT_4B: u64 = 1_073_741_823;

/// Returns the encoded byte length (`1`, `2`, `4`, or `8`) for `v`, or `None` if `v > MAX_VARINT`.
#[inline]
pub const fn varint_len(v: u64) -> Option<usize> {
    if v <= MAX_VARINT_1B {
        Some(1)
    } else if v <= MAX_VARINT_2B {
        Some(2)
    } else if v <= MAX_VARINT_4B {
        Some(4)
    } else if v <= MAX_VARINT {
        Some(8)
    } else {
        None
    }
}

/// Decodes an RFC 9000 §16 QUIC variable-length integer from `buf`.
///
/// Returns `(value, bytes_consumed)`.
#[inline(always)]
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), H3Error> {
    let Some(&first) = buf.first() else {
        return Err(H3Error::Incomplete);
    };
    match first >> 6 {
        0 => Ok((first as u64, 1)),
        1 => {
            let &[a, b] = buf.first_chunk::<2>().ok_or(H3Error::Incomplete)?;
            Ok((u16::from_be_bytes([a & 0x3f, b]) as u64, 2))
        }
        2 => {
            let &[a, b, c, d] = buf.first_chunk::<4>().ok_or(H3Error::Incomplete)?;
            Ok((u32::from_be_bytes([a & 0x3f, b, c, d]) as u64, 4))
        }
        _ => {
            let &[a, b, c, d, e, f, g, h] = buf.first_chunk::<8>().ok_or(H3Error::Incomplete)?;
            Ok((u64::from_be_bytes([a & 0x3f, b, c, d, e, f, g, h]), 8))
        }
    }
}

/// Decodes a QUIC variable-length integer and verifies that it used the minimal-length encoding.
#[inline]
pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), H3Error> {
    let (val, len) = decode_varint(buf)?;
    let expected = varint_len(val).ok_or(H3Error::VarIntOverflow)?;
    if len != expected {
        return Err(H3Error::NonMinimalVarInt);
    }
    Ok((val, len))
}

/// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer into `out`.
///
/// Returns the number of bytes written (`1`, `2`, `4`, or `8`).
#[inline(always)]
pub fn encode_varint(v: u64, out: &mut [u8]) -> Result<usize, H3Error> {
    if v <= MAX_VARINT_1B {
        *out.first_mut().ok_or(H3Error::BufferTooSmall)? = v as u8;
        Ok(1)
    } else if v <= MAX_VARINT_2B {
        *out.first_chunk_mut::<2>().ok_or(H3Error::BufferTooSmall)? = ((v as u16) | 0x4000).to_be_bytes();
        Ok(2)
    } else if v <= MAX_VARINT_4B {
        *out.first_chunk_mut::<4>().ok_or(H3Error::BufferTooSmall)? = ((v as u32) | 0x8000_0000).to_be_bytes();
        Ok(4)
    } else if v <= MAX_VARINT {
        *out.first_chunk_mut::<8>().ok_or(H3Error::BufferTooSmall)? = (v | 0xc000_0000_0000_0000).to_be_bytes();
        Ok(8)
    } else {
        Err(H3Error::VarIntOverflow)
    }
}

/// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer and appends it to `out`.
#[inline(always)]
pub fn encode_varint_vec(v: u64, out: &mut Vec<u8>) -> Result<usize, H3Error> {
    if v <= MAX_VARINT_1B {
        out.push(v as u8);
        return Ok(1);
    }
    let mut tmp = [0u8; 8];
    let n = encode_varint(v, &mut tmp)?;
    out.extend_from_slice(&tmp[..n]);
    Ok(n)
}
