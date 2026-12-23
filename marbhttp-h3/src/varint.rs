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
#[inline]
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), H3Error> {
    let Some(&first) = buf.first() else {
        return Err(H3Error::Incomplete);
    };
    let tag = first >> 6;
    let first_val = (first & 0x3f) as u64;
    match tag {
        0 => Ok((first_val, 1)),
        1 => {
            if buf.len() < 2 {
                return Err(H3Error::Incomplete);
            }
            let val = (first_val << 8) | (buf[1] as u64);
            Ok((val, 2))
        }
        2 => {
            if buf.len() < 4 {
                return Err(H3Error::Incomplete);
            }
            let raw = u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]]);
            Ok((raw as u64, 4))
        }
        _ => {
            if buf.len() < 8 {
                return Err(H3Error::Incomplete);
            }
            let raw = u64::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]]);
            Ok((raw, 8))
        }
    }
}

/// Decodes a QUIC variable-length integer and verifies that it used the minimal-length encoding.
#[inline]
pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), H3Error> {
    let (val, len) = decode_varint(buf)?;
    let expected = match varint_len(val) {
        Some(n) => n,
        None => return Err(H3Error::VarIntOverflow),
    };
    if len != expected {
        return Err(H3Error::NonMinimalVarInt);
    }
    Ok((val, len))
}

/// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer into `out`.
///
/// Returns the number of bytes written (`1`, `2`, `4`, or `8`).
#[inline]
pub fn encode_varint(v: u64, out: &mut [u8]) -> Result<usize, H3Error> {
    if v <= MAX_VARINT_1B {
        if out.is_empty() {
            return Err(H3Error::BufferTooSmall);
        }
        out[0] = v as u8;
        Ok(1)
    } else if v <= MAX_VARINT_2B {
        if out.len() < 2 {
            return Err(H3Error::BufferTooSmall);
        }
        let encoded = (v as u16) | 0x4000;
        let bytes = encoded.to_be_bytes();
        out[0] = bytes[0];
        out[1] = bytes[1];
        Ok(2)
    } else if v <= MAX_VARINT_4B {
        if out.len() < 4 {
            return Err(H3Error::BufferTooSmall);
        }
        let encoded = (v as u32) | 0x8000_0000;
        let bytes = encoded.to_be_bytes();
        out[..4].copy_from_slice(&bytes);
        Ok(4)
    } else if v <= MAX_VARINT {
        if out.len() < 8 {
            return Err(H3Error::BufferTooSmall);
        }
        let encoded = v | 0xc000_0000_0000_0000;
        let bytes = encoded.to_be_bytes();
        out[..8].copy_from_slice(&bytes);
        Ok(8)
    } else {
        Err(H3Error::VarIntOverflow)
    }
}

/// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer and appends it to `out`.
#[inline]
pub fn encode_varint_vec(v: u64, out: &mut Vec<u8>) -> Result<usize, H3Error> {
    let mut tmp = [0u8; 8];
    let n = encode_varint(v, &mut tmp)?;
    out.extend_from_slice(&tmp[..n]);
    Ok(n)
}
