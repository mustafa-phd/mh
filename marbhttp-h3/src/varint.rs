//! RFC 9000 §16 QUIC variable-length integer (`u64` up to `2^62 - 1`) codec.

use alloc::vec::Vec;

use crate::error::H3Error;

pub_consts! {
    "Maximum representable QUIC variable-length integer (`2^62 - 1`)." => MAX_VARINT: u64 = (1u64 << 62) - 1;
    "Maximum value representable in a 1-byte QUIC VarInt (`2^6 - 1 = 63`)." => MAX_VARINT_1B: u64 = 63;
    "Maximum value representable in a 2-byte QUIC VarInt (`2^14 - 1 = 16_383`)." => MAX_VARINT_2B: u64 = 16_383;
    "Maximum value representable in a 4-byte QUIC VarInt (`2^30 - 1 = 1_073_741_823`)." => MAX_VARINT_4B: u64 = 1_073_741_823;
}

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

/// Decodes an RFC 9000 §16 QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`.
#[inline(always)]
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), H3Error> {
    if let Some(&chunk) = buf.first_chunk::<8>() {
        let first = chunk[0];
        let tag = first >> 6;
        if tag == 0 {
            return Ok((first as u64, 1));
        }
        let len = 1usize << tag;
        let shift = 64 - (len * 8);
        let val = (u64::from_be_bytes(chunk) & 0x3fff_ffff_ffff_ffff) >> shift;
        return Ok((val, len));
    }
    let &first = buf.first().ok_or(H3Error::Incomplete)?;
    match first >> 6 {
        0 => Ok((first as u64, 1)),
        1 => buf.first_chunk::<2>().ok_or(H3Error::Incomplete).map(|&c| ((u16::from_be_bytes(c) & 0x3fff) as u64, 2)),
        2 => buf.first_chunk::<4>().ok_or(H3Error::Incomplete).map(|&c| ((u32::from_be_bytes(c) & 0x3fff_ffff) as u64, 4)),
        _ => Err(H3Error::Incomplete),
    }
}

/// Decodes a QUIC variable-length integer and verifies that it used the minimal-length encoding.
#[inline]
pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), H3Error> {
    let (val, len) = decode_varint(buf)?;
    bail_if!(len != varint_len(val).ok_or(H3Error::VarIntOverflow)?, H3Error::NonMinimalVarInt);
    Ok((val, len))
}

/// Encodes `v` as an RFC 9000 §16 QUIC variable-length integer into `out`, returning bytes written.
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
