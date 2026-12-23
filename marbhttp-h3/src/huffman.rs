//! RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.

use alloc::vec::Vec;

use crate::error::H3Error;

const HUFFMAN_CODES: [u32; 257] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed, 0xfffffee, 0xfffffef,
    0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb,
    0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18, 0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
    0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
    0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb,
    0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
    0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed,
    0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3,
    0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3,
    0x7ffffe4, 0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb, 0x7ffffe6, 0x3ffffec,
    0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee, 0x3fffffff,
];

const HUFFMAN_LENS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6,
    7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14,
    13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21,
    23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22,
    25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

/// Packed encoder lookup table: `(code << 8) | bit_len` for single-load encoding.
const HUFFMAN_ENC: [u64; 256] = {
    let (mut t, mut i) = ([0u64; 256], 0usize);
    while i < 256 {
        t[i] = ((HUFFMAN_CODES[i] as u64) << 8) | (HUFFMAN_LENS[i] as u64);
        i += 1;
    }
    t
};

/// 12-bit 2-symbol fast lookup table (`sym0 | sym1<<8 | len0<<16 | count<<20 | len_total<<24`) + canonical slow table.
struct HuffmanTables {
    fast12: [u32; 4096],
    first_code: [u32; 31],
    end_code: [u32; 31],
    base_off: [u16; 31],
    slow_syms: [u16; 173],
}

const fn build_tables() -> HuffmanTables {
    let (mut one, mut kraft, mut counts, mut first_code, mut end_code) = ([(0u8, 0u8); 4096], 0u64, [0u16; 31], [u32::MAX; 31], [0u32; 31]);
    let mut sym = 0;
    while sym < 257 {
        let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
        kraft += 1u64 << (30 - bits as u32);
        let b = bits as usize;
        counts[b] += 1;
        if code < first_code[b] {
            first_code[b] = code;
        }
        if code + 1 > end_code[b] {
            end_code[b] = code + 1;
        }
        if bits <= 12 {
            let (start, span) = ((code as usize) << (12 - bits), 1usize << (12 - bits));
            let mut i = 0;
            while i < span {
                assert!(one[start + i].1 == 0);
                one[start + i] = (sym as u8, bits);
                i += 1;
            }
        }
        sym += 1;
    }
    assert!(kraft == (1u64 << 30));

    // 12-bit 2-symbol lookup: len_total | (len0 << 8) | (count_m1 << 12) | (sym0 << 16) | (sym1 << 24).
    let (mut fast12, mut idx) = ([0u32; 4096], 0usize);
    while idx < 4096 {
        let (s0, l0) = one[idx];
        if l0 != 0 {
            let rem = 12 - l0;
            let (s1, l1) = if rem >= 5 { one[(idx << l0) & 0xFFF] } else { (0, 0) };
            fast12[idx] = if l1 != 0 && l1 <= rem { ((l0 + l1) as u32) | ((l0 as u32) << 8) | (1u32 << 12) | ((s0 as u32) << 16) | ((s1 as u32) << 24) } else { (l0 as u32) | ((l0 as u32) << 8) | ((s0 as u32) << 16) };
        }
        idx += 1;
    }

    let (mut base_off, mut slow_syms, mut off, mut bits) = ([0u16; 31], [0u16; 173], 0usize, 13usize);
    while bits <= 30 {
        if counts[bits] > 0 {
            assert!(end_code[bits] - first_code[bits] == counts[bits] as u32);
            base_off[bits] = off as u16;
            off += counts[bits] as usize;
        }
        bits += 1;
    }
    assert!(off == 173);

    let mut sym = 0;
    while sym < 257 {
        let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
        if bits >= 13 {
            slow_syms[(base_off[bits as usize] as usize) + (code - first_code[bits as usize]) as usize] = sym as u16;
        }
        sym += 1;
    }
    HuffmanTables { fast12, first_code, end_code, base_off, slow_syms }
}

static TABLES: HuffmanTables = build_tables();

/// Returns the exact byte length of `input` when RFC 7541/9204 Huffman-encoded.
#[inline]
pub fn huffman_encoded_len(input: &[u8]) -> usize {
    (input.iter().map(|&b| HUFFMAN_LENS[b as usize] as usize).sum::<usize>() + 7) >> 3
}

/// Encodes `input` into `dst` if the result fits in `dst.len()`, returning bytes written or `None`.
#[inline]
pub(crate) fn huffman_encode_into_slice(input: &[u8], dst: &mut [u8]) -> Option<usize> {
    let (mut pos, mut acc, mut acc_bits) = (0usize, 0u64, 0u32);
    for &b in input {
        let entry = HUFFMAN_ENC[b as usize];
        let bits = (entry & 0xff) as u32;
        acc = (acc << bits) | (entry >> 8);
        acc_bits += bits;
        if acc_bits >= 32 {
            acc_bits -= 32;
            let chunk = dst.get_mut(pos..pos + 4)?;
            chunk.copy_from_slice(&((acc >> acc_bits) as u32).to_be_bytes());
            pos += 4;
        }
    }
    while acc_bits >= 8 {
        acc_bits -= 8;
        *dst.get_mut(pos)? = (acc >> acc_bits) as u8;
        pos += 1;
    }
    if acc_bits > 0 {
        let pad = 8 - acc_bits;
        *dst.get_mut(pos)? = ((acc << pad) | ((1u64 << pad) - 1)) as u8;
        pos += 1;
    }
    Some(pos)
}

/// Encodes `input` using the RFC 7541/9204 static Huffman code, appending to `out`.
#[inline]
pub fn huffman_encode(input: &[u8], out: &mut Vec<u8>) {
    let (mut tmp, mut pos, mut acc, mut acc_bits) = ([0u8; 128], 0usize, 0u64, 0u32);
    for &b in input {
        let entry = HUFFMAN_ENC[b as usize];
        let bits = (entry & 0xff) as u32;
        acc = (acc << bits) | (entry >> 8);
        acc_bits += bits;
        if acc_bits >= 32 {
            acc_bits -= 32;
            if pos + 4 > tmp.len() {
                out.extend_from_slice(&tmp[..pos]);
                pos = 0;
            }
            tmp[pos..pos + 4].copy_from_slice(&((acc >> acc_bits) as u32).to_be_bytes());
            pos += 4;
        }
    }
    if pos + 5 > tmp.len() {
        out.extend_from_slice(&tmp[..pos]);
        pos = 0;
    }
    while acc_bits >= 8 {
        acc_bits -= 8;
        tmp[pos] = (acc >> acc_bits) as u8;
        pos += 1;
    }
    if acc_bits > 0 {
        let pad = 8 - acc_bits;
        tmp[pos] = ((acc << pad) | ((1u64 << pad) - 1)) as u8;
        pos += 1;
    }
    out.extend_from_slice(&tmp[..pos]);
}

#[cold]
#[inline(never)]
fn decode_slow(bits: u64, avail: u32) -> Result<(u8, u32), H3Error> {
    let top32 = (bits >> 32) as u32;
    for len in 13..=30 {
        let end = TABLES.end_code[len];
        if end != 0 {
            let code = top32 >> (32 - len);
            if code < end {
                bail_if!((len as u32) > avail, H3Error::InvalidHuffman);
                let sym = TABLES.slow_syms[(TABLES.base_off[len] as usize) + (code - TABLES.first_code[len]) as usize];
                return if sym == 256 { Err(H3Error::InvalidHuffman) } else { Ok((sym as u8, len as u32)) };
            }
        }
    }
    Err(H3Error::InvalidHuffman)
}

/// Decodes RFC 7541/9204 Huffman bytes directly into `dst`, returning bytes written.
#[inline(always)]
pub(crate) fn huffman_decode_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H3Error> {
    let (fast12, mut bits, mut avail, mut rem, mut out_pos) = (&TABLES.fast12, 0u64, 0u32, input, 0usize);
    if let Some((chunk, next)) = rem.split_first_chunk::<8>() {
        (bits, avail, rem) = (u64::from_be_bytes(*chunk), 64, next);
    }

    macro_rules! step_fast {
        ($hit_long:ident) => {{
            let e = fast12[(bits >> 52) as usize];
            if e == 0 {
                $hit_long = true;
                break;
            }
            let s = (e as u8) as u32;
            bits <<= s;
            avail -= s;
            dst[out_pos..out_pos + 2].copy_from_slice(&((e >> 16) as u16).to_le_bytes());
            out_pos += (((e >> 12) & 1) + 1) as usize;
        }};
    }

    loop {
        if avail < 56 && !rem.is_empty() {
            if let Some(&chunk) = rem.first_chunk::<8>() {
                let word = u64::from_be_bytes(chunk);
                let avail_new = avail | 56;
                bits |= (word >> avail) & (!0u64 << (64 - avail_new));
                rem = &rem[((avail_new - avail) >> 3) as usize..];
                avail = avail_new;
            } else {
                if avail <= 32 {
                    if let Some((chunk, next)) = rem.split_first_chunk::<4>() {
                        bits |= (u32::from_be_bytes(*chunk) as u64) << (32 - avail);
                        avail += 32;
                        rem = next;
                    }
                }
                while avail <= 56 {
                    let Some((&b, next)) = rem.split_first() else { break };
                    bits |= (b as u64) << (56 - avail);
                    avail += 8;
                    rem = next;
                }
            }
        }
        let mut hit_long = false;
        while avail >= 48 && out_pos + 8 <= dst.len() {
            step_fast!(hit_long);
            step_fast!(hit_long);
            step_fast!(hit_long);
            step_fast!(hit_long);
        }
        if !hit_long {
            while avail >= 24 && out_pos + 4 <= dst.len() {
                step_fast!(hit_long);
                step_fast!(hit_long);
            }
        }
        if !hit_long && !rem.is_empty() && avail < 24 && out_pos + 4 <= dst.len() {
            continue;
        }
        while avail >= 12 {
            let e = fast12[(bits >> 52) as usize];
            if e != 0 {
                let count = (((e >> 12) & 1) + 1) as usize;
                bail_if!(out_pos + count > dst.len(), H3Error::FieldSectionTooLarge);
                dst[out_pos] = (e >> 16) as u8;
                if count == 2 {
                    dst[out_pos + 1] = (e >> 24) as u8;
                }
                out_pos += count;
                let shift = (e as u8) as u32;
                bits <<= shift;
                avail -= shift;
            } else {
                if avail < 30 && !rem.is_empty() {
                    break;
                }
                let (sym, shift) = decode_slow(bits, avail)?;
                bail_if!(out_pos >= dst.len(), H3Error::FieldSectionTooLarge);
                dst[out_pos] = sym;
                out_pos += 1;
                bits <<= shift;
                avail -= shift;
            }
        }
        if rem.is_empty() {
            break;
        }
    }

    while avail >= 5 {
        let e = fast12[(bits >> 52) as usize];
        let (lt, l0) = ((e as u8) as u32, ((e >> 8) & 0xF));
        if lt != 0 && lt <= avail {
            let count = (((e >> 12) & 1) + 1) as usize;
            bail_if!(out_pos + count > dst.len(), H3Error::FieldSectionTooLarge);
            dst[out_pos] = (e >> 16) as u8;
            if count == 2 {
                dst[out_pos + 1] = (e >> 24) as u8;
            }
            out_pos += count;
            bits <<= lt;
            avail -= lt;
        } else if l0 != 0 && l0 <= avail {
            bail_if!(out_pos >= dst.len(), H3Error::FieldSectionTooLarge);
            dst[out_pos] = (e >> 16) as u8;
            out_pos += 1;
            bits <<= l0;
            avail -= l0;
        } else {
            break;
        }
    }

    if avail > 7 || (avail > 0 && (bits >> (64 - avail)) != ((1u64 << avail) - 1)) {
        return Err(H3Error::InvalidHuffman);
    }
    Ok(out_pos)
}

/// Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
#[inline]
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H3Error> {
    let (rem_limit, max_possible) = (max_out_len.saturating_sub(out.len()), (input.len().saturating_mul(8)) / 5);
    if max_possible <= 256 {
        let mut tmp = [0u8; 256];
        let n = huffman_decode_into_slice(input, &mut tmp[..rem_limit.min(256)])?;
        out.extend_from_slice(&tmp[..n]);
        return Ok(());
    }
    let old_len = out.len();
    out.resize(old_len + max_possible.min(rem_limit), 0);
    let res = huffman_decode_into_slice(input, &mut out[old_len..]);
    out.truncate(old_len + res.unwrap_or(0));
    res.map(|_| ())
}
