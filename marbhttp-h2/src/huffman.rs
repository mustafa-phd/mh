//! RFC 7541 Appendix B static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.

use alloc::vec::Vec;

use crate::error::H2Error;

/// RFC 7541 Appendix B canonical Huffman codes for bytes `0..=255` and EOS (`256`).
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

/// RFC 7541 Appendix B bit lengths for bytes `0..=255` and EOS (`256`).
const HUFFMAN_LENS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6,
    7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14,
    13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21,
    23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22,
    25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

/// 12-bit 2-symbol fast lookup table + canonical slow table for 13..=30-bit codes.
///
/// Each `fast12[idx]` entry packs: `sym0` (`0..8`), `sym1` (`8..16`), `len0` (`16..20`),
/// `count` (`20..24`), and `len_total` (`24..32`, or `0` when the leading code is > 12 bits).
struct HuffmanTables {
    fast12: [u32; 4096],
    first_code: [u32; 31],
    end_code: [u32; 31],
    base_off: [u16; 31],
    slow_syms: [u16; 173],
}

const fn build_tables() -> HuffmanTables {
    let mut one = [(0u8, 0u8); 4096];
    let mut kraft: u64 = 0;
    let mut counts = [0u16; 31];
    let mut first_code = [u32::MAX; 31];
    let mut end_code = [0u32; 31];

    let mut sym = 0usize;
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
            let start = (code as usize) << (12 - bits);
            let span = 1usize << (12 - bits);
            let mut i = 0;
            while i < span {
                assert!(one[start + i].1 == 0, "Huffman prefix collision");
                one[start + i] = (sym as u8, bits);
                i += 1;
            }
        }
        sym += 1;
    }
    assert!(kraft == (1u64 << 30), "RFC 7541 Huffman tree must be complete");

    let mut fast12 = [0u32; 4096];
    let mut idx = 0usize;
    while idx < 4096 {
        let (s0, l0) = one[idx];
        if l0 != 0 {
            let rem = 12 - l0;
            if rem >= 5 {
                let (s1, l1) = one[(idx << l0) & 0xFFF];
                if l1 != 0 && l1 <= rem {
                    fast12[idx] = (s0 as u32) | ((s1 as u32) << 8) | ((l0 as u32) << 16) | (2u32 << 20) | (((l0 + l1) as u32) << 24);
                    idx += 1;
                    continue;
                }
            }
            fast12[idx] = (s0 as u32) | ((l0 as u32) << 16) | (1u32 << 20) | ((l0 as u32) << 24);
        }
        idx += 1;
    }

    let mut base_off = [0u16; 31];
    let mut slow_syms = [0u16; 173];
    let mut off = 0usize;
    let mut bits = 13usize;
    while bits <= 30 {
        if counts[bits] > 0 {
            assert!(end_code[bits] - first_code[bits] == counts[bits] as u32, "non-canonical Huffman codes");
            base_off[bits] = off as u16;
            off += counts[bits] as usize;
        }
        bits += 1;
    }
    assert!(off == 173, "expected 173 Huffman symbols with length 13..=30");

    let mut sym = 0usize;
    while sym < 257 {
        let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
        if bits >= 13 {
            let b = bits as usize;
            slow_syms[(base_off[b] as usize) + (code - first_code[b]) as usize] = sym as u16;
        }
        sym += 1;
    }

    HuffmanTables { fast12, first_code, end_code, base_off, slow_syms }
}

static TABLES: HuffmanTables = build_tables();

/// Returns the exact byte length of `input` when RFC 7541 Huffman-encoded.
#[inline]
pub fn huffman_encoded_len(input: &[u8]) -> usize {
    let mut bits = 0usize;
    for &b in input {
        bits += HUFFMAN_LENS[b as usize] as usize;
    }
    (bits + 7) >> 3
}

/// Encodes `input` using the RFC 7541 Appendix B static Huffman code, appending to `out`.
pub fn huffman_encode(input: &[u8], out: &mut Vec<u8>) {
    out.reserve(input.len());
    let mut acc: u64 = 0;
    let mut acc_bits: u32 = 0;

    for &b in input {
        let i = b as usize;
        let bits = HUFFMAN_LENS[i];
        acc = (acc << bits) | (HUFFMAN_CODES[i] as u64);
        acc_bits += bits as u32;
        if acc_bits >= 32 {
            acc_bits -= 32;
            out.extend_from_slice(&((acc >> acc_bits) as u32).to_be_bytes());
        }
    }
    while acc_bits >= 8 {
        acc_bits -= 8;
        out.push((acc >> acc_bits) as u8);
    }
    if acc_bits > 0 {
        let pad = 8 - acc_bits;
        out.push(((acc << pad) | ((1u64 << pad) - 1)) as u8);
    }
}

/// Slow-path canonical decoder for 13..=30-bit codes (rejects embedded EOS = `256`).
#[cold]
#[inline(never)]
fn decode_slow(bits: u64, avail: u32) -> Result<(u8, u32), H2Error> {
    let top32 = (bits >> 32) as u32;
    for len in 13..=30 {
        let end = TABLES.end_code[len];
        if end != 0 {
            let code = top32 >> (32 - len);
            if code < end {
                if (len as u32) > avail {
                    return Err(H2Error::InvalidHuffman);
                }
                let sym = TABLES.slow_syms[(TABLES.base_off[len] as usize) + (code - TABLES.first_code[len]) as usize];
                return if sym == 256 { Err(H2Error::InvalidHuffman) } else { Ok((sym as u8, len as u32)) };
            }
        }
    }
    Err(H2Error::InvalidHuffman)
}

#[inline(always)]
fn flush_staging(staging: &[u8; 64], w: &mut usize, out: &mut Vec<u8>, start_len: usize, fast_bound: bool, max_out_len: usize) -> Result<(), H2Error> {
    if !fast_bound && out.len() + *w > max_out_len {
        out.truncate(start_len);
        return Err(H2Error::HeaderListTooLarge);
    }
    out.extend_from_slice(&staging[..*w]);
    *w = 0;
    Ok(())
}

/// Decodes RFC 7541 Appendix B Huffman-encoded bytes from `input` into `out`.
///
/// Rejects embedded EOS symbols, non-`1` padding bits, and padding longer than 7 bits.
/// Stops with [`H2Error::HeaderListTooLarge`] if `out.len()` would exceed `max_out_len`.
#[inline]
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H2Error> {
    let start_len = out.len();
    let max_possible = input.len().saturating_mul(8) / 5;
    let fast_bound = start_len.saturating_add(max_possible) <= max_out_len;
    if fast_bound {
        out.reserve(max_possible);
    }

    let fast12 = &TABLES.fast12;
    let mut bits: u64 = 0;
    let mut avail: u32 = 0;
    let mut rem = input;
    let mut staging = [0u8; 64];
    let mut w: usize = 0;

    if let Some((chunk, next)) = rem.split_first_chunk::<8>() {
        bits = u64::from_be_bytes(*chunk);
        avail = 64;
        rem = next;
    }

    loop {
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

        // Unrolled 2x fast loop: decodes 2-4 symbols per iteration when avail >= 24.
        while avail >= 24 {
            let e1 = fast12[(bits >> 52) as usize];
            if e1 == 0 {
                break;
            }
            if w >= 60 {
                flush_staging(&staging, &mut w, out, start_len, fast_bound, max_out_len)?;
            }
            staging[w] = e1 as u8;
            staging[w + 1] = (e1 >> 8) as u8;
            w += ((e1 >> 20) & 3) as usize;
            let s1 = e1 >> 24;
            bits <<= s1;
            avail -= s1;

            let e2 = fast12[(bits >> 52) as usize];
            if e2 == 0 {
                break;
            }
            staging[w] = e2 as u8;
            staging[w + 1] = (e2 >> 8) as u8;
            w += ((e2 >> 20) & 3) as usize;
            let s2 = e2 >> 24;
            bits <<= s2;
            avail -= s2;
        }

        // Single-step loop for remaining >= 12 bits and rare >12-bit slow-path codes.
        while avail >= 12 {
            let e = fast12[(bits >> 52) as usize];
            if e != 0 {
                if w >= 62 {
                    flush_staging(&staging, &mut w, out, start_len, fast_bound, max_out_len)?;
                }
                staging[w] = e as u8;
                staging[w + 1] = (e >> 8) as u8;
                w += ((e >> 20) & 3) as usize;
                let shift = e >> 24;
                bits <<= shift;
                avail -= shift;
            } else {
                if avail < 30 && !rem.is_empty() {
                    break;
                }
                let (sym, shift) = match decode_slow(bits, avail) {
                    Ok(v) => v,
                    Err(err) => {
                        out.truncate(start_len);
                        return Err(err);
                    }
                };
                if w >= 63 {
                    flush_staging(&staging, &mut w, out, start_len, fast_bound, max_out_len)?;
                }
                staging[w] = sym;
                w += 1;
                bits <<= shift;
                avail -= shift;
            }
        }

        if rem.is_empty() {
            break;
        }
    }

    // Drain remaining 5..11 bits that may still form 1 or 2 complete symbols.
    while avail >= 5 {
        let e = fast12[(bits >> 52) as usize];
        let lt = e >> 24;
        if lt != 0 && lt <= avail {
            if w >= 62 {
                flush_staging(&staging, &mut w, out, start_len, fast_bound, max_out_len)?;
            }
            staging[w] = e as u8;
            staging[w + 1] = (e >> 8) as u8;
            w += ((e >> 20) & 3) as usize;
            bits <<= lt;
            avail -= lt;
        } else {
            let l0 = (e >> 16) & 0xF;
            if l0 != 0 && l0 <= avail {
                if w >= 63 {
                    flush_staging(&staging, &mut w, out, start_len, fast_bound, max_out_len)?;
                }
                staging[w] = e as u8;
                w += 1;
                bits <<= l0;
                avail -= l0;
            } else {
                break;
            }
        }
    }

    // RFC 7541 §5.2: trailing padding must be 0..=7 bits, all `1`.
    if avail > 7 || (avail > 0 && (bits | (u64::MAX >> avail)) != u64::MAX) {
        out.truncate(start_len);
        return Err(H2Error::InvalidHuffman);
    }

    flush_staging(&staging, &mut w, out, start_len, fast_bound, max_out_len)
}
