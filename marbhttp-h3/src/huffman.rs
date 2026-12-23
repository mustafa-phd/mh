//! RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit/8-bit/nibble-DFA decoder.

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

const TRIE_EMPTY: u16 = 0xFFFF;
const LEAF_BASE: u16 = 256;
const EOS_LEAF: u16 = 512;
const FLAG_EMIT: u32 = 1 << 16;
const FLAG_FAIL: u32 = 1 << 17;

struct NibbleDfa {
    trie: [[u16; 2]; 256],
    table: [[u32; 16]; 256],
    fast12: [u32; 4096],
    fast8: [u16; 256],
    eos_ok: [bool; 256],
}

const fn build_dfa() -> NibbleDfa {
    let (mut trie, mut node_count, mut kraft_sum, mut sym) = ([[TRIE_EMPTY; 2]; 256], 1usize, 0u64, 0usize);
    while sym < 257 {
        let (code, mut b) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
        kraft_sum += 1u64 << (30 - b as u32);
        let mut node = 0usize;
        while b > 1 {
            b -= 1;
            let bit = ((code >> b) & 1) as usize;
            let next = trie[node][bit];
            if next == TRIE_EMPTY {
                assert!(node_count < 256);
                (trie[node][bit], node, node_count) = (node_count as u16, node_count, node_count + 1);
            } else {
                assert!(next < LEAF_BASE);
                node = next as usize;
            }
        }
        assert!(trie[node][(code & 1) as usize] == TRIE_EMPTY);
        trie[node][(code & 1) as usize] = LEAF_BASE + sym as u16;
        sym += 1;
    }
    assert!(node_count == 256 && kraft_sum == (1u64 << 30));

    let (mut table, mut state) = ([[0u32; 16]; 256], 0usize);
    while state < 256 {
        let mut nib = 0usize;
        while nib < 16 {
            let (mut cur, mut entry, mut shift) = (state, 0u32, 4u32);
            while shift > 0 {
                shift -= 1;
                let next = trie[cur][(nib >> shift) & 1];
                if next == EOS_LEAF {
                    (entry, cur) = (entry | FLAG_FAIL, 0);
                    break;
                } else if next >= LEAF_BASE {
                    (entry, cur) = (entry | FLAG_EMIT | (((next - LEAF_BASE) as u32) << 8), 0);
                } else {
                    cur = next as usize;
                }
            }
            table[state][nib] = entry | (cur as u32);
            nib += 1;
        }
        state += 1;
    }

    // 12-bit dual-symbol lookup: consumed | (count << 8) | (sym0 << 16) | (sym1 << 24).
    let (mut fast12, mut idx) = ([0u32; 4096], 0usize);
    while idx < 4096 {
        let (mut cur, mut count, mut sym0, mut sym1, mut consumed, mut bit_idx) = (0usize, 0u32, 0u32, 0u32, 0u32, 0u32);
        while bit_idx < 12 {
            let next = trie[cur][(idx >> (11 - bit_idx)) & 1];
            if next == EOS_LEAF {
                break;
            } else if next >= LEAF_BASE {
                let s = (next - LEAF_BASE) as u32;
                consumed = bit_idx + 1;
                if count == 0 {
                    (sym0, count, cur) = (s, 1, 0);
                } else {
                    (sym1, count) = (s, 2);
                    break;
                }
            } else {
                cur = next as usize;
            }
            bit_idx += 1;
        }
        if count > 0 {
            fast12[idx] = consumed | (count << 8) | (sym0 << 16) | (sym1 << 24);
        }
        idx += 1;
    }

    // 8-bit single-symbol tail lookup: sym | (bits_consumed << 8).
    let (mut fast8, mut i8) = ([0u16; 256], 0usize);
    while i8 < 256 {
        let (mut cur, mut bit_idx) = (0usize, 0u16);
        while bit_idx < 8 {
            let next = trie[cur][(i8 >> (7 - bit_idx)) & 1];
            if next >= LEAF_BASE {
                if next != EOS_LEAF {
                    fast8[i8] = (next - LEAF_BASE) | ((bit_idx + 1) << 8);
                }
                break;
            }
            (cur, bit_idx) = (next as usize, bit_idx + 1);
        }
        i8 += 1;
    }

    let (mut eos_ok, mut node, mut depth) = ([false; 256], 0usize, 0usize);
    eos_ok[0] = true;
    while depth < 7 && trie[node][1] < LEAF_BASE {
        (node, depth) = (trie[node][1] as usize, depth + 1);
        eos_ok[node] = true;
    }
    NibbleDfa { trie, table, fast12, fast8, eos_ok }
}

static DFA: NibbleDfa = build_dfa();

/// Returns the exact byte length of `input` when RFC 7541/9204 Huffman-encoded.
#[inline]
pub fn huffman_encoded_len(input: &[u8]) -> usize {
    (input.iter().map(|&b| HUFFMAN_LENS[b as usize] as usize).sum::<usize>() + 7) >> 3
}

/// Encodes `input` using the RFC 7541/9204 static Huffman code, appending to `out`.
#[inline]
pub fn huffman_encode(input: &[u8], out: &mut Vec<u8>) {
    let (mut tmp, mut pos, mut acc, mut acc_bits) = ([0u8; 128], 0usize, 0u64, 0u32);
    for &b in input {
        let (code, bits) = (HUFFMAN_CODES[b as usize], HUFFMAN_LENS[b as usize]);
        acc = (acc << bits) | (code as u64);
        acc_bits += bits as u32;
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

/// Decodes RFC 7541/9204 Huffman bytes directly into `dst`, returning bytes written.
#[inline]
pub(crate) fn huffman_decode_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H3Error> {
    let (mut acc, mut avail, mut in_pos, mut out_pos, mut hit_long) = (0u64, 0u32, 0usize, 0usize, false);
    let fast = &DFA.fast12;
    'fast: loop {
        if avail < 24 && in_pos < input.len() {
            if let Some(&chunk) = input[in_pos..].first_chunk::<8>() {
                let free_bytes = ((64 - avail) >> 3) as usize;
                let shift_bits = (free_bytes as u32) << 3;
                acc |= (u64::from_be_bytes(chunk) & (!0u64 << (64 - shift_bits))) >> avail;
                (in_pos, avail) = (in_pos + free_bytes, avail + shift_bits);
            } else {
                while avail <= 56 && in_pos < input.len() {
                    acc |= (input[in_pos] as u64) << (56 - avail);
                    (avail, in_pos) = (avail + 8, in_pos + 1);
                }
            }
        }
        while avail >= 12 {
            let entry = fast[(acc >> 52) as usize];
            if entry == 0 {
                hit_long = true;
                break 'fast;
            }
            let (consumed, count, syms) = ((entry as u8) as u32, ((entry >> 8) & 0xFF) as usize, (entry >> 16) as u16);
            if let Some(pair) = dst.get_mut(out_pos..out_pos + 2) {
                pair.copy_from_slice(&syms.to_le_bytes());
            } else {
                bail_if!(out_pos + count > dst.len(), H3Error::FieldSectionTooLarge);
                dst[out_pos] = syms as u8;
                if count == 2 {
                    dst[out_pos + 1] = (syms >> 8) as u8;
                }
            }
            (out_pos, acc, avail) = (out_pos + count, acc << consumed, avail - consumed);
        }
        if in_pos >= input.len() {
            break;
        }
    }

    if !hit_long {
        let fast8 = &DFA.fast8;
        while avail >= 5 {
            let e8 = fast8[(acc >> 56) as usize];
            let consumed = (e8 >> 8) as u32;
            if consumed == 0 || consumed > avail {
                break;
            }
            bail_if!(out_pos >= dst.len(), H3Error::FieldSectionTooLarge);
            dst[out_pos] = e8 as u8;
            (out_pos, acc, avail) = (out_pos + 1, acc << consumed, avail - consumed);
        }
        if avail <= 7 {
            return if avail == 0 || (acc >> (64 - avail)) == ((1u64 << avail) - 1) { Ok(out_pos) } else { Err(H3Error::InvalidHuffman) };
        }
    }
    huffman_decode_slow(input, in_pos, acc, avail, dst, out_pos)
}

#[cold]
#[inline(never)]
fn huffman_decode_slow(input: &[u8], mut in_pos: usize, mut acc: u64, mut avail: u32, dst: &mut [u8], mut out_pos: usize) -> Result<usize, H3Error> {
    let (mut state, table) = (0usize, &DFA.table);
    loop {
        while avail >= 4 {
            let e = table[state][(acc >> 60) as usize];
            bail_if!((e & FLAG_FAIL) != 0, H3Error::InvalidHuffman);
            if (e & FLAG_EMIT) != 0 {
                bail_if!(out_pos >= dst.len(), H3Error::FieldSectionTooLarge);
                dst[out_pos] = (e >> 8) as u8;
                out_pos += 1;
            }
            (state, acc, avail) = ((e & 0xFF) as usize, acc << 4, avail - 4);
        }
        if in_pos >= input.len() {
            break;
        }
        acc |= (input[in_pos] as u64) << (56 - avail);
        (avail, in_pos) = (avail + 8, in_pos + 1);
    }
    while avail > 0 {
        let next = DFA.trie[state][(acc >> 63) as usize];
        (acc, avail) = (acc << 1, avail - 1);
        bail_if!(next == EOS_LEAF, H3Error::InvalidHuffman);
        if next >= LEAF_BASE {
            bail_if!(out_pos >= dst.len(), H3Error::FieldSectionTooLarge);
            dst[out_pos] = (next - LEAF_BASE) as u8;
            (out_pos, state) = (out_pos + 1, 0);
        } else {
            state = next as usize;
        }
    }
    if DFA.eos_ok[state] {
        Ok(out_pos)
    } else {
        Err(H3Error::InvalidHuffman)
    }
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
