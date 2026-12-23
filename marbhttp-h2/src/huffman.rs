//! RFC 7541 Appendix B static Huffman encoder and 4-bit nibble DFA decoder.

use alloc::vec::Vec;

use crate::error::H2Error;

/// RFC 7541 Appendix B canonical Huffman codes `(code, bit_len)` for bytes `0..=255` and EOS (`256`).
const HUFFMAN_TABLE: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

const TRIE_EMPTY: u16 = 0xFFFF;
const LEAF_BASE: u16 = 256;
const EOS_LEAF: u16 = 512;

/// Transition flag: emit the decoded byte in bits `8..16`.
const FLAG_EMIT: u32 = 1 << 16;
/// Transition flag: invalid EOS symbol encountered mid-stream.
const FLAG_FAIL: u32 = 1 << 17;

struct NibbleDfa {
    /// `table[state][nibble]` packed as `next_state | (sym << 8) | flags`.
    table: [[u32; 16]; 256],
    /// `eos_ok[state]` is `true` iff `state` represents 0..=7 trailing `1` padding bits.
    eos_ok: [bool; 256],
}

/// Compile-time builder for the 4-bit nibble DFA and EOS acceptance table.
const fn build_dfa() -> NibbleDfa {
    let mut trie = [[TRIE_EMPTY; 2]; 256];
    let mut node_count: usize = 1;
    let mut kraft_sum: u64 = 0;

    let mut sym: usize = 0;
    while sym < 257 {
        let (code, bits) = HUFFMAN_TABLE[sym];
        kraft_sum += 1u64 << (30 - bits as u32);
        let mut node: usize = 0;
        let mut b: u8 = bits;
        while b > 1 {
            b -= 1;
            let bit = ((code >> b) & 1) as usize;
            let next = trie[node][bit];
            if next == TRIE_EMPTY {
                assert!(node_count < 256, "Huffman trie overflow");
                trie[node][bit] = node_count as u16;
                node = node_count;
                node_count += 1;
            } else {
                assert!(next < LEAF_BASE, "Huffman prefix collision");
                node = next as usize;
            }
        }
        let last_bit = (code & 1) as usize;
        assert!(trie[node][last_bit] == TRIE_EMPTY, "Huffman leaf collision");
        trie[node][last_bit] = LEAF_BASE + sym as u16;
        sym += 1;
    }

    assert!(node_count == 256, "RFC 7541 Huffman tree must have exactly 256 internal nodes");
    assert!(kraft_sum == (1u64 << 30), "RFC 7541 Huffman tree must be complete");

    let mut table = [[0u32; 16]; 256];
    let mut state: usize = 0;
    while state < 256 {
        let mut nib: usize = 0;
        while nib < 16 {
            let mut cur = state;
            let mut entry: u32 = 0;
            let mut shift: u32 = 4;
            while shift > 0 {
                shift -= 1;
                let bit = (nib >> shift) & 1;
                let next = trie[cur][bit];
                if next == EOS_LEAF {
                    entry |= FLAG_FAIL;
                    cur = 0;
                    break;
                } else if next >= LEAF_BASE {
                    let byte = (next - LEAF_BASE) as u32;
                    entry |= FLAG_EMIT | (byte << 8);
                    cur = 0;
                } else {
                    cur = next as usize;
                }
            }
            table[state][nib] = entry | (cur as u32);
            nib += 1;
        }
        state += 1;
    }

    // Valid trailing padding is 0..=7 `1`-bits (prefix of EOS).
    let mut eos_ok = [false; 256];
    let mut node: usize = 0;
    eos_ok[node] = true;
    let mut depth: usize = 0;
    while depth < 7 {
        let next = trie[node][1];
        if next >= LEAF_BASE {
            break;
        }
        node = next as usize;
        eos_ok[node] = true;
        depth += 1;
    }

    NibbleDfa { table, eos_ok }
}

static DFA: NibbleDfa = build_dfa();

/// Returns the exact byte length of `input` when RFC 7541 Huffman-encoded.
#[inline]
pub fn huffman_encoded_len(input: &[u8]) -> usize {
    let mut bits: usize = 0;
    for &b in input {
        bits += HUFFMAN_TABLE[b as usize].1 as usize;
    }
    (bits + 7) >> 3
}

/// Encodes `input` using the RFC 7541 Appendix B static Huffman code, appending to `out`.
pub fn huffman_encode(input: &[u8], out: &mut Vec<u8>) {
    out.reserve(input.len());
    let mut acc: u64 = 0;
    let mut acc_bits: u32 = 0;

    for &b in input {
        let (code, bits) = HUFFMAN_TABLE[b as usize];
        acc = (acc << bits) | (code as u64);
        acc_bits += bits as u32;
        while acc_bits >= 32 {
            acc_bits -= 32;
            let word = (acc >> acc_bits) as u32;
            out.extend_from_slice(&word.to_be_bytes());
        }
    }

    while acc_bits >= 8 {
        acc_bits -= 8;
        out.push((acc >> acc_bits) as u8);
    }

    if acc_bits > 0 {
        let pad = 8 - acc_bits;
        let last = ((acc << pad) | ((1u64 << pad) - 1)) as u8;
        out.push(last);
    }
}

/// Decodes RFC 7541 Appendix B Huffman-encoded bytes from `input` into `out`.
///
/// Rejects embedded EOS symbols, non-`1` padding bits, and padding longer than 7 bits.
/// Stops with [`H2Error::HeaderListTooLarge`] if `out.len()` would exceed `max_out_len`.
#[inline]
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H2Error> {
    let max_possible = (input.len().saturating_mul(8)) / 5;
    let fast_bound = out.len().saturating_add(max_possible) <= max_out_len;
    if fast_bound {
        out.reserve(max_possible);
    }

    let mut state: usize = 0;
    let table = &DFA.table;

    if fast_bound {
        for &byte in input {
            let hi = table[state][(byte >> 4) as usize];
            if (hi & FLAG_FAIL) != 0 {
                return Err(H2Error::InvalidHuffman);
            }
            if (hi & FLAG_EMIT) != 0 {
                out.push((hi >> 8) as u8);
            }
            state = (hi & 0xFF) as usize;

            let lo = table[state][(byte & 0x0F) as usize];
            if (lo & FLAG_FAIL) != 0 {
                return Err(H2Error::InvalidHuffman);
            }
            if (lo & FLAG_EMIT) != 0 {
                out.push((lo >> 8) as u8);
            }
            state = (lo & 0xFF) as usize;
        }
    } else {
        for &byte in input {
            let hi = table[state][(byte >> 4) as usize];
            if (hi & FLAG_FAIL) != 0 {
                return Err(H2Error::InvalidHuffman);
            }
            if (hi & FLAG_EMIT) != 0 {
                if out.len() >= max_out_len {
                    return Err(H2Error::HeaderListTooLarge);
                }
                out.push((hi >> 8) as u8);
            }
            state = (hi & 0xFF) as usize;

            let lo = table[state][(byte & 0x0F) as usize];
            if (lo & FLAG_FAIL) != 0 {
                return Err(H2Error::InvalidHuffman);
            }
            if (lo & FLAG_EMIT) != 0 {
                if out.len() >= max_out_len {
                    return Err(H2Error::HeaderListTooLarge);
                }
                out.push((lo >> 8) as u8);
            }
            state = (lo & 0xFF) as usize;
        }
    }

    if !DFA.eos_ok[state] {
        return Err(H2Error::InvalidHuffman);
    }
    Ok(())
}
