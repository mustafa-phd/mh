//! Shared RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit 2-symbol decoder.
//!
//! ```
//! use marbhttp_header_secure::huffman::{huffman_decode_into_slice, huffman_encode_into_slice, huffman_encoded_len};
//! let mut enc = [0u8; 32];
//! let n = huffman_encode_into_slice(b"www.example.com", &mut enc).unwrap();
//! assert_eq!(n, huffman_encoded_len(b"www.example.com"));
//! let mut dec = [0u8; 32];
//! let m = huffman_decode_into_slice(&enc[..n], &mut dec).unwrap();
//! assert_eq!(&dec[..m], b"www.example.com");
//! ```

use crate::{bail_if, doc_enum, impl_error_display, pub_consts, sink::write_atomic, ByteSink, SinkOverflow};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

doc_enum! { /// Error returned by the shared RFC 7541/9204 Huffman decoder.
#[non_exhaustive] #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)] pub enum HuffmanError {
    InvalidCode => "Invalid Huffman code, embedded EOS symbol, or invalid/excessive padding bits."; OutputTooLarge => "Decoded output exceeded the caller-supplied maximum length.";
} }
pub_consts! {
    "Returned flag bit 0: decoded bytes are valid HTTP field-value characters with no leading/trailing OWS." => HUFF_FLAG_CLEAN_VALUE: u8 = 1 << 0; "Returned flag bit 1: decoded bytes are a non-empty lowercase RFC 9110 `tchar` header name without underscores." => HUFF_FLAG_CLEAN_NAME: u8 = 1 << 1;
    "Returned flag bit 2: decoded bytes are all strict RFC 3986 `pchar` bytes (`PCHAR_LUT == 1`)." => HUFF_FLAG_CLEAN_PCHAR: u8 = 1 << 2; "Returned flag bit 3: decoded bytes contain at least one underscore (`_`)." => HUFF_FLAG_HAS_UNDERSCORE: u8 = 1 << 3;
    "Returned flag bit 4: decoded bytes contain at least one OWS byte (`' '` or `'\t'`)." => HUFF_FLAG_HAS_OWS: u8 = 1 << 4; "Returned flag bit 5: decoded bytes are a non-empty lowercase RFC 9110 `tchar` sequence (underscores allowed)." => HUFF_FLAG_LOWER_TCHAR: u8 = 1 << 5;
}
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
macro_rules! encode_bits_bf64_quads {
    ($input:expr, $max_quad:expr, $push:ident, $fallback:ident) => {{
        let (quads, rem) = $input.as_chunks::<4>();
        for &q in quads {
            let (e0, e1, e2, e3) = (HUFFMAN_ENC[q[0] as usize], HUFFMAN_ENC[q[1] as usize], HUFFMAN_ENC[q[2] as usize], HUFFMAN_ENC[q[3] as usize]);
            let (l0, l1, l2, l3) = ((e0 & 0xff) as u32, (e1 & 0xff) as u32, (e2 & 0xff) as u32, (e3 & 0xff) as u32);
            let (l01, c01, l23, c23) = (l0 + l1, ((e0 >> 8) << l1) | (e1 >> 8), l2 + l3, ((e2 >> 8) << l3) | (e3 >> 8));
            if l01 + l23 <= $max_quad {
                $push!((c01 << l23) | c23, l01 + l23);
            } else {
                $fallback!(e0, l0, e1, l1, e2, l2, e3, l3, c01, l01, c23, l23);
            }
        }
        for &b in rem {
            let e = HUFFMAN_ENC[b as usize];
            $push!(e >> 8, (e & 0xff) as u32);
        }
    }};
}
macro_rules! encode_bits_bf64_padded {
    ($input:expr, ($b8:ident, $adv:ident) => $emit8:expr, $tb:ident => $emit_tail:expr) => {{
        let (mut acc, mut acc_bits) = (0u64, 0u32);
        macro_rules! push_le56 {
            ($code:expr, $bits:expr) => {{
                let (code, bits) = ($code, $bits);
                let total = acc_bits + bits;
                let word = acc | (code << (64 - total));
                let ($b8, $adv) = (word.to_be_bytes(), (total >> 3) as usize);
                $emit8;
                (acc, acc_bits) = (word << (total & !7), total & 7);
            }};
        }
        macro_rules! fallback_le56 {
            ($e0:expr, $l0:expr, $e1:expr, $l1:expr, $e2:expr, $l2:expr, $e3:expr, $l3:expr, $_c01:expr, $_l01:expr, $_c23:expr, $_l23:expr) => {{
                push_le56!($e0 >> 8, $l0);
                push_le56!($e1 >> 8, $l1);
                push_le56!($e2 >> 8, $l2);
                push_le56!($e3 >> 8, $l3);
            }};
        }
        encode_bits_bf64_quads!($input, 56, push_le56, fallback_le56);
        if acc_bits > 0 {
            let $tb = ((acc >> 56) as u8) | (0xffu8 >> acc_bits);
            $emit_tail
        }
    }};
}
macro_rules! encode_bits_bf64_exact {
    ($input:expr, $b8:ident => $emit8:expr, ($tb:ident, $tail:ident) => $emit_tail:expr) => {{
        let (mut acc, mut acc_bits) = (0u64, 0u32);
        macro_rules! push_bits {
            ($code:expr, $bits:expr) => {{
                let (code, bits, next) = ($code, $bits, acc_bits + $bits);
                if next < 64 {
                    (acc, acc_bits) = ((acc << bits) | code, next);
                } else {
                    let (rem, spill) = (64 - acc_bits, next - 64);
                    let $b8 = ((acc << rem) | (code >> spill)).to_be_bytes();
                    $emit8;
                    (acc, acc_bits) = (code, spill);
                }
            }};
        }
        macro_rules! fallback_exact {
            ($_e0:expr, $_l0:expr, $_e1:expr, $_l1:expr, $_e2:expr, $_l2:expr, $_e3:expr, $_l3:expr, $c01:expr, $l01:expr, $c23:expr, $l23:expr) => {{
                push_bits!($c01, $l01);
                push_bits!($c23, $l23);
            }};
        }
        encode_bits_bf64_quads!($input, 63, push_bits, fallback_exact);
        if acc_bits > 0 {
            let ($tail, $tb) = ((acc_bits as usize).div_ceil(8), ((acc << (64 - acc_bits)) | (u64::MAX >> acc_bits)).to_be_bytes());
            $emit_tail
        }
    }};
}
impl_error_display!(HuffmanError { InvalidCode => "invalid Huffman code or padding", OutputTooLarge => "Huffman decoded output exceeded maximum length" });
static HUFFMAN_ENC: [u64; 256] = {
    let (mut t, mut i) = ([0u64; 256], 0);
    while i < 256 {
        (t[i], i) = (((HUFFMAN_CODES[i] as u64) << 8) | (HUFFMAN_LENS[i] as u64), i + 1);
    }
    t
};
const FAST_BITS: u32 = 12;
const FAST_SINGLE_MAX_BITS: u32 = 11;
const FAST_SIZE: usize = 1 << FAST_BITS;
const FAST_MASK: usize = FAST_SIZE - 1;
const FAST_SHIFT: u32 = 64 - FAST_BITS;
const CC_SHIFT: u32 = 12;
const CC_OWS: u32 = crate::CF_CC_OWS as u32;
static CC_TO_FLAGS: [u8; 32] = {
    let (mut t, mut i) = ([0u8; 32], 0);
    while i < 32 {
        let (not_lt, has_us, has_ows, not_pc, clean_v) = ((i & 1) != 0, (i & 2) != 0, (i & 4) != 0, (i & 8) != 0, (i & 16) != 0);
        t[i] = (clean_v as u8) | (((!not_lt && !has_us) as u8) << 1) | ((!not_pc as u8) << 2) | ((has_us as u8) << 3) | ((has_ows as u8) << 4) | ((!not_lt as u8) << 5);
        i += 1;
    }
    t
};
const SLOW_MIN_BITS: usize = (FAST_SINGLE_MAX_BITS as usize) + 1;
const SLOW_LENS: usize = 31 - SLOW_MIN_BITS;
const SLOW_SYMS_COUNT: usize = {
    let (mut c, mut i) = (0usize, 0usize);
    while i < 257 {
        c += ((HUFFMAN_LENS[i] as usize) >= SLOW_MIN_BITS) as usize;
        i += 1;
    }
    c
};
struct HuffmanTables {
    fast: [u32; FAST_SIZE],
    first_code: [u32; SLOW_LENS],
    end_code: [u32; SLOW_LENS],
    base_off: [u16; SLOW_LENS],
    slow_syms: [u16; SLOW_SYMS_COUNT],
}
const fn byte_char_class_u32(b: u8) -> u32 {
    (crate::CHAR_FLAGS_CONST[b as usize] & 0xF000) as u32
}
const fn build_tables() -> HuffmanTables {
    let (mut one, mut kraft, mut counts, mut first_code, mut end_code, mut sym) = ([(0u8, 0u8); FAST_SIZE], 0u64, [0u16; 31], [u32::MAX; SLOW_LENS], [0u32; SLOW_LENS], 0usize);
    while sym < 257 {
        let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
        kraft += 1u64 << (30 - bits as u32);
        let b = bits as usize;
        counts[b] += 1;
        if b >= SLOW_MIN_BITS {
            let si = b - SLOW_MIN_BITS;
            (first_code[si], end_code[si]) = (if code < first_code[si] { code } else { first_code[si] }, if code + 1 > end_code[si] { code + 1 } else { end_code[si] });
        }
        if (bits as u32) <= FAST_BITS && sym >= 0x20 && sym <= 0x7e {
            let (start, span, mut i) = ((code as usize) << (FAST_BITS - bits as u32), 1usize << (FAST_BITS - bits as u32), 0);
            while i < span {
                assert!(one[start + i].1 == 0);
                (one[start + i], i) = ((sym as u8, bits), i + 1);
            }
        }
        sym += 1;
    }
    assert!(kraft == (1u64 << 30));
    let (mut fast, mut idx) = ([0u32; FAST_SIZE], 0usize);
    while idx < FAST_SIZE {
        let (s0, l0) = one[idx];
        if l0 != 0 {
            let (cc0, rem) = (byte_char_class_u32(s0), (FAST_BITS as u8) - l0);
            let (s1, l1) = if rem >= 5 { one[(idx << l0) & FAST_MASK] } else { (0, 0) };
            fast[idx] = if l1 != 0 && l1 <= rem {
                ((l0 + l1) as u32) | (2u32 << 6) | ((l0 as u32) << 8) | cc0 | byte_char_class_u32(s1) | ((s0 as u32) << 16) | ((s1 as u32) << 24)
            } else {
                (l0 as u32) | (1u32 << 6) | ((l0 as u32) << 8) | cc0 | ((s0 as u32) << 16)
            };
        }
        idx += 1;
    }
    let (mut base_off, mut slow_syms, mut off, mut i) = ([0u16; SLOW_LENS], [0u16; SLOW_SYMS_COUNT], 0usize, 0usize);
    while i < SLOW_LENS {
        let bits = i + SLOW_MIN_BITS;
        if counts[bits] > 0 {
            assert!(end_code[i] - first_code[i] == counts[bits] as u32);
            (base_off[i], off) = (off as u16, off + counts[bits] as usize);
        }
        i += 1;
    }
    assert!(off == SLOW_SYMS_COUNT);
    sym = 0;
    while sym < 257 {
        let (code, bits) = (HUFFMAN_CODES[sym], HUFFMAN_LENS[sym]);
        if (bits as usize) >= SLOW_MIN_BITS {
            let si = (bits as usize) - SLOW_MIN_BITS;
            slow_syms[(base_off[si] as usize) + (code - first_code[si]) as usize] = sym as u16;
        }
        sym += 1;
    }
    HuffmanTables { fast, first_code, end_code, base_off, slow_syms }
}
static TABLES: HuffmanTables = build_tables();
#[doc = "Returns the exact byte length of `input` when RFC 7541/9204 Huffman-encoded."]
#[inline]
pub fn huffman_encoded_len(input: &[u8]) -> usize {
    (input.iter().map(|&b| (HUFFMAN_ENC[b as usize] & 0xff) as usize).sum::<usize>() + 7) >> 3
}
#[doc = "Branchlessly Huffman-encodes `input` into `dst` (requiring at least `max_out + 8` bytes of scratch padding) if the encoded length is `<= max_out`, returning bytes written or `None`."]
#[inline(always)]
pub fn huffman_encode_into_slice_padded(input: &[u8], dst: &mut [u8], max_out: usize) -> Option<usize> {
    let limit = max_out.checked_add(8)?;
    let mut rem_dst = dst.get_mut(..limit)?;
    encode_bits_bf64_padded!(input,
            (b8, adv) => { *rem_dst.first_chunk_mut::<8>()? = b8; rem_dst = &mut rem_dst[adv..]; },
            tb => { if rem_dst.len() < 9 { return None; } rem_dst[0] = tb; rem_dst = &mut rem_dst[1..]; });
    (rem_dst.len() >= 8).then_some(limit - rem_dst.len())
}
#[doc = "Encodes `input` into `dst` if the result fits in `dst.len()`, returning bytes written or `None`."]
#[inline(always)]
pub fn huffman_encode_into_slice(input: &[u8], mut dst: &mut [u8]) -> Option<usize> {
    let init_len = dst.len();
    encode_bits_bf64_exact!(input,
            b8 => { let (chunk, rest) = dst.split_first_chunk_mut::<8>()?; *chunk = b8; dst = rest; },
            (tb, tail) => { if tail > dst.len() { return None; } dst[..tail].copy_from_slice(&tb[..tail]); dst = &mut dst[tail..]; });
    Some(init_len - dst.len())
}
#[doc = "Encodes `input` using the RFC 7541/9204 static Huffman code into any [`ByteSink`]."]
#[inline]
pub fn huffman_encode_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Result<(), SinkOverflow> {
    out.reserve(input.len());
    let (mut tmp, mut pos) = ([0u8; 72], 0usize);
    encode_bits_bf64_padded!(input,
            (b8, adv) => { tmp[pos..pos + 8].copy_from_slice(&b8); pos += adv; if pos >= 64 { out.try_extend_from_slice(&tmp[..pos])?; pos = 0; } },
            tb => { tmp[pos] = tb; pos += 1; });
    if pos > 0 {
        out.try_extend_from_slice(&tmp[..pos])?;
    }
    Ok(())
}
#[doc = "Encodes `input` using the RFC 7541/9204 static Huffman code, appending to `out`."]
#[cfg(feature = "alloc")]
#[inline]
pub fn huffman_encode(input: &[u8], out: &mut Vec<u8>) {
    let _ = huffman_encode_into(input, out);
}
#[inline(always)]
fn encode_shorter_stack<const N: usize, S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Option<usize> {
    let mut tmp = [0u8; N];
    let hlen = huffman_encode_into_slice_padded(input, &mut tmp, input.len() - 1)?;
    out.try_extend_from_slice(&tmp[..hlen]).ok()?;
    Some(hlen)
}
#[cold]
#[inline(never)]
fn encode_shorter_mid_dyn(input: &[u8], out: &mut dyn ByteSink) -> Option<usize> {
    encode_shorter_stack::<520, dyn ByteSink>(input, out)
}
#[cold]
#[inline(never)]
fn encode_shorter_long_dyn(input: &[u8], out: &mut dyn ByteSink) -> Option<usize> {
    let (start, max_out) = (out.len(), input.len() - 1);
    if let Some(dst) = out.try_claim_slice(max_out) {
        return match huffman_encode_into_slice(input, dst) {
            Some(hlen) => {
                out.truncate(start + hlen);
                Some(hlen)
            }
            None => {
                out.truncate(start);
                None
            }
        };
    }
    let hlen = huffman_encoded_len(input);
    if hlen >= input.len() {
        return None;
    }
    out.reserve(hlen);
    write_atomic(out, |o| huffman_encode_into(input, o)).ok()
}
#[doc = "Single-pass Huffman encoder that writes into `out` only if the encoded length is `< input.len()`."]
#[inline]
pub fn huffman_encode_shorter<S: ByteSink + ?Sized>(input: &[u8], out: &mut S) -> Option<usize> {
    let limit = input.len();
    if limit <= 1 {
        return None;
    } else if limit <= 128 {
        return encode_shorter_stack::<136, S>(input, out);
    }
    if limit <= 512 {
        return encode_shorter_mid_dyn(input, &mut crate::sink::DynSinkRef(out));
    }
    encode_shorter_long_dyn(input, &mut crate::sink::DynSinkRef(out))
}
#[cold]
#[inline(never)]
fn decode_slow(bits: u64, avail: u32) -> Result<(u8, u32, u32), HuffmanError> {
    let top32 = (bits >> 32) as u32;
    for i in 0..SLOW_LENS {
        let end = TABLES.end_code[i];
        if end != 0 {
            let len = i + SLOW_MIN_BITS;
            let code = top32 >> (32 - len);
            if code < end {
                bail_if!((len as u32) > avail, HuffmanError::InvalidCode);
                let sym = TABLES.slow_syms[(TABLES.base_off[i] as usize) + (code - TABLES.first_code[i]) as usize];
                bail_if!(sym == 256, HuffmanError::InvalidCode);
                let b = sym as u8;
                return Ok((b, len as u32, (crate::CHAR_FLAGS[b as usize] & 0xF000) as u32));
            }
        }
    }
    Err(HuffmanError::InvalidCode)
}
struct BitReader<'a> {
    bits: u64,
    avail: u32,
    rem: &'a [u8],
}
impl<'a> BitReader<'a> {
    #[inline(always)]
    fn new(input: &'a [u8]) -> Self {
        if let Some((c, n)) = input.split_first_chunk::<8>() {
            return Self { bits: u64::from_be_bytes(*c), avail: 64, rem: n };
        }
        let mut br = Self { bits: 0, avail: 0, rem: input };
        br.refill_tail();
        br
    }
    #[inline(always)]
    fn refill_chunk8(&mut self, chunk: &[u8; 8]) {
        let consume = ((64 - self.avail) >> 3) as usize;
        let add_bits = (consume as u32) << 3;
        let next8 = u64::from_be_bytes(*chunk) & (!0u64 << (64 - add_bits));
        (self.bits, self.avail, self.rem) = (self.bits | (next8 >> self.avail), self.avail + add_bits, &self.rem[consume..]);
    }
    #[inline(always)]
    fn refill_tail(&mut self) {
        if self.avail <= 32
            && let Some((c, n)) = self.rem.split_first_chunk::<4>()
        {
            (self.bits, self.avail, self.rem) = (self.bits | ((u32::from_be_bytes(*c) as u64) << (32 - self.avail)), self.avail + 32, n);
        }
        if self.avail <= 48
            && let Some((c, n)) = self.rem.split_first_chunk::<2>()
        {
            (self.bits, self.avail, self.rem) = (self.bits | ((u16::from_be_bytes(*c) as u64) << (48 - self.avail)), self.avail + 16, n);
        }
        while self.avail <= 56 {
            let Some((&b, n)) = self.rem.split_first() else { break };
            (self.bits, self.avail, self.rem) = (self.bits | ((b as u64) << (56 - self.avail)), self.avail + 8, n);
        }
    }
    #[inline(always)]
    fn refill(&mut self) {
        if let Some(chunk) = self.rem.first_chunk::<8>() {
            self.refill_chunk8(chunk);
            return;
        }
        self.refill_tail();
    }
}
struct ResumeState<'a> {
    br: BitReader<'a>,
    extra_bits: u32,
    last8_val: u64,
    out_pos: usize,
    rem_limit: usize,
    cc: u32,
    first_byte: u8,
    last_byte: u8,
    total_written: usize,
}
#[inline(always)]
fn finalize_flags_edge(total_len: usize, first_byte: u8, last_byte: u8, cc_acc: u32, all_vchar: bool) -> u8 {
    if total_len == 0 {
        return HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR;
    }
    let has_ows = (cc_acc & CC_OWS) != 0;
    let clean_val = all_vchar && (!has_ows || (!matches!(first_byte, b' ' | b'\t') && !matches!(last_byte, b' ' | b'\t')));
    CC_TO_FLAGS[(((cc_acc >> CC_SHIFT) & 0xF) as usize) | (usize::from(clean_val) << 4)]
}
#[inline(always)]
fn finalize_flags(dst: &[u8], pos: usize, cc_acc: u32, all_vchar: bool) -> u8 {
    if pos == 0 {
        return HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR;
    }
    finalize_flags_edge(pos, dst[0], dst[pos - 1], cc_acc, all_vchar)
}
#[inline(always)]
fn verify_huffman_padding(bits: u64, avail: u32) -> Result<(), HuffmanError> {
    bail_if!(avail > 7 || (avail > 0 && (bits | (u64::MAX >> avail)) != u64::MAX), HuffmanError::InvalidCode);
    Ok(())
}
#[inline(always)]
fn flush_chunk_tail(dst: &[u8], pos: usize, first_byte: &mut u8, last_byte: &mut u8, total_written: &mut usize, on_flush: &mut dyn FnMut(&[u8])) {
    if pos > 0 {
        if *total_written == 0 {
            *first_byte = dst[0];
        }
        *last_byte = dst[pos - 1];
        *total_written += pos;
        on_flush(&dst[..pos]);
    }
}
#[inline(always)]
fn refill_extra_bits(bits: &mut u64, avail: &mut u32, extra_bits: &mut u32, last8_val: u64) {
    let take = (64 - *avail).min(*extra_bits);
    if take != 0 {
        *bits |= (last8_val << (64 - *extra_bits)) >> *avail;
        *avail += take;
        *extra_bits -= take;
    }
}
#[inline(always)]
fn step_fast_pair_spec(fast: &[u32; FAST_SIZE], bits: &mut u64, avail: &mut u32, cc: &mut u32, dst: &mut [u8], out_pos: &mut usize) -> bool {
    let e0 = fast[(*bits >> FAST_SHIFT) as usize];
    let e1 = lookup_e1_spec(fast, *bits, e0);
    if e1 == 0 {
        return false;
    }
    let sh0 = (e0 >> 3) & 24;
    dst[*out_pos..*out_pos + 4].copy_from_slice(&((e0 >> 16) | ((e1 >> 16) << sh0)).to_le_bytes());
    *out_pos += ((sh0 >> 3) + ((e1 >> 6) & 3)) as usize;
    let tot = e0.wrapping_add(e1) & 63;
    *bits = bits.wrapping_shl(tot);
    *avail -= tot;
    *cc |= e0 | e1;
    true
}
#[inline(always)]
fn emit_fast_2b(e: u32, bits: &mut u64, avail: &mut u32, cc: &mut u32, dst: &mut [u8], out_pos: &mut usize) {
    let lt = e & 63;
    dst[*out_pos..*out_pos + 2].copy_from_slice(&((e >> 16) as u16).to_le_bytes());
    *out_pos += ((e >> 6) & 3) as usize;
    *bits = bits.wrapping_shl(lt);
    *avail -= lt;
    *cc |= e;
}
#[inline(always)]
fn decode_tail_step(fast: &[u32; FAST_SIZE], bits: &mut u64, avail: &mut u32, cc: &mut u32, dst: &mut [u8], out_pos: &mut usize) -> Result<bool, HuffmanError> {
    let e = fast[(*bits >> FAST_SHIFT) as usize];
    let (lt, l0) = (e & 63, (e >> 8) & 0xF);
    if lt != 0 && lt <= *avail {
        let count = ((e >> 6) & 3) as usize;
        bail_if!(*out_pos + count > dst.len(), HuffmanError::OutputTooLarge);
        dst[*out_pos] = (e >> 16) as u8;
        if count == 2 {
            dst[*out_pos + 1] = (e >> 24) as u8;
        }
        *out_pos += count;
        *bits <<= lt;
        *avail -= lt;
        *cc |= e;
        Ok(true)
    } else if l0 != 0 && l0 <= *avail {
        bail_if!(*out_pos >= dst.len(), HuffmanError::OutputTooLarge);
        let s0 = (e >> 16) as u8;
        dst[*out_pos] = s0;
        *out_pos += 1;
        *bits <<= l0;
        *avail -= l0;
        *cc |= (crate::CHAR_FLAGS[s0 as usize] & 0xF000) as u32;
        Ok(true)
    } else {
        Ok(false)
    }
}
type FlushFn<'a> = &'a mut dyn FnMut(&[u8]);
#[cold]
#[inline(never)]
fn decode_resume(mut st: ResumeState<'_>, dst: &mut [u8], mut on_flush: Option<FlushFn<'_>>) -> Result<(usize, u8), HuffmanError> {
    let (chunked, fast, max_chunk, mut cc_acc, mut all_vchar) = (on_flush.is_some(), &TABLES.fast, dst.len(), st.cc, true);
    let mut limit = if chunked {
        bail_if!(st.out_pos > st.rem_limit, HuffmanError::OutputTooLarge);
        max_chunk.min(st.rem_limit)
    } else {
        bail_if!(st.out_pos > max_chunk, HuffmanError::OutputTooLarge);
        max_chunk
    };
    if let Some(f) = on_flush.as_deref_mut()
        && st.out_pos >= limit
        && st.out_pos > 0
    {
        flush_chunk_tail(dst, st.out_pos, &mut st.first_byte, &mut st.last_byte, &mut st.total_written, f);
        st.rem_limit -= st.out_pos;
        st.out_pos = 0;
        limit = max_chunk.min(st.rem_limit);
    }
    let mut out = &mut dst[st.out_pos..limit];
    macro_rules! refill_res {
        () => {
            if st.extra_bits != 0 {
                refill_extra_bits(&mut st.br.bits, &mut st.br.avail, &mut st.extra_bits, st.last8_val);
            } else if !st.br.rem.is_empty() {
                st.br.refill();
            }
        };
    }
    macro_rules! has_more {
        () => {
            st.extra_bits != 0 || !st.br.rem.is_empty()
        };
    }
    macro_rules! do_flush {
        () => {{
            let w = limit - out.len();
            if w > 0
                && let Some(f) = on_flush.as_deref_mut()
            {
                flush_chunk_tail(dst, w, &mut st.first_byte, &mut st.last_byte, &mut st.total_written, f);
                st.rem_limit -= w;
            }
            limit = max_chunk.min(st.rem_limit);
            out = &mut dst[..limit];
        }};
    }
    macro_rules! maybe_flush {
        () => {
            if chunked && out.len() <= 4 {
                do_flush!();
            }
        };
    }
    macro_rules! emit_fast_entry { ($e:expr, $s:expr) => {{ let count = (($e >> 6) & 3) as usize; bail_if!(out.len() < count, HuffmanError::OutputTooLarge); out[0] = ($e >> 16) as u8; if count == 2 { out[1] = ($e >> 24) as u8; } (out, cc_acc, st.br.bits, st.br.avail) = (&mut out[count..], cc_acc | $e, st.br.bits << $s, st.br.avail - $s); }}; }
    macro_rules! emit_slow {
        () => {{
            if has_more!() && st.br.avail < 30 {
                refill_res!();
            }
            let (sym, s, cc) = decode_slow(st.br.bits, st.br.avail)?;
            cc_acc |= cc;
            all_vchar &= (0x20..=0x7e).contains(&sym);
            bail_if!(out.is_empty(), HuffmanError::OutputTooLarge);
            out[0] = sym;
            (out, st.br.bits, st.br.avail) = (&mut out[1..], st.br.bits << s, st.br.avail - s);
        }};
    }
    loop {
        while let Some(dst4) = out.first_chunk_mut::<4>() {
            if st.br.avail < 2 * FAST_BITS {
                if st.extra_bits != 0 {
                    refill_res!();
                    if st.br.avail < 2 * FAST_BITS {
                        break;
                    }
                } else if let Some(chunk) = st.br.rem.first_chunk::<8>() {
                    st.br.refill_chunk8(chunk);
                } else {
                    break;
                }
            }
            let e1 = fast[(st.br.bits >> FAST_SHIFT) as usize];
            if e1 != 0 {
                let (s1, c1) = (e1 & 0x3F, ((e1 >> 6) & 3) as usize);
                (cc_acc, st.br.bits, st.br.avail) = (cc_acc | e1, st.br.bits.wrapping_shl(e1), st.br.avail - s1);
                let e2 = fast[(st.br.bits >> FAST_SHIFT) as usize];
                if e2 != 0 {
                    let (s2, c2) = (e2 & 0x3F, ((e2 >> 6) & 3) as usize);
                    *dst4 = ((e1 >> 16) | ((e2 >> 16) << ((c1 as u32) << 3))).to_le_bytes();
                    (cc_acc, out, st.br.bits, st.br.avail) = (cc_acc | e2, &mut out[(c1 + c2).min(4)..], st.br.bits.wrapping_shl(e2), st.br.avail - s2);
                    maybe_flush!();
                    continue;
                }
                let b1 = ((e1 >> 16) as u16).to_le_bytes();
                (dst4[0], dst4[1]) = (b1[0], b1[1]);
                out = &mut out[c1.min(2)..];
                maybe_flush!();
            }
            emit_slow!();
            maybe_flush!();
        }
        if has_more!() && st.br.avail < 2 * FAST_BITS {
            refill_res!();
            if st.br.avail >= 2 * FAST_BITS && out.len() >= 4 {
                continue;
            }
        }
        if chunked && out.len() < limit && out.len() < 4 {
            do_flush!();
            if st.br.avail >= 2 * FAST_BITS && out.len() >= 4 {
                continue;
            }
        }
        if st.br.avail < FAST_BITS {
            break;
        }
        let e = fast[(st.br.bits >> FAST_SHIFT) as usize];
        if e != 0 {
            emit_fast_entry!(e, e & 0x3F);
        } else {
            emit_slow!();
        }
        maybe_flush!();
        if !has_more!() && st.br.avail < FAST_BITS {
            break;
        }
    }
    while st.br.avail >= 5 {
        let mut step_pos = 0usize;
        if !decode_tail_step(fast, &mut st.br.bits, &mut st.br.avail, &mut cc_acc, out, &mut step_pos)? {
            break;
        }
        out = &mut out[step_pos..];
        maybe_flush!();
    }
    verify_huffman_padding(st.br.bits, st.br.avail)?;
    let pos = limit - out.len();
    if let Some(f) = on_flush {
        flush_chunk_tail(dst, pos, &mut st.first_byte, &mut st.last_byte, &mut st.total_written, f);
        return Ok((st.total_written, finalize_flags_edge(st.total_written, st.first_byte, st.last_byte, cc_acc, all_vchar)));
    }
    Ok((pos, finalize_flags(dst, pos, cc_acc, all_vchar)))
}
#[inline(never)]
fn huffman_decode_fast_core_chunked(input: &[u8], dst: &mut [u8], mut rem_limit: usize, mut on_flush: impl FnMut(&[u8])) -> Result<(usize, u8), HuffmanError> {
    if input.is_empty() {
        return Ok((0, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR));
    }
    let dlen = dst.len();
    let BitReader { mut bits, mut avail, mut rem } = BitReader::new(input);
    let (fast, chunk_cap, mut out_pos, mut cc, mut first_byte, mut last_byte, mut total_written) = (&TABLES.fast, dlen - 8, 0usize, 0u32, 0u8, 0u8, 0usize);
    let mut limit = chunk_cap.min(rem_limit);
    macro_rules! resume {
        ($rem:expr, $eb:expr, $l8:expr) => {{
            let flush_opt: Option<&mut dyn FnMut(&[u8])> = Some(&mut on_flush);
            return decode_resume(ResumeState { br: BitReader { bits, avail, rem: $rem }, extra_bits: $eb, last8_val: $l8, out_pos, rem_limit, cc, first_byte, last_byte, total_written }, dst, flush_opt);
        }};
    }
    macro_rules! flush_buf {
        () => {{
            if total_written == 0 && out_pos > 0 {
                first_byte = dst[0];
            }
            if out_pos > 0 {
                last_byte = dst[out_pos - 1];
                total_written += out_pos;
            }
            on_flush(&dst[..out_pos]);
            rem_limit -= out_pos;
            (out_pos, limit) = (0, chunk_cap.min(rem_limit));
        }};
    }
    macro_rules! check_space {
        () => {
            if out_pos >= chunk_cap {
                flush_buf!();
            }
        };
    }
    macro_rules! check_flush {
        () => {
            if out_pos > limit {
                bail_if!(out_pos > rem_limit, HuffmanError::OutputTooLarge);
                flush_buf!();
            }
        };
    }
    while avail >= 4 * FAST_BITS {
        check_space!();
        let e0 = fast[(bits >> FAST_SHIFT) as usize];
        let b1 = bits.wrapping_shl(e0);
        let e1 = fast[(b1 >> FAST_SHIFT) as usize];
        let b2 = b1.wrapping_shl(e1);
        let e2 = fast[(b2 >> FAST_SHIFT) as usize];
        let b3 = b2.wrapping_shl(e2);
        let e3 = fast[(b3 >> FAST_SHIFT) as usize];
        if e3 == 0 {
            resume!(rem, 0, 0);
        }
        let s1 = (e0 >> 3) & 24;
        let s2 = s1 + ((e1 >> 3) & 24);
        let s3 = s2 + ((e2 >> 3) & 24);
        let packed = ((e0 >> 16) as u64) | (((e1 >> 16) as u64) << s1) | (((e2 >> 16) as u64) << s2) | (((e3 >> 16) as u64) << s3);
        dst[out_pos..out_pos + 8].copy_from_slice(&packed.to_le_bytes());
        (out_pos, bits, avail) = (out_pos + ((s3 >> 3) + ((e3 >> 6) & 3)) as usize, b3.wrapping_shl(e3), avail - (e0.wrapping_add(e1).wrapping_add(e2).wrapping_add(e3) & 63));
        cc |= e0 | e1 | e2 | e3;
        check_flush!();
        let Some(chunk) = rem.first_chunk::<8>() else { break };
        let (consume, rem_bits) = (((64 - avail) >> 3) as usize, (64 - avail) & 7);
        (bits, avail, rem) = ((bits | (u64::from_be_bytes(*chunk) >> avail)) & (!0u64 << rem_bits), 64 - rem_bits, &rem[consume..]);
    }
    let (mut extra_bits, mut last8_val) = (0u32, 0u64);
    if !rem.is_empty() {
        let Some(last8) = input.last_chunk::<8>() else { resume!(rem, 0, 0) };
        (last8_val, extra_bits) = (u64::from_be_bytes(*last8), (rem.len() as u32) * 8);
        refill_extra_bits(&mut bits, &mut avail, &mut extra_bits, last8_val);
    }
    while avail >= 2 * FAST_BITS {
        check_space!();
        if !step_fast_pair_spec(fast, &mut bits, &mut avail, &mut cc, dst, &mut out_pos) {
            resume!(&[], extra_bits, last8_val);
        }
        check_flush!();
        if extra_bits != 0 && avail + extra_bits <= 64 {
            refill_extra_bits(&mut bits, &mut avail, &mut extra_bits, last8_val);
        }
    }
    if extra_bits != 0 {
        refill_extra_bits(&mut bits, &mut avail, &mut extra_bits, last8_val);
    }
    while avail >= FAST_BITS {
        check_space!();
        let e = fast[(bits >> FAST_SHIFT) as usize];
        if e == 0 {
            resume!(&[], 0, 0);
        }
        emit_fast_2b(e, &mut bits, &mut avail, &mut cc, dst, &mut out_pos);
        check_flush!();
    }
    while avail >= 5 {
        check_space!();
        if !decode_tail_step(fast, &mut bits, &mut avail, &mut cc, dst, &mut out_pos)? {
            break;
        }
        check_flush!();
    }
    verify_huffman_padding(bits, avail)?;
    flush_chunk_tail(dst, out_pos, &mut first_byte, &mut last_byte, &mut total_written, &mut on_flush);
    Ok((total_written, finalize_flags_edge(total_written, first_byte, last_byte, cc, true)))
}
const DECODE_ERR_INVALID: u64 = u64::MAX;
const DECODE_ERR_TOO_LARGE: u64 = u64::MAX - 1;
#[cold]
#[inline(never)]
fn pack_decode_resume(st: ResumeState<'_>, dst: &mut [u8], max_out: usize) -> u64 {
    match decode_resume(st, &mut dst[..max_out], None) {
        Ok((n, fl)) => ((n as u64) << 8) | (fl as u64),
        Err(HuffmanError::OutputTooLarge) => DECODE_ERR_TOO_LARGE,
        Err(HuffmanError::InvalidCode) => DECODE_ERR_INVALID,
    }
}
#[cold]
#[inline(never)]
fn decode_slice_resume(bits: u64, avail: u32, rem: &[u8], out_pos: usize, cc: u32, dst: &mut [u8], max_out: usize) -> u64 {
    pack_decode_resume(ResumeState { br: BitReader { bits, avail, rem }, extra_bits: 0, last8_val: 0, out_pos, rem_limit: max_out, cc, first_byte: 0, last_byte: 0, total_written: 0 }, dst, max_out)
}
#[cold]
#[inline(never)]
fn decode_slice_resume_lo((bits, avail): (u64, u32), (lo, rem_bits): (u64, u32), out_pos: usize, cc: u32, dst: &mut [u8], max_out: usize) -> u64 {
    let last8_val = if rem_bits == 0 { 0 } else { lo >> (64 - rem_bits) };
    pack_decode_resume(ResumeState { br: BitReader { bits, avail, rem: &[] }, extra_bits: rem_bits, last8_val, out_pos, rem_limit: max_out, cc, first_byte: 0, last_byte: 0, total_written: 0 }, dst, max_out)
}
#[inline(always)]
fn lookup_e1_spec(fast: &[u32; FAST_SIZE], bits: u64, e0: u32) -> u32 {
    fast[(bits.wrapping_shl(e0) >> FAST_SHIFT) as usize]
}
#[inline(always)]
fn finish_slice_tail(mut bits: u64, mut avail: u32, mut out_pos: usize, mut cc: u32, dst: &mut [u8], max_out: usize) -> u64 {
    let (fast, dlen) = (&TABLES.fast, dst.len());
    let safe_end2 = dlen - 2;
    while avail >= FAST_BITS {
        if out_pos > safe_end2 {
            return decode_slice_resume(bits, avail, &[], out_pos, cc, dst, max_out);
        }
        let e = fast[(bits >> FAST_SHIFT) as usize];
        if e == 0 {
            return decode_slice_resume(bits, avail, &[], out_pos, cc, dst, max_out);
        }
        emit_fast_2b(e, &mut bits, &mut avail, &mut cc, dst, &mut out_pos);
    }
    while avail >= 5 {
        match decode_tail_step(fast, &mut bits, &mut avail, &mut cc, dst, &mut out_pos) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => return decode_slice_resume(bits, avail, &[], out_pos, cc, dst, max_out),
        }
    }
    if verify_huffman_padding(bits, avail).is_err() {
        return DECODE_ERR_INVALID;
    }
    if out_pos > max_out {
        return DECODE_ERR_TOO_LARGE;
    }
    ((out_pos as u64) << 8) | (finalize_flags(dst, out_pos, cc, true) as u64)
}
#[inline(never)]
fn huffman_decode_slice_long(input: &[u8], dst: &mut [u8], max_out: usize) -> u64 {
    let ilen = input.len();
    let Some(first8) = input.first_chunk::<8>() else {
        return DECODE_ERR_INVALID;
    };
    let (mut bits, mut avail, mut in_pos) = (u64::from_be_bytes(*first8), 64u32, 8usize);
    let dlen = dst.len();
    if dlen < 4 {
        return decode_slice_resume(bits, avail, &input[in_pos..], 0, 0, dst, max_out);
    }
    let (fast, mut out_pos, mut cc) = (&TABLES.fast, 0usize, 0u32);
    if dlen >= 8 {
        let safe_end8 = dlen - 8;
        while avail >= 4 * FAST_BITS {
            if out_pos > safe_end8 {
                break;
            }
            let e0 = fast[(bits >> FAST_SHIFT) as usize];
            let b1 = bits.wrapping_shl(e0);
            let e1 = fast[(b1 >> FAST_SHIFT) as usize];
            let b2 = b1.wrapping_shl(e1);
            let e2 = fast[(b2 >> FAST_SHIFT) as usize];
            let b3 = b2.wrapping_shl(e2);
            let e3 = fast[(b3 >> FAST_SHIFT) as usize];
            if e3 == 0 {
                return decode_slice_resume(bits, avail, &input[in_pos..], out_pos, cc, dst, max_out);
            }
            let s1 = (e0 >> 3) & 24;
            let s2 = s1 + ((e1 >> 3) & 24);
            let s3 = s2 + ((e2 >> 3) & 24);
            let packed = ((e0 >> 16) as u64) | (((e1 >> 16) as u64) << s1) | (((e2 >> 16) as u64) << s2) | (((e3 >> 16) as u64) << s3);
            dst[out_pos..out_pos + 8].copy_from_slice(&packed.to_le_bytes());
            out_pos += ((s3 >> 3) + ((e3 >> 6) & 3)) as usize;
            bits = b3.wrapping_shl(e3);
            avail -= e0.wrapping_add(e1).wrapping_add(e2).wrapping_add(e3) & 63;
            cc |= e0 | e1 | e2 | e3;
            let Some(chunk) = input[in_pos..].first_chunk::<8>() else {
                break;
            };
            let (consume, rem_bits) = (((64 - avail) >> 3) as usize, (64 - avail) & 7);
            bits = (bits | (u64::from_be_bytes(*chunk) >> avail)) & (!0u64 << rem_bits);
            avail = 64 - rem_bits;
            in_pos += consume;
        }
    }
    let safe_end4 = dlen - 4;
    if avail < 2 * FAST_BITS {
        let rem_len = ilen - in_pos;
        if rem_len > 0 {
            let (aligned, take) = if let Some(chunk) = input[in_pos..].first_chunk::<8>() {
                (u64::from_be_bytes(*chunk), (64 - avail) >> 3)
            } else if let Some(last8) = input.last_chunk::<8>() {
                let rlen = rem_len as u32;
                (u64::from_be_bytes(*last8) << (64 - (rlen << 3)), ((64 - avail) >> 3).min(rlen))
            } else {
                (0, 0)
            };
            let add_bits = take << 3;
            bits |= (aligned & (!0u64 << (64 - add_bits))) >> avail;
            avail += add_bits;
            in_pos += take as usize;
        }
    }
    while avail >= 2 * FAST_BITS {
        if out_pos > safe_end4 || !step_fast_pair_spec(fast, &mut bits, &mut avail, &mut cc, dst, &mut out_pos) {
            return decode_slice_resume(bits, avail, &input[in_pos..], out_pos, cc, dst, max_out);
        }
        if avail < 2 * FAST_BITS {
            let rem_len = ilen - in_pos;
            if rem_len == 0 {
                break;
            }
            let (aligned, take) = if let Some(chunk) = input[in_pos..].first_chunk::<8>() {
                (u64::from_be_bytes(*chunk), (64 - avail) >> 3)
            } else if let Some(last8) = input.last_chunk::<8>() {
                let rlen = rem_len as u32;
                (u64::from_be_bytes(*last8) << (64 - (rlen << 3)), ((64 - avail) >> 3).min(rlen))
            } else {
                break;
            };
            let add_bits = take << 3;
            bits |= (aligned & (!0u64 << (64 - add_bits))) >> avail;
            avail += add_bits;
            in_pos += take as usize;
        }
    }
    finish_slice_tail(bits, avail, out_pos, cc, dst, max_out)
}
#[inline(never)]
fn huffman_decode_slice_packed(input: &[u8], dst: &mut [u8], max_out: usize) -> u64 {
    let ilen = input.len();
    if ilen == 0 {
        return (HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR) as u64;
    }
    if ilen > 16 {
        return huffman_decode_slice_long(input, dst, max_out);
    }
    let (mut bits, mut avail, mut lo, mut rem_bits) = if let Some(c) = input.first_chunk::<8>() {
        let rb = ((ilen - 8) as u32) << 3;
        let l = if rb == 0 {
            0u64
        } else if let Some(last8) = input.last_chunk::<8>() {
            u64::from_be_bytes(*last8) << (64 - rb)
        } else {
            0u64
        };
        (u64::from_be_bytes(*c), 64u32, l, rb)
    } else {
        let mut br = BitReader { bits: 0, avail: 0, rem: input };
        br.refill_tail();
        (br.bits, br.avail, 0u64, 0u32)
    };
    let dlen = dst.len();
    if dlen < 4 {
        return decode_slice_resume_lo((bits, avail), (lo, rem_bits), 0, 0, dst, max_out);
    }
    let (fast, safe_end4, mut out_pos, mut cc) = (&TABLES.fast, dlen - 4, 0usize, 0u32);
    if avail >= 2 * FAST_BITS {
        loop {
            if out_pos > safe_end4 || !step_fast_pair_spec(fast, &mut bits, &mut avail, &mut cc, dst, &mut out_pos) {
                return decode_slice_resume_lo((bits, avail), (lo, rem_bits), out_pos, cc, dst, max_out);
            }
            if avail < 2 * FAST_BITS {
                if rem_bits == 0 {
                    break;
                }
                let shift = 64 - avail;
                bits |= lo >> avail;
                let moved = rem_bits.min(shift);
                avail += moved;
                rem_bits -= moved;
                lo = if rem_bits == 0 { 0 } else { lo << shift };
                if avail < 2 * FAST_BITS {
                    break;
                }
            }
        }
    }
    finish_slice_tail(bits, avail, out_pos, cc, dst, max_out)
}
#[inline(always)]
pub(crate) fn huffman_decode_slice_capped(input: &[u8], dst: &mut [u8], max_out: usize) -> Result<(usize, u8), HuffmanError> {
    match huffman_decode_slice_packed(input, dst, max_out) {
        DECODE_ERR_INVALID => Err(HuffmanError::InvalidCode),
        DECODE_ERR_TOO_LARGE => Err(HuffmanError::OutputTooLarge),
        v => Ok(((v >> 8) as usize, v as u8)),
    }
}
#[doc = "Decodes RFC 7541/9204 Huffman bytes directly into `dst`, returning `(bytes_written, flags)`."]
#[inline]
pub fn huffman_decode_into_slice_checked(input: &[u8], dst: &mut [u8]) -> Result<(usize, u8), HuffmanError> {
    let cap = dst.len();
    huffman_decode_slice_capped(input, dst, cap)
}
#[doc = "Decodes RFC 7541/9204 Huffman bytes directly into `dst`, returning bytes written."]
#[inline]
pub fn huffman_decode_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, HuffmanError> {
    huffman_decode_into_slice_checked(input, dst).map(|(n, _)| n)
}
#[cfg(feature = "alloc")]
#[inline(never)]
fn huffman_decode_chunked(input: &[u8], out: &mut Vec<u8>, rem_limit: usize) -> Result<u8, HuffmanError> {
    let mut buf = [0u8; 264];
    huffman_decode_fast_core_chunked(input, &mut buf, rem_limit, |chunk| out.extend_from_slice(chunk)).map(|(_, fl)| fl)
}
#[cfg(feature = "alloc")]
#[inline]
pub(crate) fn huffman_decode_with_flags(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<u8, HuffmanError> {
    let (old_len, max_possible) = (out.len(), input.len().saturating_mul(8) / 5);
    let rem_limit = max_out_len.saturating_sub(old_len);
    if rem_limit >= max_possible {
        if max_possible <= 64 {
            let mut tmp = [0u8; 72];
            let (n, fl) = huffman_decode_into_slice_checked(input, &mut tmp)?;
            out.extend_from_slice(&tmp[..n]);
            return Ok(fl);
        } else if max_possible <= 256 {
            let mut tmp = [0u8; 264];
            let (n, fl) = huffman_decode_into_slice_checked(input, &mut tmp)?;
            out.extend_from_slice(&tmp[..n]);
            return Ok(fl);
        }
    }
    out.reserve(max_possible.min(rem_limit));
    let mut fl = 0u8;
    write_atomic(out, |o| {
        fl = huffman_decode_chunked(input, o, rem_limit)?;
        Ok(())
    })?;
    Ok(fl)
}
#[doc = "Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`."]
#[cfg(feature = "alloc")]
#[inline]
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), HuffmanError> {
    huffman_decode_with_flags(input, out, max_out_len).map(|_| ())
}
#[cold]
#[inline(never)]
fn huffman_decode_into_chunked(input: &[u8], out: &mut dyn ByteSink, max_possible: usize, rem_limit: usize) -> Result<usize, HuffmanError> {
    if out.is_unbounded() {
        out.reserve(max_possible.min(rem_limit));
    }
    write_atomic(out, |o| {
        let mut buf = [0u8; 264];
        let mut overflow = false;
        let res = huffman_decode_fast_core_chunked(input, &mut buf, rem_limit, |chunk| {
            if !overflow && o.try_extend_from_slice(chunk).is_err() {
                overflow = true;
            }
        });
        if overflow {
            return Err(HuffmanError::OutputTooLarge);
        }
        res.map(|_| ())
    })
}
#[inline(never)]
fn huffman_decode_into_dyn(input: &[u8], out: &mut dyn ByteSink, max_out_len: usize) -> Result<usize, HuffmanError> {
    let (old_len, max_possible) = (out.len(), input.len().saturating_mul(8) / 5);
    let rem_limit = max_out_len.saturating_sub(old_len);
    if rem_limit >= max_possible && max_possible <= 256 {
        let mut tmp = [0u8; 264];
        let (n, _) = huffman_decode_into_slice_checked(input, &mut tmp)?;
        out.try_extend_from_slice(&tmp[..n]).map_err(|_| HuffmanError::OutputTooLarge)?;
        return Ok(n);
    }
    huffman_decode_into_chunked(input, out, max_possible, rem_limit)
}
#[doc = "Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into any [`ByteSink`], enforcing `max_out_len` and returning bytes written."]
#[inline(always)]
pub fn huffman_decode_into<S: ByteSink + ?Sized>(input: &[u8], out: &mut S, max_out_len: usize) -> Result<usize, HuffmanError> {
    let max_possible = input.len().saturating_mul(8) / 5;
    let rem_limit = max_out_len.saturating_sub(out.len());
    if rem_limit >= max_possible && max_possible <= 64 {
        let mut tmp = [0u8; 72];
        let (n, _) = huffman_decode_into_slice_checked(input, &mut tmp)?;
        out.try_extend_from_slice(&tmp[..n]).map_err(|_| HuffmanError::OutputTooLarge)?;
        return Ok(n);
    }
    huffman_decode_into_dyn(input, &mut crate::sink::DynSinkRef(out), max_out_len)
}
