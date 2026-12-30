use alloc::boxed::Box;
use alloc::vec::Vec;

use marbhttp_header_secure::bail_if;

use super::{
    bit_rev_u16, build_canonical_codes, build_huff_lengths, drain_vec_out, hash4, le_u32, match_len_u64, CodecError as CE, CodecProgress, CompressionLevel, LsbBitWriter, RingWindow, StreamCodec,
    DEFAULT_MAX_BROTLI_WINDOW_BYTES,
};

/// RFC 7932 Appendix A static dictionary (122,784 bytes) stored in pure `.rodata`.
static DICT_DATA: [u8; 122_784] = *include_bytes!("brotli_dict.bin");

const DICT_MIN_LEN: usize = 4;
const DICT_MAX_LEN: usize = 24;

static DICT_SIZE_BITS: [u8; 25] = [0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5];

static DICT_OFFSETS: [usize; 25] = [0, 0, 0, 0, 0, 4096, 9216, 21504, 35840, 44032, 53248, 63488, 74752, 87040, 93696, 100864, 104704, 106752, 108928, 113536, 115968, 118528, 119872, 121280, 122016];

/// Packed RFC 7932 Appendix B transform descriptor indexing into [`TRANSFORM_BYTES`] (zero pointers).
#[derive(Clone, Copy)]
struct TransformDesc {
    prefix_off: u16,
    prefix_len: u8,
    op: u8,
    suffix_off: u16,
    suffix_len: u8,
}

const TRANSFORM_SPEC: [(&[u8], u8, &[u8]); 121] = [
    (b"", 0, b""),
    (b"", 0, b" "),
    (b" ", 0, b" "),
    (b"", 12, b""),
    (b"", 10, b" "),
    (b"", 0, b" the "),
    (b" ", 0, b""),
    (b"s ", 0, b" "),
    (b"", 0, b" of "),
    (b"", 10, b""),
    (b"", 0, b" and "),
    (b"", 13, b""),
    (b"", 1, b""),
    (b", ", 0, b" "),
    (b"", 0, b", "),
    (b" ", 10, b" "),
    (b"", 0, b" in "),
    (b"", 0, b" to "),
    (b"e ", 0, b" "),
    (b"", 0, b"\""),
    (b"", 0, b"."),
    (b"", 0, b"\">"),
    (b"", 0, b"\n"),
    (b"", 3, b""),
    (b"", 0, b"]"),
    (b"", 0, b" for "),
    (b"", 14, b""),
    (b"", 2, b""),
    (b"", 0, b" a "),
    (b"", 0, b" that "),
    (b" ", 10, b""),
    (b"", 0, b". "),
    (b".", 0, b""),
    (b" ", 0, b", "),
    (b"", 15, b""),
    (b"", 0, b" with "),
    (b"", 0, b"'"),
    (b"", 0, b" from "),
    (b"", 0, b" by "),
    (b"", 16, b""),
    (b"", 17, b""),
    (b" the ", 0, b""),
    (b"", 4, b""),
    (b"", 0, b". The "),
    (b"", 11, b""),
    (b"", 0, b" on "),
    (b"", 0, b" as "),
    (b"", 0, b" is "),
    (b"", 7, b""),
    (b"", 1, b"ing "),
    (b"", 0, b"\n\t"),
    (b"", 0, b":"),
    (b" ", 0, b". "),
    (b"", 0, b"ed "),
    (b"", 20, b""),
    (b"", 18, b""),
    (b"", 6, b""),
    (b"", 0, b"("),
    (b"", 10, b", "),
    (b"", 8, b""),
    (b"", 0, b" at "),
    (b"", 0, b"ly "),
    (b" the ", 0, b" of "),
    (b"", 5, b""),
    (b"", 9, b""),
    (b" ", 10, b", "),
    (b"", 10, b"\""),
    (b".", 0, b"("),
    (b"", 11, b" "),
    (b"", 10, b"\">"),
    (b"", 0, b"=\""),
    (b" ", 0, b"."),
    (b".com/", 0, b""),
    (b" the ", 0, b" of the "),
    (b"", 10, b"'"),
    (b"", 0, b". This "),
    (b"", 0, b","),
    (b".", 0, b" "),
    (b"", 10, b"("),
    (b"", 10, b"."),
    (b"", 0, b" not "),
    (b" ", 0, b"=\""),
    (b"", 0, b"er "),
    (b" ", 11, b" "),
    (b"", 0, b"al "),
    (b" ", 11, b""),
    (b"", 0, b"='"),
    (b"", 11, b"\""),
    (b"", 10, b". "),
    (b" ", 0, b"("),
    (b"", 0, b"ful "),
    (b" ", 10, b". "),
    (b"", 0, b"ive "),
    (b"", 0, b"less "),
    (b"", 11, b"'"),
    (b"", 0, b"est "),
    (b" ", 10, b"."),
    (b"", 11, b"\">"),
    (b" ", 0, b"='"),
    (b"", 10, b","),
    (b"", 0, b"ize "),
    (b"", 11, b"."),
    (b"\xc2\xa0", 0, b""),
    (b" ", 0, b","),
    (b"", 10, b"=\""),
    (b"", 11, b"=\""),
    (b"", 0, b"ous "),
    (b"", 11, b", "),
    (b"", 10, b"='"),
    (b" ", 10, b","),
    (b" ", 11, b"=\""),
    (b" ", 11, b", "),
    (b"", 11, b","),
    (b"", 11, b"("),
    (b"", 11, b". "),
    (b" ", 11, b"."),
    (b"", 11, b"='"),
    (b" ", 11, b". "),
    (b" ", 10, b"=\""),
    (b" ", 11, b"='"),
    (b" ", 10, b"='"),
];

const TRANSFORM_BYTES_LEN: usize = {
    let mut total = 0usize;
    let mut i = 0usize;
    while i < TRANSFORM_SPEC.len() {
        total += TRANSFORM_SPEC[i].0.len() + TRANSFORM_SPEC[i].2.len();
        i += 1;
    }
    total
};

/// RFC 7932 Appendix B flat prefix/suffix byte pool in pure `.rodata` (zero PIE relocations).
static TRANSFORM_BYTES: [u8; TRANSFORM_BYTES_LEN] = {
    let mut buf = [0u8; TRANSFORM_BYTES_LEN];
    let mut off = 0usize;
    let mut i = 0usize;
    while i < TRANSFORM_SPEC.len() {
        let pre = TRANSFORM_SPEC[i].0;
        let mut j = 0usize;
        while j < pre.len() {
            buf[off] = pre[j];
            off += 1;
            j += 1;
        }
        let suf = TRANSFORM_SPEC[i].2;
        let mut k = 0usize;
        while k < suf.len() {
            buf[off] = suf[k];
            off += 1;
            k += 1;
        }
        i += 1;
    }
    buf
};

/// RFC 7932 Appendix B static dictionary transforms (121 entries) in pure `.rodata` (zero PIE relocations).
static TRANSFORMS: [TransformDesc; 121] = {
    let mut out = [TransformDesc { prefix_off: 0, prefix_len: 0, op: 0, suffix_off: 0, suffix_len: 0 }; 121];
    let mut off = 0usize;
    let mut i = 0usize;
    while i < TRANSFORM_SPEC.len() {
        let (pre, op, suf) = TRANSFORM_SPEC[i];
        let prefix_off = off as u16;
        off += pre.len();
        let suffix_off = off as u16;
        off += suf.len();
        out[i] = TransformDesc { prefix_off, prefix_len: pre.len() as u8, op, suffix_off, suffix_len: suf.len() as u8 };
        i += 1;
    }
    out
};

/// RFC 7932 §7.1 context lookup tables: LUT0 (UTF8 p1), LUT1 (UTF8 p2), LUT2 (Signed).
static CTX_LUT0: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12, 44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40,
    28, 12, 12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12, 12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56, 60, 60, 60, 60,
    60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1,
    0, 1, 0, 1, 0, 1, 0, 1, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3,
];

static CTX_LUT1: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
];

static CTX_LUT2: [u8; 256] = [
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
    5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7,
];

static INSERT_BASE: [u32; 24] = [0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594];
static INSERT_EXTRA: [u8; 24] = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24];
static COPY_BASE: [u32; 24] = [2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118];
static COPY_EXTRA: [u8; 24] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24];
static INSERT_RANGE_LUT: [usize; 11] = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16];
static COPY_RANGE_LUT: [usize; 11] = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16];

static BLEN_BASE: [u32; 26] = [1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625];
static BLEN_EXTRA: [u8; 26] = [2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24];

static CL_CODE_ORDER: [usize; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// Fixed 4-bit LUT for RFC 7932 §3.5 code-length prefix code: `(symbol_len, bits_consumed)`.
static CL_FIXED_LUT: [(u8, u8); 16] = [
    (0, 2), // 0000
    (4, 2), // 0001
    (3, 2), // 0010
    (2, 3), // 0011
    (0, 2), // 0100
    (4, 2), // 0101
    (3, 2), // 0110
    (1, 4), // 0111
    (0, 2), // 1000
    (4, 2), // 1001
    (3, 2), // 1010
    (2, 3), // 1011
    (0, 2), // 1100
    (4, 2), // 1101
    (3, 2), // 1110
    (5, 4), // 1111
];

static DIST_SHORT_RING_IDX: [usize; 16] = [0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1];
static DIST_SHORT_DELTA: [i32; 16] = [0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3];

const MAX_HEADER_BUF: usize = 256 * 1024;
const BR_FAST_BITS: usize = 9;
const BR_FAST_SIZE: usize = 1 << BR_FAST_BITS;
const BR_FAST_MASK: usize = BR_FAST_SIZE - 1;
const BR_SUB_FLAG: u32 = 0x8000_0000;

#[inline(always)]
fn lit_context(mode: u8, p1: u8, p2: u8) -> usize {
    match mode {
        0 => usize::from(p1 & 0x3F),
        1 => usize::from(p1 >> 2),
        2 => usize::from(CTX_LUT0[usize::from(p1)] | CTX_LUT1[usize::from(p2)]),
        _ => usize::from((CTX_LUT2[usize::from(p1)] << 3) | CTX_LUT2[usize::from(p2)]),
    }
}

#[inline]
fn ferment_at(buf: &mut [u8], pos: usize) -> usize {
    if pos >= buf.len() {
        return 0;
    }
    let c = buf[pos];
    if c < 192 {
        if c.is_ascii_lowercase() {
            buf[pos] = c ^ 32;
        }
        1
    } else if c < 224 {
        if pos + 1 < buf.len() {
            buf[pos + 1] ^= 32;
        }
        2
    } else {
        if pos + 2 < buf.len() {
            buf[pos + 2] ^= 5;
        }
        3
    }
}

fn apply_dict_transform(word: &[u8], transform_id: usize, out: &mut [u8; 64]) -> Result<usize, CE> {
    let desc = *TRANSFORMS.get(transform_id).ok_or(CE::InvalidData)?;
    let prefix = &TRANSFORM_BYTES[usize::from(desc.prefix_off)..usize::from(desc.prefix_off) + usize::from(desc.prefix_len)];
    let suffix = &TRANSFORM_BYTES[usize::from(desc.suffix_off)..usize::from(desc.suffix_off) + usize::from(desc.suffix_len)];
    let op = desc.op;
    let mut len = 0usize;
    out[..prefix.len()].copy_from_slice(prefix);
    len += prefix.len();
    let wlen = word.len();
    let (body_start, body_end) = if (1..=9).contains(&op) {
        (0usize, wlen.saturating_sub(usize::from(op)))
    } else if (12..=20).contains(&op) {
        let skip = usize::from(op - 11);
        (skip.min(wlen), wlen)
    } else {
        (0usize, wlen)
    };
    let body = &word[body_start..body_end];
    let body_off = len;
    out[len..len + body.len()].copy_from_slice(body);
    len += body.len();
    if op == 10 {
        ferment_at(&mut out[body_off..len], 0);
    } else if op == 11 {
        let mut p = 0usize;
        while p < len - body_off {
            let step = ferment_at(&mut out[body_off..len], p);
            if step == 0 {
                break;
            }
            p += step;
        }
    }
    out[len..len + suffix.len()].copy_from_slice(suffix);
    len += suffix.len();
    Ok(len)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrReadErr {
    NeedMore,
    Codec(CE),
}

impl From<CE> for BrReadErr {
    #[inline(always)]
    fn from(e: CE) -> Self {
        Self::Codec(e)
    }
}

#[derive(Clone, Debug)]
struct BitBuf {
    buf: Vec<u8>,
    byte_pos: usize,
    bits: u64,
    nbits: u8,
}

impl BitBuf {
    const fn new() -> Self {
        Self { buf: Vec::new(), byte_pos: 0, bits: 0, nbits: 0 }
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.byte_pos = 0;
        self.bits = 0;
        self.nbits = 0;
    }

    #[inline(always)]
    const fn save(&self) -> (usize, u64, u8) {
        (self.byte_pos, self.bits, self.nbits)
    }

    #[inline(always)]
    fn restore(&mut self, saved: (usize, u64, u8)) {
        (self.byte_pos, self.bits, self.nbits) = saved;
    }

    #[inline(always)]
    fn bytes_unread(&self) -> usize {
        self.buf.len().saturating_sub(self.byte_pos) + usize::from(self.nbits >> 3)
    }

    #[inline(always)]
    fn rewind_unused_bytes(&mut self) {
        let whole = usize::from(self.nbits >> 3);
        if whole > 0 {
            self.byte_pos -= whole;
            self.nbits &= 7;
            self.bits &= (1u64 << self.nbits) - 1;
        }
    }

    fn compact(&mut self) -> usize {
        self.rewind_unused_bytes();
        let dropped = self.byte_pos;
        if dropped == 0 {
            return 0;
        }
        if dropped >= self.buf.len() {
            self.buf.clear();
            self.byte_pos = 0;
            return dropped;
        }
        if dropped >= 4096 {
            self.buf.copy_within(dropped.., 0);
            self.buf.truncate(self.buf.len() - dropped);
            self.byte_pos = 0;
            return dropped;
        }
        0
    }

    #[inline(always)]
    fn refill(&mut self) {
        if self.nbits <= 56 {
            if let Some(chunk) = self.buf.get(self.byte_pos..).and_then(|s| s.first_chunk::<8>()) {
                let word = u64::from_le_bytes(*chunk);
                let take = (64 - self.nbits) >> 3;
                let new_nbits = self.nbits + (take << 3);
                self.bits = (self.bits | (word << self.nbits)) & (!0u64 >> (64 - new_nbits));
                self.nbits = new_nbits;
                self.byte_pos += usize::from(take);
            } else {
                while self.nbits <= 56 && self.byte_pos < self.buf.len() {
                    self.bits |= u64::from(self.buf[self.byte_pos]) << self.nbits;
                    self.nbits += 8;
                    self.byte_pos += 1;
                }
            }
        }
    }

    #[inline(always)]
    fn read_bits(&mut self, nbits: u8) -> Result<u32, BrReadErr> {
        if nbits == 0 {
            return Ok(0);
        }
        if self.nbits < nbits {
            self.refill();
            if self.nbits < nbits {
                return Err(BrReadErr::NeedMore);
            }
        }
        let mask = if nbits >= 32 { u64::from(u32::MAX) } else { (1u64 << nbits) - 1 };
        let val = (self.bits & mask) as u32;
        self.bits >>= nbits;
        self.nbits -= nbits;
        Ok(val)
    }

    fn align_to_byte_zero(&mut self) -> Result<(), BrReadErr> {
        let rem = self.nbits & 7;
        if rem != 0 {
            let pad = self.read_bits(rem)?;
            if pad != 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
        }
        self.rewind_unused_bytes();
        Ok(())
    }
}

/// Two-level canonical LSB-first Huffman table for RFC 7932 prefix codes (up to 15-bit codes, up to 704+ symbols).
#[derive(Clone, Debug)]
struct PrefixTree {
    fast: Vec<u32>,
    sub: Vec<u32>,
    single_sym: Option<u16>,
}

impl PrefixTree {
    const fn empty() -> Self {
        Self { fast: Vec::new(), sub: Vec::new(), single_sym: None }
    }

    #[inline]
    fn set_single(&mut self, sym: u16) {
        self.fast.clear();
        self.sub.clear();
        self.single_sym = Some(sym);
    }

    fn build_simple_into(&mut self, syms: &[u16; 4], n: usize, tree_select: u32) {
        self.single_sym = None;
        self.sub.clear();
        match n {
            2 => {
                let (s0, s1) = if syms[0] < syms[1] { (syms[0], syms[1]) } else { (syms[1], syms[0]) };
                self.fast.clear();
                self.fast.extend_from_slice(&[(1u32 << 16) | u32::from(s0), (1u32 << 16) | u32::from(s1)]);
            }
            3 => {
                let (a, b) = if syms[1] < syms[2] { (syms[1], syms[2]) } else { (syms[2], syms[1]) };
                let e0 = (1u32 << 16) | u32::from(syms[0]);
                self.fast.clear();
                self.fast.extend_from_slice(&[e0, (2u32 << 16) | u32::from(a), e0, (2u32 << 16) | u32::from(b)]);
            }
            _ if tree_select == 0 => {
                let mut s = *syms;
                s.sort_unstable();
                self.fast.clear();
                self.fast.extend_from_slice(&[(2u32 << 16) | u32::from(s[0]), (2u32 << 16) | u32::from(s[2]), (2u32 << 16) | u32::from(s[1]), (2u32 << 16) | u32::from(s[3])]);
            }
            _ => {
                let (a, b) = if syms[2] < syms[3] { (syms[2], syms[3]) } else { (syms[3], syms[2]) };
                let e0 = (1u32 << 16) | u32::from(syms[0]);
                let e1 = (2u32 << 16) | u32::from(syms[1]);
                self.fast.clear();
                self.fast.extend_from_slice(&[e0, e1, e0, (3u32 << 16) | u32::from(a), e0, e1, e0, (3u32 << 16) | u32::from(b)]);
            }
        }
    }

    fn build_from_lengths_into(&mut self, lengths: &[u8]) -> Result<(), CE> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u8;
        let mut non_zero = 0usize;
        let mut last_sym = 0u16;
        for (sym, &l) in lengths.iter().enumerate() {
            bail_if!(l > 15, CE::InvalidData);
            if l > 0 {
                counts[usize::from(l)] += 1;
                max_bits = max_bits.max(l);
                non_zero += 1;
                last_sym = sym as u16;
            }
        }
        if non_zero == 0 {
            return Err(CE::InvalidData);
        }
        if non_zero == 1 {
            self.set_single(last_sym);
            return Ok(());
        }
        let mut left = 1i32;
        for &c in &counts[1..=usize::from(max_bits)] {
            left = (left << 1) - i32::from(c);
            bail_if!(left < 0, CE::InvalidData);
        }
        bail_if!(left != 0, CE::InvalidData);

        let mut next_code = [0u16; 16];
        let mut code = 0u16;
        for b in 1..=usize::from(max_bits) {
            next_code[b] = code;
            code = code.wrapping_add(counts[b]) << 1;
        }
        let mut long_next_code = next_code;

        let fast_bits = usize::from(max_bits).min(BR_FAST_BITS);
        let fast_size = 1usize << fast_bits;
        self.fast.clear();
        self.fast.resize(fast_size, 0);
        self.sub.clear();
        self.single_sym = None;

        let mut has_long = false;
        let mut sub_max = [0u8; BR_FAST_SIZE];

        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let l = usize::from(len);
            let rev = bit_rev_u16(next_code[l], len);
            next_code[l] += 1;
            if l <= BR_FAST_BITS {
                let entry = (u32::from(len) << 16) | (sym as u32);
                let step = 1usize << l;
                let mut p = usize::from(rev);
                while p < fast_size {
                    self.fast[p] = entry;
                    p += step;
                }
            } else {
                has_long = true;
                let p = usize::from(rev) & BR_FAST_MASK;
                sub_max[p] = sub_max[p].max(len - BR_FAST_BITS as u8);
            }
        }

        if has_long {
            for (sym, &len) in lengths.iter().enumerate() {
                if len == 0 {
                    continue;
                }
                let l = usize::from(len);
                let rev = bit_rev_u16(long_next_code[l], len);
                long_next_code[l] += 1;
                if l <= BR_FAST_BITS {
                    continue;
                }
                let p = usize::from(rev) & BR_FAST_MASK;
                if self.fast[p] == 0 {
                    let sb = sub_max[p];
                    let sub_size = 1usize << sb;
                    let sub_off = self.sub.len();
                    self.sub.resize(sub_off + sub_size, 0);
                    self.fast[p] = BR_SUB_FLAG | (u32::from(sb) << 24) | (sub_off as u32);
                }
                let f = self.fast[p];
                let sb = ((f >> 24) & 0x0F) as usize;
                let sub_off = (f & 0x00FF_FFFF) as usize;
                let sub_size = 1usize << sb;
                let entry = (u32::from(len) << 16) | (sym as u32);
                let step = 1usize << (l - BR_FAST_BITS);
                let mut idx = usize::from(rev) >> BR_FAST_BITS;
                while idx < sub_size {
                    self.sub[sub_off + idx] = entry;
                    idx += step;
                }
            }
        }

        Ok(())
    }

    #[inline(always)]
    fn decode(&self, br: &mut BitBuf) -> Result<u16, BrReadErr> {
        if let Some(sym) = self.single_sym {
            return Ok(sym);
        }
        if br.nbits < 15 {
            br.refill();
        }
        if br.nbits == 0 {
            return Err(BrReadErr::NeedMore);
        }
        let bits = br.bits as usize;
        let fast_mask = self.fast.len() - 1;
        let mut entry = self.fast[bits & fast_mask];
        if (entry & BR_SUB_FLAG) != 0 {
            let sb = ((entry >> 24) & 0x0F) as usize;
            let sub_off = (entry & 0x00FF_FFFF) as usize;
            let idx = (bits >> BR_FAST_BITS) & ((1usize << sb) - 1);
            entry = self.sub[sub_off + idx];
        }
        let len = ((entry >> 16) & 0xFF) as u8;
        if len == 0 {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        if br.nbits < len {
            return Err(BrReadErr::NeedMore);
        }
        br.bits >>= len;
        br.nbits -= len;
        Ok((entry & 0xFFFF) as u16)
    }
}

/// Incremental/resumable RFC 7932 §3.5 prefix-code parser (zero rollback across `NeedMore`).
#[derive(Clone, Debug)]
enum PrefixCodeParser {
    HSkip { alphabet_size: usize },
    SimpleNsym { alphabet_size: usize },
    SimpleSyms { alphabet_size: usize, nsym: usize, al_bits: u8, syms: [u16; 4], idx: usize },
    SimpleTreeSelect { syms: [u16; 4] },
    ComplexClLens { alphabet_size: usize, idx: usize, cl_lens: [u8; 18], space: i32, num_cl_syms: usize, single_cl: u8 },
    ComplexSymLens { alphabet_size: usize, cl_tree: PrefixTree, sym: usize, prev_len: u8, repeat: usize, repeat_code_len: u8, sym_space: i32, pending_code: Option<u16> },
}

impl PrefixCodeParser {
    #[inline]
    const fn new(alphabet_size: usize) -> Self {
        Self::HSkip { alphabet_size }
    }

    fn step(&mut self, br: &mut BitBuf, out: &mut PrefixTree, scratch_lens: &mut Vec<u8>) -> Result<(), BrReadErr> {
        loop {
            match self {
                Self::HSkip { alphabet_size } => {
                    let al = *alphabet_size;
                    if al == 0 {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    let hskip = br.read_bits(2)?;
                    if hskip == 1 {
                        *self = Self::SimpleNsym { alphabet_size: al };
                    } else {
                        *self = Self::ComplexClLens { alphabet_size: al, idx: hskip as usize, cl_lens: [0u8; 18], space: 32, num_cl_syms: 0, single_cl: 0 };
                    }
                }
                Self::SimpleNsym { alphabet_size } => {
                    let al = *alphabet_size;
                    let nsym = (br.read_bits(2)? + 1) as usize;
                    let al_bits = if al <= 1 { 0u8 } else { (usize::BITS - (al - 1).leading_zeros()) as u8 };
                    *self = Self::SimpleSyms { alphabet_size: al, nsym, al_bits, syms: [0u16; 4], idx: 0 };
                }
                Self::SimpleSyms { alphabet_size, nsym, al_bits, syms, idx } => {
                    while *idx < *nsym {
                        let s = br.read_bits(*al_bits)? as usize;
                        if s >= *alphabet_size {
                            return Err(BrReadErr::Codec(CE::InvalidData));
                        }
                        for &prev in &syms[..*idx] {
                            if usize::from(prev) == s {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                        }
                        syms[*idx] = s as u16;
                        *idx += 1;
                    }
                    if *nsym == 1 {
                        out.set_single(syms[0]);
                        return Ok(());
                    }
                    let syms_copy = *syms;
                    let n = *nsym;
                    if n == 4 {
                        *self = Self::SimpleTreeSelect { syms: syms_copy };
                        continue;
                    }
                    out.build_simple_into(&syms_copy, n, 0);
                    return Ok(());
                }
                Self::SimpleTreeSelect { syms } => {
                    let tree_select = br.read_bits(1)?;
                    out.build_simple_into(syms, 4, tree_select);
                    return Ok(());
                }
                Self::ComplexClLens { alphabet_size, idx, cl_lens, space, num_cl_syms, single_cl } => {
                    while *idx < 18 && *space > 0 {
                        if br.nbits < 4 {
                            br.refill();
                        }
                        if br.nbits == 0 {
                            return Err(BrReadErr::NeedMore);
                        }
                        let peek = (br.bits & 0x0F) as usize;
                        let (v, nb) = CL_FIXED_LUT[peek];
                        if br.nbits < nb {
                            return Err(BrReadErr::NeedMore);
                        }
                        br.bits >>= nb;
                        br.nbits -= nb;
                        let cl_sym = CL_CODE_ORDER[*idx];
                        *idx += 1;
                        cl_lens[cl_sym] = v;
                        if v != 0 {
                            *space -= 32 >> v;
                            *num_cl_syms += 1;
                            *single_cl = cl_sym as u8;
                        }
                    }
                    if *num_cl_syms == 0 || (*num_cl_syms > 1 && *space != 0) {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    let mut cl_tree = PrefixTree::empty();
                    if *num_cl_syms == 1 {
                        cl_tree.set_single(u16::from(*single_cl));
                    } else {
                        cl_tree.build_from_lengths_into(cl_lens)?;
                    }
                    let al = *alphabet_size;
                    scratch_lens.clear();
                    scratch_lens.resize(al, 0);
                    *self = Self::ComplexSymLens { alphabet_size: al, cl_tree, sym: 0, prev_len: 8, repeat: 0, repeat_code_len: 0, sym_space: 32768, pending_code: None };
                }
                Self::ComplexSymLens { alphabet_size, cl_tree, sym, prev_len, repeat, repeat_code_len, sym_space, pending_code } => {
                    while *sym < *alphabet_size && *sym_space > 0 {
                        let code = match *pending_code {
                            Some(c) => c,
                            None => cl_tree.decode(br)?,
                        };
                        if code < 16 {
                            let l = code as u8;
                            scratch_lens[*sym] = l;
                            *sym += 1;
                            if l != 0 {
                                *prev_len = l;
                                *sym_space -= 32768 >> l;
                            }
                            *repeat = 0;
                        } else if code == 16 {
                            *pending_code = Some(code);
                            let extra = br.read_bits(2)? as usize;
                            *pending_code = None;
                            if *repeat_code_len != *prev_len {
                                *repeat = 0;
                                *repeat_code_len = *prev_len;
                            }
                            let old_repeat = *repeat;
                            if *repeat > 0 {
                                *repeat = (*repeat - 2) << 2;
                            }
                            *repeat = repeat.checked_add(extra + 3).ok_or(BrReadErr::Codec(CE::InvalidData))?;
                            let delta = repeat.saturating_sub(old_repeat);
                            if *sym + delta > *alphabet_size {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            let cost = (32768i32 >> *prev_len).checked_mul(delta as i32).ok_or(BrReadErr::Codec(CE::InvalidData))?;
                            *sym_space -= cost;
                            if *sym_space < 0 {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            scratch_lens[*sym..*sym + delta].fill(*prev_len);
                            *sym += delta;
                        } else {
                            *pending_code = Some(code);
                            let extra = br.read_bits(3)? as usize;
                            *pending_code = None;
                            if *repeat_code_len != 0 {
                                *repeat = 0;
                                *repeat_code_len = 0;
                            }
                            let old_repeat = *repeat;
                            if *repeat > 0 {
                                *repeat = (*repeat - 2) << 3;
                            }
                            *repeat = repeat.checked_add(extra + 3).ok_or(BrReadErr::Codec(CE::InvalidData))?;
                            let delta = repeat.saturating_sub(old_repeat);
                            if *sym + delta > *alphabet_size {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            *sym += delta;
                        }
                    }
                    if *sym_space != 0 {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    return out.build_from_lengths_into(scratch_lens).map_err(BrReadErr::Codec);
                }
            }
        }
    }
}

fn read_nbltypes_or_ntrees(br: &mut BitBuf) -> Result<usize, BrReadErr> {
    let saved = br.save();
    let res = (|| -> Result<usize, BrReadErr> {
        if br.read_bits(1)? == 0 {
            return Ok(1);
        }
        let nbits = br.read_bits(3)? as u8;
        if nbits == 0 {
            return Ok(2);
        }
        let extra = br.read_bits(nbits)? as usize;
        Ok((1usize << nbits) + extra + 1)
    })();
    if res.is_err() {
        br.restore(saved);
    }
    res
}

fn read_block_len(br: &mut BitBuf, tree: &PrefixTree) -> Result<u32, BrReadErr> {
    let saved = br.save();
    let res = (|| -> Result<u32, BrReadErr> {
        let code = usize::from(tree.decode(br)?);
        if code >= BLEN_BASE.len() {
            return Err(BrReadErr::Codec(CE::InvalidData));
        }
        let extra = br.read_bits(BLEN_EXTRA[code])?;
        Ok(BLEN_BASE[code] + extra)
    })();
    if res.is_err() {
        br.restore(saved);
    }
    res
}

/// Incremental/resumable RFC 7932 §7.3 context-map parser (zero rollback across `NeedMore`).
#[derive(Clone, Debug)]
enum ContextMapParser {
    Init { map_size: usize, num_trees: usize },
    ReadMaxRle { map_size: usize, num_trees: usize },
    ReadTree { map_size: usize, num_trees: usize, max_rle: usize, tree_parser: PrefixCodeParser, tree: PrefixTree },
    DecodeEntries { map_size: usize, num_trees: usize, max_rle: usize, tree: PrefixTree, pending_rle_sym: Option<usize> },
    ReadImtf,
}

impl ContextMapParser {
    #[inline]
    const fn new(map_size: usize, num_trees: usize) -> Self {
        Self::Init { map_size, num_trees }
    }

    fn step(&mut self, br: &mut BitBuf, out: &mut Vec<u8>, scratch_lens: &mut Vec<u8>) -> Result<(), BrReadErr> {
        loop {
            match self {
                Self::Init { map_size, num_trees } => {
                    let (ms, nt) = (*map_size, *num_trees);
                    if nt <= 1 {
                        out.clear();
                        out.resize(ms, 0);
                        return Ok(());
                    }
                    let use_rle = br.read_bits(1)? != 0;
                    if use_rle {
                        *self = Self::ReadMaxRle { map_size: ms, num_trees: nt };
                    } else {
                        *self = Self::ReadTree { map_size: ms, num_trees: nt, max_rle: 0, tree_parser: PrefixCodeParser::new(nt), tree: PrefixTree::empty() };
                    }
                }
                Self::ReadMaxRle { map_size, num_trees } => {
                    let (ms, nt) = (*map_size, *num_trees);
                    let max_rle = (br.read_bits(4)? + 1) as usize;
                    *self = Self::ReadTree { map_size: ms, num_trees: nt, max_rle, tree_parser: PrefixCodeParser::new(nt + max_rle), tree: PrefixTree::empty() };
                }
                Self::ReadTree { map_size, num_trees, max_rle, tree_parser, tree } => {
                    tree_parser.step(br, tree, scratch_lens)?;
                    let (ms, nt, mr) = (*map_size, *num_trees, *max_rle);
                    let done_tree = core::mem::replace(tree, PrefixTree::empty());
                    out.clear();
                    out.reserve(ms);
                    *self = Self::DecodeEntries { map_size: ms, num_trees: nt, max_rle: mr, tree: done_tree, pending_rle_sym: None };
                }
                Self::DecodeEntries { map_size, num_trees, max_rle, tree, pending_rle_sym } => {
                    while out.len() < *map_size {
                        let sym = match *pending_rle_sym {
                            Some(s) => s,
                            None => usize::from(tree.decode(br)?),
                        };
                        if sym == 0 {
                            out.push(0);
                        } else if sym <= *max_rle {
                            *pending_rle_sym = Some(sym);
                            let extra = br.read_bits(sym as u8)? as usize;
                            *pending_rle_sym = None;
                            let run = (1usize << sym) + extra;
                            if out.len() + run > *map_size {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            out.resize(out.len() + run, 0);
                        } else {
                            let val = sym - *max_rle;
                            if val >= *num_trees {
                                return Err(BrReadErr::Codec(CE::InvalidData));
                            }
                            out.push(val as u8);
                        }
                    }
                    *self = Self::ReadImtf;
                }
                Self::ReadImtf => {
                    let imtf = br.read_bits(1)? != 0;
                    if imtf {
                        let mut mtf = [0u8; 256];
                        for (i, slot) in mtf.iter_mut().enumerate() {
                            *slot = i as u8;
                        }
                        for entry in out.iter_mut() {
                            let idx = usize::from(*entry);
                            let val = mtf[idx];
                            *entry = val;
                            if idx > 0 {
                                mtf.copy_within(0..idx, 1);
                                mtf[0] = val;
                            }
                        }
                    }
                    return Ok(());
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
enum BlockTrackHeaderParser {
    NBlTypes,
    TypeTree(PrefixCodeParser),
    LenTree(PrefixCodeParser),
    InitLen,
}

#[derive(Clone, Debug)]
struct BlockTrack {
    num_types: usize,
    cur_type: usize,
    prev_type: usize,
    rem_len: u32,
    type_tree: PrefixTree,
    len_tree: PrefixTree,
}

impl BlockTrack {
    const fn new() -> Self {
        Self { num_types: 1, cur_type: 0, prev_type: 1, rem_len: 1 << 24, type_tree: PrefixTree::empty(), len_tree: PrefixTree::empty() }
    }

    fn step_header(&mut self, parser: &mut BlockTrackHeaderParser, br: &mut BitBuf, scratch_lens: &mut Vec<u8>) -> Result<(), BrReadErr> {
        loop {
            match parser {
                BlockTrackHeaderParser::NBlTypes => {
                    let n = read_nbltypes_or_ntrees(br)?;
                    self.num_types = n;
                    self.cur_type = 0;
                    self.prev_type = 1;
                    if n >= 2 {
                        *parser = BlockTrackHeaderParser::TypeTree(PrefixCodeParser::new(n + 2));
                    } else {
                        self.rem_len = 1 << 24;
                        return Ok(());
                    }
                }
                BlockTrackHeaderParser::TypeTree(p) => {
                    p.step(br, &mut self.type_tree, scratch_lens)?;
                    *parser = BlockTrackHeaderParser::LenTree(PrefixCodeParser::new(26));
                }
                BlockTrackHeaderParser::LenTree(p) => {
                    p.step(br, &mut self.len_tree, scratch_lens)?;
                    *parser = BlockTrackHeaderParser::InitLen;
                }
                BlockTrackHeaderParser::InitLen => {
                    self.rem_len = read_block_len(br, &self.len_tree)?;
                    return Ok(());
                }
            }
        }
    }

    fn switch_block(&mut self, br: &mut BitBuf) -> Result<(), BrReadErr> {
        let saved = br.save();
        let sym = match self.type_tree.decode(br) {
            Ok(s) => usize::from(s),
            Err(e) => {
                br.restore(saved);
                return Err(e);
            }
        };
        let next_len = match read_block_len(br, &self.len_tree) {
            Ok(l) => l,
            Err(e) => {
                br.restore(saved);
                return Err(e);
            }
        };
        let next_type = if sym == 0 {
            self.prev_type
        } else if sym == 1 {
            let t = self.cur_type + 1;
            if t >= self.num_types {
                0
            } else {
                t
            }
        } else {
            let t = sym - 2;
            if t >= self.num_types {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            t
        };
        self.prev_type = self.cur_type;
        self.cur_type = next_type;
        self.rem_len = next_len;
        Ok(())
    }
}

/// Incremental/resumable compressed meta-block header parser (eliminates quadratic rollback DoS).
#[derive(Clone, Debug)]
enum CompressedHeaderPhase {
    BlkL(BlockTrackHeaderParser),
    BlkI(BlockTrackHeaderParser),
    BlkD(BlockTrackHeaderParser),
    NPostfixNDirect,
    CtxModes,
    NTreesL,
    CmapL { ntrees_l: usize, parser: ContextMapParser },
    NTreesD { ntrees_l: usize },
    CmapD { ntrees_l: usize, ntrees_d: usize, parser: ContextMapParser },
    TreesL { ntrees_l: usize, ntrees_d: usize, parser: PrefixCodeParser },
    TreesI { ntrees_d: usize, parser: PrefixCodeParser },
    TreesD { ntrees_d: usize, dist_alpha: usize, parser: PrefixCodeParser },
}

#[derive(Clone, Debug)]
struct CompressedHeaderParser {
    phase: CompressedHeaderPhase,
    bytes_consumed: usize,
}

impl CompressedHeaderParser {
    const fn new() -> Self {
        Self { phase: CompressedHeaderPhase::BlkL(BlockTrackHeaderParser::NBlTypes), bytes_consumed: 0 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrDecState {
    StreamHeader,
    MetaHeader,
    MetadataSkip,
    Uncompressed,
    CompressedHeader,
    CompressedCmd,
    CompressedLiterals,
    CompressedDist,
    CompressedCopy,
    CompressedDictEmit,
    Done,
    Errored(CE),
}

#[derive(Clone, Debug)]
struct BrotliDecInner {
    br: BitBuf,
    ring: RingWindow,
    window_size: usize,
    is_last: bool,
    meta_rem: usize,
    skip_rem: usize,
    dist_ring: [usize; 4],
    dist_idx: usize,
    prev1: u8,
    prev2: u8,
    // Compressed meta-block state
    hdr_parser: CompressedHeaderParser,
    blk_l: BlockTrack,
    blk_i: BlockTrack,
    blk_d: BlockTrack,
    npostfix: u8,
    ndirect: usize,
    ctx_modes: Vec<u8>,
    cmap_l: Vec<u8>,
    cmap_d: Vec<u8>,
    trees_l: Vec<PrefixTree>,
    trees_i: Vec<PrefixTree>,
    trees_d: Vec<PrefixTree>,
    trees_l_len: usize,
    trees_i_len: usize,
    trees_d_len: usize,
    scratch_lens: Vec<u8>,
    // Active command state
    insert_rem: usize,
    copy_len: usize,
    use_dist0: bool,
    copy_dist: usize,
    dict_buf: [u8; 64],
    dict_pos: usize,
    dict_len: usize,
}

impl BrotliDecInner {
    fn new() -> Self {
        Self {
            br: BitBuf::new(),
            ring: RingWindow::new(),
            window_size: 0,
            is_last: false,
            meta_rem: 0,
            skip_rem: 0,
            dist_ring: [16, 15, 11, 4],
            dist_idx: 3,
            prev1: 0,
            prev2: 0,
            hdr_parser: CompressedHeaderParser::new(),
            blk_l: BlockTrack::new(),
            blk_i: BlockTrack::new(),
            blk_d: BlockTrack::new(),
            npostfix: 0,
            ndirect: 0,
            ctx_modes: Vec::new(),
            cmap_l: Vec::new(),
            cmap_d: Vec::new(),
            trees_l: Vec::new(),
            trees_i: Vec::new(),
            trees_d: Vec::new(),
            trees_l_len: 0,
            trees_i_len: 0,
            trees_d_len: 0,
            scratch_lens: Vec::new(),
            insert_rem: 0,
            copy_len: 0,
            use_dist0: false,
            copy_dist: 0,
            dict_buf: [0; 64],
            dict_pos: 0,
            dict_len: 0,
        }
    }

    fn reset(&mut self) {
        self.br.reset();
        self.ring.reset(0);
        self.window_size = 0;
        self.is_last = false;
        self.meta_rem = 0;
        self.skip_rem = 0;
        self.dist_ring = [16, 15, 11, 4];
        self.dist_idx = 3;
        self.prev1 = 0;
        self.prev2 = 0;
        self.hdr_parser = CompressedHeaderParser::new();
        self.insert_rem = 0;
        self.copy_len = 0;
        self.use_dist0 = false;
        self.copy_dist = 0;
        self.dict_pos = 0;
        self.dict_len = 0;
    }

    fn start_compressed_header(&mut self) {
        let _ = self.br.compact();
        self.hdr_parser = CompressedHeaderParser::new();
        self.ctx_modes.clear();
        self.trees_l_len = 0;
        self.trees_i_len = 0;
        self.trees_d_len = 0;
    }

    #[inline(always)]
    fn push_dist_ring(&mut self, dist: usize) {
        self.dist_idx = (self.dist_idx + 1) & 3;
        self.dist_ring[self.dist_idx] = dist;
    }

    fn parse_wbits(&mut self, max_window_bytes: usize) -> Result<(), BrReadErr> {
        let saved = self.br.save();
        let wbits = (|| -> Result<u32, BrReadErr> {
            if self.br.read_bits(1)? == 0 {
                return Ok(16);
            }
            let n = self.br.read_bits(3)?;
            if n != 0 {
                return Ok(17 + n);
            }
            let m = self.br.read_bits(3)?;
            if m == 0 {
                Ok(17)
            } else if m == 1 {
                Err(BrReadErr::Codec(CE::UnsupportedMethod))
            } else {
                Ok(8 + m)
            }
        })();
        match wbits {
            Ok(w) => {
                let win = (1usize << w) - 16;
                if win > max_window_bytes {
                    return Err(BrReadErr::Codec(CE::DecompressedTooLarge));
                }
                self.window_size = win;
                self.ring.reset(win);
                Ok(())
            }
            Err(e) => {
                self.br.restore(saved);
                Err(e)
            }
        }
    }

    fn parse_meta_header(&mut self) -> Result<BrDecState, BrReadErr> {
        let saved = self.br.save();
        let res = (|| -> Result<BrDecState, BrReadErr> {
            let is_last = self.br.read_bits(1)? != 0;
            self.is_last = is_last;
            if is_last && self.br.read_bits(1)? != 0 {
                self.br.align_to_byte_zero()?;
                return Ok(BrDecState::Done);
            }
            let mnibbles_code = self.br.read_bits(2)?;
            if mnibbles_code == 3 {
                // Metadata block
                if self.br.read_bits(1)? != 0 {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                let mskipbytes = self.br.read_bits(2)? as usize;
                let skip_len = if mskipbytes == 0 {
                    0usize
                } else {
                    let raw = self.br.read_bits((mskipbytes * 8) as u8)? as usize;
                    if mskipbytes > 1 && (raw >> ((mskipbytes - 1) * 8)) == 0 {
                        return Err(BrReadErr::Codec(CE::InvalidData));
                    }
                    raw + 1
                };
                self.br.align_to_byte_zero()?;
                self.skip_rem = skip_len;
                return Ok(BrDecState::MetadataSkip);
            }
            let mnibbles = (mnibbles_code + 4) as usize;
            let raw_mlen = self.br.read_bits((mnibbles * 4) as u8)? as usize;
            if mnibbles > 4 && (raw_mlen >> ((mnibbles - 1) * 4)) == 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            self.meta_rem = raw_mlen + 1;
            if !is_last && self.br.read_bits(1)? != 0 {
                self.br.align_to_byte_zero()?;
                return Ok(BrDecState::Uncompressed);
            }
            Ok(BrDecState::CompressedHeader)
        })();
        if res.is_err() {
            self.br.restore(saved);
        }
        res
    }

    fn parse_compressed_header(&mut self) -> Result<(), BrReadErr> {
        loop {
            let dropped = self.br.compact();
            self.hdr_parser.bytes_consumed = self.hdr_parser.bytes_consumed.saturating_add(dropped);
            if self.hdr_parser.bytes_consumed.saturating_add(self.br.byte_pos) > MAX_HEADER_BUF {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            match &mut self.hdr_parser.phase {
                CompressedHeaderPhase::BlkL(p) => {
                    self.blk_l.step_header(p, &mut self.br, &mut self.scratch_lens)?;
                    self.hdr_parser.phase = CompressedHeaderPhase::BlkI(BlockTrackHeaderParser::NBlTypes);
                }
                CompressedHeaderPhase::BlkI(p) => {
                    self.blk_i.step_header(p, &mut self.br, &mut self.scratch_lens)?;
                    self.hdr_parser.phase = CompressedHeaderPhase::BlkD(BlockTrackHeaderParser::NBlTypes);
                }
                CompressedHeaderPhase::BlkD(p) => {
                    self.blk_d.step_header(p, &mut self.br, &mut self.scratch_lens)?;
                    self.hdr_parser.phase = CompressedHeaderPhase::NPostfixNDirect;
                }
                CompressedHeaderPhase::NPostfixNDirect => {
                    let saved = self.br.save();
                    let np_nd = (|| -> Result<(u8, usize), BrReadErr> {
                        let npostfix = self.br.read_bits(2)? as u8;
                        let ndirect = (self.br.read_bits(4)? as usize) << npostfix;
                        Ok((npostfix, ndirect))
                    })();
                    let (npostfix, ndirect) = match np_nd {
                        Ok(v) => v,
                        Err(e) => {
                            self.br.restore(saved);
                            return Err(e);
                        }
                    };
                    self.npostfix = npostfix;
                    self.ndirect = ndirect;
                    self.ctx_modes.clear();
                    self.ctx_modes.reserve(self.blk_l.num_types);
                    self.hdr_parser.phase = CompressedHeaderPhase::CtxModes;
                }
                CompressedHeaderPhase::CtxModes => {
                    while self.ctx_modes.len() < self.blk_l.num_types {
                        self.ctx_modes.push(self.br.read_bits(2)? as u8);
                    }
                    self.hdr_parser.phase = CompressedHeaderPhase::NTreesL;
                }
                CompressedHeaderPhase::NTreesL => {
                    let ntrees_l = read_nbltypes_or_ntrees(&mut self.br)?;
                    self.hdr_parser.phase = CompressedHeaderPhase::CmapL { ntrees_l, parser: ContextMapParser::new(self.blk_l.num_types * 64, ntrees_l) };
                }
                CompressedHeaderPhase::CmapL { ntrees_l, parser } => {
                    let ntl = *ntrees_l;
                    parser.step(&mut self.br, &mut self.cmap_l, &mut self.scratch_lens)?;
                    self.hdr_parser.phase = CompressedHeaderPhase::NTreesD { ntrees_l: ntl };
                }
                CompressedHeaderPhase::NTreesD { ntrees_l } => {
                    let ntl = *ntrees_l;
                    let ntrees_d = read_nbltypes_or_ntrees(&mut self.br)?;
                    self.hdr_parser.phase = CompressedHeaderPhase::CmapD { ntrees_l: ntl, ntrees_d, parser: ContextMapParser::new(self.blk_d.num_types * 4, ntrees_d) };
                }
                CompressedHeaderPhase::CmapD { ntrees_l, ntrees_d, parser } => {
                    let (ntl, ntd) = (*ntrees_l, *ntrees_d);
                    parser.step(&mut self.br, &mut self.cmap_d, &mut self.scratch_lens)?;
                    self.trees_l_len = 0;
                    if self.trees_l.len() < ntl {
                        self.trees_l.resize_with(ntl, PrefixTree::empty);
                    }
                    self.hdr_parser.phase = CompressedHeaderPhase::TreesL { ntrees_l: ntl, ntrees_d: ntd, parser: PrefixCodeParser::new(256) };
                }
                CompressedHeaderPhase::TreesL { ntrees_l, ntrees_d, parser } => {
                    let (ntl, ntd) = (*ntrees_l, *ntrees_d);
                    while self.trees_l_len < ntl {
                        parser.step(&mut self.br, &mut self.trees_l[self.trees_l_len], &mut self.scratch_lens)?;
                        self.trees_l_len += 1;
                        if self.trees_l_len < ntl {
                            *parser = PrefixCodeParser::new(256);
                        }
                    }
                    let target = self.blk_i.num_types;
                    self.trees_i_len = 0;
                    if self.trees_i.len() < target {
                        self.trees_i.resize_with(target, PrefixTree::empty);
                    }
                    self.hdr_parser.phase = CompressedHeaderPhase::TreesI { ntrees_d: ntd, parser: PrefixCodeParser::new(704) };
                }
                CompressedHeaderPhase::TreesI { ntrees_d, parser } => {
                    let ntd = *ntrees_d;
                    let target = self.blk_i.num_types;
                    while self.trees_i_len < target {
                        parser.step(&mut self.br, &mut self.trees_i[self.trees_i_len], &mut self.scratch_lens)?;
                        self.trees_i_len += 1;
                        if self.trees_i_len < target {
                            *parser = PrefixCodeParser::new(704);
                        }
                    }
                    let dist_alpha = 16 + self.ndirect + (48usize << self.npostfix);
                    self.trees_d_len = 0;
                    if self.trees_d.len() < ntd {
                        self.trees_d.resize_with(ntd, PrefixTree::empty);
                    }
                    self.hdr_parser.phase = CompressedHeaderPhase::TreesD { ntrees_d: ntd, dist_alpha, parser: PrefixCodeParser::new(dist_alpha) };
                }
                CompressedHeaderPhase::TreesD { ntrees_d, dist_alpha, parser } => {
                    let (ntd, da) = (*ntrees_d, *dist_alpha);
                    while self.trees_d_len < ntd {
                        parser.step(&mut self.br, &mut self.trees_d[self.trees_d_len], &mut self.scratch_lens)?;
                        self.trees_d_len += 1;
                        if self.trees_d_len < ntd {
                            *parser = PrefixCodeParser::new(da);
                        }
                    }
                    self.hdr_parser = CompressedHeaderParser::new();
                    return Ok(());
                }
            }
        }
    }

    fn decode_next_cmd(&mut self) -> Result<(), BrReadErr> {
        let saved = self.br.save();
        let saved_blk = (self.blk_i.cur_type, self.blk_i.prev_type, self.blk_i.rem_len);
        let res = (|| -> Result<(), BrReadErr> {
            if self.blk_i.rem_len == 0 {
                self.blk_i.switch_block(&mut self.br)?;
            }
            let iac = usize::from(self.trees_i[self.blk_i.cur_type].decode(&mut self.br)?);
            let group = iac >> 6;
            if group >= 11 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            let ins_code = INSERT_RANGE_LUT[group] + ((iac >> 3) & 7);
            let copy_code = COPY_RANGE_LUT[group] + (iac & 7);
            let ins_extra = self.br.read_bits(INSERT_EXTRA[ins_code])?;
            let copy_extra = self.br.read_bits(COPY_EXTRA[copy_code])?;
            self.blk_i.rem_len -= 1;
            self.insert_rem = (INSERT_BASE[ins_code] + ins_extra) as usize;
            self.copy_len = (COPY_BASE[copy_code] + copy_extra) as usize;
            self.use_dist0 = group < 2;
            Ok(())
        })();
        if res.is_err() {
            self.br.restore(saved);
            (self.blk_i.cur_type, self.blk_i.prev_type, self.blk_i.rem_len) = saved_blk;
        }
        res
    }

    fn decode_next_dist(&mut self, out_pos: usize) -> Result<usize, BrReadErr> {
        if self.use_dist0 {
            return Ok(self.dist_ring[self.dist_idx]);
        }
        let saved = self.br.save();
        let saved_blk = (self.blk_d.cur_type, self.blk_d.prev_type, self.blk_d.rem_len);
        let res = (|| -> Result<usize, BrReadErr> {
            if self.blk_d.rem_len == 0 {
                self.blk_d.switch_block(&mut self.br)?;
            }
            let dctx = self.copy_len.saturating_sub(2).min(3);
            let tree_idx = usize::from(self.cmap_d[self.blk_d.cur_type * 4 + dctx]);
            let dcode = usize::from(self.trees_d[tree_idx].decode(&mut self.br)?);
            let (dist, push) = if dcode < 16 {
                let r_idx = (self.dist_idx.wrapping_sub(DIST_SHORT_RING_IDX[dcode])) & 3;
                let base = self.dist_ring[r_idx] as i64;
                let d = base + i64::from(DIST_SHORT_DELTA[dcode]);
                if d <= 0 {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                (d as usize, dcode != 0)
            } else if dcode < 16 + self.ndirect {
                (dcode - 15, true)
            } else {
                let adj = dcode - 16 - self.ndirect;
                let ndistbits = 1 + (adj >> (usize::from(self.npostfix) + 1));
                if ndistbits > 24 {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
                let extra = self.br.read_bits(ndistbits as u8)? as usize;
                let hcode = adj >> usize::from(self.npostfix);
                let lcode = adj & ((1usize << self.npostfix) - 1);
                let offset = ((2 + (hcode & 1)) << ndistbits) - 4;
                let dist = ((offset + extra) << usize::from(self.npostfix)) + lcode + self.ndirect + 1;
                (dist, true)
            };
            self.blk_d.rem_len -= 1;
            let max_dist = (self.ring.total_written.saturating_add(out_pos as u64).min(self.window_size as u64)) as usize;
            if push && dist <= max_dist {
                self.push_dist_ring(dist);
            }
            Ok(dist)
        })();
        if res.is_err() {
            self.br.restore(saved);
            (self.blk_d.cur_type, self.blk_d.prev_type, self.blk_d.rem_len) = saved_blk;
        }
        res
    }

    #[inline(always)]
    fn copy_match_direct(ring: &RingWindow, op: usize, dist: usize, take: usize, output: &mut [u8]) {
        if dist <= op {
            super::DeflateDecoder::copy_match_in_output(output, op, dist, take);
        } else {
            let from_ring = dist - op;
            let ring_take = take.min(from_ring);
            ring.copy_from_history(from_ring, &mut output[op..op + ring_take]);
            let mut copied = ring_take;
            while copied < take {
                let src_pos = copied - from_ring;
                let step = dist.min(take - copied);
                output.copy_within(src_pos..src_pos + step, op + copied);
                copied += step;
            }
        }
    }

    fn pull_input(&mut self, input: &[u8], in_pos: &mut usize, max_chunk: usize) -> bool {
        let avail = input.len() - *in_pos;
        if avail == 0 {
            return false;
        }
        let dropped = self.br.compact();
        self.hdr_parser.bytes_consumed = self.hdr_parser.bytes_consumed.saturating_add(dropped);
        let take = avail.min(max_chunk);
        self.br.buf.extend_from_slice(&input[*in_pos..*in_pos + take]);
        *in_pos += take;
        true
    }
}

/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli decoder
/// with bounded circular history window and full static dictionary + transform support.
///
/// ```rust
/// use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, StreamCodec};
///
/// let mut enc = BrotliEncoder::new();
/// let mut compressed = [0u8; 64];
/// let p = enc.process(b"hello brotli", &mut compressed, true).unwrap();
/// assert!(enc.is_finished());
///
/// let mut dec = BrotliDecoder::new();
/// let mut plain = [0u8; 64];
/// let d = dec.process(&compressed[..p.produced], &mut plain, true).unwrap();
/// assert!(dec.is_finished());
/// assert_eq!(&plain[..d.produced], b"hello brotli");
/// ```
#[derive(Clone, Debug)]
pub struct BrotliDecoder {
    state: BrDecState,
    max_window_bytes: usize,
    inner: Option<Box<BrotliDecInner>>,
}

const _: () = assert!(core::mem::size_of::<BrotliDecoder>() <= 64);

impl Default for BrotliDecoder {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl BrotliDecoder {
    /// Creates a new streaming RFC 7932 Brotli decoder with the default 16 MiB maximum window.
    #[inline]
    pub fn new() -> Self {
        Self::with_max_window_bytes(DEFAULT_MAX_BROTLI_WINDOW_BYTES)
    }

    /// Creates a new streaming RFC 7932 Brotli decoder enforcing `max_window_bytes` as the upper
    /// bound on stream window allocation.
    #[inline]
    pub fn with_max_window_bytes(max_window_bytes: usize) -> Self {
        Self { state: BrDecState::StreamHeader, max_window_bytes, inner: None }
    }

    /// Returns the configured maximum history window size in bytes.
    #[inline(always)]
    pub const fn max_window_bytes(&self) -> usize {
        self.max_window_bytes
    }

    #[cold]
    #[inline(never)]
    fn alloc_inner() -> Box<BrotliDecInner> {
        Box::new(BrotliDecInner::new())
    }

    #[inline(always)]
    fn ensure_inner(&mut self) -> &mut BrotliDecInner {
        self.inner.get_or_insert_with(Self::alloc_inner)
    }
}

impl StreamCodec for BrotliDecoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if let BrDecState::Errored(e) = self.state {
            return Err(e);
        }
        if matches!(self.state, BrDecState::Done) {
            return super::check_done(input);
        }

        let max_window_bytes = self.max_window_bytes;
        let mut state = self.state;
        let inner = self.ensure_inner();
        let (mut in_pos, mut out_pos) = (0usize, 0usize);

        let res: Result<bool, CE> = (|| loop {
            match state {
                BrDecState::StreamHeader => match inner.parse_wbits(max_window_bytes) {
                    Ok(()) => state = BrDecState::MetaHeader,
                    Err(BrReadErr::NeedMore) => {
                        if !inner.pull_input(input, &mut in_pos, 64) {
                            return Ok(false);
                        }
                    }
                    Err(BrReadErr::Codec(e)) => return Err(e),
                },
                BrDecState::MetaHeader => match inner.parse_meta_header() {
                    Ok(next) => {
                        state = next;
                        if state == BrDecState::CompressedHeader {
                            inner.start_compressed_header();
                        } else if state == BrDecState::Done {
                            bail_if!(inner.br.bytes_unread() > 0 || in_pos < input.len(), CE::InvalidData);
                            return Ok(true);
                        }
                    }
                    Err(BrReadErr::NeedMore) => {
                        if !inner.pull_input(input, &mut in_pos, 64) {
                            return Ok(false);
                        }
                    }
                    Err(BrReadErr::Codec(e)) => return Err(e),
                },
                BrDecState::MetadataSkip => {
                    if inner.skip_rem == 0 {
                        if inner.is_last {
                            bail_if!(inner.br.bytes_unread() > 0 || in_pos < input.len(), CE::InvalidData);
                            state = BrDecState::Done;
                            return Ok(true);
                        }
                        state = BrDecState::MetaHeader;
                        continue;
                    }
                    inner.br.rewind_unused_bytes();
                    let from_buf = inner.br.bytes_unread().min(inner.skip_rem);
                    if from_buf > 0 {
                        inner.br.byte_pos += from_buf;
                        inner.skip_rem -= from_buf;
                        inner.br.compact();
                        continue;
                    }
                    let avail = input.len() - in_pos;
                    if avail == 0 {
                        return Ok(false);
                    }
                    let take = avail.min(inner.skip_rem);
                    in_pos += take;
                    inner.skip_rem -= take;
                }
                BrDecState::Uncompressed => {
                    if inner.meta_rem == 0 {
                        if inner.is_last {
                            bail_if!(inner.br.bytes_unread() > 0 || in_pos < input.len(), CE::InvalidData);
                            state = BrDecState::Done;
                            return Ok(true);
                        }
                        state = BrDecState::MetaHeader;
                        continue;
                    }
                    let avail_out = output.len() - out_pos;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    inner.br.rewind_unused_bytes();
                    let from_buf = inner.br.bytes_unread().min(inner.meta_rem).min(avail_out);
                    if from_buf > 0 {
                        let start = inner.br.byte_pos;
                        let src = &inner.br.buf[start..start + from_buf];
                        output[out_pos..out_pos + from_buf].copy_from_slice(src);
                        if from_buf >= 2 {
                            inner.prev2 = src[from_buf - 2];
                            inner.prev1 = src[from_buf - 1];
                        } else {
                            inner.prev2 = inner.prev1;
                            inner.prev1 = src[0];
                        }
                        inner.br.byte_pos += from_buf;
                        inner.meta_rem -= from_buf;
                        out_pos += from_buf;
                        inner.br.compact();
                        continue;
                    }
                    let avail_in = input.len() - in_pos;
                    if avail_in == 0 {
                        return Ok(false);
                    }
                    let take = avail_in.min(inner.meta_rem).min(avail_out);
                    let src = &input[in_pos..in_pos + take];
                    output[out_pos..out_pos + take].copy_from_slice(src);
                    if take >= 2 {
                        inner.prev2 = src[take - 2];
                        inner.prev1 = src[take - 1];
                    } else {
                        inner.prev2 = inner.prev1;
                        inner.prev1 = src[0];
                    }
                    in_pos += take;
                    out_pos += take;
                    inner.meta_rem -= take;
                }
                BrDecState::CompressedHeader => match inner.parse_compressed_header() {
                    Ok(()) => {
                        let _ = inner.br.compact();
                        state = BrDecState::CompressedCmd;
                    }
                    Err(BrReadErr::NeedMore) => {
                        let total_hdr_bytes = inner.hdr_parser.bytes_consumed.saturating_add(inner.br.byte_pos).saturating_add(inner.br.bytes_unread());
                        bail_if!(total_hdr_bytes >= MAX_HEADER_BUF, CE::InvalidData);
                        if !inner.pull_input(input, &mut in_pos, 16_384) {
                            return Ok(false);
                        }
                    }
                    Err(BrReadErr::Codec(e)) => return Err(e),
                },
                BrDecState::CompressedCmd => {
                    if inner.meta_rem == 0 {
                        if inner.is_last {
                            if inner.br.align_to_byte_zero().is_err() {
                                return Err(CE::InvalidData);
                            }
                            bail_if!(inner.br.bytes_unread() > 0 || in_pos < input.len(), CE::InvalidData);
                            state = BrDecState::Done;
                            return Ok(true);
                        }
                        state = BrDecState::MetaHeader;
                        continue;
                    }
                    match inner.decode_next_cmd() {
                        Ok(()) => {
                            state = if inner.insert_rem > 0 { BrDecState::CompressedLiterals } else { BrDecState::CompressedDist };
                        }
                        Err(BrReadErr::NeedMore) => {
                            if !inner.pull_input(input, &mut in_pos, 16_384) {
                                return Ok(false);
                            }
                        }
                        Err(BrReadErr::Codec(e)) => return Err(e),
                    }
                }
                BrDecState::CompressedLiterals => {
                    if inner.blk_l.num_types == 1 && inner.trees_l_len == 1 {
                        while inner.insert_rem > 0 {
                            if out_pos >= output.len() {
                                return Ok(false);
                            }
                            if inner.meta_rem == 0 {
                                return Err(CE::InvalidData);
                            }
                            let max_run = inner.insert_rem.min(output.len() - out_pos).min(inner.meta_rem);
                            let mut need_more = false;
                            let mut produced_run = 0usize;
                            {
                                let tree = &inner.trees_l[0];
                                while produced_run < max_run {
                                    match tree.decode(&mut inner.br) {
                                        Ok(sym) => {
                                            let b = sym as u8;
                                            output[out_pos + produced_run] = b;
                                            produced_run += 1;
                                        }
                                        Err(BrReadErr::NeedMore) => {
                                            need_more = true;
                                            break;
                                        }
                                        Err(BrReadErr::Codec(e)) => return Err(e),
                                    }
                                }
                            }
                            if produced_run > 0 {
                                if produced_run >= 2 {
                                    inner.prev2 = output[out_pos + produced_run - 2];
                                    inner.prev1 = output[out_pos + produced_run - 1];
                                } else {
                                    inner.prev2 = inner.prev1;
                                    inner.prev1 = output[out_pos];
                                }
                                out_pos += produced_run;
                                inner.insert_rem -= produced_run;
                                inner.meta_rem -= produced_run;
                            }
                            if need_more && !inner.pull_input(input, &mut in_pos, 16_384) {
                                return Ok(false);
                            }
                        }
                    } else {
                        while inner.insert_rem > 0 {
                            if out_pos >= output.len() {
                                return Ok(false);
                            }
                            if inner.meta_rem == 0 {
                                return Err(CE::InvalidData);
                            }
                            let saved = inner.br.save();
                            let saved_blk = (inner.blk_l.cur_type, inner.blk_l.prev_type, inner.blk_l.rem_len);
                            let lit_res = (|| -> Result<u8, BrReadErr> {
                                if inner.blk_l.rem_len == 0 {
                                    inner.blk_l.switch_block(&mut inner.br)?;
                                }
                                let mode = inner.ctx_modes[inner.blk_l.cur_type];
                                let ctx = lit_context(mode, inner.prev1, inner.prev2);
                                let tree_idx = usize::from(inner.cmap_l[inner.blk_l.cur_type * 64 + ctx]);
                                let sym = inner.trees_l[tree_idx].decode(&mut inner.br)?;
                                inner.blk_l.rem_len -= 1;
                                Ok(sym as u8)
                            })();
                            match lit_res {
                                Ok(b) => {
                                    output[out_pos] = b;
                                    out_pos += 1;
                                    inner.prev2 = inner.prev1;
                                    inner.prev1 = b;
                                    inner.insert_rem -= 1;
                                    inner.meta_rem -= 1;
                                }
                                Err(BrReadErr::NeedMore) => {
                                    inner.br.restore(saved);
                                    (inner.blk_l.cur_type, inner.blk_l.prev_type, inner.blk_l.rem_len) = saved_blk;
                                    if !inner.pull_input(input, &mut in_pos, 16_384) {
                                        return Ok(false);
                                    }
                                }
                                Err(BrReadErr::Codec(e)) => return Err(e),
                            }
                        }
                    }
                    if inner.meta_rem == 0 {
                        state = BrDecState::CompressedCmd;
                    } else {
                        state = BrDecState::CompressedDist;
                    }
                }
                BrDecState::CompressedDist => match inner.decode_next_dist(out_pos) {
                    Ok(dist) => {
                        let max_dist = (inner.ring.total_written.saturating_add(out_pos as u64).min(inner.window_size as u64)) as usize;
                        if dist <= max_dist {
                            bail_if!(inner.copy_len > inner.meta_rem, CE::InvalidData);
                            inner.copy_dist = dist;
                            state = BrDecState::CompressedCopy;
                        } else {
                            let clen = inner.copy_len;
                            bail_if!(!(DICT_MIN_LEN..=DICT_MAX_LEN).contains(&clen), CE::InvalidData);
                            let word_id = dist - max_dist - 1;
                            let nbits = DICT_SIZE_BITS[clen];
                            let nwords = 1usize << nbits;
                            let word_idx = word_id & (nwords - 1);
                            let transform_id = word_id >> nbits;
                            bail_if!(transform_id >= TRANSFORMS.len(), CE::InvalidData);
                            let off = DICT_OFFSETS[clen] + word_idx * clen;
                            let word = &DICT_DATA[off..off + clen];
                            let mut tmp = [0u8; 64];
                            let tlen = apply_dict_transform(word, transform_id, &mut tmp)?;
                            bail_if!(tlen > inner.meta_rem, CE::InvalidData);
                            inner.dict_buf = tmp;
                            inner.dict_pos = 0;
                            inner.dict_len = tlen;
                            state = BrDecState::CompressedDictEmit;
                        }
                    }
                    Err(BrReadErr::NeedMore) => {
                        if !inner.pull_input(input, &mut in_pos, 16_384) {
                            return Ok(false);
                        }
                    }
                    Err(BrReadErr::Codec(e)) => return Err(e),
                },
                BrDecState::CompressedCopy => {
                    if inner.copy_len == 0 {
                        state = BrDecState::CompressedCmd;
                        continue;
                    }
                    let avail_out = output.len() - out_pos;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = inner.copy_len.min(avail_out);
                    BrotliDecInner::copy_match_direct(&inner.ring, out_pos, inner.copy_dist, take, output);
                    if take >= 2 {
                        inner.prev2 = output[out_pos + take - 2];
                        inner.prev1 = output[out_pos + take - 1];
                    } else {
                        inner.prev2 = inner.prev1;
                        inner.prev1 = output[out_pos];
                    }
                    out_pos += take;
                    inner.copy_len -= take;
                    inner.meta_rem -= take;
                    if inner.copy_len == 0 {
                        state = BrDecState::CompressedCmd;
                    }
                }
                BrDecState::CompressedDictEmit => {
                    let rem = inner.dict_len - inner.dict_pos;
                    if rem == 0 {
                        state = BrDecState::CompressedCmd;
                        continue;
                    }
                    let avail_out = output.len() - out_pos;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = rem.min(avail_out);
                    let src = &inner.dict_buf[inner.dict_pos..inner.dict_pos + take];
                    output[out_pos..out_pos + take].copy_from_slice(src);
                    if take >= 2 {
                        inner.prev2 = src[take - 2];
                        inner.prev1 = src[take - 1];
                    } else {
                        inner.prev2 = inner.prev1;
                        inner.prev1 = src[0];
                    }
                    inner.dict_pos += take;
                    inner.meta_rem -= take;
                    out_pos += take;
                    if inner.dict_pos == inner.dict_len {
                        state = BrDecState::CompressedCmd;
                    }
                }
                BrDecState::Done => return Ok(true),
                BrDecState::Errored(e) => return Err(e),
            }
        })();

        if out_pos > 0 && !matches!(res, Ok(true)) {
            inner.ring.push_slice(&output[..out_pos]);
        }
        self.state = state;
        super::inflate::finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = BrDecState::Errored(e))
    }

    #[inline(always)]
    fn is_finished(&self) -> bool {
        matches!(self.state, BrDecState::Done)
    }

    fn reset(&mut self) {
        self.state = BrDecState::StreamHeader;
        if let Some(inner) = self.inner.as_deref_mut() {
            inner.reset();
        }
    }
}

// ============================================================================
// Streaming RFC 7932 Brotli Encoder
// ============================================================================

const BR_ENC_WIN_SIZE: usize = 65_536 - 16; // WBITS = 16 -> window_size = 65520
const BR_ENC_BLOCK_MAX: usize = 65_536;
const BR_ENC_HASH_BITS: usize = 14;
const BR_ENC_HASH_SIZE: usize = 1 << BR_ENC_HASH_BITS;
const BR_ENC_HASH_SHIFT: u32 = 32 - (BR_ENC_HASH_BITS as u32);
const BR_ENC_NO_POS: u32 = 0;

#[inline(always)]
fn br_hash4(buf: &[u8], pos: usize) -> usize {
    hash4(buf, pos, BR_ENC_HASH_SHIFT)
}

fn write_cl_fixed(bw: &mut LsbBitWriter<'_>, len: u8) {
    match len {
        0 => bw.put_bits(0b00, 2),
        1 => bw.put_bits(0b0111, 4),
        2 => bw.put_bits(0b011, 3),
        3 => bw.put_bits(0b10, 2),
        4 => bw.put_bits(0b01, 2),
        _ => bw.put_bits(0b1111, 4),
    }
}

fn write_prefix_code(bw: &mut LsbBitWriter<'_>, lens: &[u8], alphabet_size: usize) {
    let mut non_zero = [0usize; 4];
    let mut nz_count = 0usize;
    for (sym, &l) in lens[..alphabet_size].iter().enumerate() {
        if l > 0 {
            if nz_count < 4 {
                non_zero[nz_count] = sym;
            }
            nz_count += 1;
        }
    }
    let al_bits = if alphabet_size <= 1 { 0u8 } else { (usize::BITS - (alphabet_size - 1).leading_zeros()) as u8 };
    if nz_count == 0 {
        // Simple prefix code with 1 dummy symbol 0
        bw.put_bits(1, 2);
        bw.put_bits(0, 2);
        bw.put_bits(0, al_bits);
        return;
    }
    if nz_count == 1 {
        bw.put_bits(1, 2);
        bw.put_bits(0, 2);
        bw.put_bits(non_zero[0] as u32, al_bits);
        return;
    }
    if nz_count == 2 {
        bw.put_bits(1, 2);
        bw.put_bits(1, 2);
        bw.put_bits(non_zero[0] as u32, al_bits);
        bw.put_bits(non_zero[1] as u32, al_bits);
        return;
    }

    // Complex prefix code (hskip = 0)
    bw.put_bits(0, 2);
    // Find last non-zero symbol
    let mut trim_len = alphabet_size;
    while trim_len > 0 && lens[trim_len - 1] == 0 {
        trim_len -= 1;
    }
    // Simple RLE encoding of code lengths using symbols 0..=15 and 17 (zeros).
    // RFC 7932 §3.5: consecutive symbol 17 tokens accumulate into a larger repeat count,
    // so emit a literal 0 after each 17 token before starting another 17 run.
    let mut tokens = [(0u8, 0u8, 0u8); 704];
    let mut n_tokens = 0usize;
    let mut i = 0usize;
    let mut prev_was_17 = false;
    while i < trim_len {
        let l = lens[i];
        if l == 0 && !prev_was_17 {
            let mut run = 1usize;
            while i + run < trim_len && lens[i + run] == 0 && run < 10 {
                run += 1;
            }
            if run >= 3 {
                tokens[n_tokens] = (17, (run - 3) as u8, 3);
                n_tokens += 1;
                i += run;
                prev_was_17 = true;
                continue;
            }
        }
        tokens[n_tokens] = (l, 0, 0);
        n_tokens += 1;
        prev_was_17 = false;
        i += 1;
    }
    let mut cl_freqs = [0u32; 18];
    for &(sym, _, _) in &tokens[..n_tokens] {
        cl_freqs[usize::from(sym)] += 1;
    }
    let mut cl_lens = [0u8; 18];
    build_huff_lengths::<18>(&cl_freqs, 5, &mut cl_lens);
    let mut cl_codes = [0u16; 18];
    build_canonical_codes(&cl_lens, &mut cl_codes);

    let mut cl_nz = 0usize;
    for &l in &cl_lens {
        if l > 0 {
            cl_nz += 1;
        }
    }
    let mut space = 32i32;
    for &cl_sym in &CL_CODE_ORDER {
        let l = cl_lens[cl_sym];
        write_cl_fixed(bw, l);
        if l > 0 {
            space -= 32 >> l;
            if space <= 0 {
                break;
            }
        }
    }
    for &(sym, extra, nb) in &tokens[..n_tokens] {
        if cl_nz > 1 {
            let s = usize::from(sym);
            bw.put_bits(u32::from(cl_codes[s]), cl_lens[s]);
        }
        if nb > 0 {
            bw.put_bits(u32::from(extra), nb);
        }
    }
}

static INSERT_SMALL_CODE: [u8; 130] = {
    let mut lut = [0u8; 130];
    let mut v = 0usize;
    while v < 130 {
        let mut c = 0usize;
        while c + 1 < 24 && (INSERT_BASE[c + 1] as usize) <= v {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    lut
};

static COPY_SMALL_CODE: [u8; 132] = {
    let mut lut = [0u8; 132];
    let mut v = 0usize;
    while v < 132 {
        let copy = v + 2;
        let mut c = 0usize;
        while c + 1 < 24 && (COPY_BASE[c + 1] as usize) <= copy {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    lut
};

#[inline(always)]
fn find_insert_code(ins: usize) -> (usize, u32, u8) {
    let code = if ins < 130 {
        usize::from(INSERT_SMALL_CODE[ins])
    } else if ins < 2114 {
        let log2 = (usize::BITS - 1 - (ins - 66).leading_zeros()) as usize;
        10 + log2
    } else if ins < 6210 {
        21
    } else if ins < 22594 {
        22
    } else {
        23
    };
    (code, (ins - INSERT_BASE[code] as usize) as u32, INSERT_EXTRA[code])
}

#[inline(always)]
fn find_copy_code(copy: usize) -> (usize, u32, u8) {
    let adj = copy - 2;
    let code = if adj < 132 {
        usize::from(COPY_SMALL_CODE[adj])
    } else {
        let log2 = (usize::BITS - 1 - (copy - 70).leading_zeros()) as usize;
        (12 + log2).min(23)
    };
    (code, (copy - COPY_BASE[code] as usize) as u32, COPY_EXTRA[code])
}

#[inline]
fn combine_iac(ins_code: usize, copy_code: usize) -> u16 {
    let ins_grp = ins_code >> 3;
    let copy_grp = copy_code >> 3;
    // Choose a group with explicit distance (groups 2..=10)
    let group = match (ins_grp, copy_grp) {
        (0, 0) => 2,
        (0, 1) => 3,
        (1, 0) => 4,
        (1, 1) => 5,
        (0, 2) => 6,
        (2, 0) => 7,
        (1, 2) => 8,
        (2, 1) => 9,
        _ => 10,
    };
    ((group << 6) | ((ins_code & 7) << 3) | (copy_code & 7)) as u16
}

#[inline]
fn encode_br_distance(dist: usize) -> (u16, u32, u8) {
    // NPOSTFIX = 0, NDIRECT = 0: dcode >= 16
    // offset = ((2 + (hcode & 1)) << ndistbits) - 4, dist = offset + extra + 1
    let d = dist + 3;
    let nb = (usize::BITS - 1 - d.leading_zeros()) as usize - 1;
    let half = (d >> nb) & 1;
    let dcode = 16 + ((nb - 1) << 1) + half;
    let base = ((2 + half) << nb) - 3;
    let extra = (dist - base) as u32;
    (dcode as u16, extra, nb as u8)
}

#[derive(Clone, Copy, Debug)]
struct BrCmd {
    iac: u16,
    ins_len: u32,
    ins_ex: u32,
    ins_nb: u8,
    copy_ex: u32,
    copy_nb: u8,
    dcode: u16,
    dist_ex: u32,
    dist_nb: u8,
    has_copy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrEncState {
    Streaming,
    Finishing,
    Done,
}

#[derive(Clone, Debug)]
struct BrotliEncInner {
    window: Vec<u8>,
    block_start: usize,
    win_base: u32,
    out_buf: Vec<u8>,
    out_pos: usize,
    bit_buf: u64,
    bit_len: u8,
    header_emitted: bool,
    head: Vec<u32>,
    prev: Vec<u16>,
    literals: Vec<u8>,
    cmds: Vec<BrCmd>,
    comp_tmp: Vec<u8>,
}

impl BrotliEncInner {
    fn new() -> Self {
        Self {
            window: Vec::new(),
            block_start: 0,
            win_base: 1,
            out_buf: Vec::new(),
            out_pos: 0,
            bit_buf: 0,
            bit_len: 0,
            header_emitted: false,
            head: Vec::new(),
            prev: Vec::new(),
            literals: Vec::new(),
            cmds: Vec::new(),
            comp_tmp: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.window.clear();
        self.block_start = 0;
        self.win_base = 1;
        self.out_buf.clear();
        self.out_pos = 0;
        self.bit_buf = 0;
        self.bit_len = 0;
        self.header_emitted = false;
        if !self.head.is_empty() {
            self.head.fill(BR_ENC_NO_POS);
        }
        self.literals.clear();
        self.cmds.clear();
        self.comp_tmp.clear();
    }

    fn ensure_hash_tables(&mut self, use_prev: bool) {
        if self.head.is_empty() {
            self.head.resize(BR_ENC_HASH_SIZE, BR_ENC_NO_POS);
        }
        if use_prev && self.prev.is_empty() {
            self.prev.resize(BR_ENC_BLOCK_MAX, 0);
        }
    }

    #[inline(always)]
    fn put_bits(&mut self, val: u32, nbits: u8) {
        let mut bw = LsbBitWriter::from_parts(&mut self.out_buf, self.bit_buf, self.bit_len);
        bw.put_bits(val, nbits);
        (self.bit_buf, self.bit_len) = bw.into_parts_flushed();
    }

    #[inline(always)]
    fn align_zero(&mut self) {
        let mut bw = LsbBitWriter::from_parts(&mut self.out_buf, self.bit_buf, self.bit_len);
        bw.align_zero();
        (self.bit_buf, self.bit_len) = bw.into_parts();
    }

    fn ensure_stream_header(&mut self) {
        if !self.header_emitted {
            // WBITS = 16: single 0 bit
            self.put_bits(0, 1);
            self.header_emitted = true;
        }
    }

    fn emit_uncompressed_meta_from_window(&mut self) {
        let raw_len = self.window.len() - self.block_start;
        if raw_len == 0 {
            return;
        }
        self.ensure_stream_header();
        let mlen = raw_len - 1;
        let mnibbles_code = if mlen < (1 << 16) {
            0u32
        } else if mlen < (1 << 20) {
            1u32
        } else {
            2u32
        };
        let mlen_bits = ((mnibbles_code + 4) * 4) as u8;
        self.put_bits(0, 1); // ISLAST = 0
        self.put_bits(mnibbles_code, 2);
        self.put_bits(mlen as u32, mlen_bits);
        self.put_bits(1, 1); // ISUNCOMPRESSED = 1
        self.align_zero();
        self.out_buf.extend_from_slice(&self.window[self.block_start..]);
    }

    fn emit_empty_last_meta(&mut self) {
        self.ensure_stream_header();
        self.put_bits(1, 1); // ISLAST = 1
        self.put_bits(1, 1); // ISLASTEMPTY = 1
        self.align_zero();
    }

    fn emit_empty_metadata_sync(&mut self) {
        self.ensure_stream_header();
        self.put_bits(0, 1); // ISLAST = 0
        self.put_bits(3, 2); // MNIBBLES = 0 (metadata)
        self.put_bits(0, 1); // reserved = 0
        self.put_bits(0, 2); // MSKIPBYTES = 0
        self.align_zero();
    }

    fn try_emit_compressed_meta(&mut self, max_chain: usize, is_last: bool) -> bool {
        let start = self.block_start;
        let end = self.window.len();
        let raw_len = end - start;
        if raw_len < 16 {
            return false;
        }
        let use_prev = max_chain > 1;
        self.ensure_hash_tables(use_prev);
        self.literals.clear();
        self.cmds.clear();

        let win = &self.window;
        let win_base = self.win_base;
        let mask = BR_ENC_BLOCK_MAX - 1;
        let mut pos = start;
        let mut anchor = start;
        let mut misses = 0usize;
        let mut matched_bytes = 0usize;

        let mut lit_freqs = [0u32; 256];
        let mut iac_freqs = [0u32; 704];
        let mut dist_freqs = [0u32; 64];

        while pos + 4 <= end {
            let gpos = win_base + (pos as u32);
            let h = br_hash4(win, pos);
            let mut cand = self.head[h];
            self.head[h] = gpos;
            if use_prev {
                let delta = if cand >= win_base && cand < gpos && gpos - cand <= u32::from(u16::MAX) { (gpos - cand) as u16 } else { 0 };
                self.prev[pos & mask] = delta;
            }

            let mut best_len = 0usize;
            let mut best_dist = 0usize;
            let mut probes = 0usize;
            let min_cand = gpos.saturating_sub(BR_ENC_WIN_SIZE as u32).max(win_base);
            while cand >= min_cand && cand < gpos && probes < max_chain {
                let c = (cand - win_base) as usize;
                if le_u32(win, c) == le_u32(win, pos) {
                    let max_m = (end - pos).min(16_384);
                    let mlen = match_len_u64(win, c, pos, 4, max_m);
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = pos - c;
                        if best_len >= 64 {
                            break;
                        }
                    }
                }
                probes += 1;
                if !use_prev || probes >= max_chain {
                    break;
                }
                let d = self.prev[c & mask];
                if d == 0 {
                    break;
                }
                cand = cand.saturating_sub(u32::from(d));
            }

            if best_len >= 4 {
                misses = 0;
                matched_bytes += best_len;
                let ins_len = pos - anchor;
                if ins_len > 0 {
                    let lit_slice = &win[anchor..pos];
                    self.literals.extend_from_slice(lit_slice);
                    for &b in lit_slice {
                        lit_freqs[usize::from(b)] += 1;
                    }
                }
                let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
                let (copy_c, copy_ex, copy_nb) = find_copy_code(best_len);
                let iac = combine_iac(ins_c, copy_c);
                let (dcode, dist_ex, dist_nb) = encode_br_distance(best_dist);
                iac_freqs[usize::from(iac)] += 1;
                dist_freqs[usize::from(dcode)] += 1;
                self.cmds.push(BrCmd { iac, ins_len: ins_len as u32, ins_ex, ins_nb, copy_ex, copy_nb, dcode, dist_ex, dist_nb, has_copy: true });

                let insert_end = (pos + best_len).min(end.saturating_sub(3));
                let mut ip = pos + 1;
                let max_ins = pos + 3;
                while ip < insert_end && ip <= max_ins {
                    let igpos = win_base + (ip as u32);
                    let ih = br_hash4(win, ip);
                    let prev_h = self.head[ih];
                    self.head[ih] = igpos;
                    if use_prev {
                        let delta = if prev_h >= win_base && prev_h < igpos && igpos - prev_h <= u32::from(u16::MAX) { (igpos - prev_h) as u16 } else { 0 };
                        self.prev[ip & mask] = delta;
                    }
                    ip += 1;
                }
                pos += best_len;
                anchor = pos;
            } else {
                misses += 1;
                pos += 1 + (misses >> 5).min(15);
            }
        }

        // Fast bailout on incompressible blocks before building 3 Huffman tables and encoding.
        if self.cmds.is_empty() && raw_len >= 256 {
            return false;
        }
        if !self.cmds.is_empty() && matched_bytes <= self.cmds.len() * 2 + 8 && raw_len >= 256 {
            return false;
        }

        if anchor < end {
            let ins_len = end - anchor;
            let lit_slice = &win[anchor..end];
            self.literals.extend_from_slice(lit_slice);
            for &b in lit_slice {
                lit_freqs[usize::from(b)] += 1;
            }
            let (ins_c, ins_ex, ins_nb) = find_insert_code(ins_len);
            let iac = combine_iac(ins_c, 0);
            iac_freqs[usize::from(iac)] += 1;
            self.cmds.push(BrCmd { iac, ins_len: ins_len as u32, ins_ex, ins_nb, copy_ex: 0, copy_nb: 0, dcode: 0, dist_ex: 0, dist_nb: 0, has_copy: false });
        }

        let mut lit_lens = [0u8; 256];
        let mut iac_lens = [0u8; 704];
        let mut dist_lens = [0u8; 64];
        build_huff_lengths::<256>(&lit_freqs, 15, &mut lit_lens);
        build_huff_lengths::<704>(&iac_freqs, 15, &mut iac_lens);
        build_huff_lengths::<64>(&dist_freqs, 15, &mut dist_lens);
        let mut lit_codes = [0u16; 256];
        let mut iac_codes = [0u16; 704];
        let mut dist_codes = [0u16; 64];
        build_canonical_codes(&lit_lens, &mut lit_codes);
        build_canonical_codes(&iac_lens, &mut iac_codes);
        build_canonical_codes(&dist_lens, &mut dist_codes);

        let lit_nz = lit_lens.iter().filter(|&&l| l > 0).count();
        let iac_nz = iac_lens.iter().filter(|&&l| l > 0).count();
        let dist_nz = dist_lens.iter().filter(|&&l| l > 0).count();

        // Encode into reusable temporary buffer to check if it actually shrinks raw_len
        self.comp_tmp.clear();
        let mut bw = LsbBitWriter::from_parts(&mut self.comp_tmp, self.bit_buf, self.bit_len);
        if !self.header_emitted {
            bw.put_bits(0, 1); // WBITS = 16
        }

        let mlen = raw_len - 1;
        let mnibbles_code = if mlen < (1 << 16) {
            0u32
        } else if mlen < (1 << 20) {
            1u32
        } else {
            2u32
        };
        let mlen_bits = ((mnibbles_code + 4) * 4) as u8;
        bw.put_bits(u32::from(is_last), 1);
        if is_last {
            bw.put_bits(0, 1); // ISLASTEMPTY = 0
        }
        bw.put_bits(mnibbles_code, 2);
        bw.put_bits(mlen as u32, mlen_bits);
        if !is_last {
            bw.put_bits(0, 1); // ISUNCOMPRESSED = 0
        }
        // NBLTYPESL = 1, NBLTYPESI = 1, NBLTYPESD = 1
        bw.put_bits(0, 3);
        // NPOSTFIX = 0 (2 bits), NDIRECT = 0 (4 bits), Context mode 0 = LSB6 (2 bits)
        bw.put_bits(0, 8);
        // NTREESL = 1 (1 bit), NTREESD = 1 (1 bit)
        bw.put_bits(0, 2);

        write_prefix_code(&mut bw, &lit_lens, 256);
        write_prefix_code(&mut bw, &iac_lens, 704);
        write_prefix_code(&mut bw, &dist_lens, 64);

        let mut lit_idx = 0usize;
        for cmd in &self.cmds {
            if iac_nz > 1 {
                let s = usize::from(cmd.iac);
                bw.put_bits(u32::from(iac_codes[s]), iac_lens[s]);
            }
            bw.put_bits(cmd.ins_ex, cmd.ins_nb);
            bw.put_bits(cmd.copy_ex, cmd.copy_nb);
            let ins_end = lit_idx + cmd.ins_len as usize;
            if lit_nz > 1 {
                for &b in &self.literals[lit_idx..ins_end] {
                    let s = usize::from(b);
                    bw.put_bits(u32::from(lit_codes[s]), lit_lens[s]);
                }
            }
            lit_idx = ins_end;
            if cmd.has_copy {
                if dist_nz > 1 {
                    let s = usize::from(cmd.dcode);
                    bw.put_bits(u32::from(dist_codes[s]), dist_lens[s]);
                }
                bw.put_bits(cmd.dist_ex, cmd.dist_nb);
            }
        }
        if is_last {
            bw.align_zero();
        }
        let (next_bit_buf, next_bit_len) = bw.into_parts_flushed();
        if self.comp_tmp.len() >= raw_len {
            return false;
        }
        self.header_emitted = true;
        self.out_buf.extend_from_slice(&self.comp_tmp);
        self.bit_buf = next_bit_buf;
        self.bit_len = next_bit_len;
        true
    }

    fn flush_block(&mut self, level: CompressionLevel, is_last: bool) {
        let raw_len = self.window.len() - self.block_start;
        if raw_len == 0 {
            if is_last {
                self.emit_empty_last_meta();
            }
            return;
        }
        let max_chain = match level {
            CompressionLevel::None => 0,
            CompressionLevel::Fast => 1,
            CompressionLevel::Default => 4,
        };
        if max_chain > 0 && self.try_emit_compressed_meta(max_chain, is_last) {
            self.slide_window();
            return;
        }
        // Fallback: uncompressed meta-block
        self.emit_uncompressed_meta_from_window();
        if is_last {
            self.emit_empty_last_meta();
        }
        self.slide_window();
    }

    fn slide_window(&mut self) {
        let len = self.window.len();
        if len > BR_ENC_BLOCK_MAX {
            let drop_len = len - BR_ENC_BLOCK_MAX;
            self.window.copy_within(drop_len..len, 0);
            self.window.truncate(BR_ENC_BLOCK_MAX);
            self.block_start = self.window.len();
            match self.win_base.checked_add(drop_len as u32) {
                Some(nb) if nb < u32::MAX - (BR_ENC_BLOCK_MAX as u32 * 2) => {
                    self.win_base = nb;
                }
                _ => {
                    self.win_base = 1;
                    if !self.head.is_empty() {
                        self.head.fill(BR_ENC_NO_POS);
                    }
                }
            }
        } else {
            self.block_start = len;
        }
    }

    #[inline]
    fn drain_out(&mut self, output: &mut [u8], out_pos: &mut usize) {
        drain_vec_out(&mut self.out_buf, &mut self.out_pos, output, out_pos);
    }
}

/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli encoder
/// implementing [`StreamCodec`] with uncompressed and LZ77+Huffman compressed meta-blocks.
///
/// ```rust
/// use marbhttp_body::codec::{BrotliDecoder, BrotliEncoder, CompressionLevel, StreamCodec};
///
/// let mut enc = BrotliEncoder::with_level(CompressionLevel::Fast);
/// let mut wire = [0u8; 128];
/// let e = enc.process(b"brotli roundtrip!", &mut wire, true).unwrap();
/// assert!(enc.is_finished());
///
/// let mut dec = BrotliDecoder::new();
/// let mut out = [0u8; 64];
/// let d = dec.process(&wire[..e.produced], &mut out, true).unwrap();
/// assert_eq!(&out[..d.produced], b"brotli roundtrip!");
/// ```
#[derive(Clone, Debug)]
pub struct BrotliEncoder {
    state: BrEncState,
    level: CompressionLevel,
    inner: Option<Box<BrotliEncInner>>,
}

const _: () = assert!(core::mem::size_of::<BrotliEncoder>() <= 24);

impl Default for BrotliEncoder {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl BrotliEncoder {
    /// Creates a new streaming RFC 7932 Brotli encoder using [`CompressionLevel::Default`].
    #[inline]
    pub fn new() -> Self {
        Self::with_level(CompressionLevel::Default)
    }

    /// Creates a new streaming RFC 7932 Brotli encoder with the given [`CompressionLevel`].
    #[inline]
    pub fn with_level(level: CompressionLevel) -> Self {
        Self { state: BrEncState::Streaming, level, inner: None }
    }

    /// Returns the configured [`CompressionLevel`].
    #[inline(always)]
    pub const fn level(&self) -> CompressionLevel {
        self.level
    }

    #[cold]
    #[inline(never)]
    fn alloc_inner() -> Box<BrotliEncInner> {
        Box::new(BrotliEncInner::new())
    }

    #[inline(always)]
    fn ensure_inner(&mut self) -> &mut BrotliEncInner {
        self.inner.get_or_insert_with(Self::alloc_inner)
    }
}

impl StreamCodec for BrotliEncoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if matches!(self.state, BrEncState::Done) {
            return super::check_done(input);
        }
        let level = self.level;
        let mut state = self.state;
        let inner = self.ensure_inner();
        let (mut in_pos, mut out_pos) = (0usize, 0usize);

        loop {
            inner.drain_out(output, &mut out_pos);
            if inner.out_pos < inner.out_buf.len() {
                self.state = state;
                return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
            }
            match state {
                BrEncState::Streaming => {
                    if in_pos < input.len() {
                        let pending = inner.window.len() - inner.block_start;
                        let room = BR_ENC_BLOCK_MAX - pending;
                        let take = room.min(input.len() - in_pos);
                        inner.window.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if inner.window.len() - inner.block_start == BR_ENC_BLOCK_MAX && (in_pos < input.len() || !is_eof) {
                            inner.flush_block(level, false);
                        }
                        continue;
                    }
                    if is_eof {
                        inner.flush_block(level, true);
                        state = BrEncState::Finishing;
                        continue;
                    }
                    self.state = state;
                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false });
                }
                BrEncState::Finishing | BrEncState::Done => {
                    self.state = BrEncState::Done;
                    return Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true });
                }
            }
        }
    }

    fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
        if matches!(self.state, BrEncState::Done) {
            return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
        }
        let level = self.level;
        let state = self.state;
        let inner = self.ensure_inner();
        let mut out_pos = 0usize;
        if matches!(state, BrEncState::Streaming) {
            if inner.window.len() > inner.block_start {
                inner.flush_block(level, false);
            }
            if inner.bit_len != 0 {
                inner.emit_empty_metadata_sync();
            }
        }
        inner.drain_out(output, &mut out_pos);
        Ok(CodecProgress { consumed: 0, produced: out_pos, finished: inner.out_pos == inner.out_buf.len() })
    }

    #[inline(always)]
    fn is_finished(&self) -> bool {
        matches!(self.state, BrEncState::Done)
    }

    fn reset(&mut self) {
        self.state = BrEncState::Streaming;
        if let Some(inner) = self.inner.as_deref_mut() {
            inner.reset();
        }
    }
}
