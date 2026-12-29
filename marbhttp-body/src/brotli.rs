use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use marbhttp_header_secure::bail_if;

use super::{bit_rev_u16, CodecError as CE, CodecProgress, CompressionLevel, StreamCodec, DEFAULT_MAX_BROTLI_WINDOW_BYTES};

/// RFC 7932 Appendix A static dictionary (122,784 bytes).
static DICT_DATA: &[u8; 122_784] = include_bytes!("brotli_dict.bin");

const DICT_MIN_LEN: usize = 4;
const DICT_MAX_LEN: usize = 24;

static DICT_SIZE_BITS: [u8; 25] = [0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5];

static DICT_OFFSETS: [usize; 25] = [0, 0, 0, 0, 0, 4096, 9216, 21504, 35840, 44032, 53248, 63488, 74752, 87040, 93696, 100864, 104704, 106752, 108928, 113536, 115968, 118528, 119872, 121280, 122016];

/// RFC 7932 Appendix B static dictionary transforms (121 entries):
/// `(prefix, op, suffix)` where `op`:
/// `0` = Identity, `1..=9` = OmitLast(1..=9), `10` = UppercaseFirst, `11` = UppercaseAll, `12..=20` = OmitFirst(1..=9).
static TRANSFORMS: [(&[u8], u8, &[u8]); 121] = [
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
    let &(prefix, op, suffix) = TRANSFORMS.get(transform_id).ok_or(CE::InvalidData)?;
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
    bit_pos: u8,
}

impl BitBuf {
    const fn new() -> Self {
        Self { buf: Vec::new(), byte_pos: 0, bit_pos: 0 }
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.byte_pos = 0;
        self.bit_pos = 0;
    }

    #[inline(always)]
    const fn save(&self) -> (usize, u8) {
        (self.byte_pos, self.bit_pos)
    }

    #[inline(always)]
    fn restore(&mut self, saved: (usize, u8)) {
        (self.byte_pos, self.bit_pos) = saved;
    }

    #[inline(always)]
    fn bits_avail(&self) -> usize {
        if self.byte_pos >= self.buf.len() {
            0
        } else {
            (self.buf.len() - self.byte_pos) * 8 - usize::from(self.bit_pos)
        }
    }

    #[inline(always)]
    fn bytes_unread(&self) -> usize {
        self.buf.len().saturating_sub(self.byte_pos)
    }

    fn compact(&mut self) {
        if self.byte_pos == 0 {
            return;
        }
        if self.byte_pos >= self.buf.len() {
            self.buf.clear();
            self.byte_pos = 0;
        } else if self.byte_pos >= 4096 {
            self.buf.copy_within(self.byte_pos.., 0);
            self.buf.truncate(self.buf.len() - self.byte_pos);
            self.byte_pos = 0;
        }
    }

    #[inline]
    fn peek_u32(&self) -> u32 {
        let mut word = 0u64;
        let rem = self.buf.len().saturating_sub(self.byte_pos).min(5);
        let mut i = 0usize;
        while i < rem {
            word |= u64::from(self.buf[self.byte_pos + i]) << (i * 8);
            i += 1;
        }
        (word >> self.bit_pos) as u32
    }

    #[inline(always)]
    fn advance(&mut self, nbits: u8) {
        let total = usize::from(self.bit_pos) + usize::from(nbits);
        self.byte_pos += total >> 3;
        self.bit_pos = (total & 7) as u8;
    }

    #[inline(always)]
    fn read_bits(&mut self, nbits: u8) -> Result<u32, BrReadErr> {
        if nbits == 0 {
            return Ok(0);
        }
        if self.bits_avail() < usize::from(nbits) {
            return Err(BrReadErr::NeedMore);
        }
        let val = self.peek_u32() & ((1u32 << nbits) - 1);
        self.advance(nbits);
        Ok(val)
    }

    fn align_to_byte_zero(&mut self) -> Result<(), BrReadErr> {
        if self.bit_pos != 0 {
            let pad_bits = 8 - self.bit_pos;
            let pad = self.read_bits(pad_bits)?;
            if pad != 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
        }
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

    fn single(sym: u16) -> Self {
        Self { fast: Vec::new(), sub: Vec::new(), single_sym: Some(sym) }
    }

    fn build_from_lengths(lengths: &[u8]) -> Result<Self, CE> {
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
            return Ok(Self::single(last_sym));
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

        let fast_bits = usize::from(max_bits).min(BR_FAST_BITS);
        let fast_size = 1usize << fast_bits;
        let mut fast = vec![0u32; fast_size];
        let mut sub = Vec::new();
        let mut long_syms: Vec<(u16, u8, u16)> = Vec::new();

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
                    fast[p] = entry;
                    p += step;
                }
            } else {
                long_syms.push((sym as u16, len, rev));
            }
        }

        if !long_syms.is_empty() {
            let mut sub_max = [0u8; BR_FAST_SIZE];
            for &(_, len, rev) in &long_syms {
                let p = usize::from(rev) & BR_FAST_MASK;
                sub_max[p] = sub_max[p].max(len - BR_FAST_BITS as u8);
            }
            for &(sym, len, rev) in &long_syms {
                let p = usize::from(rev) & BR_FAST_MASK;
                if fast[p] == 0 {
                    let sb = sub_max[p];
                    let sub_size = 1usize << sb;
                    let sub_off = sub.len();
                    sub.resize(sub_off + sub_size, 0);
                    fast[p] = BR_SUB_FLAG | (u32::from(sb) << 24) | (sub_off as u32);
                }
                let f = fast[p];
                let sb = ((f >> 24) & 0x0F) as usize;
                let sub_off = (f & 0x00FF_FFFF) as usize;
                let sub_size = 1usize << sb;
                let entry = (u32::from(len) << 16) | u32::from(sym);
                let step = 1usize << (usize::from(len) - BR_FAST_BITS);
                let mut idx = usize::from(rev) >> BR_FAST_BITS;
                while idx < sub_size {
                    sub[sub_off + idx] = entry;
                    idx += step;
                }
            }
        }

        Ok(Self { fast, sub, single_sym: None })
    }

    #[inline(always)]
    fn decode(&self, br: &mut BitBuf) -> Result<u16, BrReadErr> {
        if let Some(sym) = self.single_sym {
            return Ok(sym);
        }
        let avail = br.bits_avail();
        if avail == 0 {
            return Err(BrReadErr::NeedMore);
        }
        let bits = br.peek_u32() as usize;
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
        if avail < usize::from(len) {
            return Err(BrReadErr::NeedMore);
        }
        br.advance(len);
        Ok((entry & 0xFFFF) as u16)
    }
}

fn read_prefix_code(br: &mut BitBuf, alphabet_size: usize) -> Result<PrefixTree, BrReadErr> {
    if alphabet_size == 0 {
        return Err(BrReadErr::Codec(CE::InvalidData));
    }
    let hskip = br.read_bits(2)?;
    if hskip == 1 {
        let nsym = (br.read_bits(2)? + 1) as usize;
        let al_bits = if alphabet_size <= 1 { 0u8 } else { (usize::BITS - (alphabet_size - 1).leading_zeros()) as u8 };
        let mut syms = [0u16; 4];
        for i in 0..nsym {
            let s = br.read_bits(al_bits)? as usize;
            if s >= alphabet_size {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            for &prev in &syms[..i] {
                if usize::from(prev) == s {
                    return Err(BrReadErr::Codec(CE::InvalidData));
                }
            }
            syms[i] = s as u16;
        }
        if nsym == 1 {
            return Ok(PrefixTree::single(syms[0]));
        }
        let mut lens = vec![0u8; alphabet_size];
        match nsym {
            2 => {
                lens[usize::from(syms[0])] = 1;
                lens[usize::from(syms[1])] = 1;
            }
            3 => {
                lens[usize::from(syms[0])] = 1;
                lens[usize::from(syms[1])] = 2;
                lens[usize::from(syms[2])] = 2;
            }
            _ => {
                let tree_select = br.read_bits(1)?;
                if tree_select == 0 {
                    for &s in &syms {
                        lens[usize::from(s)] = 2;
                    }
                } else {
                    lens[usize::from(syms[0])] = 1;
                    lens[usize::from(syms[1])] = 2;
                    lens[usize::from(syms[2])] = 3;
                    lens[usize::from(syms[3])] = 3;
                }
            }
        }
        return PrefixTree::build_from_lengths(&lens).map_err(BrReadErr::Codec);
    }

    // Complex prefix code
    let mut cl_lens = [0u8; 18];
    let mut space = 32i32;
    let mut num_cl_syms = 0usize;
    let mut single_cl = 0u8;
    for &cl_sym in &CL_CODE_ORDER[hskip as usize..18] {
        if br.bits_avail() == 0 {
            return Err(BrReadErr::NeedMore);
        }
        let peek = (br.peek_u32() & 0x0F) as usize;
        let (v, nb) = CL_FIXED_LUT[peek];
        if br.bits_avail() < usize::from(nb) {
            return Err(BrReadErr::NeedMore);
        }
        br.advance(nb);
        cl_lens[cl_sym] = v;
        if v != 0 {
            space -= 32 >> v;
            num_cl_syms += 1;
            single_cl = cl_sym as u8;
            if space <= 0 {
                break;
            }
        }
    }
    if num_cl_syms == 0 || (num_cl_syms > 1 && space != 0) {
        return Err(BrReadErr::Codec(CE::InvalidData));
    }
    let cl_tree = if num_cl_syms == 1 { PrefixTree::single(u16::from(single_cl)) } else { PrefixTree::build_from_lengths(&cl_lens)? };

    let mut lens = vec![0u8; alphabet_size];
    let mut sym = 0usize;
    let mut prev_len = 8u8;
    let mut repeat = 0usize;
    let mut repeat_code_len = 0u8;
    let mut sym_space = 32768i32;

    while sym < alphabet_size && sym_space > 0 {
        let code = cl_tree.decode(br)?;
        if code < 16 {
            let l = code as u8;
            lens[sym] = l;
            sym += 1;
            if l != 0 {
                prev_len = l;
                sym_space -= 32768 >> l;
            }
            repeat = 0;
        } else if code == 16 {
            let extra = br.read_bits(2)? as usize;
            if repeat_code_len != prev_len {
                repeat = 0;
                repeat_code_len = prev_len;
            }
            let old_repeat = repeat;
            if repeat > 0 {
                repeat = (repeat - 2) << 2;
            }
            repeat = repeat.checked_add(extra + 3).ok_or(BrReadErr::Codec(CE::InvalidData))?;
            let delta = repeat.saturating_sub(old_repeat);
            if sym + delta > alphabet_size {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            let cost = (32768i32 >> prev_len).checked_mul(delta as i32).ok_or(BrReadErr::Codec(CE::InvalidData))?;
            sym_space -= cost;
            if sym_space < 0 {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            lens[sym..sym + delta].fill(prev_len);
            sym += delta;
        } else {
            let extra = br.read_bits(3)? as usize;
            if repeat_code_len != 0 {
                repeat = 0;
                repeat_code_len = 0;
            }
            let old_repeat = repeat;
            if repeat > 0 {
                repeat = (repeat - 2) << 3;
            }
            repeat = repeat.checked_add(extra + 3).ok_or(BrReadErr::Codec(CE::InvalidData))?;
            let delta = repeat.saturating_sub(old_repeat);
            if sym + delta > alphabet_size {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            sym += delta;
        }
    }
    if sym_space != 0 {
        return Err(BrReadErr::Codec(CE::InvalidData));
    }
    PrefixTree::build_from_lengths(&lens).map_err(BrReadErr::Codec)
}

fn read_nbltypes_or_ntrees(br: &mut BitBuf) -> Result<usize, BrReadErr> {
    if br.read_bits(1)? == 0 {
        return Ok(1);
    }
    let nbits = br.read_bits(3)? as u8;
    if nbits == 0 {
        return Ok(2);
    }
    let extra = br.read_bits(nbits)? as usize;
    Ok((1usize << nbits) + extra + 1)
}

fn read_block_len(br: &mut BitBuf, tree: &PrefixTree) -> Result<u32, BrReadErr> {
    let code = usize::from(tree.decode(br)?);
    if code >= BLEN_BASE.len() {
        return Err(BrReadErr::Codec(CE::InvalidData));
    }
    let extra = br.read_bits(BLEN_EXTRA[code])?;
    Ok(BLEN_BASE[code] + extra)
}

fn read_context_map(br: &mut BitBuf, map_size: usize, num_trees: usize) -> Result<Vec<u8>, BrReadErr> {
    if num_trees <= 1 {
        return Ok(vec![0u8; map_size]);
    }
    let use_rle = br.read_bits(1)? != 0;
    let max_rle = if use_rle { (br.read_bits(4)? + 1) as usize } else { 0usize };
    let tree = read_prefix_code(br, num_trees + max_rle)?;
    let mut map = Vec::with_capacity(map_size);
    while map.len() < map_size {
        let sym = usize::from(tree.decode(br)?);
        if sym == 0 {
            map.push(0);
        } else if sym <= max_rle {
            let run = (1usize << sym) + br.read_bits(sym as u8)? as usize;
            if map.len() + run > map_size {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            map.resize(map.len() + run, 0);
        } else {
            let val = sym - max_rle;
            if val >= num_trees {
                return Err(BrReadErr::Codec(CE::InvalidData));
            }
            map.push(val as u8);
        }
    }
    let imtf = br.read_bits(1)? != 0;
    if imtf {
        let mut mtf = [0u8; 256];
        for (i, slot) in mtf.iter_mut().enumerate() {
            *slot = i as u8;
        }
        for entry in &mut map {
            let idx = usize::from(*entry);
            let val = mtf[idx];
            *entry = val;
            if idx > 0 {
                mtf.copy_within(0..idx, 1);
                mtf[0] = val;
            }
        }
    }
    Ok(map)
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

    fn read_header(&mut self, br: &mut BitBuf) -> Result<(), BrReadErr> {
        let n = read_nbltypes_or_ntrees(br)?;
        self.num_types = n;
        self.cur_type = 0;
        self.prev_type = 1;
        if n >= 2 {
            self.type_tree = read_prefix_code(br, n + 2)?;
            self.len_tree = read_prefix_code(br, 26)?;
            self.rem_len = read_block_len(br, &self.len_tree)?;
        } else {
            self.rem_len = 1 << 24;
        }
        Ok(())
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

#[derive(Clone, Debug)]
struct BrotliRing {
    buf: Vec<u8>,
    cap: usize,
    head: usize,
    total_written: u64,
}

impl BrotliRing {
    const fn new() -> Self {
        Self { buf: Vec::new(), cap: 0, head: 0, total_written: 0 }
    }

    fn reset(&mut self, cap: usize) {
        self.buf.clear();
        self.cap = cap;
        self.head = 0;
        self.total_written = 0;
    }

    #[inline(always)]
    fn push_byte(&mut self, b: u8) {
        self.total_written = self.total_written.saturating_add(1);
        let cap = self.cap;
        if cap == 0 {
            return;
        }
        if self.buf.len() < cap {
            self.buf.push(b);
            self.head = if self.buf.len() == cap { 0 } else { self.buf.len() };
        } else {
            self.buf[self.head] = b;
            self.head += 1;
            if self.head == cap {
                self.head = 0;
            }
        }
    }

    fn push_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_written = self.total_written.saturating_add(data.len() as u64);
        let cap = self.cap;
        if cap == 0 {
            return;
        }
        if data.len() >= cap {
            let tail = &data[data.len() - cap..];
            if self.buf.len() < cap {
                self.buf.clear();
                self.buf.extend_from_slice(tail);
            } else {
                self.buf.copy_from_slice(tail);
            }
            self.head = 0;
            return;
        }
        if self.buf.len() < cap {
            let room = cap - self.buf.len();
            if data.len() <= room {
                self.buf.extend_from_slice(data);
                self.head = if self.buf.len() == cap { 0 } else { self.buf.len() };
                return;
            }
            self.buf.extend_from_slice(&data[..room]);
            let rest = &data[room..];
            self.buf[..rest.len()].copy_from_slice(rest);
            self.head = rest.len();
            return;
        }
        let first = (cap - self.head).min(data.len());
        self.buf[self.head..self.head + first].copy_from_slice(&data[..first]);
        let rem = data.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&data[first..]);
            self.head = rem;
        } else {
            self.head += first;
            if self.head == cap {
                self.head = 0;
            }
        }
    }

    #[inline(always)]
    fn byte_at_distance(&self, dist: usize) -> u8 {
        let len = self.buf.len();
        let idx = if self.head >= dist { self.head - dist } else { len + self.head - dist };
        self.buf[idx]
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
    ring: BrotliRing,
    window_size: usize,
    is_last: bool,
    meta_rem: usize,
    skip_rem: usize,
    dist_ring: [usize; 4],
    dist_idx: usize,
    prev1: u8,
    prev2: u8,
    // Compressed meta-block state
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
            ring: BrotliRing::new(),
            window_size: 0,
            is_last: false,
            meta_rem: 0,
            skip_rem: 0,
            dist_ring: [16, 15, 11, 4],
            dist_idx: 3,
            prev1: 0,
            prev2: 0,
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
        self.insert_rem = 0;
        self.copy_len = 0;
        self.use_dist0 = false;
        self.copy_dist = 0;
        self.dict_pos = 0;
        self.dict_len = 0;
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
        let saved = self.br.save();
        let res = (|| -> Result<(), BrReadErr> {
            self.blk_l.read_header(&mut self.br)?;
            self.blk_i.read_header(&mut self.br)?;
            self.blk_d.read_header(&mut self.br)?;

            let npostfix = self.br.read_bits(2)? as u8;
            let ndirect = (self.br.read_bits(4)? as usize) << npostfix;
            self.npostfix = npostfix;
            self.ndirect = ndirect;

            self.ctx_modes.clear();
            for _ in 0..self.blk_l.num_types {
                self.ctx_modes.push(self.br.read_bits(2)? as u8);
            }

            let ntrees_l = read_nbltypes_or_ntrees(&mut self.br)?;
            self.cmap_l = read_context_map(&mut self.br, self.blk_l.num_types * 64, ntrees_l)?;
            let ntrees_d = read_nbltypes_or_ntrees(&mut self.br)?;
            self.cmap_d = read_context_map(&mut self.br, self.blk_d.num_types * 4, ntrees_d)?;

            self.trees_l.clear();
            for _ in 0..ntrees_l {
                self.trees_l.push(read_prefix_code(&mut self.br, 256)?);
            }
            self.trees_i.clear();
            for _ in 0..self.blk_i.num_types {
                self.trees_i.push(read_prefix_code(&mut self.br, 704)?);
            }
            let dist_alpha = 16 + ndirect + (48usize << npostfix);
            self.trees_d.clear();
            for _ in 0..ntrees_d {
                self.trees_d.push(read_prefix_code(&mut self.br, dist_alpha)?);
            }
            Ok(())
        })();
        if res.is_err() {
            self.br.restore(saved);
        }
        res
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

    fn decode_next_dist(&mut self) -> Result<usize, BrReadErr> {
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
            let max_dist = (self.ring.total_written.min(self.window_size as u64)) as usize;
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

    fn pull_input(&mut self, input: &[u8], in_pos: &mut usize, max_chunk: usize) -> bool {
        let avail = input.len() - *in_pos;
        if avail == 0 {
            return false;
        }
        self.br.compact();
        let take = avail.min(max_chunk);
        self.br.buf.extend_from_slice(&input[*in_pos..*in_pos + take]);
        *in_pos += take;
        true
    }
}

/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli decoder
/// with bounded circular history window and full static dictionary + transform support.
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
            return super::check_done(input).inspect_err(|&e| self.state = BrDecState::Errored(e));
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
                        if state == BrDecState::Done {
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
                        state = BrDecState::MetaHeader;
                        continue;
                    }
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
                    let from_buf = inner.br.bytes_unread().min(inner.meta_rem).min(avail_out);
                    if from_buf > 0 {
                        let start = inner.br.byte_pos;
                        let src = &inner.br.buf[start..start + from_buf];
                        output[out_pos..out_pos + from_buf].copy_from_slice(src);
                        inner.ring.push_slice(src);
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
                    inner.ring.push_slice(src);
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
                        inner.br.compact();
                        state = BrDecState::CompressedCmd;
                    }
                    Err(BrReadErr::NeedMore) => {
                        bail_if!(inner.br.bytes_unread() >= MAX_HEADER_BUF, CE::InvalidData);
                        if !inner.pull_input(input, &mut in_pos, 1024) {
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
                            if !inner.pull_input(input, &mut in_pos, 1024) {
                                return Ok(false);
                            }
                        }
                        Err(BrReadErr::Codec(e)) => return Err(e),
                    }
                }
                BrDecState::CompressedLiterals => {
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
                                inner.ring.push_byte(b);
                                inner.prev2 = inner.prev1;
                                inner.prev1 = b;
                                inner.insert_rem -= 1;
                                inner.meta_rem -= 1;
                            }
                            Err(BrReadErr::NeedMore) => {
                                inner.br.restore(saved);
                                (inner.blk_l.cur_type, inner.blk_l.prev_type, inner.blk_l.rem_len) = saved_blk;
                                if !inner.pull_input(input, &mut in_pos, 1024) {
                                    return Ok(false);
                                }
                            }
                            Err(BrReadErr::Codec(e)) => return Err(e),
                        }
                    }
                    if inner.meta_rem == 0 {
                        state = BrDecState::CompressedCmd;
                    } else {
                        state = BrDecState::CompressedDist;
                    }
                }
                BrDecState::CompressedDist => match inner.decode_next_dist() {
                    Ok(dist) => {
                        let max_dist = (inner.ring.total_written.min(inner.window_size as u64)) as usize;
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
                        if !inner.pull_input(input, &mut in_pos, 1024) {
                            return Ok(false);
                        }
                    }
                    Err(BrReadErr::Codec(e)) => return Err(e),
                },
                BrDecState::CompressedCopy => {
                    while inner.copy_len > 0 {
                        if out_pos >= output.len() {
                            return Ok(false);
                        }
                        let b = inner.ring.byte_at_distance(inner.copy_dist);
                        output[out_pos] = b;
                        out_pos += 1;
                        inner.ring.push_byte(b);
                        inner.prev2 = inner.prev1;
                        inner.prev1 = b;
                        inner.copy_len -= 1;
                        inner.meta_rem -= 1;
                    }
                    state = BrDecState::CompressedCmd;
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
                    inner.ring.push_slice(src);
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
const BR_ENC_NO_POS: u32 = u32::MAX;

#[inline(always)]
fn br_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline(always)]
fn br_hash4(buf: &[u8], pos: usize) -> usize {
    (br_le_u32(buf, pos).wrapping_mul(0x9E37_79B1) >> BR_ENC_HASH_SHIFT) as usize
}

struct BrBitWriter<'a> {
    out: &'a mut Vec<u8>,
    bit_buf: u64,
    bit_len: u8,
}

impl<'a> BrBitWriter<'a> {
    #[inline(always)]
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self { out, bit_buf: 0, bit_len: 0 }
    }

    #[inline(always)]
    fn put_bits(&mut self, val: u32, nbits: u8) {
        if nbits == 0 {
            return;
        }
        let mask = if nbits >= 32 { u64::from(u32::MAX) } else { (1u64 << nbits) - 1 };
        self.bit_buf |= (u64::from(val) & mask) << self.bit_len;
        self.bit_len += nbits;
        while self.bit_len >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_len -= 8;
        }
    }

    #[inline(always)]
    fn align_zero(&mut self) {
        if self.bit_len > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_len = 0;
        }
    }
}

fn build_br_huff_lengths(freqs: &[u32], max_bits: u8, lens: &mut [u8]) {
    let n = freqs.len();
    lens[..n].fill(0);
    let mut syms: Vec<(u32, usize)> = Vec::new();
    for (i, &f) in freqs.iter().enumerate() {
        if f > 0 {
            syms.push((f, i));
        }
    }
    if syms.is_empty() {
        return;
    }
    if syms.len() == 1 {
        lens[syms[0].1] = 1;
        return;
    }
    // Sort ascending by frequency (tie-break by symbol index)
    syms.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let m = syms.len();
    // Standard two-queue Huffman tree construction
    let mut parent = vec![0usize; 2 * m - 1];
    let mut weight = vec![0u64; 2 * m - 1];
    for (i, &(f, _)) in syms.iter().enumerate() {
        weight[i] = u64::from(f);
    }
    let mut leaf = 0usize;
    let mut internal = m;
    for next_node in m..(2 * m - 1) {
        let mut pick = [0usize; 2];
        for slot in &mut pick {
            if leaf < m && (internal >= next_node || weight[leaf] <= weight[internal]) {
                *slot = leaf;
                leaf += 1;
            } else {
                *slot = internal;
                internal += 1;
            }
        }
        weight[next_node] = weight[pick[0]] + weight[pick[1]];
        parent[pick[0]] = next_node;
        parent[pick[1]] = next_node;
    }
    let mut depth = vec![0u8; 2 * m - 1];
    let mut i = 2 * m - 2;
    while i > 0 {
        i -= 1;
        depth[i] = depth[parent[i]].saturating_add(1);
    }
    let mut bl_count = [0i32; 32];
    for d_ref in depth.iter_mut().take(m) {
        let d = (*d_ref).min(max_bits);
        *d_ref = d;
        bl_count[usize::from(d)] += 1;
    }
    // Kraft-sum length limiting (package-merge / overflow redistribution)
    let mut kraft: i64 = 0;
    let target = 1i64 << max_bits;
    for (b, &cnt) in bl_count.iter().enumerate().take(usize::from(max_bits) + 1).skip(1) {
        kraft += i64::from(cnt) << (usize::from(max_bits) - b);
    }
    while kraft > target {
        let mut b = usize::from(max_bits) - 1;
        while b > 0 && bl_count[b] == 0 {
            b -= 1;
        }
        if b == 0 {
            break;
        }
        bl_count[b] -= 1;
        bl_count[b + 1] += 1;
        kraft -= 1i64 << (usize::from(max_bits) - b - 1);
    }
    while kraft < target {
        let mut moved = false;
        for b in 2..=usize::from(max_bits) {
            let gain = 1i64 << (usize::from(max_bits) - b);
            if bl_count[b] > 0 && kraft + gain <= target {
                bl_count[b] -= 1;
                bl_count[b - 1] += 1;
                kraft += gain;
                moved = true;
                break;
            }
        }
        if !moved {
            break;
        }
    }
    // Assign lengths: highest-frequency symbols get shortest codes
    let mut sym_idx = m;
    for (b, &cnt_i32) in bl_count.iter().enumerate().take(usize::from(max_bits) + 1).skip(1) {
        let cnt = cnt_i32.max(0) as usize;
        for _ in 0..cnt {
            if sym_idx == 0 {
                break;
            }
            sym_idx -= 1;
            lens[syms[sym_idx].1] = b as u8;
        }
    }
}

fn build_br_canonical_codes(lens: &[u8], codes: &mut [u16]) {
    let mut counts = [0u16; 16];
    for &l in lens {
        if l > 0 {
            counts[usize::from(l)] += 1;
        }
    }
    let mut next_code = [0u16; 16];
    let mut code = 0u16;
    for b in 1..=15 {
        next_code[b] = code;
        code = code.wrapping_add(counts[b]) << 1;
    }
    for (sym, &l) in lens.iter().enumerate() {
        if l > 0 {
            let c = next_code[usize::from(l)];
            next_code[usize::from(l)] += 1;
            codes[sym] = bit_rev_u16(c, l);
        } else {
            codes[sym] = 0;
        }
    }
}

fn write_cl_fixed(bw: &mut BrBitWriter<'_>, len: u8) {
    match len {
        0 => bw.put_bits(0b00, 2),
        1 => bw.put_bits(0b0111, 4),
        2 => bw.put_bits(0b011, 3),
        3 => bw.put_bits(0b10, 2),
        4 => bw.put_bits(0b01, 2),
        _ => bw.put_bits(0b1111, 4),
    }
}

fn write_prefix_code(bw: &mut BrBitWriter<'_>, lens: &[u8], alphabet_size: usize) {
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
    let mut tokens: Vec<(u8, u8, u8)> = Vec::with_capacity(trim_len);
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
                tokens.push((17, (run - 3) as u8, 3));
                i += run;
                prev_was_17 = true;
                continue;
            }
        }
        tokens.push((l, 0, 0));
        prev_was_17 = false;
        i += 1;
    }
    let mut cl_freqs = [0u32; 18];
    for &(sym, _, _) in &tokens {
        cl_freqs[usize::from(sym)] += 1;
    }
    let mut cl_lens = [0u8; 18];
    build_br_huff_lengths(&cl_freqs, 5, &mut cl_lens);
    let mut cl_codes = [0u16; 18];
    build_br_canonical_codes(&cl_lens, &mut cl_codes);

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
    for &(sym, extra, nb) in &tokens {
        if cl_nz > 1 {
            let s = usize::from(sym);
            bw.put_bits(u32::from(cl_codes[s]), cl_lens[s]);
        }
        if nb > 0 {
            bw.put_bits(u32::from(extra), nb);
        }
    }
}

#[inline]
fn find_insert_code(ins: usize) -> (usize, u32, u8) {
    let mut code = 0usize;
    while code + 1 < INSERT_BASE.len() && (INSERT_BASE[code + 1] as usize) <= ins {
        code += 1;
    }
    (code, (ins - INSERT_BASE[code] as usize) as u32, INSERT_EXTRA[code])
}

#[inline]
fn find_copy_code(copy: usize) -> (usize, u32, u8) {
    let mut code = 0usize;
    while code + 1 < COPY_BASE.len() && (COPY_BASE[code + 1] as usize) <= copy {
        code += 1;
    }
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
    out_buf: Vec<u8>,
    out_pos: usize,
    bit_buf: u64,
    bit_len: u8,
    header_emitted: bool,
    head: Vec<u32>,
    prev: Vec<u32>,
    literals: Vec<u8>,
    cmds: Vec<BrCmd>,
}

impl BrotliEncInner {
    fn new() -> Self {
        Self { window: Vec::new(), block_start: 0, out_buf: Vec::new(), out_pos: 0, bit_buf: 0, bit_len: 0, header_emitted: false, head: Vec::new(), prev: Vec::new(), literals: Vec::new(), cmds: Vec::new() }
    }

    fn reset(&mut self) {
        self.window.clear();
        self.block_start = 0;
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
    }

    fn ensure_hash_tables(&mut self) {
        if self.head.is_empty() {
            self.head.resize(BR_ENC_HASH_SIZE, BR_ENC_NO_POS);
            self.prev.resize(BR_ENC_BLOCK_MAX, BR_ENC_NO_POS);
        }
    }

    #[inline(always)]
    fn put_bits(&mut self, val: u32, nbits: u8) {
        if nbits == 0 {
            return;
        }
        let mask = if nbits >= 32 { u64::from(u32::MAX) } else { (1u64 << nbits) - 1 };
        self.bit_buf |= (u64::from(val) & mask) << self.bit_len;
        self.bit_len += nbits;
        while self.bit_len >= 8 {
            self.out_buf.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_len -= 8;
        }
    }

    #[inline(always)]
    fn align_zero(&mut self) {
        if self.bit_len > 0 {
            self.out_buf.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_len = 0;
        }
    }

    fn ensure_stream_header(&mut self) {
        if !self.header_emitted {
            // WBITS = 16: single 0 bit
            self.put_bits(0, 1);
            self.header_emitted = true;
        }
    }

    fn emit_uncompressed_meta(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.ensure_stream_header();
        let mlen = data.len() - 1;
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
        self.out_buf.extend_from_slice(data);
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
        self.ensure_hash_tables();
        self.literals.clear();
        self.cmds.clear();

        let win = &self.window;
        let mask = BR_ENC_BLOCK_MAX - 1;
        let mut pos = start;
        let mut anchor = start;

        let mut lit_freqs = [0u32; 256];
        let mut iac_freqs = [0u32; 704];
        let mut dist_freqs = [0u32; 64];

        while pos + 4 <= end {
            let h = br_hash4(win, pos);
            let mut cand = self.head[h];
            self.prev[pos & mask] = cand;
            self.head[h] = pos as u32;

            let mut best_len = 0usize;
            let mut best_dist = 0usize;
            let mut probes = 0usize;
            let min_cand = pos.saturating_sub(BR_ENC_WIN_SIZE);
            while cand != BR_ENC_NO_POS && probes < max_chain {
                let c = cand as usize;
                if c < min_cand || c >= pos {
                    break;
                }
                if br_le_u32(win, c) == br_le_u32(win, pos) {
                    let mut mlen = 4usize;
                    let max_m = (end - pos).min(16_384);
                    while mlen < max_m && win[c + mlen] == win[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = pos - c;
                        if best_len >= 64 {
                            break;
                        }
                    }
                }
                let next = self.prev[c & mask];
                if next == cand {
                    break;
                }
                cand = next;
                probes += 1;
            }

            if best_len >= 4 {
                let ins_len = pos - anchor;
                for &b in &win[anchor..pos] {
                    self.literals.push(b);
                    lit_freqs[usize::from(b)] += 1;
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
                    let ih = br_hash4(win, ip);
                    self.prev[ip & mask] = self.head[ih];
                    self.head[ih] = ip as u32;
                    ip += 1;
                }
                pos += best_len;
                anchor = pos;
            } else {
                pos += 1;
            }
        }

        if anchor < end {
            let ins_len = end - anchor;
            for &b in &win[anchor..end] {
                self.literals.push(b);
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
        build_br_huff_lengths(&lit_freqs, 15, &mut lit_lens);
        build_br_huff_lengths(&iac_freqs, 15, &mut iac_lens);
        build_br_huff_lengths(&dist_freqs, 15, &mut dist_lens);
        let mut lit_codes = [0u16; 256];
        let mut iac_codes = [0u16; 704];
        let mut dist_codes = [0u16; 64];
        build_br_canonical_codes(&lit_lens, &mut lit_codes);
        build_br_canonical_codes(&iac_lens, &mut iac_codes);
        build_br_canonical_codes(&dist_lens, &mut dist_codes);

        let lit_nz = lit_lens.iter().filter(|&&l| l > 0).count();
        let iac_nz = iac_lens.iter().filter(|&&l| l > 0).count();
        let dist_nz = dist_lens.iter().filter(|&&l| l > 0).count();

        // Encode into a temporary buffer to check if it actually shrinks raw_len
        let mut tmp = Vec::with_capacity(raw_len);
        let mut bw = BrBitWriter::new(&mut tmp);
        // Preserve current partial bits
        bw.bit_buf = self.bit_buf;
        bw.bit_len = self.bit_len;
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
        let next_bit_buf = bw.bit_buf;
        let next_bit_len = bw.bit_len;
        if tmp.len() >= raw_len {
            return false;
        }
        self.header_emitted = true;
        self.out_buf.extend_from_slice(&tmp);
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
        let raw = self.window[self.block_start..].to_vec();
        self.emit_uncompressed_meta(&raw);
        if is_last {
            self.emit_empty_last_meta();
        }
        self.slide_window();
    }

    fn slide_window(&mut self) {
        if self.window.len() >= 2 * BR_ENC_BLOCK_MAX {
            let drop = BR_ENC_BLOCK_MAX;
            self.window.copy_within(drop.., 0);
            self.window.truncate(self.window.len() - drop);
            if !self.head.is_empty() {
                let drop_u32 = drop as u32;
                for h in &mut self.head {
                    *h = if *h != BR_ENC_NO_POS && *h >= drop_u32 { *h - drop_u32 } else { BR_ENC_NO_POS };
                }
                for p in &mut self.prev {
                    *p = if *p != BR_ENC_NO_POS && *p >= drop_u32 { *p - drop_u32 } else { BR_ENC_NO_POS };
                }
            }
        }
        self.block_start = self.window.len();
    }

    #[inline]
    fn drain_out(&mut self, output: &mut [u8], out_pos: &mut usize) {
        let avail = self.out_buf.len() - self.out_pos;
        if avail == 0 || *out_pos >= output.len() {
            return;
        }
        let take = avail.min(output.len() - *out_pos);
        output[*out_pos..*out_pos + take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        *out_pos += take;
        self.out_pos += take;
        if self.out_pos == self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        }
    }
}

/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 7932 Brotli encoder
/// implementing [`StreamCodec`] with uncompressed and LZ77+Huffman compressed meta-blocks.
#[derive(Clone, Debug)]
pub struct BrotliEncoder {
    state: BrEncState,
    level: CompressionLevel,
    inner: Option<Box<BrotliEncInner>>,
}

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
        if matches!(state, BrEncState::Streaming) && inner.window.len() > inner.block_start {
            inner.flush_block(level, false);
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
