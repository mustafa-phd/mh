use alloc::boxed::Box;
use alloc::vec::Vec;

use marbhttp_header_secure::bail_if;

use super::{CodecError as CE, CodecProgress, StreamCodec, DEFAULT_MAX_ZSTD_WINDOW_BYTES};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const SKIPPABLE_MAGIC_MASK: u32 = 0xFFFF_FFF0;
const SKIPPABLE_MAGIC_BASE: u32 = 0x184D_2A50;
const MAX_BLOCK_SIZE: usize = 128 * 1024;
const MAX_HUFF_BITS: u8 = 11;
const MAX_LL_LOG: u8 = 9;
const MAX_OF_LOG: u8 = 8;
const MAX_ML_LOG: u8 = 9;
const MAX_WEIGHT_FSE_LOG: u8 = 6;

const LL_BASE: [u32; 36] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
const LL_BITS: [u8; 36] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387,
    32771, 65539,
];
const ML_BITS: [u8; 53] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

const PREDEF_LL_DIST: [i16; 36] = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];
const PREDEF_ML_DIST: [i16; 53] = [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1];
const PREDEF_OF_DIST: [i16; 29] = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];

const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline(always)]
const fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(PRIME64_2)).rotate_left(31).wrapping_mul(PRIME64_1)
}

#[inline(always)]
const fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
    (acc ^ xxh64_round(0, val)).wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

#[derive(Clone, Debug)]
struct XxHash64 {
    total_len: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    mem: [u8; 32],
    mem_len: usize,
}

impl XxHash64 {
    #[inline(always)]
    const fn new() -> Self {
        Self { total_len: 0, v1: PRIME64_1.wrapping_add(PRIME64_2), v2: PRIME64_2, v3: 0, v4: 0u64.wrapping_sub(PRIME64_1), mem: [0u8; 32], mem_len: 0 }
    }

    #[inline(always)]
    fn reset(&mut self) {
        *self = Self::new();
    }

    #[inline(always)]
    fn consume_stripe(&mut self, stripe: &[u8; 32]) {
        let k1 = u64::from_le_bytes([stripe[0], stripe[1], stripe[2], stripe[3], stripe[4], stripe[5], stripe[6], stripe[7]]);
        let k2 = u64::from_le_bytes([stripe[8], stripe[9], stripe[10], stripe[11], stripe[12], stripe[13], stripe[14], stripe[15]]);
        let k3 = u64::from_le_bytes([stripe[16], stripe[17], stripe[18], stripe[19], stripe[20], stripe[21], stripe[22], stripe[23]]);
        let k4 = u64::from_le_bytes([stripe[24], stripe[25], stripe[26], stripe[27], stripe[28], stripe[29], stripe[30], stripe[31]]);
        self.v1 = xxh64_round(self.v1, k1);
        self.v2 = xxh64_round(self.v2, k2);
        self.v3 = xxh64_round(self.v3, k3);
        self.v4 = xxh64_round(self.v4, k4);
    }

    fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.mem_len > 0 {
            let need = 32 - self.mem_len;
            if data.len() < need {
                self.mem[self.mem_len..self.mem_len + data.len()].copy_from_slice(data);
                self.mem_len += data.len();
                return;
            }
            self.mem[self.mem_len..32].copy_from_slice(&data[..need]);
            let stripe = self.mem;
            self.consume_stripe(&stripe);
            self.mem_len = 0;
            data = &data[need..];
        }
        let (stripes, rem) = data.as_chunks::<32>();
        for stripe in stripes {
            self.consume_stripe(stripe);
        }
        if !rem.is_empty() {
            self.mem[..rem.len()].copy_from_slice(rem);
            self.mem_len = rem.len();
        }
    }

    fn digest_u32(&self) -> u32 {
        let mut h = if self.total_len >= 32 {
            let mut acc = self.v1.rotate_left(1).wrapping_add(self.v2.rotate_left(7)).wrapping_add(self.v3.rotate_left(12)).wrapping_add(self.v4.rotate_left(18));
            acc = xxh64_merge_round(acc, self.v1);
            acc = xxh64_merge_round(acc, self.v2);
            acc = xxh64_merge_round(acc, self.v3);
            xxh64_merge_round(acc, self.v4)
        } else {
            PRIME64_5
        };
        h = h.wrapping_add(self.total_len);
        let mut p = 0usize;
        let rem = &self.mem[..self.mem_len];
        while p + 8 <= rem.len() {
            let k1 = u64::from_le_bytes([rem[p], rem[p + 1], rem[p + 2], rem[p + 3], rem[p + 4], rem[p + 5], rem[p + 6], rem[p + 7]]);
            h ^= xxh64_round(0, k1);
            h = h.rotate_left(27).wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4);
            p += 8;
        }
        if p + 4 <= rem.len() {
            let k1 = u64::from(u32::from_le_bytes([rem[p], rem[p + 1], rem[p + 2], rem[p + 3]]));
            h ^= k1.wrapping_mul(PRIME64_1);
            h = h.rotate_left(23).wrapping_mul(PRIME64_2).wrapping_add(PRIME64_3);
            p += 4;
        }
        while p < rem.len() {
            h ^= u64::from(rem[p]).wrapping_mul(PRIME64_5);
            h = h.rotate_left(11).wrapping_mul(PRIME64_1);
            p += 1;
        }
        h ^= h >> 33;
        h = h.wrapping_mul(PRIME64_2);
        h ^= h >> 29;
        h = h.wrapping_mul(PRIME64_3);
        h ^= h >> 32;
        h as u32
    }
}

/// Bounded circular history window that grows lazily up to `cap`.
#[derive(Clone, Debug)]
struct RingWindow {
    buf: Vec<u8>,
    cap: usize,
    head: usize,
    total_written: u64,
}

impl RingWindow {
    #[inline]
    const fn new() -> Self {
        Self { buf: Vec::new(), cap: 0, head: 0, total_written: 0 }
    }

    #[inline]
    fn reset_frame(&mut self, cap: usize) {
        self.buf.clear();
        self.cap = cap;
        self.head = 0;
        self.total_written = 0;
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
                self.buf[..cap].copy_from_slice(tail);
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

    fn push_repeated(&mut self, byte: u8, count: usize) {
        if count == 0 {
            return;
        }
        self.total_written = self.total_written.saturating_add(count as u64);
        let cap = self.cap;
        if cap == 0 {
            return;
        }
        if count >= cap {
            self.buf.resize(cap, byte);
            self.buf[..cap].fill(byte);
            self.head = 0;
            return;
        }
        if self.buf.len() < cap {
            let room = cap - self.buf.len();
            if count <= room {
                self.buf.resize(self.buf.len() + count, byte);
                self.head = if self.buf.len() == cap { 0 } else { self.buf.len() };
                return;
            }
            self.buf.resize(cap, byte);
            let rest = count - room;
            self.buf[..rest].fill(byte);
            self.head = rest;
            return;
        }
        let first = (cap - self.head).min(count);
        self.buf[self.head..self.head + first].fill(byte);
        let rem = count - first;
        if rem > 0 {
            self.buf[..rem].fill(byte);
            self.head = rem;
        } else {
            self.head += first;
            if self.head == cap {
                self.head = 0;
            }
        }
    }

    /// Copies `dst.len()` bytes starting `offset` bytes back in the history window into `dst`
    /// without mutating the ring (`dst.len() <= offset` required).
    #[inline]
    fn copy_from_history(&self, offset: usize, dst: &mut [u8]) {
        let len = dst.len();
        if len == 0 {
            return;
        }
        let buf_len = self.buf.len();
        let src_idx = if self.head >= offset { self.head - offset } else { buf_len + self.head - offset };
        let first = (buf_len - src_idx).min(len);
        dst[..first].copy_from_slice(&self.buf[src_idx..src_idx + first]);
        if first < len {
            dst[first..].copy_from_slice(&self.buf[..len - first]);
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct FseEntry {
    symbol: u8,
    num_bits: u8,
    baseline: u16,
}

const EMPTY_FSE_ENTRY: FseEntry = FseEntry { symbol: 0, num_bits: 0, baseline: 0 };

const fn build_predef_fse<const N: usize>(accuracy_log: u8, probs: &[i16]) -> [FseEntry; N] {
    let table_size = N;
    let mask = table_size - 1;
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mut entries = [EMPTY_FSE_ENTRY; N];
    let mut symbol_next = [0u16; 64];
    let mut high_threshold = table_size;

    let mut sym = 0usize;
    while sym < probs.len() {
        let prob = probs[sym];
        if prob == -1 {
            high_threshold -= 1;
            entries[high_threshold].symbol = sym as u8;
            symbol_next[sym] = 1;
        } else if prob > 0 {
            symbol_next[sym] = prob as u16;
        }
        sym += 1;
    }

    let mut pos = 0usize;
    sym = 0;
    while sym < probs.len() {
        let prob = probs[sym];
        if prob > 0 {
            let mut k = 0i16;
            while k < prob {
                entries[pos].symbol = sym as u8;
                pos = (pos + step) & mask;
                while pos >= high_threshold {
                    pos = (pos + step) & mask;
                }
                k += 1;
            }
        }
        sym += 1;
    }

    let mut idx = 0usize;
    while idx < table_size {
        let s = entries[idx].symbol as usize;
        let next_state = symbol_next[s];
        symbol_next[s] = next_state.wrapping_add(1);
        let high_bit = (15 - next_state.leading_zeros()) as u8;
        let num_bits = accuracy_log - high_bit;
        let baseline = ((next_state as usize) << num_bits) - table_size;
        entries[idx].num_bits = num_bits;
        entries[idx].baseline = baseline as u16;
        idx += 1;
    }
    entries
}

static PREDEF_LL_TABLE: [FseEntry; 64] = build_predef_fse::<64>(6, &PREDEF_LL_DIST);
static PREDEF_OF_TABLE: [FseEntry; 32] = build_predef_fse::<32>(5, &PREDEF_OF_DIST);
static PREDEF_ML_TABLE: [FseEntry; 64] = build_predef_fse::<64>(6, &PREDEF_ML_DIST);

fn build_fse_into(entries: &mut [FseEntry], accuracy_log: u8, probs: &[i16]) -> Result<(), CE> {
    let table_size = 1usize << accuracy_log;
    bail_if!(entries.len() < table_size || probs.len() > 64, CE::InvalidData);
    let table = &mut entries[..table_size];
    table.fill(EMPTY_FSE_ENTRY);
    let mask = table_size - 1;
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mut symbol_next = [0u16; 64];
    let mut high_threshold = table_size;

    for (sym, &prob) in probs.iter().enumerate() {
        if prob == -1 {
            bail_if!(high_threshold == 0, CE::InvalidData);
            high_threshold -= 1;
            table[high_threshold].symbol = sym as u8;
            symbol_next[sym] = 1;
        } else if prob > 0 {
            symbol_next[sym] = prob as u16;
        }
    }

    let mut pos = 0usize;
    for (sym, &prob) in probs.iter().enumerate() {
        if prob <= 0 {
            continue;
        }
        for _ in 0..prob {
            table[pos].symbol = sym as u8;
            pos = (pos + step) & mask;
            while pos >= high_threshold {
                pos = (pos + step) & mask;
            }
        }
    }
    bail_if!(pos != 0, CE::InvalidData);

    for entry in table.iter_mut() {
        let sym = usize::from(entry.symbol);
        let next_state = symbol_next[sym];
        bail_if!(next_state == 0, CE::InvalidData);
        symbol_next[sym] = next_state.wrapping_add(1);
        let high_bit = (15 - next_state.leading_zeros()) as u8;
        let num_bits = accuracy_log.saturating_sub(high_bit);
        let baseline = (usize::from(next_state) << num_bits).checked_sub(table_size).ok_or(CE::InvalidData)?;
        entry.num_bits = num_bits;
        entry.baseline = baseline as u16;
    }
    Ok(())
}

fn read_fse_header(data: &[u8], max_symbol: usize, max_log: u8, probs: &mut [i16; 64]) -> Result<(u8, usize, usize), CE> {
    bail_if!(data.is_empty() || max_symbol >= 64, CE::InvalidData);
    let total_bits = data.len() * 8;
    let peek_fwd = |pos: usize, n: u8| -> u32 {
        let byte_idx = pos / 8;
        let bit_off = pos % 8;
        let word = if byte_idx + 8 <= data.len() {
            u64::from_le_bytes([data[byte_idx], data[byte_idx + 1], data[byte_idx + 2], data[byte_idx + 3], data[byte_idx + 4], data[byte_idx + 5], data[byte_idx + 6], data[byte_idx + 7]])
        } else {
            let mut raw = [0u8; 8];
            let avail = data.len().saturating_sub(byte_idx);
            raw[..avail].copy_from_slice(&data[byte_idx..byte_idx + avail]);
            u64::from_le_bytes(raw)
        };
        ((word >> bit_off) & ((1u64 << n) - 1)) as u32
    };

    bail_if!(total_bits < 4, CE::InvalidData);
    let accuracy_log = (peek_fwd(0, 4) as u8) + 5;
    let mut bit_pos = 4usize;
    bail_if!(accuracy_log > max_log, CE::InvalidData);

    let mut remaining = (1i32 << accuracy_log) + 1;
    let mut threshold = 1i32 << accuracy_log;
    let mut nb_bits = accuracy_log + 1;
    probs[..=max_symbol].fill(0);
    let mut symbol = 0usize;
    let mut prev_zero = false;

    while remaining > 1 && symbol <= max_symbol {
        if prev_zero {
            let mut repeat_start = symbol;
            loop {
                bail_if!(bit_pos + 2 > total_bits, CE::InvalidData);
                let r = peek_fwd(bit_pos, 2) as usize;
                bit_pos += 2;
                repeat_start += r;
                if r < 3 {
                    break;
                }
            }
            symbol = repeat_start;
            if symbol > max_symbol {
                break;
            }
        }
        let max_small = (2 * threshold - 1 - remaining) as u32;
        let small_bits = nb_bits - 1;
        bail_if!(bit_pos + usize::from(small_bits) > total_bits, CE::InvalidData);
        let small = peek_fwd(bit_pos, small_bits);
        let count = if small < max_small {
            bit_pos += usize::from(small_bits);
            small
        } else {
            bail_if!(bit_pos + usize::from(nb_bits) > total_bits, CE::InvalidData);
            let mut val = peek_fwd(bit_pos, nb_bits);
            bit_pos += usize::from(nb_bits);
            if val >= threshold as u32 {
                val -= max_small;
            }
            val
        };
        let prob = (count as i32) - 1;
        remaining -= if prob < 0 { 1 } else { prob };
        bail_if!(remaining < 1, CE::InvalidData);
        probs[symbol] = prob as i16;
        symbol += 1;
        prev_zero = prob == 0;
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }
    bail_if!(remaining != 1, CE::InvalidData);
    let bytes_read = bit_pos.div_ceil(8);
    bail_if!(bytes_read > data.len(), CE::InvalidData);
    Ok((accuracy_log, symbol, bytes_read))
}

#[derive(Clone, Debug)]
enum FseSlot {
    Unset,
    Predef(&'static [FseEntry], u8),
    Rle([FseEntry; 1]),
    Custom { accuracy_log: u8, len: usize },
}

#[derive(Clone, Debug)]
struct FseBank {
    slot: FseSlot,
    custom_buf: Vec<FseEntry>,
}

impl FseBank {
    #[inline]
    const fn new() -> Self {
        Self { slot: FseSlot::Unset, custom_buf: Vec::new() }
    }

    #[inline(always)]
    fn clear_slot(&mut self) {
        self.slot = FseSlot::Unset;
    }

    #[inline(always)]
    const fn is_set(&self) -> bool {
        !matches!(self.slot, FseSlot::Unset)
    }

    #[inline(always)]
    fn set_predef(&mut self, table: &'static [FseEntry], accuracy_log: u8) {
        self.slot = FseSlot::Predef(table, accuracy_log);
    }

    #[inline(always)]
    fn set_rle(&mut self, symbol: u8) {
        self.slot = FseSlot::Rle([FseEntry { symbol, num_bits: 0, baseline: 0 }]);
    }

    fn read_custom(&mut self, data: &[u8], max_symbol: usize, max_log: u8) -> Result<usize, CE> {
        let mut probs = [0i16; 64];
        let (accuracy_log, sym_count, bytes_read) = read_fse_header(data, max_symbol, max_log, &mut probs)?;
        let table_size = 1usize << accuracy_log;
        if self.custom_buf.len() < table_size {
            self.custom_buf.resize(table_size, EMPTY_FSE_ENTRY);
        }
        build_fse_into(&mut self.custom_buf[..table_size], accuracy_log, &probs[..sym_count])?;
        self.slot = FseSlot::Custom { accuracy_log, len: table_size };
        Ok(bytes_read)
    }

    #[inline(always)]
    fn table(&self) -> Result<(&[FseEntry], u8), CE> {
        match &self.slot {
            FseSlot::Unset => Err(CE::InvalidData),
            FseSlot::Predef(s, log) => Ok((s, *log)),
            FseSlot::Rle(arr) => Ok((arr.as_slice(), 0)),
            FseSlot::Custom { accuracy_log, len } => Ok((&self.custom_buf[..*len], *accuracy_log)),
        }
    }
}

/// Buffered 64-bit MSB-aligned reverse bitstream reader for RFC 8878 Huffman and FSE streams.
///
/// Invariants:
/// - The top `bits_in_buf` bits of `bits` (bits `63 .. 64 - bits_in_buf`) hold the next unread bits.
/// - The low `64 - bits_in_buf` bits of `bits` are strictly `0`.
/// - `data[..byte_pos]` holds the remaining unread whole bytes.
#[derive(Clone, Copy, Debug)]
struct RevBitReader {
    bits: u64,
    bits_in_buf: u8,
    byte_pos: usize,
}

impl RevBitReader {
    #[inline(always)]
    const fn empty() -> Self {
        Self { bits: 0, bits_in_buf: 0, byte_pos: 0 }
    }

    #[inline]
    fn init(data: &[u8]) -> Result<Self, CE> {
        let Some(&last) = data.last() else {
            return Err(CE::InvalidData);
        };
        bail_if!(last == 0, CE::InvalidData);
        let leading = last.leading_zeros() as u8;
        let rem_in_last = 7 - leading;
        let bits = if rem_in_last == 0 { 0 } else { u64::from(last) << (57 + leading) };
        let mut r = Self { bits, bits_in_buf: rem_in_last, byte_pos: data.len() - 1 };
        r.refill(data);
        Ok(r)
    }

    #[inline(always)]
    fn refill(&mut self, data: &[u8]) {
        if self.bits_in_buf <= 56 && self.byte_pos > 0 {
            if self.byte_pos >= 8 {
                let start = self.byte_pos - 8;
                let word = u64::from_le_bytes([data[start], data[start + 1], data[start + 2], data[start + 3], data[start + 4], data[start + 5], data[start + 6], data[start + 7]]);
                let take_bytes = (64 - self.bits_in_buf) >> 3;
                let new_bits = self.bits_in_buf + (take_bytes << 3);
                self.bits = (self.bits | (word >> self.bits_in_buf)) & (!0u64 << (64 - new_bits));
                self.bits_in_buf = new_bits;
                self.byte_pos -= usize::from(take_bytes);
            } else {
                while self.bits_in_buf <= 56 && self.byte_pos > 0 {
                    self.byte_pos -= 1;
                    self.bits |= u64::from(data[self.byte_pos]) << (56 - self.bits_in_buf);
                    self.bits_in_buf += 8;
                }
            }
        }
    }

    #[inline(always)]
    const fn bits_remaining(&self) -> usize {
        self.byte_pos * 8 + self.bits_in_buf as usize
    }

    #[inline(always)]
    fn read_bits(&mut self, data: &[u8], n: u8) -> Result<u32, CE> {
        if n == 0 {
            return Ok(0);
        }
        if self.bits_in_buf < n {
            self.refill(data);
            bail_if!(self.bits_in_buf < n, CE::InvalidData);
        }
        let val = (self.bits >> (64 - n)) as u32;
        self.bits <<= n;
        self.bits_in_buf -= n;
        Ok(val)
    }

    #[inline(always)]
    fn read_bits_unchecked_avail(&mut self, n: u8) -> u32 {
        if n == 0 {
            return 0;
        }
        let val = (self.bits >> (64 - n)) as u32;
        self.bits <<= n;
        self.bits_in_buf -= n;
        val
    }

    #[inline(always)]
    const fn peek_padded(&self, n: u8) -> usize {
        (self.bits >> (64 - n)) as usize
    }

    #[inline(always)]
    fn consume_fast(&mut self, n: u8) {
        self.bits <<= n;
        self.bits_in_buf -= n;
    }

    #[inline(always)]
    fn consume(&mut self, n: u8) -> Result<(), CE> {
        bail_if!(n > self.bits_in_buf, CE::InvalidData);
        self.bits <<= n;
        self.bits_in_buf -= n;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct HuffEntry {
    symbol: u8,
    num_bits: u8,
}

const EMPTY_HUFF_ENTRY: HuffEntry = HuffEntry { symbol: 0, num_bits: 0 };

#[derive(Clone, Debug)]
struct HuffTable {
    max_bits: u8,
    valid: bool,
    entries: Vec<HuffEntry>,
}

impl HuffTable {
    #[inline]
    const fn new() -> Self {
        Self { max_bits: 0, valid: false, entries: Vec::new() }
    }

    #[inline(always)]
    fn invalidate(&mut self) {
        self.valid = false;
    }

    fn build_from_tree_description(&mut self, data: &[u8]) -> Result<usize, CE> {
        bail_if!(data.is_empty(), CE::InvalidData);
        let header_byte = data[0];
        let mut weights = [0u8; 256];
        let (num_weights, consumed) = if header_byte >= 128 {
            let n = usize::from(header_byte - 127);
            let bytes = n.div_ceil(2);
            bail_if!(1 + bytes > data.len(), CE::InvalidData);
            for i in 0..n {
                let b = data[1 + i / 2];
                weights[i] = if (i & 1) == 0 { b >> 4 } else { b & 0x0F };
            }
            (n, 1 + bytes)
        } else {
            let comp_len = usize::from(header_byte);
            bail_if!(comp_len == 0 || 1 + comp_len > data.len(), CE::InvalidData);
            let stream = &data[1..1 + comp_len];
            let mut probs = [0i16; 64];
            let (acc_log, sym_count, hdr_len) = read_fse_header(stream, 12, MAX_WEIGHT_FSE_LOG, &mut probs)?;
            let fse_size = 1usize << acc_log;
            let mut fse_entries = [EMPTY_FSE_ENTRY; 64];
            build_fse_into(&mut fse_entries[..fse_size], acc_log, &probs[..sym_count])?;
            bail_if!(hdr_len >= stream.len(), CE::InvalidData);
            let bit_data = &stream[hdr_len..];
            let mut reader = RevBitReader::init(bit_data)?;
            let mut state1 = reader.read_bits(bit_data, acc_log)? as usize;
            let mut state2 = reader.read_bits(bit_data, acc_log)? as usize;
            let fse = &fse_entries[..fse_size];
            let mut n = 0usize;
            loop {
                bail_if!(n >= 255, CE::InvalidData);
                let e1 = *fse.get(state1).ok_or(CE::InvalidData)?;
                weights[n] = e1.symbol;
                n += 1;
                if reader.bits_remaining() < usize::from(e1.num_bits) {
                    bail_if!(n >= 255, CE::InvalidData);
                    let e2 = *fse.get(state2).ok_or(CE::InvalidData)?;
                    weights[n] = e2.symbol;
                    n += 1;
                    break;
                }
                state1 = usize::from(e1.baseline) + reader.read_bits(bit_data, e1.num_bits)? as usize;

                bail_if!(n >= 255, CE::InvalidData);
                let e2 = *fse.get(state2).ok_or(CE::InvalidData)?;
                weights[n] = e2.symbol;
                n += 1;
                if reader.bits_remaining() < usize::from(e2.num_bits) {
                    bail_if!(n >= 255, CE::InvalidData);
                    let e1_last = *fse.get(state1).ok_or(CE::InvalidData)?;
                    weights[n] = e1_last.symbol;
                    n += 1;
                    break;
                }
                state2 = usize::from(e2.baseline) + reader.read_bits(bit_data, e2.num_bits)? as usize;
            }
            (n, 1 + comp_len)
        };

        bail_if!(num_weights == 0 || num_weights > 255, CE::InvalidData);
        let mut weight_sum = 0u32;
        let mut rank_count = [0usize; 13];
        for &w in &weights[..num_weights] {
            bail_if!(w > MAX_HUFF_BITS, CE::InvalidData);
            if w > 0 {
                weight_sum += 1u32 << (w - 1);
                rank_count[usize::from(w)] += 1;
            }
        }
        bail_if!(weight_sum == 0, CE::InvalidData);
        let max_bits = (32 - weight_sum.leading_zeros()) as u8;
        bail_if!(max_bits == 0 || max_bits > MAX_HUFF_BITS, CE::InvalidData);
        let total_power = 1u32 << max_bits;
        let leftover = total_power.checked_sub(weight_sum).ok_or(CE::InvalidData)?;
        bail_if!(leftover == 0 || !leftover.is_power_of_two(), CE::InvalidData);
        let last_weight = (leftover.trailing_zeros() + 1) as u8;
        bail_if!(last_weight > MAX_HUFF_BITS, CE::InvalidData);
        weights[num_weights] = last_weight;
        rank_count[usize::from(last_weight)] += 1;
        let num_symbols = num_weights + 1;

        let mut rank_idx = [0usize; 13];
        let mut acc = 0usize;
        for w in 1..=usize::from(max_bits) {
            rank_idx[w] = acc;
            acc += rank_count[w] << (w - 1);
        }
        let table_size = 1usize << max_bits;
        bail_if!(acc != table_size, CE::InvalidData);

        if self.entries.len() < table_size {
            self.entries.resize(table_size, EMPTY_HUFF_ENTRY);
        }
        let entries = &mut self.entries[..table_size];
        for (sym, &w) in weights[..num_symbols].iter().enumerate() {
            if w == 0 {
                continue;
            }
            let wu = usize::from(w);
            let span = 1usize << (wu - 1);
            let num_bits = max_bits + 1 - w;
            let start = rank_idx[wu];
            rank_idx[wu] = start + span;
            let entry = HuffEntry { symbol: sym as u8, num_bits };
            entries[start..start + span].fill(entry);
        }
        self.max_bits = max_bits;
        self.valid = true;
        Ok(consumed)
    }

    fn decode_stream_into(&self, stream: &[u8], out: &mut [u8]) -> Result<(), CE> {
        let mut reader = RevBitReader::init(stream)?;
        let max_bits = self.max_bits;
        let entries = &self.entries[..1usize << max_bits];
        let mut i = 0usize;
        let len = out.len();
        while i + 4 <= len {
            reader.refill(stream);
            if reader.bits_in_buf < 44 {
                break;
            }
            let e0 = entries[reader.peek_padded(max_bits)];
            reader.consume_fast(e0.num_bits);
            let e1 = entries[reader.peek_padded(max_bits)];
            reader.consume_fast(e1.num_bits);
            let e2 = entries[reader.peek_padded(max_bits)];
            reader.consume_fast(e2.num_bits);
            let e3 = entries[reader.peek_padded(max_bits)];
            reader.consume_fast(e3.num_bits);
            out[i] = e0.symbol;
            out[i + 1] = e1.symbol;
            out[i + 2] = e2.symbol;
            out[i + 3] = e3.symbol;
            i += 4;
        }
        while i < len {
            reader.refill(stream);
            let entry = entries[reader.peek_padded(max_bits)];
            reader.consume(entry.num_bits)?;
            out[i] = entry.symbol;
            i += 1;
        }
        bail_if!(reader.bits_remaining() != 0, CE::InvalidData);
        Ok(())
    }

    fn decode_4streams_into(&self, streams: [&[u8]; 4], out: &mut [u8], q: usize) -> Result<(), CE> {
        let [st1, st2, st3, st4] = streams;
        let (o1, rest) = out.split_at_mut(q);
        let (o2, rest) = rest.split_at_mut(q);
        let (o3, o4) = rest.split_at_mut(q);
        let rem = o4.len();

        let mut r1 = RevBitReader::init(st1)?;
        let mut r2 = RevBitReader::init(st2)?;
        let mut r3 = RevBitReader::init(st3)?;
        let mut r4 = RevBitReader::init(st4)?;

        let max_bits = self.max_bits;
        let shift = 64 - max_bits;
        let entries = &self.entries[..1usize << max_bits];
        let min_bits_4 = 4 * max_bits;

        let mut i = 0usize;
        while i + 4 <= rem {
            if r1.bits_in_buf < min_bits_4 {
                r1.refill(st1);
            }
            if r2.bits_in_buf < min_bits_4 {
                r2.refill(st2);
            }
            if r3.bits_in_buf < min_bits_4 {
                r3.refill(st3);
            }
            if r4.bits_in_buf < min_bits_4 {
                r4.refill(st4);
            }
            if r1.bits_in_buf < min_bits_4 || r2.bits_in_buf < min_bits_4 || r3.bits_in_buf < min_bits_4 || r4.bits_in_buf < min_bits_4 {
                break;
            }
            for k in 0..4 {
                let e1 = entries[(r1.bits >> shift) as usize];
                let e2 = entries[(r2.bits >> shift) as usize];
                let e3 = entries[(r3.bits >> shift) as usize];
                let e4 = entries[(r4.bits >> shift) as usize];
                r1.consume_fast(e1.num_bits);
                r2.consume_fast(e2.num_bits);
                r3.consume_fast(e3.num_bits);
                r4.consume_fast(e4.num_bits);
                o1[i + k] = e1.symbol;
                o2[i + k] = e2.symbol;
                o3[i + k] = e3.symbol;
                o4[i + k] = e4.symbol;
            }
            i += 4;
        }

        // Finish tails of all 4 streams
        for (reader, stream, dst) in [(&mut r1, st1, &mut o1[i..]), (&mut r2, st2, &mut o2[i..]), (&mut r3, st3, &mut o3[i..]), (&mut r4, st4, &mut o4[i..])] {
            for slot in dst.iter_mut() {
                reader.refill(stream);
                let e = entries[reader.peek_padded(max_bits)];
                reader.consume(e.num_bits)?;
                *slot = e.symbol;
            }
            bail_if!(reader.bits_remaining() != 0, CE::InvalidData);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZstdState {
    FrameMagic,
    SkippableSize,
    SkippableSkip,
    FrameHeaderDesc,
    FrameHeaderRest,
    BlockHeader,
    RawBlock,
    RleBlockByte,
    RleBlockEmit,
    CompressedBlockRead,
    CompressedBlockExec,
    Checksum,
    BetweenFrames,
    Done,
    Errored(CE),
}

#[derive(Clone, Copy, Debug)]
struct SeqExecState {
    seq_data_start: usize,
    seq_remaining: usize,
    reader: RevBitReader,
    ll_state: usize,
    of_state: usize,
    ml_state: usize,
    lit_pos: usize,
    pending_lit_rem: usize,
    pending_match_rem: usize,
    pending_match_offset: usize,
    block_produced: usize,
}

#[derive(Clone, Debug)]
struct ZstdInner {
    fcs: Option<u64>,
    frame_window_size: usize,
    max_block_size: usize,
    frame_produced: u64,
    block_rem: usize,
    ring: RingWindow,
    hasher: XxHash64,
    block_buf: Vec<u8>,
    literals_buf: Vec<u8>,
    huff_table: HuffTable,
    ll_bank: FseBank,
    of_bank: FseBank,
    ml_bank: FseBank,
    rep_offsets: [usize; 3],
    seq_exec: Option<SeqExecState>,
    hdr_buf: [u8; 16],
    hdr_len: u8,
    hdr_need: u8,
    fhd: u8,
    has_checksum: bool,
    last_block: bool,
    rle_byte: u8,
}

impl ZstdInner {
    fn new() -> Self {
        Self {
            fcs: None,
            frame_window_size: 0,
            max_block_size: MAX_BLOCK_SIZE,
            frame_produced: 0,
            block_rem: 0,
            ring: RingWindow::new(),
            hasher: XxHash64::new(),
            block_buf: Vec::new(),
            literals_buf: Vec::new(),
            huff_table: HuffTable::new(),
            ll_bank: FseBank::new(),
            of_bank: FseBank::new(),
            ml_bank: FseBank::new(),
            rep_offsets: [1, 4, 8],
            seq_exec: None,
            hdr_buf: [0u8; 16],
            hdr_len: 0,
            hdr_need: 0,
            fhd: 0,
            has_checksum: false,
            last_block: false,
            rle_byte: 0,
        }
    }

    fn reset_frame_state(&mut self) {
        self.hdr_len = 0;
        self.hdr_need = 0;
        self.fhd = 0;
        self.has_checksum = false;
        self.fcs = None;
        self.frame_window_size = 0;
        self.max_block_size = MAX_BLOCK_SIZE;
        self.frame_produced = 0;
        self.last_block = false;
        self.block_rem = 0;
        self.rle_byte = 0;
        self.ring.reset_frame(0);
        self.hasher.reset();
        self.block_buf.clear();
        self.literals_buf.clear();
        self.huff_table.invalidate();
        self.ll_bank.clear_slot();
        self.of_bank.clear_slot();
        self.ml_bank.clear_slot();
        self.rep_offsets = [1, 4, 8];
        self.seq_exec = None;
    }

    #[inline(always)]
    fn fill_hdr(&mut self, need: usize, input: &[u8], in_pos: &mut usize) -> bool {
        let have = usize::from(self.hdr_len);
        if have >= need {
            return true;
        }
        let take = (need - have).min(input.len() - *in_pos);
        self.hdr_buf[have..have + take].copy_from_slice(&input[*in_pos..*in_pos + take]);
        *in_pos += take;
        self.hdr_len = (have + take) as u8;
        usize::from(self.hdr_len) == need
    }

    #[inline(always)]
    fn record_output(&mut self, written: &[u8]) -> Result<(), CE> {
        if written.is_empty() {
            return Ok(());
        }
        self.frame_produced = self.frame_produced.checked_add(written.len() as u64).ok_or(CE::InvalidData)?;
        if let Some(fcs) = self.fcs {
            bail_if!(self.frame_produced > fcs, CE::InvalidData);
        }
        if self.has_checksum {
            self.hasher.update(written);
        }
        Ok(())
    }

    fn parse_frame_header(&mut self, max_window_bytes: usize) -> Result<(), CE> {
        let fhd = self.fhd;
        let fcs_flag = fhd >> 6;
        let single_segment = (fhd & 0x20) != 0;
        let mut pos = 0usize;

        let window_size: u64 = if !single_segment {
            let wd = self.hdr_buf[pos];
            pos += 1;
            let exponent = wd >> 3;
            let mantissa = wd & 0x07;
            let window_log = 10u32 + u32::from(exponent);
            let base = 1u64 << window_log;
            let add = (base >> 3) * u64::from(mantissa);
            let ws = base.checked_add(add).ok_or(CE::DecompressedTooLarge)?;
            bail_if!(ws > max_window_bytes as u64, CE::DecompressedTooLarge);
            ws
        } else {
            0
        };

        let fcs: Option<u64> = match (fcs_flag, single_segment) {
            (0, false) => None,
            (0, true) => {
                let v = u64::from(self.hdr_buf[pos]);
                pos += 1;
                Some(v)
            }
            (1, _) => {
                let v = u64::from(u16::from_le_bytes([self.hdr_buf[pos], self.hdr_buf[pos + 1]])) + 256;
                pos += 2;
                Some(v)
            }
            (2, _) => {
                let v = u64::from(u32::from_le_bytes([self.hdr_buf[pos], self.hdr_buf[pos + 1], self.hdr_buf[pos + 2], self.hdr_buf[pos + 3]]));
                pos += 4;
                Some(v)
            }
            _ => {
                let v = u64::from_le_bytes([
                    self.hdr_buf[pos],
                    self.hdr_buf[pos + 1],
                    self.hdr_buf[pos + 2],
                    self.hdr_buf[pos + 3],
                    self.hdr_buf[pos + 4],
                    self.hdr_buf[pos + 5],
                    self.hdr_buf[pos + 6],
                    self.hdr_buf[pos + 7],
                ]);
                pos += 8;
                Some(v)
            }
        };
        let _ = pos;

        let effective_window = if single_segment {
            let size = fcs.ok_or(CE::InvalidData)?;
            bail_if!(size > max_window_bytes as u64, CE::DecompressedTooLarge);
            size as usize
        } else {
            window_size as usize
        };

        self.fcs = fcs;
        self.frame_window_size = effective_window;
        self.max_block_size = effective_window.min(MAX_BLOCK_SIZE);
        self.ring.reset_frame(effective_window);
        self.hasher.reset();
        self.hdr_len = 0;
        Ok(())
    }

    fn decode_literals_section(&mut self) -> Result<usize, CE> {
        let data = &self.block_buf;
        bail_if!(data.is_empty(), CE::InvalidData);
        let lh0 = data[0];
        let lit_type = lh0 & 0x03;
        let size_format = (lh0 >> 2) & 0x03;
        self.literals_buf.clear();

        if lit_type == 0 || lit_type == 1 {
            let (regen_size, hdr_size) = match size_format {
                0 | 2 => (usize::from(lh0 >> 3), 1usize),
                1 => {
                    bail_if!(data.len() < 2, CE::InvalidData);
                    ((usize::from(lh0) >> 4) | (usize::from(data[1]) << 4), 2usize)
                }
                _ => {
                    bail_if!(data.len() < 3, CE::InvalidData);
                    ((usize::from(lh0) >> 4) | (usize::from(data[1]) << 4) | (usize::from(data[2]) << 12), 3usize)
                }
            };
            bail_if!(regen_size > self.max_block_size, CE::InvalidData);
            if lit_type == 0 {
                bail_if!(hdr_size + regen_size > data.len(), CE::InvalidData);
                self.literals_buf.extend_from_slice(&data[hdr_size..hdr_size + regen_size]);
                return Ok(hdr_size + regen_size);
            }
            bail_if!(hdr_size + 1 > data.len(), CE::InvalidData);
            let byte = data[hdr_size];
            self.literals_buf.resize(regen_size, byte);
            return Ok(hdr_size + 1);
        }

        // Compressed (2) or Treeless (3) literals
        let (four_streams, regen_size, comp_size, hdr_size) = match size_format {
            0 | 1 => {
                bail_if!(data.len() < 3, CE::InvalidData);
                let v = u32::from(data[0]) | (u32::from(data[1]) << 8) | (u32::from(data[2]) << 16);
                (size_format == 1, ((v >> 4) & 0x3FF) as usize, ((v >> 14) & 0x3FF) as usize, 3usize)
            }
            2 => {
                bail_if!(data.len() < 4, CE::InvalidData);
                let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                (true, ((v >> 4) & 0x3FFF) as usize, ((v >> 18) & 0x3FFF) as usize, 4usize)
            }
            _ => {
                bail_if!(data.len() < 5, CE::InvalidData);
                let v = u64::from_le_bytes([data[0], data[1], data[2], data[3], data[4], 0, 0, 0]);
                (true, ((v >> 4) & 0x3FFFF) as usize, ((v >> 22) & 0x3FFFF) as usize, 5usize)
            }
        };
        bail_if!(regen_size > self.max_block_size || hdr_size + comp_size > data.len(), CE::InvalidData);
        let payload = &data[hdr_size..hdr_size + comp_size];

        let huff_payload = if lit_type == 2 {
            let tree_len = self.huff_table.build_from_tree_description(payload)?;
            &payload[tree_len..]
        } else {
            bail_if!(!self.huff_table.valid, CE::InvalidData);
            payload
        };

        self.literals_buf.resize(regen_size, 0);
        if !four_streams {
            self.huff_table.decode_stream_into(huff_payload, &mut self.literals_buf)?;
        } else {
            bail_if!(huff_payload.len() < 6 || regen_size < 6, CE::InvalidData);
            let s1 = usize::from(u16::from_le_bytes([huff_payload[0], huff_payload[1]]));
            let s2 = usize::from(u16::from_le_bytes([huff_payload[2], huff_payload[3]]));
            let s3 = usize::from(u16::from_le_bytes([huff_payload[4], huff_payload[5]]));
            let total_streams = huff_payload.len() - 6;
            let sum123 = s1.checked_add(s2).and_then(|x| x.checked_add(s3)).ok_or(CE::InvalidData)?;
            bail_if!(sum123 > total_streams, CE::InvalidData);
            let streams = &huff_payload[6..];
            let st1 = &streams[..s1];
            let st2 = &streams[s1..s1 + s2];
            let st3 = &streams[s1 + s2..sum123];
            let st4 = &streams[sum123..];
            let q = regen_size.div_ceil(4);
            bail_if!(regen_size < 3 * q, CE::InvalidData);
            self.huff_table.decode_4streams_into([st1, st2, st3, st4], &mut self.literals_buf, q)?;
        }
        Ok(hdr_size + comp_size)
    }

    fn prepare_compressed_block(&mut self) -> Result<(), CE> {
        let mut pos = self.decode_literals_section()?;
        let data_len = self.block_buf.len();
        bail_if!(pos >= data_len, CE::InvalidData);

        let b0 = self.block_buf[pos];
        pos += 1;
        let num_seq = if b0 == 0 {
            0usize
        } else if b0 < 128 {
            usize::from(b0)
        } else if b0 < 255 {
            bail_if!(pos >= data_len, CE::InvalidData);
            let n = ((usize::from(b0) - 128) << 8) + usize::from(self.block_buf[pos]);
            pos += 1;
            n
        } else {
            bail_if!(pos + 2 > data_len, CE::InvalidData);
            let n = usize::from(self.block_buf[pos]) + (usize::from(self.block_buf[pos + 1]) << 8) + 0x7F00;
            pos += 2;
            n
        };

        if num_seq == 0 {
            bail_if!(pos != data_len, CE::InvalidData);
            self.seq_exec = Some(SeqExecState {
                seq_data_start: pos,
                seq_remaining: 0,
                reader: RevBitReader::empty(),
                ll_state: 0,
                of_state: 0,
                ml_state: 0,
                lit_pos: 0,
                pending_lit_rem: self.literals_buf.len(),
                pending_match_rem: 0,
                pending_match_offset: 0,
                block_produced: 0,
            });
            return Ok(());
        }

        bail_if!(pos >= data_len, CE::InvalidData);
        let modes = self.block_buf[pos];
        pos += 1;
        bail_if!((modes & 0x03) != 0, CE::InvalidData);
        let ll_mode = (modes >> 6) & 0x03;
        let of_mode = (modes >> 4) & 0x03;
        let ml_mode = (modes >> 2) & 0x03;

        match ll_mode {
            0 => self.ll_bank.set_predef(&PREDEF_LL_TABLE, 6),
            1 => {
                bail_if!(pos >= data_len, CE::InvalidData);
                let sym = self.block_buf[pos];
                pos += 1;
                bail_if!(usize::from(sym) >= LL_BASE.len(), CE::InvalidData);
                self.ll_bank.set_rle(sym);
            }
            2 => {
                let used = self.ll_bank.read_custom(&self.block_buf[pos..], LL_BASE.len() - 1, MAX_LL_LOG)?;
                pos += used;
            }
            _ => bail_if!(!self.ll_bank.is_set(), CE::InvalidData),
        }

        match of_mode {
            0 => self.of_bank.set_predef(&PREDEF_OF_TABLE, 5),
            1 => {
                bail_if!(pos >= data_len, CE::InvalidData);
                let sym = self.block_buf[pos];
                pos += 1;
                bail_if!(sym > 31, CE::InvalidData);
                self.of_bank.set_rle(sym);
            }
            2 => {
                let used = self.of_bank.read_custom(&self.block_buf[pos..], 31, MAX_OF_LOG)?;
                pos += used;
            }
            _ => bail_if!(!self.of_bank.is_set(), CE::InvalidData),
        }

        match ml_mode {
            0 => self.ml_bank.set_predef(&PREDEF_ML_TABLE, 6),
            1 => {
                bail_if!(pos >= data_len, CE::InvalidData);
                let sym = self.block_buf[pos];
                pos += 1;
                bail_if!(usize::from(sym) >= ML_BASE.len(), CE::InvalidData);
                self.ml_bank.set_rle(sym);
            }
            2 => {
                let used = self.ml_bank.read_custom(&self.block_buf[pos..], ML_BASE.len() - 1, MAX_ML_LOG)?;
                pos += used;
            }
            _ => bail_if!(!self.ml_bank.is_set(), CE::InvalidData),
        }

        let seq_data = &self.block_buf[pos..];
        let mut reader = RevBitReader::init(seq_data)?;
        let (_, ll_log) = self.ll_bank.table()?;
        let (_, of_log) = self.of_bank.table()?;
        let (_, ml_log) = self.ml_bank.table()?;
        let ll_state = reader.read_bits(seq_data, ll_log)? as usize;
        let of_state = reader.read_bits(seq_data, of_log)? as usize;
        let ml_state = reader.read_bits(seq_data, ml_log)? as usize;

        self.seq_exec =
            Some(SeqExecState { seq_data_start: pos, seq_remaining: num_seq, reader, ll_state, of_state, ml_state, lit_pos: 0, pending_lit_rem: 0, pending_match_rem: 0, pending_match_offset: 0, block_produced: 0 });
        Ok(())
    }

    #[inline(always)]
    fn copy_match_direct(ring: &RingWindow, start_out: usize, op: usize, offset: usize, take: usize, output: &mut [u8]) {
        let op_rel = op - start_out;
        if offset <= op_rel {
            let src = op - offset;
            if offset == 1 {
                let b = output[src];
                output[op..op + take].fill(b);
            } else if offset >= take {
                output.copy_within(src..src + take, op);
            } else if offset >= 8 {
                let mut copied = 0usize;
                while copied + 8 <= take {
                    let s = src + copied;
                    let w = [output[s], output[s + 1], output[s + 2], output[s + 3], output[s + 4], output[s + 5], output[s + 6], output[s + 7]];
                    output[op + copied..op + copied + 8].copy_from_slice(&w);
                    copied += 8;
                }
                while copied < take {
                    output[op + copied] = output[src + copied];
                    copied += 1;
                }
            } else {
                output.copy_within(src..op, op);
                let mut copied = offset;
                while copied < take {
                    let step = copied.min(take - copied);
                    output.copy_within(op..op + step, op + copied);
                    copied += step;
                }
            }
        } else {
            let from_ring = offset - op_rel;
            let ring_take = take.min(from_ring);
            ring.copy_from_history(from_ring, &mut output[op..op + ring_take]);
            let mut copied = ring_take;
            while copied < take {
                let src_pos = start_out + (copied - from_ring);
                let step = offset.min(take - copied);
                output.copy_within(src_pos..src_pos + step, op + copied);
                copied += step;
            }
        }
    }

    fn step_compressed_exec(&mut self, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
        let mut exec = self.seq_exec.take().ok_or(CE::InvalidData)?;
        let start_out = *out_pos;
        let out_len = output.len();
        let mut op = start_out;
        let lit_len = self.literals_buf.len();
        let max_block_size = self.max_block_size;
        let frame_window_size = self.frame_window_size as u64;
        let ring_total_base = self.ring.total_written;

        let res = (|| -> Result<bool, CE> {
            let (ll_entries, of_entries, ml_entries) = if exec.seq_remaining > 0 {
                let (ll_t, _) = self.ll_bank.table()?;
                let (of_t, _) = self.of_bank.table()?;
                let (ml_t, _) = self.ml_bank.table()?;
                (ll_t, of_t, ml_t)
            } else {
                (&[][..], &[][..], &[][..])
            };
            let seq_data = &self.block_buf[exec.seq_data_start..];
            let literals = &self.literals_buf[..];

            loop {
                if exec.pending_lit_rem > 0 {
                    let avail_out = out_len - op;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = exec.pending_lit_rem.min(avail_out);
                    output[op..op + take].copy_from_slice(&literals[exec.lit_pos..exec.lit_pos + take]);
                    exec.lit_pos += take;
                    exec.pending_lit_rem -= take;
                    exec.block_produced += take;
                    op += take;
                    continue;
                }
                if exec.pending_match_rem > 0 {
                    let avail_out = out_len - op;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = exec.pending_match_rem.min(avail_out);
                    Self::copy_match_direct(&self.ring, start_out, op, exec.pending_match_offset, take, output);
                    exec.pending_match_rem -= take;
                    exec.block_produced += take;
                    op += take;
                    continue;
                }
                if exec.seq_remaining > 0 {
                    let ll_entry = *ll_entries.get(exec.ll_state).ok_or(CE::InvalidData)?;
                    let of_entry = *of_entries.get(exec.of_state).ok_or(CE::InvalidData)?;
                    let ml_entry = *ml_entries.get(exec.ml_state).ok_or(CE::InvalidData)?;

                    let ll_code = usize::from(ll_entry.symbol);
                    let of_code = of_entry.symbol;
                    let ml_code = usize::from(ml_entry.symbol);
                    bail_if!(ll_code >= LL_BASE.len() || of_code > 31 || ml_code >= ML_BASE.len(), CE::InvalidData);

                    // RFC 8878 §3.1.1.3.2.1: extra bits order is Offset, Match_Length, Literals_Length.
                    // Max extra bits = 31 + 16 + 16 = 63, so refill before reading OF and before ML+LL.
                    exec.reader.refill(seq_data);
                    let of_extra = u64::from(exec.reader.read_bits(seq_data, of_code)?);
                    let offset_val = (1u64 << of_code) + of_extra;

                    let ml_nbits = ML_BITS[ml_code];
                    let ll_nbits = LL_BITS[ll_code];
                    if exec.reader.bits_in_buf < ml_nbits + ll_nbits {
                        exec.reader.refill(seq_data);
                        bail_if!(exec.reader.bits_in_buf < ml_nbits + ll_nbits, CE::InvalidData);
                    }
                    let ml_extra = exec.reader.read_bits_unchecked_avail(ml_nbits);
                    let ml = (ML_BASE[ml_code] + ml_extra) as usize;
                    let ll_extra = exec.reader.read_bits_unchecked_avail(ll_nbits);
                    let ll = (LL_BASE[ll_code] + ll_extra) as usize;

                    exec.seq_remaining -= 1;
                    if exec.seq_remaining > 0 {
                        // State update order: LL, ML, OF (max 9 + 9 + 8 = 26 bits).
                        let state_bits = ll_entry.num_bits + ml_entry.num_bits + of_entry.num_bits;
                        if exec.reader.bits_in_buf < state_bits {
                            exec.reader.refill(seq_data);
                            bail_if!(exec.reader.bits_in_buf < state_bits, CE::InvalidData);
                        }
                        exec.ll_state = usize::from(ll_entry.baseline) + exec.reader.read_bits_unchecked_avail(ll_entry.num_bits) as usize;
                        exec.ml_state = usize::from(ml_entry.baseline) + exec.reader.read_bits_unchecked_avail(ml_entry.num_bits) as usize;
                        exec.of_state = usize::from(of_entry.baseline) + exec.reader.read_bits_unchecked_avail(of_entry.num_bits) as usize;
                    } else {
                        bail_if!(exec.reader.bits_remaining() != 0, CE::InvalidData);
                    }

                    let actual_offset = if offset_val > 3 {
                        let off = usize::try_from(offset_val - 3).map_err(|_| CE::InvalidData)?;
                        self.rep_offsets = [off, self.rep_offsets[0], self.rep_offsets[1]];
                        off
                    } else if ll == 0 {
                        match offset_val {
                            1 => {
                                let off = self.rep_offsets[1];
                                self.rep_offsets = [off, self.rep_offsets[0], self.rep_offsets[2]];
                                off
                            }
                            2 => {
                                let off = self.rep_offsets[2];
                                self.rep_offsets = [off, self.rep_offsets[0], self.rep_offsets[1]];
                                off
                            }
                            _ => {
                                bail_if!(self.rep_offsets[0] <= 1, CE::InvalidData);
                                let off = self.rep_offsets[0] - 1;
                                self.rep_offsets = [off, self.rep_offsets[0], self.rep_offsets[1]];
                                off
                            }
                        }
                    } else {
                        match offset_val {
                            1 => self.rep_offsets[0],
                            2 => {
                                let off = self.rep_offsets[1];
                                self.rep_offsets = [off, self.rep_offsets[0], self.rep_offsets[2]];
                                off
                            }
                            _ => {
                                let off = self.rep_offsets[2];
                                self.rep_offsets = [off, self.rep_offsets[0], self.rep_offsets[1]];
                                off
                            }
                        }
                    };

                    bail_if!(ll > lit_len - exec.lit_pos, CE::InvalidData);
                    let seq_total = ll.checked_add(ml).ok_or(CE::InvalidData)?;
                    let next_block_produced = exec.block_produced.checked_add(seq_total).ok_or(CE::InvalidData)?;
                    bail_if!(next_block_produced > max_block_size, CE::InvalidData);
                    let hist_after_lit = ring_total_base.saturating_add((op - start_out + ll) as u64).min(frame_window_size);
                    bail_if!(actual_offset == 0 || (actual_offset as u64) > hist_after_lit, CE::InvalidData);

                    // Fast path: full sequence fits in output buffer
                    if seq_total <= out_len - op {
                        if ll > 0 {
                            output[op..op + ll].copy_from_slice(&literals[exec.lit_pos..exec.lit_pos + ll]);
                            exec.lit_pos += ll;
                            op += ll;
                        }
                        if ml > 0 {
                            Self::copy_match_direct(&self.ring, start_out, op, actual_offset, ml, output);
                            op += ml;
                        }
                        exec.block_produced = next_block_produced;
                        continue;
                    }

                    exec.pending_lit_rem = ll;
                    exec.pending_match_rem = ml;
                    exec.pending_match_offset = actual_offset;
                    continue;
                }
                if exec.lit_pos < lit_len {
                    let rem = lit_len - exec.lit_pos;
                    let next_block_produced = exec.block_produced.checked_add(rem).ok_or(CE::InvalidData)?;
                    bail_if!(next_block_produced > max_block_size, CE::InvalidData);
                    if rem <= out_len - op {
                        output[op..op + rem].copy_from_slice(&literals[exec.lit_pos..lit_len]);
                        exec.lit_pos = lit_len;
                        exec.block_produced = next_block_produced;
                        op += rem;
                        return Ok(true);
                    }
                    exec.pending_lit_rem = rem;
                    continue;
                }
                return Ok(true);
            }
        })();

        *out_pos = op;
        let produced = &output[start_out..op];
        match res {
            Ok(done_block) => {
                if !produced.is_empty() {
                    if !done_block || !self.last_block {
                        self.ring.push_slice(produced);
                    }
                    self.record_output(produced)?;
                }
                if !done_block {
                    self.seq_exec = Some(exec);
                }
                Ok(done_block)
            }
            Err(e) => Err(e),
        }
    }
}

/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 8878 Zstandard decoder
/// with a bounded circular history window.
#[derive(Clone, Debug)]
pub struct ZstdDecoder {
    state: ZstdState,
    skip_rem: u32,
    max_window_bytes: usize,
    inner: Option<Box<ZstdInner>>,
}

const _: () = assert!(core::mem::size_of::<ZstdDecoder>() <= 64);

impl Default for ZstdDecoder {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdDecoder {
    /// Creates a new streaming RFC 8878 Zstandard decoder with the default 8 MiB maximum history window.
    #[inline]
    pub fn new() -> Self {
        Self::with_max_window_bytes(DEFAULT_MAX_ZSTD_WINDOW_BYTES)
    }

    /// Creates a new streaming RFC 8878 Zstandard decoder enforcing `max_window_bytes` as the upper
    /// bound on frame window allocation.
    #[inline]
    pub fn with_max_window_bytes(max_window_bytes: usize) -> Self {
        Self { state: ZstdState::FrameMagic, skip_rem: 0, max_window_bytes, inner: None }
    }

    /// Returns the configured maximum history window size in bytes.
    #[inline(always)]
    pub const fn max_window_bytes(&self) -> usize {
        self.max_window_bytes
    }

    #[cold]
    #[inline(never)]
    fn alloc_inner() -> Box<ZstdInner> {
        Box::new(ZstdInner::new())
    }

    #[inline(always)]
    fn ensure_inner(&mut self) -> &mut ZstdInner {
        self.inner.get_or_insert_with(Self::alloc_inner)
    }

    fn finish_block(state: &mut ZstdState, inner: &mut ZstdInner) -> Result<(), CE> {
        if inner.last_block {
            if let Some(fcs) = inner.fcs {
                bail_if!(inner.frame_produced != fcs, CE::InvalidData);
            }
            if inner.has_checksum {
                inner.hdr_len = 0;
                *state = ZstdState::Checksum;
            } else {
                *state = ZstdState::BetweenFrames;
            }
        } else {
            inner.hdr_len = 0;
            *state = ZstdState::BlockHeader;
        }
        Ok(())
    }
}

impl StreamCodec for ZstdDecoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if let ZstdState::Errored(e) = self.state {
            return Err(e);
        }
        if matches!(self.state, ZstdState::Done) {
            return if input.is_empty() {
                Ok(CodecProgress { consumed: 0, produced: 0, finished: true })
            } else {
                self.state = ZstdState::Errored(CE::AlreadyFinished);
                Err(CE::AlreadyFinished)
            };
        }

        let max_window_bytes = self.max_window_bytes;
        let mut state = self.state;
        let mut skip_rem = self.skip_rem;
        let inner = self.ensure_inner();
        let (mut in_pos, mut out_pos) = (0usize, 0usize);

        let res: Result<bool, CE> = (|| loop {
            match state {
                ZstdState::FrameMagic => {
                    if inner.hdr_len == 0 && in_pos < input.len() {
                        let b0 = input[in_pos];
                        bail_if!(b0 != 0x28 && !(0x50..=0x5F).contains(&b0), CE::InvalidData);
                    }
                    if !inner.fill_hdr(4, input, &mut in_pos) {
                        return Ok(false);
                    }
                    let magic = u32::from_le_bytes([inner.hdr_buf[0], inner.hdr_buf[1], inner.hdr_buf[2], inner.hdr_buf[3]]);
                    inner.hdr_len = 0;
                    if magic == ZSTD_MAGIC {
                        inner.reset_frame_state();
                        state = ZstdState::FrameHeaderDesc;
                    } else if (magic & SKIPPABLE_MAGIC_MASK) == SKIPPABLE_MAGIC_BASE {
                        state = ZstdState::SkippableSize;
                    } else {
                        return Err(CE::InvalidData);
                    }
                }
                ZstdState::SkippableSize => {
                    if !inner.fill_hdr(4, input, &mut in_pos) {
                        return Ok(false);
                    }
                    skip_rem = u32::from_le_bytes([inner.hdr_buf[0], inner.hdr_buf[1], inner.hdr_buf[2], inner.hdr_buf[3]]);
                    inner.hdr_len = 0;
                    state = ZstdState::SkippableSkip;
                }
                ZstdState::SkippableSkip => {
                    if skip_rem == 0 {
                        state = ZstdState::BetweenFrames;
                        continue;
                    }
                    let avail = input.len() - in_pos;
                    if avail == 0 {
                        return Ok(false);
                    }
                    let take = avail.min(skip_rem as usize);
                    in_pos += take;
                    skip_rem -= take as u32;
                }
                ZstdState::FrameHeaderDesc => {
                    if in_pos >= input.len() {
                        return Ok(false);
                    }
                    let fhd = input[in_pos];
                    in_pos += 1;
                    // Unused bit (bit 4) must be 0; Reserved bit (bit 3) and external dictionaries (bits 1..0) are unsupported.
                    bail_if!((fhd & 0x10) != 0, CE::InvalidData);
                    bail_if!((fhd & 0x08) != 0 || (fhd & 0x03) != 0, CE::UnsupportedMethod);
                    let fcs_flag = fhd >> 6;
                    let single_segment = (fhd & 0x20) != 0;
                    let wd_len = usize::from(!single_segment);
                    let fcs_len = match (fcs_flag, single_segment) {
                        (0, false) => 0usize,
                        (0, true) => 1usize,
                        (1, _) => 2usize,
                        (2, _) => 4usize,
                        _ => 8usize,
                    };
                    inner.fhd = fhd;
                    inner.has_checksum = (fhd & 0x04) != 0;
                    inner.hdr_len = 0;
                    inner.hdr_need = (wd_len + fcs_len) as u8;
                    state = ZstdState::FrameHeaderRest;
                }
                ZstdState::FrameHeaderRest => {
                    if !inner.fill_hdr(usize::from(inner.hdr_need), input, &mut in_pos) {
                        return Ok(false);
                    }
                    inner.parse_frame_header(max_window_bytes)?;
                    state = ZstdState::BlockHeader;
                }
                ZstdState::BlockHeader => {
                    if !inner.fill_hdr(3, input, &mut in_pos) {
                        return Ok(false);
                    }
                    let hdr = u32::from_le_bytes([inner.hdr_buf[0], inner.hdr_buf[1], inner.hdr_buf[2], 0]);
                    inner.hdr_len = 0;
                    inner.last_block = (hdr & 1) != 0;
                    let block_type = (hdr >> 1) & 3;
                    let block_size = (hdr >> 3) as usize;
                    match block_type {
                        0 => {
                            bail_if!(block_size > inner.max_block_size, CE::InvalidData);
                            inner.block_rem = block_size;
                            state = ZstdState::RawBlock;
                        }
                        1 => {
                            bail_if!(block_size > inner.max_block_size, CE::InvalidData);
                            inner.block_rem = block_size;
                            state = ZstdState::RleBlockByte;
                        }
                        2 => {
                            bail_if!(block_size == 0 || block_size > inner.max_block_size, CE::InvalidData);
                            inner.block_rem = block_size;
                            inner.block_buf.clear();
                            state = ZstdState::CompressedBlockRead;
                        }
                        _ => return Err(CE::InvalidData),
                    }
                }
                ZstdState::RawBlock => {
                    if inner.block_rem == 0 {
                        Self::finish_block(&mut state, inner)?;
                        continue;
                    }
                    let avail_in = input.len() - in_pos;
                    let avail_out = output.len() - out_pos;
                    if avail_in == 0 || avail_out == 0 {
                        return Ok(false);
                    }
                    let take = inner.block_rem.min(avail_in).min(avail_out);
                    let src = &input[in_pos..in_pos + take];
                    output[out_pos..out_pos + take].copy_from_slice(src);
                    inner.ring.push_slice(src);
                    inner.record_output(src)?;
                    in_pos += take;
                    out_pos += take;
                    inner.block_rem -= take;
                }
                ZstdState::RleBlockByte => {
                    if in_pos >= input.len() {
                        return Ok(false);
                    }
                    inner.rle_byte = input[in_pos];
                    in_pos += 1;
                    state = ZstdState::RleBlockEmit;
                }
                ZstdState::RleBlockEmit => {
                    if inner.block_rem == 0 {
                        Self::finish_block(&mut state, inner)?;
                        continue;
                    }
                    let avail_out = output.len() - out_pos;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = inner.block_rem.min(avail_out);
                    let dst = &mut output[out_pos..out_pos + take];
                    dst.fill(inner.rle_byte);
                    inner.ring.push_repeated(inner.rle_byte, take);
                    inner.record_output(dst)?;
                    out_pos += take;
                    inner.block_rem -= take;
                }
                ZstdState::CompressedBlockRead => {
                    let avail_in = input.len() - in_pos;
                    if avail_in == 0 {
                        return Ok(false);
                    }
                    let take = inner.block_rem.min(avail_in);
                    inner.block_buf.extend_from_slice(&input[in_pos..in_pos + take]);
                    in_pos += take;
                    inner.block_rem -= take;
                    if inner.block_rem == 0 {
                        inner.prepare_compressed_block()?;
                        state = ZstdState::CompressedBlockExec;
                    }
                }
                ZstdState::CompressedBlockExec => {
                    if inner.step_compressed_exec(output, &mut out_pos)? {
                        Self::finish_block(&mut state, inner)?;
                    } else {
                        return Ok(false);
                    }
                }
                ZstdState::Checksum => {
                    if !inner.fill_hdr(4, input, &mut in_pos) {
                        return Ok(false);
                    }
                    let expected = u32::from_le_bytes([inner.hdr_buf[0], inner.hdr_buf[1], inner.hdr_buf[2], inner.hdr_buf[3]]);
                    inner.hdr_len = 0;
                    bail_if!(expected != inner.hasher.digest_u32(), CE::ChecksumMismatch);
                    state = ZstdState::BetweenFrames;
                }
                ZstdState::BetweenFrames => {
                    if in_pos < input.len() {
                        inner.hdr_len = 0;
                        state = ZstdState::FrameMagic;
                    } else if is_eof {
                        state = ZstdState::Done;
                        return Ok(true);
                    } else {
                        return Ok(false);
                    }
                }
                ZstdState::Done => return Ok(true),
                ZstdState::Errored(e) => return Err(e),
            }
        })();

        self.state = state;
        self.skip_rem = skip_rem;
        match res {
            Ok(true) => Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: true }),
            Ok(false) => {
                if is_eof && in_pos == input.len() && out_pos == 0 && !output.is_empty() {
                    self.state = ZstdState::Errored(CE::UnexpectedEof);
                    return Err(CE::UnexpectedEof);
                }
                Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished: false })
            }
            Err(e) => {
                self.state = ZstdState::Errored(e);
                Err(e)
            }
        }
    }

    #[inline(always)]
    fn is_finished(&self) -> bool {
        matches!(self.state, ZstdState::Done)
    }

    fn reset(&mut self) {
        self.state = ZstdState::FrameMagic;
        self.skip_rem = 0;
        if let Some(inner) = self.inner.as_deref_mut() {
            inner.reset_frame_state();
        }
    }
}
