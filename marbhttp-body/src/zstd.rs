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

#[inline(always)]
const fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(always)]
const fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}

#[inline(always)]
fn parse_frame_header_bytes(fhd: u8, bytes: &[u8], max_window_bytes: usize) -> Result<(Option<u64>, usize, usize), CE> {
    let (fcs_flag, single_segment) = (fhd >> 6, (fhd & 0x20) != 0);
    let mut pos = 0usize;
    let window_size: u64 = if !single_segment {
        bail_if!(pos >= bytes.len(), CE::InvalidData);
        let wd = bytes[pos];
        pos += 1;
        let base = 1u64 << (10u32 + u32::from(wd >> 3));
        let ws = base.checked_add((base >> 3) * u64::from(wd & 0x07)).ok_or(CE::DecompressedTooLarge)?;
        bail_if!(ws > max_window_bytes as u64, CE::DecompressedTooLarge);
        ws
    } else {
        0
    };
    let fcs_len = [usize::from(single_segment), 2, 4, 8][usize::from(fcs_flag)];
    bail_if!(pos + fcs_len > bytes.len(), CE::InvalidData);
    let fcs = match fcs_len {
        0 => None,
        1 => Some(u64::from(bytes[pos])),
        2 => Some(u64::from(u16::from_le_bytes([bytes[pos], bytes[pos + 1]])) + 256),
        4 => Some(u64::from(le_u32(bytes, pos))),
        _ => Some(le_u64(bytes, pos)),
    };
    pos += fcs_len;
    let effective_window = if single_segment {
        let size = fcs.ok_or(CE::InvalidData)?;
        bail_if!(size > max_window_bytes as u64, CE::DecompressedTooLarge);
        size as usize
    } else {
        window_size as usize
    };
    Ok((fcs, effective_window, pos))
}

#[derive(Clone, Debug)]
struct XxHash64 {
    total_len: u64,
    v: [u64; 4],
    mem: [u8; 32],
    mem_len: usize,
}

impl XxHash64 {
    const INIT_V: [u64; 4] = [PRIME64_1.wrapping_add(PRIME64_2), PRIME64_2, 0, 0u64.wrapping_sub(PRIME64_1)];

    #[inline(always)]
    const fn new() -> Self {
        Self { total_len: 0, v: Self::INIT_V, mem: [0u8; 32], mem_len: 0 }
    }

    #[inline(always)]
    fn reset(&mut self) {
        *self = Self::new();
    }

    #[inline(always)]
    fn stripe_round(v: &mut [u64; 4], s: &[u8; 32]) {
        v[0] = xxh64_round(v[0], le_u64(s, 0));
        v[1] = xxh64_round(v[1], le_u64(s, 8));
        v[2] = xxh64_round(v[2], le_u64(s, 16));
        v[3] = xxh64_round(v[3], le_u64(s, 24));
    }

    #[inline(always)]
    fn fold_stripes(v: &mut [u64; 4], stripes: &[[u8; 32]]) {
        let (pairs, single) = stripes.as_chunks::<2>();
        for [s0, s1] in pairs {
            Self::stripe_round(v, s0);
            Self::stripe_round(v, s1);
        }
        for s in single {
            Self::stripe_round(v, s);
        }
    }

    #[inline(always)]
    fn fold_repeated(v: &mut [u64; 4], byte: u8, n_stripes: usize) {
        let k_mul = u64::from_ne_bytes([byte; 8]).wrapping_mul(PRIME64_2);
        for _ in 0..n_stripes {
            for lane in v.iter_mut() {
                *lane = lane.wrapping_add(k_mul).rotate_left(31).wrapping_mul(PRIME64_1);
            }
        }
    }

    #[inline(always)]
    fn fill_pending(&mut self, len: usize, write: impl FnOnce(&mut [u8])) -> Option<usize> {
        let need = 32 - self.mem_len;
        if len < need {
            write(&mut self.mem[self.mem_len..self.mem_len + len]);
            self.mem_len += len;
            return None;
        }
        write(&mut self.mem[self.mem_len..32]);
        let stripe = self.mem;
        Self::stripe_round(&mut self.v, &stripe);
        self.mem_len = 0;
        Some(need)
    }

    fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.mem_len > 0 {
            let Some(used) = self.fill_pending(data.len(), |dst| dst.copy_from_slice(&data[..dst.len()])) else {
                return;
            };
            data = &data[used..];
        }
        let (stripes, rem) = data.as_chunks::<32>();
        if !stripes.is_empty() {
            let mut v = self.v;
            Self::fold_stripes(&mut v, stripes);
            self.v = v;
        }
        if !rem.is_empty() {
            self.mem[..rem.len()].copy_from_slice(rem);
            self.mem_len = rem.len();
        }
    }

    fn update_repeated(&mut self, byte: u8, mut count: usize) {
        if count == 0 {
            return;
        }
        self.total_len = self.total_len.wrapping_add(count as u64);
        if self.mem_len > 0 {
            let Some(used) = self.fill_pending(count, |dst| dst.fill(byte)) else {
                return;
            };
            count -= used;
        }
        let n_stripes = count >> 5;
        if n_stripes > 0 {
            let mut v = self.v;
            Self::fold_repeated(&mut v, byte, n_stripes);
            self.v = v;
        }
        let rem = count & 31;
        if rem > 0 {
            self.mem[..rem].fill(byte);
            self.mem_len = rem;
        }
    }

    #[inline(always)]
    fn finalize_acc(v: [u64; 4]) -> u64 {
        let mut acc = v[0].rotate_left(1).wrapping_add(v[1].rotate_left(7)).wrapping_add(v[2].rotate_left(12)).wrapping_add(v[3].rotate_left(18));
        for lane in v {
            acc = xxh64_merge_round(acc, lane);
        }
        acc
    }

    #[inline(always)]
    fn finalize_tail(mut h: u64, rem: &[u8]) -> u32 {
        let mut p = 0usize;
        while p + 8 <= rem.len() {
            h ^= xxh64_round(0, le_u64(rem, p));
            h = h.rotate_left(27).wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4);
            p += 8;
        }
        if p + 4 <= rem.len() {
            h ^= u64::from(le_u32(rem, p)).wrapping_mul(PRIME64_1);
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

    #[inline]
    fn oneshot_u32(data: &[u8]) -> u32 {
        let (stripes, rem) = data.as_chunks::<32>();
        let h = if !stripes.is_empty() {
            let mut v = Self::INIT_V;
            Self::fold_stripes(&mut v, stripes);
            Self::finalize_acc(v)
        } else {
            PRIME64_5
        };
        Self::finalize_tail(h.wrapping_add(data.len() as u64), rem)
    }

    #[inline]
    fn oneshot_repeated_u32(byte: u8, count: usize) -> u32 {
        let n_stripes = count >> 5;
        let h = if n_stripes > 0 {
            let mut v = Self::INIT_V;
            Self::fold_repeated(&mut v, byte, n_stripes);
            Self::finalize_acc(v)
        } else {
            PRIME64_5
        };
        let tail = [byte; 31];
        Self::finalize_tail(h.wrapping_add(count as u64), &tail[..count & 31])
    }

    fn digest_u32(&self) -> u32 {
        let h = if self.total_len >= 32 { Self::finalize_acc(self.v) } else { PRIME64_5 };
        Self::finalize_tail(h.wrapping_add(self.total_len), &self.mem[..self.mem_len])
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

    fn push_inner(&mut self, len: usize, src: RingSrc<'_>) {
        if len == 0 {
            return;
        }
        self.total_written = self.total_written.saturating_add(len as u64);
        let cap = self.cap;
        if cap == 0 {
            return;
        }
        if len >= cap {
            let start = len - cap;
            if self.buf.len() < cap {
                self.buf.clear();
                src.extend_into(&mut self.buf, start, cap);
            } else {
                src.write_into(&mut self.buf[..cap], start);
            }
            self.head = 0;
            return;
        }
        if self.buf.len() < cap {
            let room = cap - self.buf.len();
            if len <= room {
                src.extend_into(&mut self.buf, 0, len);
                self.head = if self.buf.len() == cap { 0 } else { self.buf.len() };
                return;
            }
            src.extend_into(&mut self.buf, 0, room);
            let rest = len - room;
            src.write_into(&mut self.buf[..rest], room);
            self.head = rest;
            return;
        }
        let first = (cap - self.head).min(len);
        src.write_into(&mut self.buf[self.head..self.head + first], 0);
        let rem = len - first;
        if rem > 0 {
            src.write_into(&mut self.buf[..rem], first);
            self.head = rem;
        } else {
            self.head += first;
            if self.head == cap {
                self.head = 0;
            }
        }
    }

    #[inline]
    fn push_slice(&mut self, data: &[u8]) {
        self.push_inner(data.len(), RingSrc::Slice(data));
    }

    #[inline]
    fn push_repeated(&mut self, byte: u8, count: usize) {
        self.push_inner(count, RingSrc::Repeat(byte));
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

#[derive(Clone, Copy)]
enum RingSrc<'a> {
    Slice(&'a [u8]),
    Repeat(u8),
}

impl RingSrc<'_> {
    #[inline(always)]
    fn extend_into(self, buf: &mut Vec<u8>, off: usize, count: usize) {
        match self {
            Self::Slice(data) => buf.extend_from_slice(&data[off..off + count]),
            Self::Repeat(byte) => buf.resize(buf.len() + count, byte),
        }
    }

    #[inline(always)]
    fn write_into(self, dst: &mut [u8], off: usize) {
        match self {
            Self::Slice(data) => dst.copy_from_slice(&data[off..off + dst.len()]),
            Self::Repeat(byte) => dst.fill(byte),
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

const fn build_fse_into(entries: &mut [FseEntry], accuracy_log: u8, probs: &[i16]) -> Result<(), CE> {
    let table_size = 1usize << accuracy_log;
    if entries.len() < table_size || probs.len() > 64 {
        return Err(CE::InvalidData);
    }
    let mut idx = 0usize;
    while idx < table_size {
        entries[idx] = EMPTY_FSE_ENTRY;
        idx += 1;
    }
    let mask = table_size - 1;
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mut symbol_next = [0u16; 64];
    let mut high_threshold = table_size;

    let mut sym = 0usize;
    while sym < probs.len() {
        let prob = probs[sym];
        if prob == -1 {
            if high_threshold == 0 {
                return Err(CE::InvalidData);
            }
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
    if pos != 0 {
        return Err(CE::InvalidData);
    }

    idx = 0;
    while idx < table_size {
        let s = entries[idx].symbol as usize;
        let next_state = symbol_next[s];
        if next_state == 0 {
            return Err(CE::InvalidData);
        }
        symbol_next[s] = next_state.wrapping_add(1);
        let high_bit = (15 - next_state.leading_zeros()) as u8;
        let num_bits = accuracy_log.saturating_sub(high_bit);
        let shifted = (next_state as usize) << num_bits;
        if shifted < table_size {
            return Err(CE::InvalidData);
        }
        let baseline = shifted - table_size;
        entries[idx].num_bits = num_bits;
        entries[idx].baseline = baseline as u16;
        idx += 1;
    }
    Ok(())
}

const fn build_predef_fse<const N: usize>(accuracy_log: u8, probs: &[i16]) -> [FseEntry; N] {
    let mut entries = [EMPTY_FSE_ENTRY; N];
    assert!(build_fse_into(&mut entries, accuracy_log, probs).is_ok());
    entries
}

static PREDEF_LL_TABLE: [FseEntry; 64] = build_predef_fse::<64>(6, &PREDEF_LL_DIST);
static PREDEF_OF_TABLE: [FseEntry; 32] = build_predef_fse::<32>(5, &PREDEF_OF_DIST);
static PREDEF_ML_TABLE: [FseEntry; 64] = build_predef_fse::<64>(6, &PREDEF_ML_DIST);

fn read_fse_header(data: &[u8], max_symbol: usize, max_log: u8, probs: &mut [i16; 64]) -> Result<(u8, usize, usize), CE> {
    bail_if!(data.is_empty() || max_symbol >= 64, CE::InvalidData);
    let total_bits = data.len() * 8;
    let peek_fwd = |pos: usize, n: u8| -> u32 {
        let byte_idx = pos / 8;
        let bit_off = pos % 8;
        let word = if byte_idx + 8 <= data.len() {
            le_u64(data, byte_idx)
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

    fn configure_mode(&mut self, mode: u8, data: &[u8], pos: &mut usize, (predef, predef_log): (&'static [FseEntry], u8), (max_symbol, max_log): (usize, u8)) -> Result<(), CE> {
        match mode {
            0 => self.slot = FseSlot::Predef(predef, predef_log),
            1 => {
                bail_if!(*pos >= data.len(), CE::InvalidData);
                let sym = data[*pos];
                *pos += 1;
                bail_if!(usize::from(sym) > max_symbol, CE::InvalidData);
                self.slot = FseSlot::Rle([FseEntry { symbol: sym, num_bits: 0, baseline: 0 }]);
            }
            2 => *pos += self.read_custom(&data[*pos..], max_symbol, max_log)?,
            _ => bail_if!(matches!(self.slot, FseSlot::Unset), CE::InvalidData),
        }
        Ok(())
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
                let word = le_u64(data, self.byte_pos - 8);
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
            let mut states = [reader.read_bits(bit_data, acc_log)? as usize, reader.read_bits(bit_data, acc_log)? as usize];
            let fse = &fse_entries[..fse_size];
            let (mut n, mut cur) = (0usize, 0usize);
            loop {
                bail_if!(n >= 255, CE::InvalidData);
                let e = *fse.get(states[cur]).ok_or(CE::InvalidData)?;
                weights[n] = e.symbol;
                n += 1;
                if reader.bits_remaining() < usize::from(e.num_bits) {
                    bail_if!(n >= 255, CE::InvalidData);
                    weights[n] = fse.get(states[cur ^ 1]).ok_or(CE::InvalidData)?.symbol;
                    n += 1;
                    break;
                }
                states[cur] = usize::from(e.baseline) + reader.read_bits(bit_data, e.num_bits)? as usize;
                cur ^= 1;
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

        let full_table_len = 1usize << MAX_HUFF_BITS;
        if self.entries.len() < full_table_len {
            self.entries.resize(full_table_len, EMPTY_HUFF_ENTRY);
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
            for slot in &mut out[i..i + 4] {
                let e = entries[reader.peek_padded(max_bits)];
                reader.consume_fast(e.num_bits);
                *slot = e.symbol;
            }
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
        let Some(table) = self.entries.first_chunk::<{ 1 << MAX_HUFF_BITS }>() else {
            return Err(CE::InvalidData);
        };
        let max_bits = self.max_bits;
        bail_if!(max_bits == 0 || max_bits > MAX_HUFF_BITS, CE::InvalidData);
        let shift = (64 - max_bits).max(64 - MAX_HUFF_BITS);
        let table_mask = (1usize << MAX_HUFF_BITS) - 1;

        let (o1, rest) = out.split_at_mut(q);
        let (o2, rest) = rest.split_at_mut(q);
        let (o3, o4) = rest.split_at_mut(q);
        let rem = o4.len();

        #[inline(always)]
        fn init_fast_stream(data: &[u8]) -> Result<(&[u8], u8), CE> {
            let Some(&last) = data.last() else {
                return Err(CE::InvalidData);
            };
            bail_if!(last == 0, CE::InvalidData);
            let c = (last.leading_zeros() as u8) + 1;
            if c == 8 {
                Ok((&data[..data.len() - 1], 0))
            } else {
                Ok((data, c))
            }
        }

        let (mut s0, mut c0) = init_fast_stream(streams[0])?;
        let (mut s1, mut c1) = init_fast_stream(streams[1])?;
        let (mut s2, mut c2) = init_fast_stream(streams[2])?;
        let (mut s3, mut c3) = init_fast_stream(streams[3])?;

        // 4 symbols * 11 max bits = 44 <= 57 guaranteed valid bits per 64-bit reload.
        let n4 = rem & !3;
        let (ch0, _) = o1[..n4].as_chunks_mut::<4>();
        let (ch1, _) = o2[..n4].as_chunks_mut::<4>();
        let (ch2, _) = o3[..n4].as_chunks_mut::<4>();
        let (ch3, _) = o4[..n4].as_chunks_mut::<4>();

        let mut i = 0usize;
        for (((d0, d1), d2), d3) in ch0.iter_mut().zip(ch1).zip(ch2).zip(ch3) {
            let (Some(w0), Some(w1), Some(w2), Some(w3)) = (s0.last_chunk::<8>(), s1.last_chunk::<8>(), s2.last_chunk::<8>(), s3.last_chunk::<8>()) else {
                break;
            };
            let mut b0 = u64::from_le_bytes(*w0) << (c0 & 7);
            let mut b1 = u64::from_le_bytes(*w1) << (c1 & 7);
            let mut b2 = u64::from_le_bytes(*w2) << (c2 & 7);
            let mut b3 = u64::from_le_bytes(*w3) << (c3 & 7);
            let (mut n0, mut n1, mut n2, mut n3) = (c0 & 7, c1 & 7, c2 & 7, c3 & 7);

            macro_rules! step {
                ($idx:expr, shift) => {{
                    let e0 = table[((b0 >> shift) as usize) & table_mask];
                    let e1 = table[((b1 >> shift) as usize) & table_mask];
                    let e2 = table[((b2 >> shift) as usize) & table_mask];
                    let e3 = table[((b3 >> shift) as usize) & table_mask];
                    d0[$idx] = e0.symbol;
                    d1[$idx] = e1.symbol;
                    d2[$idx] = e2.symbol;
                    d3[$idx] = e3.symbol;
                    b0 <<= e0.num_bits;
                    b1 <<= e1.num_bits;
                    b2 <<= e2.num_bits;
                    b3 <<= e3.num_bits;
                    n0 = n0.wrapping_add(e0.num_bits);
                    n1 = n1.wrapping_add(e1.num_bits);
                    n2 = n2.wrapping_add(e2.num_bits);
                    n3 = n3.wrapping_add(e3.num_bits);
                }};
                ($idx:expr, last) => {{
                    let e0 = table[((b0 >> shift) as usize) & table_mask];
                    let e1 = table[((b1 >> shift) as usize) & table_mask];
                    let e2 = table[((b2 >> shift) as usize) & table_mask];
                    let e3 = table[((b3 >> shift) as usize) & table_mask];
                    d0[$idx] = e0.symbol;
                    d1[$idx] = e1.symbol;
                    d2[$idx] = e2.symbol;
                    d3[$idx] = e3.symbol;
                    n0 = n0.wrapping_add(e0.num_bits);
                    n1 = n1.wrapping_add(e1.num_bits);
                    n2 = n2.wrapping_add(e2.num_bits);
                    n3 = n3.wrapping_add(e3.num_bits);
                }};
            }

            step!(0, shift);
            step!(1, shift);
            step!(2, shift);
            step!(3, last);

            // n <= 7 + 4*11 = 51 < 64, so (n >> 3) <= 6 < 8 <= s.len() (zero bounds checks).
            s0 = &s0[..s0.len() - (usize::from(n0 >> 3) & 7)];
            s1 = &s1[..s1.len() - (usize::from(n1 >> 3) & 7)];
            s2 = &s2[..s2.len() - (usize::from(n2 >> 3) & 7)];
            s3 = &s3[..s3.len() - (usize::from(n3 >> 3) & 7)];
            c0 = n0 & 7;
            c1 = n1 & 7;
            c2 = n2 & 7;
            c3 = n3 & 7;
            i += 4;
        }

        #[inline(always)]
        fn to_rev_reader(rem_data: &[u8], bit_off: u8) -> RevBitReader {
            let mut r = if bit_off == 0 || rem_data.is_empty() {
                RevBitReader { bits: 0, bits_in_buf: 0, byte_pos: rem_data.len() }
            } else {
                let last = rem_data[rem_data.len() - 1];
                RevBitReader { bits: u64::from(last) << (56 + bit_off), bits_in_buf: 8 - bit_off, byte_pos: rem_data.len() - 1 }
            };
            r.refill(rem_data);
            r
        }

        let mut readers = [to_rev_reader(s0, c0), to_rev_reader(s1, c1), to_rev_reader(s2, c2), to_rev_reader(s3, c3)];
        let rem_streams = [s0, s1, s2, s3];
        let outs = [o1, o2, o3, o4];
        for j in 0..4 {
            for slot in &mut outs[j][i..] {
                readers[j].refill(rem_streams[j]);
                let e = table[readers[j].peek_padded(max_bits) & table_mask];
                readers[j].consume(e.num_bits)?;
                *slot = e.symbol;
            }
            bail_if!(readers[j].bits_remaining() != 0, CE::InvalidData);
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

#[derive(Clone, Copy, Debug)]
enum LiteralSource {
    Decoded { len: usize },
    Raw { start: usize, len: usize },
    Rle { byte: u8, len: usize },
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
    lit_source: LiteralSource,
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
    frame_clean: bool,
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
            lit_source: LiteralSource::Decoded { len: 0 },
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
            frame_clean: true,
        }
    }

    fn reset_frame_state(&mut self) {
        if self.frame_clean {
            return;
        }
        (self.hdr_len, self.hdr_need, self.fhd, self.has_checksum, self.fcs, self.frame_window_size, self.max_block_size, self.frame_produced, self.last_block, self.block_rem, self.rle_byte) =
            (0, 0, 0, false, None, 0, MAX_BLOCK_SIZE, 0, false, 0, 0);
        self.ring.reset_frame(0);
        self.hasher.reset();
        self.block_buf.clear();
        self.lit_source = LiteralSource::Decoded { len: 0 };
        self.huff_table.invalidate();
        self.ll_bank.clear_slot();
        self.of_bank.clear_slot();
        self.ml_bank.clear_slot();
        (self.rep_offsets, self.seq_exec, self.frame_clean) = ([1, 4, 8], None, true);
    }

    #[inline(always)]
    fn lit_len(&self) -> usize {
        match self.lit_source {
            LiteralSource::Decoded { len } | LiteralSource::Raw { len, .. } | LiteralSource::Rle { len, .. } => len,
        }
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
    fn advance_frame_produced(&mut self, count: usize) -> Result<(), CE> {
        self.frame_produced = self.frame_produced.checked_add(count as u64).ok_or(CE::InvalidData)?;
        if let Some(fcs) = self.fcs {
            bail_if!(self.frame_produced > fcs, CE::InvalidData);
        }
        Ok(())
    }

    #[inline(always)]
    fn record_output(&mut self, written: &[u8]) -> Result<(), CE> {
        if !written.is_empty() {
            self.advance_frame_produced(written.len())?;
            if self.has_checksum {
                self.hasher.update(written);
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn record_output_repeated(&mut self, byte: u8, count: usize) -> Result<(), CE> {
        if count > 0 {
            self.advance_frame_produced(count)?;
            if self.has_checksum {
                self.hasher.update_repeated(byte, count);
            }
        }
        Ok(())
    }

    fn parse_frame_header(&mut self, max_window_bytes: usize) -> Result<(), CE> {
        let (fcs, effective_window, _) = parse_frame_header_bytes(self.fhd, &self.hdr_buf[..usize::from(self.hdr_need)], max_window_bytes)?;
        self.fcs = fcs;
        self.frame_window_size = effective_window;
        self.max_block_size = effective_window.min(MAX_BLOCK_SIZE);
        self.ring.cap = effective_window;
        self.hdr_len = 0;
        Ok(())
    }

    #[inline]
    fn decode_huff_literals_into(&mut self, huff_payload: &[u8], four_streams: bool, dst: &mut [u8]) -> Result<(), CE> {
        let regen_size = dst.len();
        if !four_streams {
            self.huff_table.decode_stream_into(huff_payload, dst)
        } else {
            bail_if!(huff_payload.len() < 6 || regen_size < 6, CE::InvalidData);
            let s = [0, 2, 4].map(|o| usize::from(u16::from_le_bytes([huff_payload[o], huff_payload[o + 1]])));
            let sum123 = s[0].checked_add(s[1]).and_then(|x| x.checked_add(s[2])).ok_or(CE::InvalidData)?;
            bail_if!(sum123 > huff_payload.len() - 6, CE::InvalidData);
            let (st1, rest) = huff_payload[6..].split_at(s[0]);
            let (st2, rest) = rest.split_at(s[1]);
            let (st3, st4) = rest.split_at(s[2]);
            let q = regen_size.div_ceil(4);
            bail_if!(regen_size < 3 * q, CE::InvalidData);
            self.huff_table.decode_4streams_into([st1, st2, st3, st4], dst, q)
        }
    }

    /// Decodes the literals section from `data`. When `direct_out` is `Some(out)` and the block has
    /// zero sequences with compressed/treeless literals that fit directly in `out`, decodes straight
    /// into `out` and returns `Ok((consumed, Some(regen_size)))` to avoid copying through `literals_buf`.
    fn decode_literals_section_from(&mut self, data: &[u8], direct_out: Option<&mut [u8]>) -> Result<(usize, Option<usize>), CE> {
        bail_if!(data.is_empty(), CE::InvalidData);
        let lh0 = data[0];
        let lit_type = lh0 & 0x03;
        let size_format = (lh0 >> 2) & 0x03;
        self.lit_source = LiteralSource::Decoded { len: 0 };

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
                self.lit_source = LiteralSource::Raw { start: hdr_size, len: regen_size };
                return Ok((hdr_size + regen_size, None));
            }
            bail_if!(hdr_size + 1 > data.len(), CE::InvalidData);
            self.lit_source = LiteralSource::Rle { byte: data[hdr_size], len: regen_size };
            return Ok((hdr_size + 1, None));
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
                let v = le_u32(data, 0);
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

        let seq_pos = hdr_size + comp_size;
        if let Some(out) = direct_out
            && seq_pos + 1 == data.len()
            && data[seq_pos] == 0
            && regen_size <= out.len()
        {
            self.decode_huff_literals_into(huff_payload, four_streams, &mut out[..regen_size])?;
            return Ok((seq_pos, Some(regen_size)));
        }

        if self.literals_buf.len() < regen_size {
            self.literals_buf.resize(regen_size, 0);
        }
        let mut lit_buf = core::mem::take(&mut self.literals_buf);
        let res = self.decode_huff_literals_into(huff_payload, four_streams, &mut lit_buf[..regen_size]);
        self.literals_buf = lit_buf;
        res?;
        self.lit_source = LiteralSource::Decoded { len: regen_size };
        Ok((seq_pos, None))
    }

    fn prepare_compressed_block_from(&mut self, data: &[u8], direct_out: Option<&mut [u8]>) -> Result<Option<usize>, CE> {
        let (mut pos, direct_written) = self.decode_literals_section_from(data, direct_out)?;
        if let Some(written) = direct_written {
            return Ok(Some(written));
        }
        let data_len = data.len();
        bail_if!(pos >= data_len, CE::InvalidData);

        let b0 = data[pos];
        pos += 1;
        let num_seq = if b0 == 0 {
            0usize
        } else if b0 < 128 {
            usize::from(b0)
        } else if b0 < 255 {
            bail_if!(pos >= data_len, CE::InvalidData);
            let n = ((usize::from(b0) - 128) << 8) + usize::from(data[pos]);
            pos += 1;
            n
        } else {
            bail_if!(pos + 2 > data_len, CE::InvalidData);
            let n = usize::from(data[pos]) + (usize::from(data[pos + 1]) << 8) + 0x7F00;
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
                pending_lit_rem: self.lit_len(),
                pending_match_rem: 0,
                pending_match_offset: 0,
                block_produced: 0,
            });
            return Ok(None);
        }

        bail_if!(pos >= data_len, CE::InvalidData);
        let modes = data[pos];
        pos += 1;
        bail_if!((modes & 0x03) != 0, CE::InvalidData);
        let ll_mode = (modes >> 6) & 0x03;
        let of_mode = (modes >> 4) & 0x03;
        let ml_mode = (modes >> 2) & 0x03;

        self.ll_bank.configure_mode(ll_mode, data, &mut pos, (&PREDEF_LL_TABLE, 6), (LL_BASE.len() - 1, MAX_LL_LOG))?;
        self.of_bank.configure_mode(of_mode, data, &mut pos, (&PREDEF_OF_TABLE, 5), (31, MAX_OF_LOG))?;
        self.ml_bank.configure_mode(ml_mode, data, &mut pos, (&PREDEF_ML_TABLE, 6), (ML_BASE.len() - 1, MAX_ML_LOG))?;

        let seq_data = &data[pos..];
        let mut reader = RevBitReader::init(seq_data)?;
        let (_, ll_log) = self.ll_bank.table()?;
        let (_, of_log) = self.of_bank.table()?;
        let (_, ml_log) = self.ml_bank.table()?;
        let ll_state = reader.read_bits(seq_data, ll_log)? as usize;
        let of_state = reader.read_bits(seq_data, of_log)? as usize;
        let ml_state = reader.read_bits(seq_data, ml_log)? as usize;

        self.seq_exec =
            Some(SeqExecState { seq_data_start: pos, seq_remaining: num_seq, reader, ll_state, of_state, ml_state, lit_pos: 0, pending_lit_rem: 0, pending_match_rem: 0, pending_match_offset: 0, block_produced: 0 });
        Ok(None)
    }

    fn prepare_compressed_block(&mut self, direct_out: Option<&mut [u8]>) -> Result<Option<usize>, CE> {
        let block_buf = core::mem::take(&mut self.block_buf);
        let res = self.prepare_compressed_block_from(&block_buf, direct_out);
        self.block_buf = block_buf;
        res
    }

    #[inline]
    fn copy_match_direct(ring: &RingWindow, start_out: usize, op: usize, offset: usize, take: usize, output: &mut [u8]) {
        let op_rel = op - start_out;
        if offset <= op_rel {
            super::DeflateDecoder::copy_match_in_output(output, op, offset, take);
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

    #[inline(always)]
    fn copy_literals(source: LiteralSource, block_buf: &[u8], literals_buf: &[u8], lit_pos: usize, dst: &mut [u8]) {
        match source {
            LiteralSource::Decoded { .. } => dst.copy_from_slice(&literals_buf[lit_pos..lit_pos + dst.len()]),
            LiteralSource::Raw { start, .. } => dst.copy_from_slice(&block_buf[start + lit_pos..start + lit_pos + dst.len()]),
            LiteralSource::Rle { byte, .. } => dst.fill(byte),
        }
    }

    fn step_compressed_exec_from(&mut self, block_buf: &[u8], output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
        let mut exec = self.seq_exec.take().ok_or(CE::InvalidData)?;
        let start_out = *out_pos;
        let out_len = output.len();
        let mut op = start_out;
        let lit_source = self.lit_source;
        let lit_len = self.lit_len();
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
            let seq_data = &block_buf[exec.seq_data_start..];
            let literals = &self.literals_buf[..];

            loop {
                if exec.pending_lit_rem > 0 {
                    let avail_out = out_len - op;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = exec.pending_lit_rem.min(avail_out);
                    Self::copy_literals(lit_source, block_buf, literals, exec.lit_pos, &mut output[op..op + take]);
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
                    } else {
                        match offset_val as usize - usize::from(ll != 0) {
                            0 => self.rep_offsets[0],
                            1 => {
                                self.rep_offsets.swap(0, 1);
                                self.rep_offsets[0]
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
                            Self::copy_literals(lit_source, block_buf, literals, exec.lit_pos, &mut output[op..op + ll]);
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
                        Self::copy_literals(lit_source, block_buf, literals, exec.lit_pos, &mut output[op..op + rem]);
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

    fn step_compressed_exec(&mut self, output: &mut [u8], out_pos: &mut usize) -> Result<bool, CE> {
        let block_buf = core::mem::take(&mut self.block_buf);
        let res = self.step_compressed_exec_from(&block_buf, output, out_pos);
        self.block_buf = block_buf;
        res
    }

    #[inline]
    fn finish_direct_literals(&mut self, output: &[u8], out_pos: &mut usize, written: usize) -> Result<(), CE> {
        let produced = &output[*out_pos..*out_pos + written];
        *out_pos += written;
        if !produced.is_empty() {
            if !self.last_block {
                self.ring.push_slice(produced);
            }
            self.record_output(produced)?;
        }
        Ok(())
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

    #[inline]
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

    #[inline]
    fn try_decode_oneshot(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Option<Result<CodecProgress, CE>> {
        if input.len() < 10 || le_u32(input, 0) != ZSTD_MAGIC {
            return None;
        }
        let fhd = input[4];
        if (fhd & 0x1B) != 0 {
            return None;
        }
        let has_checksum = (fhd & 0x04) != 0;
        let (fcs, effective_window, hdr_used) = match parse_frame_header_bytes(fhd, &input[5..], self.max_window_bytes) {
            Ok(v) => v,
            Err(CE::DecompressedTooLarge) => return Some(Err(CE::DecompressedTooLarge)),
            Err(_) => return None,
        };
        let pos = 5 + hdr_used;
        let bh = input.get(pos..pos + 3)?;
        let pos = pos + 3;
        let hdr = u32::from_le_bytes([bh[0], bh[1], bh[2], 0]);
        let (last_block, block_type, block_size) = ((hdr & 1) != 0, (hdr >> 1) & 3, (hdr >> 3) as usize);
        if !last_block || block_type > 1 || block_size > effective_window.min(MAX_BLOCK_SIZE) || block_size > output.len() {
            return None;
        }
        if fcs.is_some_and(|expected| block_size as u64 != expected) {
            return Some(Err(CE::InvalidData));
        }
        let payload_in = if block_type == 0 { block_size } else { 1 };
        let total_in = pos + payload_in + usize::from(has_checksum) * 4;
        if total_in != input.len() {
            return None;
        }
        if block_type == 0 {
            let src = &input[pos..pos + block_size];
            output[..block_size].copy_from_slice(src);
            if has_checksum && le_u32(input, pos + payload_in) != XxHash64::oneshot_u32(src) {
                return Some(Err(CE::ChecksumMismatch));
            }
        } else {
            let byte = input[pos];
            output[..block_size].fill(byte);
            if has_checksum && le_u32(input, pos + payload_in) != XxHash64::oneshot_repeated_u32(byte, block_size) {
                return Some(Err(CE::ChecksumMismatch));
            }
        }
        self.state = if is_eof { ZstdState::Done } else { ZstdState::BetweenFrames };
        Some(Ok(CodecProgress { consumed: total_in, produced: block_size, finished: is_eof }))
    }
}

impl StreamCodec for ZstdDecoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if let ZstdState::Errored(e) = self.state {
            return Err(e);
        }
        if matches!(self.state, ZstdState::Done) {
            return super::check_done(input).inspect_err(|&e| self.state = ZstdState::Errored(e));
        }

        if matches!(self.state, ZstdState::FrameMagic)
            && self.inner.as_deref().is_none_or(|i| i.hdr_len == 0)
            && let Some(res) = self.try_decode_oneshot(input, output, is_eof)
        {
            if let Err(e) = res {
                self.state = ZstdState::Errored(e);
            }
            return res;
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
                    let magic = le_u32(&inner.hdr_buf, 0);
                    inner.hdr_len = 0;
                    if magic == ZSTD_MAGIC {
                        inner.reset_frame_state();
                        inner.frame_clean = false;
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
                    skip_rem = le_u32(&inner.hdr_buf, 0);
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
                    let single_segment = (fhd & 0x20) != 0;
                    let fcs_len = [usize::from(single_segment), 2, 4, 8][usize::from(fhd >> 6)];
                    inner.fhd = fhd;
                    inner.has_checksum = (fhd & 0x04) != 0;
                    inner.hdr_len = 0;
                    inner.hdr_need = (usize::from(!single_segment) + fcs_len) as u8;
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
                        0 | 1 => {
                            bail_if!(block_size > inner.max_block_size, CE::InvalidData);
                            inner.block_rem = block_size;
                            state = if block_type == 0 { ZstdState::RawBlock } else { ZstdState::RleBlockByte };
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
                    if !inner.last_block {
                        inner.ring.push_slice(src);
                    }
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
                    output[out_pos..out_pos + take].fill(inner.rle_byte);
                    if !inner.last_block {
                        inner.ring.push_repeated(inner.rle_byte, take);
                    }
                    inner.record_output_repeated(inner.rle_byte, take)?;
                    out_pos += take;
                    inner.block_rem -= take;
                }
                ZstdState::CompressedBlockRead => {
                    let avail_in = input.len() - in_pos;
                    if avail_in == 0 {
                        return Ok(false);
                    }
                    // Contiguous fast path: decode directly from `input` without copying into `block_buf`.
                    if inner.block_buf.is_empty() && avail_in >= inner.block_rem {
                        let block_size = inner.block_rem;
                        let block_data = &input[in_pos..in_pos + block_size];
                        in_pos += block_size;
                        inner.block_rem = 0;
                        if let Some(written) = inner.prepare_compressed_block_from(block_data, Some(&mut output[out_pos..]))? {
                            inner.finish_direct_literals(output, &mut out_pos, written)?;
                            Self::finish_block(&mut state, inner)?;
                        } else if inner.step_compressed_exec_from(block_data, output, &mut out_pos)? {
                            Self::finish_block(&mut state, inner)?;
                        } else {
                            inner.block_buf.extend_from_slice(block_data);
                            state = ZstdState::CompressedBlockExec;
                            return Ok(false);
                        }
                        continue;
                    }
                    let take = inner.block_rem.min(avail_in);
                    inner.block_buf.extend_from_slice(&input[in_pos..in_pos + take]);
                    in_pos += take;
                    inner.block_rem -= take;
                    if inner.block_rem == 0 {
                        if let Some(written) = inner.prepare_compressed_block(Some(&mut output[out_pos..]))? {
                            inner.finish_direct_literals(output, &mut out_pos, written)?;
                            Self::finish_block(&mut state, inner)?;
                        } else {
                            state = ZstdState::CompressedBlockExec;
                        }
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
                    let expected = le_u32(&inner.hdr_buf, 0);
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
        super::inflate::finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = ZstdState::Errored(e))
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

const ENC_WINDOW_SIZE: usize = MAX_BLOCK_SIZE;
const ENC_HASH_BITS: usize = 14;
const ENC_HASH_SIZE: usize = 1 << ENC_HASH_BITS;
const ENC_HASH_SHIFT: u32 = 32 - (ENC_HASH_BITS as u32);
const ENC_WINDOW_DESCRIPTOR: u8 = 7 << 3; // 1 << (10 + 7) = 128 KiB
const ENC_NO_POS: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct FseEncTable<const SYMS: usize, const SIZE: usize> {
    states: [u8; SIZE],
    sym_start: [u8; SYMS],
    sym_len: [u8; SYMS],
}

const fn build_fse_enc<const SYMS: usize, const SIZE: usize>(dec: &[FseEntry; SIZE]) -> FseEncTable<SYMS, SIZE> {
    let mut counts = [0u8; SYMS];
    let mut i = 0usize;
    while i < SIZE {
        counts[dec[i].symbol as usize] += 1;
        i += 1;
    }
    let mut sym_start = [0u8; SYMS];
    let mut sym_len = [0u8; SYMS];
    let mut off = 0u8;
    let mut s = 0usize;
    while s < SYMS {
        sym_start[s] = off;
        sym_len[s] = counts[s];
        off = off.wrapping_add(counts[s]);
        s += 1;
    }
    let mut cursor = sym_start;
    let mut states = [0u8; SIZE];
    let mut st = 0usize;
    while st < SIZE {
        let sym = dec[st].symbol as usize;
        let idx = cursor[sym] as usize;
        states[idx] = st as u8;
        cursor[sym] += 1;
        st += 1;
    }
    FseEncTable { states, sym_start, sym_len }
}

static PREDEF_LL_ENC: FseEncTable<36, 64> = build_fse_enc::<36, 64>(&PREDEF_LL_TABLE);
static PREDEF_OF_ENC: FseEncTable<29, 32> = build_fse_enc::<29, 32>(&PREDEF_OF_TABLE);
static PREDEF_ML_ENC: FseEncTable<53, 64> = build_fse_enc::<53, 64>(&PREDEF_ML_TABLE);

#[inline(always)]
fn fse_init_state<const SYMS: usize, const SIZE: usize>(enc: &FseEncTable<SYMS, SIZE>, sym: u8) -> usize {
    usize::from(enc.states[usize::from(enc.sym_start[usize::from(sym)])])
}

#[inline(always)]
fn fse_prev_state<const SYMS: usize, const SIZE: usize>(enc: &FseEncTable<SYMS, SIZE>, dec: &[FseEntry; SIZE], sym: u8, cur_state: usize) -> (usize, u32, u8) {
    let start = usize::from(enc.sym_start[usize::from(sym)]);
    let len = usize::from(enc.sym_len[usize::from(sym)]);
    let mut i = 0usize;
    while i < len {
        let st = usize::from(enc.states[start + i]);
        let e = dec[st];
        let base = usize::from(e.baseline);
        let span = 1usize << e.num_bits;
        if cur_state >= base && cur_state < base + span {
            return (st, (cur_state - base) as u32, e.num_bits);
        }
        i += 1;
    }
    (usize::from(enc.states[start]), 0, 0)
}

#[inline(always)]
fn encode_ll(ll: usize) -> (u8, u32, u8) {
    if ll < 16 {
        return (ll as u8, 0, 0);
    }
    let mut code = 16usize;
    while code + 1 < LL_BASE.len() && (LL_BASE[code + 1] as usize) <= ll {
        code += 1;
    }
    (code as u8, (ll - LL_BASE[code] as usize) as u32, LL_BITS[code])
}

#[inline(always)]
fn encode_ml(ml: usize) -> (u8, u32, u8) {
    if ml <= 34 {
        return ((ml - 3) as u8, 0, 0);
    }
    let mut code = 32usize;
    while code + 1 < ML_BASE.len() && (ML_BASE[code + 1] as usize) <= ml {
        code += 1;
    }
    (code as u8, (ml - ML_BASE[code] as usize) as u32, ML_BITS[code])
}

#[inline(always)]
fn encode_of(offset_val: u32) -> (u8, u32, u8) {
    let code = (31 - offset_val.leading_zeros()) as u8;
    let extra = offset_val - (1u32 << code);
    (code, extra, code)
}

#[inline(always)]
fn zstd_hash4(buf: &[u8], pos: usize) -> usize {
    let v = le_u32(buf, pos);
    (v.wrapping_mul(0x9E37_79B1) >> ENC_HASH_SHIFT) as usize
}

struct FwdBitWriter<'a> {
    out: &'a mut Vec<u8>,
    bit_buf: u64,
    bit_len: u8,
}

impl<'a> FwdBitWriter<'a> {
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
    fn finish_with_sentinel(mut self) {
        self.put_bits(1, 1);
        if self.bit_len > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ZstdSeq {
    ll: u32,
    ml: u32,
    offset_val: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZstdEncState {
    Header,
    Streaming,
    Finishing,
    Done,
    Errored(CE),
}

#[derive(Clone, Debug)]
struct ZstdEncInner {
    window: Vec<u8>,
    block_start: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    head: Vec<u32>,
    prev: Vec<u32>,
    literals: Vec<u8>,
    seqs: Vec<ZstdSeq>,
    comp_tmp: Vec<u8>,
    rep_offsets: [usize; 3],
    hasher: XxHash64,
    total_in: u64,
}

impl ZstdEncInner {
    fn new() -> Self {
        Self {
            window: Vec::new(),
            block_start: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            head: Vec::new(),
            prev: Vec::new(),
            literals: Vec::new(),
            seqs: Vec::new(),
            comp_tmp: Vec::new(),
            rep_offsets: [1, 4, 8],
            hasher: XxHash64::new(),
            total_in: 0,
        }
    }

    fn reset(&mut self) {
        self.window.clear();
        self.block_start = 0;
        self.out_buf.clear();
        self.out_pos = 0;
        if !self.head.is_empty() {
            self.head.fill(ENC_NO_POS);
        }
        self.literals.clear();
        self.seqs.clear();
        self.comp_tmp.clear();
        self.rep_offsets = [1, 4, 8];
        self.hasher.reset();
        self.total_in = 0;
    }

    fn ensure_hash_tables(&mut self) {
        if self.head.is_empty() {
            self.head.resize(ENC_HASH_SIZE, ENC_NO_POS);
            self.prev.resize(ENC_WINDOW_SIZE, ENC_NO_POS);
        }
    }

    fn emit_frame_header(&mut self, checksum: bool, content_size: Option<u64>) {
        self.out_buf.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        let cksum_bit = if checksum { 0x04u8 } else { 0u8 };
        match content_size {
            None => {
                self.out_buf.push(cksum_bit);
                self.out_buf.push(ENC_WINDOW_DESCRIPTOR);
            }
            Some(sz) if sz <= 255 => {
                self.out_buf.push(0x20 | cksum_bit);
                self.out_buf.push(sz as u8);
            }
            Some(sz) if sz <= 65_791 => {
                self.out_buf.push(0x40 | 0x20 | cksum_bit);
                self.out_buf.extend_from_slice(&((sz - 256) as u16).to_le_bytes());
            }
            Some(sz) if sz <= u64::from(u32::MAX) => {
                self.out_buf.push(0x80 | cksum_bit);
                self.out_buf.push(ENC_WINDOW_DESCRIPTOR);
                self.out_buf.extend_from_slice(&(sz as u32).to_le_bytes());
            }
            Some(sz) => {
                self.out_buf.push(0xC0 | cksum_bit);
                self.out_buf.push(ENC_WINDOW_DESCRIPTOR);
                self.out_buf.extend_from_slice(&sz.to_le_bytes());
            }
        }
    }

    #[inline(always)]
    fn push_block_header(out: &mut Vec<u8>, last: bool, block_type: u32, block_size: usize) {
        let hdr = u32::from(last) | (block_type << 1) | ((block_size as u32) << 3);
        let b = hdr.to_le_bytes();
        out.extend_from_slice(&[b[0], b[1], b[2]]);
    }

    #[inline]
    fn is_all_same(data: &[u8]) -> Option<u8> {
        let &first = data.first()?;
        if data.iter().all(|&b| b == first) {
            Some(first)
        } else {
            None
        }
    }

    #[inline]
    fn push_literals_header(out: &mut Vec<u8>, lit_type: u8, len: usize) {
        if len < 32 {
            out.push(lit_type | ((len as u8) << 3));
        } else if len < 4096 {
            out.push(lit_type | 0x04 | (((len & 0x0F) as u8) << 4));
            out.push((len >> 4) as u8);
        } else {
            out.push(lit_type | 0x0C | (((len & 0x0F) as u8) << 4));
            out.push(((len >> 4) & 0xFF) as u8);
            out.push((len >> 12) as u8);
        }
    }

    fn try_compress_block(&mut self, max_chain: usize) -> bool {
        let start = self.block_start;
        let end = self.window.len();
        let raw_len = end - start;
        if raw_len < 16 {
            return false;
        }
        self.ensure_hash_tables();
        self.literals.clear();
        self.seqs.clear();
        self.comp_tmp.clear();
        let saved_rep = self.rep_offsets;
        let mut rep = self.rep_offsets;
        let win = &self.window;
        let mask = ENC_WINDOW_SIZE - 1;
        let mut pos = start;
        let mut anchor = start;

        while pos + 4 <= end {
            let h = zstd_hash4(win, pos);
            let mut cand = self.head[h];
            self.prev[pos & mask] = cand;
            self.head[h] = pos as u32;

            let mut best_len = 0usize;
            let mut best_dist = 0usize;

            // Quick repeat-offset check (rep[0])
            let r0 = rep[0];
            if r0 > 0 && pos >= r0 && r0 <= ENC_WINDOW_SIZE {
                let rp = pos - r0;
                if win[rp] == win[pos] && win[rp + 1] == win[pos + 1] && win[rp + 2] == win[pos + 2] {
                    let mut mlen = 3usize;
                    let max_m = (end - pos).min(131_074);
                    while mlen < max_m && win[rp + mlen] == win[pos + mlen] {
                        mlen += 1;
                    }
                    best_len = mlen;
                    best_dist = r0;
                }
            }

            if best_len < 32 {
                let mut probes = 0usize;
                let min_cand = pos.saturating_sub(ENC_WINDOW_SIZE);
                while cand != ENC_NO_POS && probes < max_chain {
                    let c = cand as usize;
                    if c < min_cand || c >= pos {
                        break;
                    }
                    if le_u32(win, c) == le_u32(win, pos) {
                        let mut mlen = 4usize;
                        let max_m = (end - pos).min(131_074);
                        while mlen + 8 <= max_m && le_u64(win, c + mlen) == le_u64(win, pos + mlen) {
                            mlen += 8;
                        }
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
            }

            if best_len >= 4 || (best_len >= 3 && best_dist == r0) {
                let ll = pos - anchor;
                if ll > 0 {
                    self.literals.extend_from_slice(&win[anchor..pos]);
                }
                let offset_val = if ll > 0 {
                    if best_dist == rep[0] {
                        1u32
                    } else if best_dist == rep[1] {
                        rep.swap(0, 1);
                        2u32
                    } else if best_dist == rep[2] {
                        rep = [best_dist, rep[0], rep[1]];
                        3u32
                    } else {
                        rep = [best_dist, rep[0], rep[1]];
                        (best_dist + 3) as u32
                    }
                } else if best_dist == rep[1] {
                    rep.swap(0, 1);
                    1u32
                } else if best_dist == rep[2] {
                    rep = [best_dist, rep[0], rep[1]];
                    2u32
                } else if rep[0] > 1 && best_dist == rep[0] - 1 {
                    rep = [best_dist, rep[0], rep[1]];
                    3u32
                } else {
                    rep = [best_dist, rep[0], rep[1]];
                    (best_dist + 3) as u32
                };
                self.seqs.push(ZstdSeq { ll: ll as u32, ml: best_len as u32, offset_val });

                // Insert a few intermediate positions into hash table for better chaining
                let insert_end = (pos + best_len).min(end.saturating_sub(3));
                let mut ip = pos + 1;
                let max_ins = pos + 3;
                while ip < insert_end && ip <= max_ins {
                    let ih = zstd_hash4(win, ip);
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

        if self.seqs.is_empty() {
            self.rep_offsets = saved_rep;
            return false;
        }
        if anchor < end {
            self.literals.extend_from_slice(&win[anchor..end]);
        }

        // 1. Literals section (RLE if all identical and >= 4 bytes, else Raw)
        if self.literals.len() >= 4
            && let Some(b) = Self::is_all_same(&self.literals)
        {
            Self::push_literals_header(&mut self.comp_tmp, 1, self.literals.len());
            self.comp_tmp.push(b);
        } else {
            Self::push_literals_header(&mut self.comp_tmp, 0, self.literals.len());
            self.comp_tmp.extend_from_slice(&self.literals);
        }

        // 2. Sequences section header
        let n_seq = self.seqs.len();
        if n_seq < 128 {
            self.comp_tmp.push(n_seq as u8);
        } else if n_seq < 0x7F00 {
            self.comp_tmp.push(((n_seq >> 8) + 128) as u8);
            self.comp_tmp.push((n_seq & 0xFF) as u8);
        } else {
            let adj = n_seq - 0x7F00;
            self.comp_tmp.push(255);
            self.comp_tmp.push((adj & 0xFF) as u8);
            self.comp_tmp.push((adj >> 8) as u8);
        }
        // Symbol_Compression_Modes: Predefined for LL (0), OF (0), ML (0).
        self.comp_tmp.push(0x00);

        // 3. Sequences bitstream (written forward in reverse sequence order for RevBitReader)
        let mut bw = FwdBitWriter::new(&mut self.comp_tmp);
        let last = self.seqs[n_seq - 1];
        let (ll_c, ll_ex, ll_nb) = encode_ll(last.ll as usize);
        let (ml_c, ml_ex, ml_nb) = encode_ml(last.ml as usize);
        let (of_c, of_ex, of_nb) = encode_of(last.offset_val);
        let mut ll_st = fse_init_state(&PREDEF_LL_ENC, ll_c);
        let mut ml_st = fse_init_state(&PREDEF_ML_ENC, ml_c);
        let mut of_st = fse_init_state(&PREDEF_OF_ENC, of_c);
        bw.put_bits(ll_ex, ll_nb);
        bw.put_bits(ml_ex, ml_nb);
        bw.put_bits(of_ex, of_nb);

        let mut idx = n_seq - 1;
        while idx > 0 {
            idx -= 1;
            let seq = self.seqs[idx];
            let (ll_c, ll_ex, ll_nb) = encode_ll(seq.ll as usize);
            let (ml_c, ml_ex, ml_nb) = encode_ml(seq.ml as usize);
            let (of_c, of_ex, of_nb) = encode_of(seq.offset_val);
            let (next_ll, ll_bits, ll_b) = fse_prev_state(&PREDEF_LL_ENC, &PREDEF_LL_TABLE, ll_c, ll_st);
            let (next_ml, ml_bits, ml_b) = fse_prev_state(&PREDEF_ML_ENC, &PREDEF_ML_TABLE, ml_c, ml_st);
            let (next_of, of_bits, of_b) = fse_prev_state(&PREDEF_OF_ENC, &PREDEF_OF_TABLE, of_c, of_st);
            (ll_st, ml_st, of_st) = (next_ll, next_ml, next_of);
            bw.put_bits(of_bits, of_b);
            bw.put_bits(ml_bits, ml_b);
            bw.put_bits(ll_bits, ll_b);
            bw.put_bits(ll_ex, ll_nb);
            bw.put_bits(ml_ex, ml_nb);
            bw.put_bits(of_ex, of_nb);
        }
        bw.put_bits(ml_st as u32, 6);
        bw.put_bits(of_st as u32, 5);
        bw.put_bits(ll_st as u32, 6);
        bw.finish_with_sentinel();

        if self.comp_tmp.len() >= raw_len {
            self.rep_offsets = saved_rep;
            return false;
        }
        self.rep_offsets = rep;
        true
    }

    fn flush_block(&mut self, level: super::CompressionLevel, last: bool) {
        let raw_len = self.window.len() - self.block_start;
        if raw_len == 0 {
            Self::push_block_header(&mut self.out_buf, last, 0, 0);
            return;
        }
        let max_chain = match level {
            super::CompressionLevel::None => 0,
            super::CompressionLevel::Fast => 1,
            super::CompressionLevel::Default => 4,
        };
        if max_chain > 0 {
            if let Some(b) = Self::is_all_same(&self.window[self.block_start..])
                && raw_len >= 4
            {
                Self::push_block_header(&mut self.out_buf, last, 1, raw_len);
                self.out_buf.push(b);
                self.slide_window();
                return;
            }
            if self.try_compress_block(max_chain) {
                Self::push_block_header(&mut self.out_buf, last, 2, self.comp_tmp.len());
                self.out_buf.extend_from_slice(&self.comp_tmp);
                self.slide_window();
                return;
            }
        }
        Self::push_block_header(&mut self.out_buf, last, 0, raw_len);
        self.out_buf.extend_from_slice(&self.window[self.block_start..]);
        self.slide_window();
    }

    fn slide_window(&mut self) {
        if self.window.len() >= 2 * ENC_WINDOW_SIZE {
            let drop = ENC_WINDOW_SIZE;
            self.window.copy_within(drop.., 0);
            self.window.truncate(self.window.len() - drop);
            if !self.head.is_empty() {
                let drop_u32 = drop as u32;
                for h in &mut self.head {
                    *h = if *h != ENC_NO_POS && *h >= drop_u32 { *h - drop_u32 } else { ENC_NO_POS };
                }
                for p in &mut self.prev {
                    *p = if *p != ENC_NO_POS && *p >= drop_u32 { *p - drop_u32 } else { ENC_NO_POS };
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

/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 8878 Zstandard encoder
/// implementing [`StreamCodec`] with Raw, RLE, and LZ77+FSE Compressed blocks and optional XXH64 checksum.
#[derive(Clone, Debug)]
pub struct ZstdEncoder {
    state: ZstdEncState,
    level: super::CompressionLevel,
    checksum: bool,
    content_size: Option<u64>,
    inner: Option<Box<ZstdEncInner>>,
}

impl Default for ZstdEncoder {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdEncoder {
    /// Creates a new streaming RFC 8878 Zstandard encoder using [`super::CompressionLevel::Default`]
    /// with XXH64 content checksum enabled.
    #[inline]
    pub fn new() -> Self {
        Self::with_level(super::CompressionLevel::Default)
    }

    /// Creates a new streaming RFC 8878 Zstandard encoder with the given [`super::CompressionLevel`]
    /// and XXH64 content checksum enabled.
    #[inline]
    pub fn with_level(level: super::CompressionLevel) -> Self {
        Self { state: ZstdEncState::Header, level, checksum: true, content_size: None, inner: None }
    }

    /// Configures whether the 32-bit RFC 8878 XXH64 content checksum trailer is emitted (default: `true`).
    #[inline(always)]
    pub const fn with_checksum(mut self, checksum: bool) -> Self {
        self.checksum = checksum;
        self
    }

    /// Configures an explicit RFC 8878 `Frame_Content_Size` header field.
    ///
    /// If the total number of input bytes fed before EOF does not match `content_size`,
    /// [`StreamCodec::process`] returns [`CodecError::LengthMismatch`](super::CodecError::LengthMismatch).
    #[inline(always)]
    pub const fn with_content_size(mut self, content_size: u64) -> Self {
        self.content_size = Some(content_size);
        self
    }

    /// Returns the configured [`super::CompressionLevel`].
    #[inline(always)]
    pub const fn level(&self) -> super::CompressionLevel {
        self.level
    }

    /// Returns whether the 32-bit XXH64 content checksum trailer is enabled.
    #[inline(always)]
    pub const fn checksum(&self) -> bool {
        self.checksum
    }

    #[cold]
    #[inline(never)]
    fn alloc_inner() -> Box<ZstdEncInner> {
        Box::new(ZstdEncInner::new())
    }

    #[inline(always)]
    fn ensure_inner(&mut self) -> &mut ZstdEncInner {
        self.inner.get_or_insert_with(Self::alloc_inner)
    }
}

impl StreamCodec for ZstdEncoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if let ZstdEncState::Errored(e) = self.state {
            return Err(e);
        }
        if matches!(self.state, ZstdEncState::Done) {
            return super::check_done(input);
        }
        let level = self.level;
        let checksum = self.checksum;
        let content_size = self.content_size;
        let mut state = self.state;
        let inner = self.ensure_inner();
        let (mut in_pos, mut out_pos) = (0usize, 0usize);

        let res: Result<bool, CE> = (|| loop {
            inner.drain_out(output, &mut out_pos);
            if inner.out_pos < inner.out_buf.len() {
                return Ok(false);
            }
            match state {
                ZstdEncState::Header => {
                    inner.emit_frame_header(checksum, content_size);
                    state = ZstdEncState::Streaming;
                }
                ZstdEncState::Streaming => {
                    if in_pos < input.len() {
                        let pending = inner.window.len() - inner.block_start;
                        let room = MAX_BLOCK_SIZE - pending;
                        let take = room.min(input.len() - in_pos);
                        let chunk = &input[in_pos..in_pos + take];
                        inner.window.extend_from_slice(chunk);
                        if checksum {
                            inner.hasher.update(chunk);
                        }
                        inner.total_in = inner.total_in.saturating_add(take as u64);
                        in_pos += take;
                        if inner.window.len() - inner.block_start == MAX_BLOCK_SIZE && (in_pos < input.len() || !is_eof) {
                            inner.flush_block(level, false);
                        }
                        continue;
                    }
                    if is_eof {
                        if let Some(expected) = content_size
                            && inner.total_in != expected
                        {
                            return Err(CE::LengthMismatch);
                        }
                        inner.flush_block(level, true);
                        if checksum {
                            inner.out_buf.extend_from_slice(&inner.hasher.digest_u32().to_le_bytes());
                        }
                        state = ZstdEncState::Finishing;
                        continue;
                    }
                    return Ok(false);
                }
                ZstdEncState::Finishing => {
                    state = ZstdEncState::Done;
                    return Ok(true);
                }
                ZstdEncState::Done => return Ok(true),
                ZstdEncState::Errored(e) => return Err(e),
            }
        })();

        match res {
            Ok(finished) => {
                self.state = state;
                Ok(CodecProgress { consumed: in_pos, produced: out_pos, finished })
            }
            Err(e) => {
                self.state = ZstdEncState::Errored(e);
                Err(e)
            }
        }
    }

    fn sync_flush(&mut self, output: &mut [u8]) -> Result<CodecProgress, CE> {
        if let ZstdEncState::Errored(e) = self.state {
            return Err(e);
        }
        if matches!(self.state, ZstdEncState::Done) {
            return Ok(CodecProgress { consumed: 0, produced: 0, finished: true });
        }
        let level = self.level;
        let checksum = self.checksum;
        let content_size = self.content_size;
        let mut state = self.state;
        let inner = self.ensure_inner();
        let mut out_pos = 0usize;

        if matches!(state, ZstdEncState::Header) {
            inner.emit_frame_header(checksum, content_size);
            state = ZstdEncState::Streaming;
        }
        if matches!(state, ZstdEncState::Streaming) && inner.window.len() > inner.block_start {
            inner.flush_block(level, false);
        }
        inner.drain_out(output, &mut out_pos);
        let finished = inner.out_pos == inner.out_buf.len();
        self.state = state;
        Ok(CodecProgress { consumed: 0, produced: out_pos, finished })
    }

    #[inline(always)]
    fn is_finished(&self) -> bool {
        matches!(self.state, ZstdEncState::Done)
    }

    fn reset(&mut self) {
        self.state = ZstdEncState::Header;
        if let Some(inner) = self.inner.as_deref_mut() {
            inner.reset();
        }
    }
}
