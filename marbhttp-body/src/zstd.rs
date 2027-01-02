use super::{drain_vec_out, ensure_boxed, fill_fixed, le_u32, le_u64, match_len_u64, Aligned64, CodecError as CE, CodecProgress, HashChain, LsbBitWriter, RingWindow, StreamCodec, DEFAULT_MAX_ZSTD_WINDOW_BYTES};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use marbhttp_header_secure::bail_if;
const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_DICT_MAGIC: u32 = 0xEC30_A437;
const SKIPPABLE_MAGIC_MASK: u32 = 0xFFFF_FFF0;
const SKIPPABLE_MAGIC_BASE: u32 = 0x184D_2A50;
/// Default maximum Zstandard dictionary size in bytes (`8` MiB).
pub const DEFAULT_MAX_ZSTD_DICT_BYTES: usize = DEFAULT_MAX_ZSTD_WINDOW_BYTES;
const MAX_BLOCK_SIZE: usize = 128 * 1024;
const MAX_HUFF_BITS: u8 = 11;
const MAX_LL_LOG: u8 = 9;
const MAX_OF_LOG: u8 = 8;
const MAX_ML_LOG: u8 = 9;
const MAX_WEIGHT_FSE_LOG: u8 = 6;
#[repr(C, align(64))]
struct ZstdSeqTables {
    ll_base: [u32; 36],
    ml_base: [u32; 53],
    ll_bits: [u8; 36],
    ml_bits: [u8; 53],
}
const LL_BASE: [u32; 36] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387,
    32771, 65539,
];
static ZSTD_SEQ_TABLES: ZstdSeqTables = ZstdSeqTables {
    ll_base: LL_BASE,
    ml_base: ML_BASE,
    ll_bits: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    ml_bits: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
};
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
fn parse_frame_header_bytes(fhd: u8, bytes: &[u8], max_window_bytes: usize) -> Result<(Option<u32>, Option<u64>, usize, usize), CE> {
    let (fcs_flag, single_segment, did_flag) = (fhd >> 6, (fhd & 0x20) != 0, fhd & 0x03);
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
    let did_len = [0usize, 1, 2, 4][usize::from(did_flag)];
    bail_if!(pos + did_len > bytes.len(), CE::InvalidData);
    let dict_id = match did_len {
        0 => None,
        1 => {
            let v = u32::from(bytes[pos]);
            (v != 0).then_some(v)
        }
        2 => {
            let v = u32::from(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
            (v != 0).then_some(v)
        }
        _ => {
            let v = le_u32(bytes, pos);
            (v != 0).then_some(v)
        }
    };
    pos += did_len;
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
    Ok((dict_id, fcs, effective_window, pos))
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
    const fn new() -> Self {
        Self { total_len: 0, v: Self::INIT_V, mem: [0u8; 32], mem_len: 0 }
    }
    fn reset(&mut self) {
        *self = Self::new();
    }
    #[inline(always)]
    fn stripe_round(v: &mut [u64; 4], s: &[u8; 32]) {
        for (k, lane) in v.iter_mut().enumerate() {
            *lane = xxh64_round(*lane, le_u64(s, k * 8));
        }
    }
    #[inline(always)]
    fn fold_stripes(v: &mut [u64; 4], stripes: &[[u8; 32]]) {
        let mut acc = *v;
        let (quads, rem) = stripes.as_chunks::<4>();
        for quad in quads {
            for s in quad {
                Self::stripe_round(&mut acc, s);
            }
        }
        for s in rem {
            Self::stripe_round(&mut acc, s);
        }
        *v = acc;
    }
    #[inline(always)]
    fn fold_repeated(v: &mut [u64; 4], byte: u8, n_stripes: usize) {
        let k_mul = u64::from_ne_bytes([byte; 8]).wrapping_mul(PRIME64_2);
        let step = |x: u64| x.wrapping_add(k_mul).rotate_left(31).wrapping_mul(PRIME64_1);
        let (mut v0, mut v1, mut v2, mut v3) = (v[0], v[1], v[2], v[3]);
        for _ in 0..n_stripes {
            (v0, v1, v2, v3) = (step(v0), step(v1), step(v2), step(v3));
        }
        *v = [v0, v1, v2, v3];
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
    fn avalanche_u32(mut h: u64) -> u32 {
        h ^= h >> 33;
        h = h.wrapping_mul(PRIME64_2);
        h ^= h >> 29;
        h = h.wrapping_mul(PRIME64_3);
        h ^= h >> 32;
        h as u32
    }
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
        Self::avalanche_u32(h)
    }
    #[inline(always)]
    fn hash_u32(data: &[u8]) -> u32 {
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
    #[inline(always)]
    fn copy_and_hash_u32(src: &[u8], dst: &mut [u8]) -> u32 {
        let (src_stripes, src_rem) = src.as_chunks::<32>();
        let (dst_stripes, dst_rem) = dst.as_chunks_mut::<32>();
        let h = if !src_stripes.is_empty() {
            let mut v = Self::INIT_V;
            for (s, d) in src_stripes.iter().zip(dst_stripes.iter_mut()) {
                for k in 0..4 {
                    let w = le_u64(s, k * 8);
                    v[k] = xxh64_round(v[k], w);
                    d[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes());
                }
            }
            Self::finalize_acc(v)
        } else {
            PRIME64_5
        };
        if !src_rem.is_empty() {
            dst_rem.copy_from_slice(src_rem);
        }
        Self::finalize_tail(h.wrapping_add(src.len() as u64), src_rem)
    }
    #[cold]
    #[inline(never)]
    fn populate_rle128_cache(byte: u8, cache_byte: &mut u8, cache_valid: &mut bool, cache_v: &mut [u64; 4], cache_h4k: &mut u32) -> [u64; 4] {
        let mut cv = Self::INIT_V;
        Self::fold_repeated(&mut cv, byte, 128);
        *cache_byte = byte;
        *cache_valid = true;
        *cache_v = cv;
        *cache_h4k = Self::avalanche_u32(Self::finalize_acc(cv).wrapping_add(4096));
        cv
    }
    #[inline(always)]
    fn fill_and_hash_u32_cached(byte: u8, dst: &mut [u8], cache_byte: &mut u8, cache_valid: &mut bool, cache_v: &mut [u64; 4], cache_h4k: &mut u32) -> u32 {
        let total_len = dst.len();
        dst.fill(byte);
        if total_len == 4096 {
            if !(*cache_valid && *cache_byte == byte) {
                Self::populate_rle128_cache(byte, cache_byte, cache_valid, cache_v, cache_h4k);
            }
            return *cache_h4k;
        }
        let n_stripes = total_len >> 5;
        let rem_len = total_len & 31;
        let h = if n_stripes > 0 {
            let mut v = if n_stripes >= 128 {
                if *cache_valid && *cache_byte == byte {
                    *cache_v
                } else {
                    Self::populate_rle128_cache(byte, cache_byte, cache_valid, cache_v, cache_h4k)
                }
            } else {
                Self::INIT_V
            };
            let rem_stripes = if n_stripes >= 128 { n_stripes - 128 } else { n_stripes };
            if rem_stripes > 0 {
                Self::fold_repeated(&mut v, byte, rem_stripes);
            }
            Self::finalize_acc(v)
        } else {
            PRIME64_5
        };
        let acc = h.wrapping_add(total_len as u64);
        if rem_len == 0 {
            Self::avalanche_u32(acc)
        } else {
            let tail = [byte; 32];
            Self::finalize_tail(acc, &tail[..rem_len])
        }
    }
    fn digest_u32(&self) -> u32 {
        let h = if self.total_len >= 32 { Self::finalize_acc(self.v) } else { PRIME64_5 };
        Self::finalize_tail(h.wrapping_add(self.total_len), &self.mem[..self.mem_len])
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
    bail_if!(entries.len() < table_size || probs.len() > 64, CE::InvalidData);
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
            bail_if!(high_threshold == 0, CE::InvalidData);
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
    bail_if!(pos != 0, CE::InvalidData);
    idx = 0;
    while idx < table_size {
        let s = entries[idx].symbol as usize;
        let next_state = symbol_next[s];
        bail_if!(next_state == 0, CE::InvalidData);
        symbol_next[s] = next_state.wrapping_add(1);
        let high_bit = (15 - next_state.leading_zeros()) as u8;
        let num_bits = accuracy_log.saturating_sub(high_bit);
        let shifted = (next_state as usize) << num_bits;
        bail_if!(shifted < table_size, CE::InvalidData);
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
#[derive(Clone, Copy, Debug)]
struct SeqFseEntry {
    base: u32,
    baseline: u16,
    num_bits: u8,
    extra_bits: u8,
}
const EMPTY_SEQ_FSE_ENTRY: SeqFseEntry = SeqFseEntry { base: 0, baseline: 0, num_bits: 0, extra_bits: 0 };
#[derive(Clone, Copy, Debug)]
enum SeqKind {
    Ll,
    Of,
    Ml,
}
impl SeqKind {
    #[inline(always)]
    const fn bake(self, sym: u8, num_bits: u8, baseline: u16) -> SeqFseEntry {
        match self {
            Self::Ll => {
                let code = if (sym as usize) < ZSTD_SEQ_TABLES.ll_base.len() { sym as usize } else { ZSTD_SEQ_TABLES.ll_base.len() - 1 };
                SeqFseEntry { base: ZSTD_SEQ_TABLES.ll_base[code], baseline, num_bits, extra_bits: ZSTD_SEQ_TABLES.ll_bits[code] }
            }
            Self::Of => {
                let code = sym & 31;
                SeqFseEntry { base: 1u32 << code, baseline, num_bits, extra_bits: code }
            }
            Self::Ml => {
                let code = if (sym as usize) < ZSTD_SEQ_TABLES.ml_base.len() { sym as usize } else { ZSTD_SEQ_TABLES.ml_base.len() - 1 };
                SeqFseEntry { base: ZSTD_SEQ_TABLES.ml_base[code], baseline, num_bits, extra_bits: ZSTD_SEQ_TABLES.ml_bits[code] }
            }
        }
    }
}
const fn bake_seq_fse<const N: usize>(src: &[FseEntry; N], kind: SeqKind) -> Aligned64<[SeqFseEntry; N]> {
    let mut out = [EMPTY_SEQ_FSE_ENTRY; N];
    let mut i = 0usize;
    while i < N {
        out[i] = kind.bake(src[i].symbol, src[i].num_bits, src[i].baseline);
        i += 1;
    }
    Aligned64(out)
}
const PREDEF_LL_TABLE: [FseEntry; 64] = build_predef_fse::<64>(6, &PREDEF_LL_DIST);
const PREDEF_OF_TABLE: [FseEntry; 32] = build_predef_fse::<32>(5, &PREDEF_OF_DIST);
const PREDEF_ML_TABLE: [FseEntry; 64] = build_predef_fse::<64>(6, &PREDEF_ML_DIST);
static PREDEF_LL_SEQ_TABLE: Aligned64<[SeqFseEntry; 64]> = bake_seq_fse::<64>(&PREDEF_LL_TABLE, SeqKind::Ll);
static PREDEF_OF_SEQ_TABLE: Aligned64<[SeqFseEntry; 32]> = bake_seq_fse::<32>(&PREDEF_OF_TABLE, SeqKind::Of);
static PREDEF_ML_SEQ_TABLE: Aligned64<[SeqFseEntry; 64]> = bake_seq_fse::<64>(&PREDEF_ML_TABLE, SeqKind::Ml);
#[inline(always)]
fn advance_fse_threshold(remaining: i32, threshold: &mut i32, nb_bits: &mut u8) {
    while remaining < *threshold {
        *nb_bits -= 1;
        *threshold >>= 1;
    }
}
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
        advance_fse_threshold(remaining, &mut threshold, &mut nb_bits);
    }
    bail_if!(remaining != 1, CE::InvalidData);
    let bytes_read = bit_pos.div_ceil(8);
    bail_if!(bytes_read > data.len(), CE::InvalidData);
    Ok((accuracy_log, symbol, bytes_read))
}
#[derive(Clone, Debug)]
enum FseSlot {
    Unset,
    Predef(&'static [SeqFseEntry], u8),
    Rle([SeqFseEntry; 1]),
    Custom { accuracy_log: u8, len: usize },
}
#[derive(Clone, Debug)]
struct FseBank {
    slot: FseSlot,
    custom_buf: Vec<SeqFseEntry>,
}
impl FseBank {
    const fn new() -> Self {
        Self { slot: FseSlot::Unset, custom_buf: Vec::new() }
    }
    #[inline(always)]
    fn clear_slot(&mut self) {
        self.slot = FseSlot::Unset;
    }
    fn read_custom(&mut self, data: &[u8], max_symbol: usize, max_log: u8, kind: SeqKind) -> Result<usize, CE> {
        let (accuracy_log, table_size, bytes_read) = parse_fse_table_into(&mut self.custom_buf, data, max_symbol, max_log, kind)?;
        self.slot = FseSlot::Custom { accuracy_log, len: table_size };
        Ok(bytes_read)
    }
    fn configure_mode(&mut self, mode: u8, data: &[u8], pos: &mut usize, (predef, predef_log): (&'static [SeqFseEntry], u8), (max_symbol, max_log): (usize, u8), kind: SeqKind) -> Result<(), CE> {
        match mode {
            0 => self.slot = FseSlot::Predef(predef, predef_log),
            1 => {
                bail_if!(*pos >= data.len(), CE::InvalidData);
                let sym = data[*pos];
                *pos += 1;
                bail_if!(usize::from(sym) > max_symbol, CE::InvalidData);
                self.slot = FseSlot::Rle([kind.bake(sym, 0, 0)]);
            }
            2 => *pos += self.read_custom(&data[*pos..], max_symbol, max_log, kind)?,
            _ => bail_if!(matches!(self.slot, FseSlot::Unset), CE::InvalidData),
        }
        Ok(())
    }
    #[inline(always)]
    fn table(&self) -> Result<(&[SeqFseEntry], u8), CE> {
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
    const fn empty() -> Self {
        Self { bits: 0, bits_in_buf: 0, byte_pos: 0 }
    }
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
        let val = ((self.bits >> 1) >> (63 - n)) as u32;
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
            for (pair_idx, &b) in data[1..1 + bytes].iter().enumerate() {
                let idx = pair_idx * 2;
                weights[idx] = b >> 4;
                if idx + 1 < n {
                    weights[idx + 1] = b & 0x0F;
                }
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
            let fse_mask = fse_size - 1;
            let (mut n, mut cur) = (0usize, 0usize);
            loop {
                bail_if!(n >= 255, CE::InvalidData);
                let e = fse[states[cur] & fse_mask];
                weights[n] = e.symbol;
                n += 1;
                if reader.bits_in_buf < e.num_bits {
                    reader.refill(bit_data);
                    if reader.bits_in_buf < e.num_bits {
                        bail_if!(n >= 255, CE::InvalidData);
                        weights[n] = fse[states[cur ^ 1] & fse_mask].symbol;
                        n += 1;
                        break;
                    }
                }
                states[cur] = usize::from(e.baseline) + reader.read_bits_unchecked_avail(e.num_bits) as usize;
                cur ^= 1;
            }
            (n, 1 + comp_len)
        };
        bail_if!(num_weights == 0 || num_weights > 255, CE::InvalidData);
        let (mut weight_sum, mut rank_count) = (0u32, [0usize; 13]);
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
        let leftover = (1u32 << max_bits).checked_sub(weight_sum).ok_or(CE::InvalidData)?;
        bail_if!(leftover == 0 || !leftover.is_power_of_two(), CE::InvalidData);
        let last_weight = (leftover.trailing_zeros() + 1) as u8;
        bail_if!(last_weight > MAX_HUFF_BITS, CE::InvalidData);
        weights[num_weights] = last_weight;
        rank_count[usize::from(last_weight)] += 1;
        let mut rank_idx = build_huff_rank_idx(&rank_count, max_bits).ok_or(CE::InvalidData)?;
        let (table_size, full_table_len) = (1usize << max_bits, 1usize << MAX_HUFF_BITS);
        if self.entries.len() < full_table_len {
            self.entries.resize(full_table_len, EMPTY_HUFF_ENTRY);
        }
        let entries = &mut self.entries[..table_size];
        for (sym, &w) in weights[..=num_weights].iter().enumerate() {
            if w == 0 {
                continue;
            }
            let (wu, span) = (usize::from(w), 1usize << (usize::from(w) - 1));
            let start = rank_idx[wu];
            rank_idx[wu] = start + span;
            entries[start..start + span].fill(HuffEntry { symbol: sym as u8, num_bits: max_bits + 1 - w });
        }
        (self.max_bits, self.valid) = (max_bits, true);
        Ok(consumed)
    }
    fn decode_stream_into(&self, stream: &[u8], out: &mut [u8]) -> Result<(), CE> {
        let mut reader = RevBitReader::init(stream)?;
        let max_bits = self.max_bits;
        bail_if!(max_bits == 0 || max_bits > MAX_HUFF_BITS, CE::InvalidData);
        let shift = (64 - max_bits).max(64 - MAX_HUFF_BITS);
        let Some(entries) = self.entries.first_chunk::<{ 1 << MAX_HUFF_BITS }>() else {
            return Err(CE::InvalidData);
        };
        let mut i = 0usize;
        let len = out.len();
        while i + 4 <= len {
            if reader.bits_in_buf < 44 {
                reader.refill(stream);
                if reader.bits_in_buf < 44 {
                    break;
                }
            }
            let e0 = entries[(reader.bits >> shift) as usize];
            reader.consume_fast(e0.num_bits);
            let e1 = entries[(reader.bits >> shift) as usize];
            reader.consume_fast(e1.num_bits);
            let e2 = entries[(reader.bits >> shift) as usize];
            reader.consume_fast(e2.num_bits);
            let e3 = entries[(reader.bits >> shift) as usize];
            reader.consume_fast(e3.num_bits);
            out[i..i + 4].copy_from_slice(&[e0.symbol, e1.symbol, e2.symbol, e3.symbol]);
            i += 4;
        }
        while i < len {
            if reader.bits_in_buf < max_bits {
                reader.refill(stream);
            }
            let entry = entries[(reader.bits >> shift) as usize];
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
            let (mut n0, mut n1, mut n2, mut n3) = (c0 & 7, c1 & 7, c2 & 7, c3 & 7);
            let mut b0 = u64::from_le_bytes(*w0) << n0;
            let mut b1 = u64::from_le_bytes(*w1) << n1;
            let mut b2 = u64::from_le_bytes(*w2) << n2;
            let mut b3 = u64::from_le_bytes(*w3) << n3;
            macro_rules! step {
                () => {{
                    let e0 = table[(b0 >> shift) as usize];
                    let e1 = table[(b1 >> shift) as usize];
                    let e2 = table[(b2 >> shift) as usize];
                    let e3 = table[(b3 >> shift) as usize];
                    n0 = n0.wrapping_add(e0.num_bits);
                    n1 = n1.wrapping_add(e1.num_bits);
                    n2 = n2.wrapping_add(e2.num_bits);
                    n3 = n3.wrapping_add(e3.num_bits);
                    (e0, e1, e2, e3)
                }};
                (shift) => {{
                    let (e0, e1, e2, e3) = step!();
                    (b0, b1, b2, b3) = (b0 << e0.num_bits, b1 << e1.num_bits, b2 << e2.num_bits, b3 << e3.num_bits);
                    (e0.symbol, e1.symbol, e2.symbol, e3.symbol)
                }};
            }
            let (s0_0, s1_0, s2_0, s3_0) = step!(shift);
            let (s0_1, s1_1, s2_1, s3_1) = step!(shift);
            let (s0_2, s1_2, s2_2, s3_2) = step!(shift);
            let (e0, e1, e2, e3) = step!();
            *d0 = [s0_0, s0_1, s0_2, e0.symbol];
            *d1 = [s1_0, s1_1, s1_2, e1.symbol];
            *d2 = [s2_0, s2_1, s2_2, e2.symbol];
            *d3 = [s3_0, s3_1, s3_2, e3.symbol];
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
                if readers[j].bits_in_buf < max_bits {
                    readers[j].refill(rem_streams[j]);
                }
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
struct DictEntropyTables {
    huff: HuffTable,
    of_entries: Vec<SeqFseEntry>,
    of_log: u8,
    ml_entries: Vec<SeqFseEntry>,
    ml_log: u8,
    ll_entries: Vec<SeqFseEntry>,
    ll_log: u8,
}
#[derive(Clone, Debug)]
struct ZstdDecoderDictInner {
    dict_id: Option<u32>,
    rep_offsets: [usize; 3],
    tables: Option<DictEntropyTables>,
    content: Vec<u8>,
}
fn parse_fse_raw(data: &[u8], max_symbol: usize, max_log: u8, raw: &mut [FseEntry; 512]) -> Result<(u8, usize, usize), CE> {
    let mut probs = [0i16; 64];
    let (accuracy_log, sym_count, bytes_read) = read_fse_header(data, max_symbol, max_log, &mut probs)?;
    let table_size = 1usize << accuracy_log;
    bail_if!(table_size > raw.len(), CE::InvalidData);
    build_fse_into(&mut raw[..table_size], accuracy_log, &probs[..sym_count])?;
    Ok((accuracy_log, table_size, bytes_read))
}
fn bake_fse_into(dst_buf: &mut Vec<SeqFseEntry>, raw: &[FseEntry], kind: SeqKind) {
    if dst_buf.len() < raw.len() {
        dst_buf.resize(raw.len(), EMPTY_SEQ_FSE_ENTRY);
    }
    for (dst, &src) in dst_buf[..raw.len()].iter_mut().zip(raw) {
        *dst = kind.bake(src.symbol, src.num_bits, src.baseline);
    }
}
fn parse_fse_table_into(dst_buf: &mut Vec<SeqFseEntry>, data: &[u8], max_symbol: usize, max_log: u8, kind: SeqKind) -> Result<(u8, usize, usize), CE> {
    let mut raw = [EMPTY_FSE_ENTRY; 512];
    let (accuracy_log, table_size, bytes_read) = parse_fse_raw(data, max_symbol, max_log, &mut raw)?;
    bake_fse_into(dst_buf, &raw[..table_size], kind);
    Ok((accuracy_log, table_size, bytes_read))
}
fn bake_fse_vec(raw: &[FseEntry], kind: SeqKind) -> Vec<SeqFseEntry> {
    let mut dst = Vec::with_capacity(raw.len());
    bake_fse_into(&mut dst, raw, kind);
    dst
}
type ParsedDictCore<'a, T> = (u32, T, [usize; 3], &'a [u8]);
fn parse_formatted_dict_core<'a, O, M, L, T>(
    bytes: &'a [u8], build_of: impl FnOnce(u8, &[FseEntry]) -> O, build_ml: impl FnOnce(u8, &[FseEntry]) -> M, build_ll: impl FnOnce(u8, &[FseEntry]) -> L, finish: impl FnOnce(HuffTable, O, M, L) -> T,
) -> Result<ParsedDictCore<'a, T>, CE> {
    bail_if!(bytes.len() < 8 || le_u32(bytes, 0) != ZSTD_DICT_MAGIC, CE::InvalidData);
    let dict_id = le_u32(bytes, 4);
    bail_if!(dict_id == 0, CE::InvalidData);
    let mut pos = 8usize;
    let mut huff = HuffTable::new();
    pos += huff.build_from_tree_description(&bytes[pos..])?;
    let mut raw = [EMPTY_FSE_ENTRY; 512];
    let (of_log, of_sz, of_n) = parse_fse_raw(&bytes[pos..], 31, MAX_OF_LOG, &mut raw)?;
    pos += of_n;
    let of = build_of(of_log, &raw[..of_sz]);
    let (ml_log, ml_sz, ml_n) = parse_fse_raw(&bytes[pos..], ZSTD_SEQ_TABLES.ml_base.len() - 1, MAX_ML_LOG, &mut raw)?;
    pos += ml_n;
    let ml = build_ml(ml_log, &raw[..ml_sz]);
    let (ll_log, ll_sz, ll_n) = parse_fse_raw(&bytes[pos..], ZSTD_SEQ_TABLES.ll_base.len() - 1, MAX_LL_LOG, &mut raw)?;
    pos += ll_n;
    let ll = build_ll(ll_log, &raw[..ll_sz]);
    bail_if!(pos + 12 > bytes.len(), CE::InvalidData);
    let r0 = le_u32(bytes, pos) as usize;
    let r1 = le_u32(bytes, pos + 4) as usize;
    let r2 = le_u32(bytes, pos + 8) as usize;
    pos += 12;
    let content = &bytes[pos..];
    bail_if!(content.is_empty(), CE::InvalidData);
    bail_if!(r0 == 0 || r1 == 0 || r2 == 0 || r0 > content.len() || r1 > content.len() || r2 > content.len(), CE::InvalidData);
    Ok((dict_id, finish(huff, of, ml, ll), [r0, r1, r2], content))
}
fn parse_formatted_dict_for_encoder(bytes: &[u8]) -> Result<ParsedDictCore<'_, ZstdEncEntropyState>, CE> {
    parse_formatted_dict_core(bytes, FseEncTable::<29, 256>::from_dec, FseEncTable::<53, 512>::from_dec, FseEncTable::<36, 512>::from_dec, |huff, of, ml, ll| ZstdEncEntropyState {
        huff: EncHuffTable::from_huff_table(&huff),
        of,
        ml,
        ll,
    })
}
fn parse_formatted_dict_parts(bytes: &[u8]) -> Result<ParsedDictCore<'_, DictEntropyTables>, CE> {
    parse_formatted_dict_core(
        bytes,
        |log, raw| (log, bake_fse_vec(raw, SeqKind::Of)),
        |log, raw| (log, bake_fse_vec(raw, SeqKind::Ml)),
        |log, raw| (log, bake_fse_vec(raw, SeqKind::Ll)),
        |huff, (of_log, of_entries), (ml_log, ml_entries), (ll_log, ll_entries)| DictEntropyTables { huff, of_entries, of_log, ml_entries, ml_log, ll_entries, ll_log },
    )
}
/// Reusable, pre-parsed Zstandard dictionary for [`ZstdDecoder`] supporting both raw content-only dictionaries and RFC 8878 §5 formatted dictionaries.
///
/// Cloning is cheap (`Arc`-backed) so one dictionary can be shared across concurrent decoders without reparsing entropy tables or copying dictionary bytes.
#[derive(Clone, Debug)]
pub struct ZstdDecoderDictionary {
    inner: Arc<ZstdDecoderDictInner>,
}
macro_rules! impl_zstd_dict_ctors {
    (
        $ty:ident, $verb:literal, $raw_doc:literal, $fmt_doc:literal,
        raw: |$rb:ident| $raw_expr:expr,
        fmt: |$fb:ident| $fmt_expr:expr
    ) => {
        impl $ty {
            #[doc = concat!($verb, " a raw or RFC 8878 §5 formatted Zstandard dictionary using [`DEFAULT_MAX_ZSTD_DICT_BYTES`].")]
            pub fn new(bytes: &[u8]) -> Result<Self, CE> {
                Self::with_max_size(bytes, DEFAULT_MAX_ZSTD_DICT_BYTES)
            }
            #[doc = concat!($verb, " a raw or RFC 8878 §5 formatted Zstandard dictionary enforcing `max_dict_bytes`.")]
            pub fn with_max_size(bytes: &[u8], max_dict_bytes: usize) -> Result<Self, CE> {
                bail_if!(bytes.len() > max_dict_bytes, CE::DecompressedTooLarge);
                if bytes.len() >= 4 && le_u32(bytes, 0) == ZSTD_DICT_MAGIC {
                    Self::from_formatted_with_max_size(bytes, max_dict_bytes)
                } else {
                    Self::from_raw_with_max_size(bytes, max_dict_bytes)
                }
            }
            #[doc = concat!($raw_doc, " using [`DEFAULT_MAX_ZSTD_DICT_BYTES`].")]
            pub fn from_raw(bytes: &[u8]) -> Result<Self, CE> {
                Self::from_raw_with_max_size(bytes, DEFAULT_MAX_ZSTD_DICT_BYTES)
            }
            #[doc = concat!($raw_doc, " enforcing `max_dict_bytes`.")]
            pub fn from_raw_with_max_size($rb: &[u8], max_dict_bytes: usize) -> Result<Self, CE> {
                bail_if!($rb.len() > max_dict_bytes, CE::DecompressedTooLarge);
                $raw_expr
            }
            #[doc = concat!($fmt_doc, " using [`DEFAULT_MAX_ZSTD_DICT_BYTES`].")]
            pub fn from_formatted(bytes: &[u8]) -> Result<Self, CE> {
                Self::from_formatted_with_max_size(bytes, DEFAULT_MAX_ZSTD_DICT_BYTES)
            }
            #[doc = concat!($fmt_doc, " enforcing `max_dict_bytes`.")]
            pub fn from_formatted_with_max_size($fb: &[u8], max_dict_bytes: usize) -> Result<Self, CE> {
                bail_if!($fb.len() > max_dict_bytes, CE::DecompressedTooLarge);
                $fmt_expr
            }
            /// Returns the 32-bit `Dictionary_ID` for formatted dictionaries, or `None` for raw dictionaries.
            pub fn dict_id(&self) -> Option<u32> {
                self.inner.dict_id
            }
        }
    };
}
impl_zstd_dict_ctors!(
    ZstdDecoderDictionary,
    "Parses",
    "Loads a raw content-only dictionary",
    "Parses an RFC 8878 §5 formatted dictionary",
    raw: |bytes| Ok(Self { inner: Arc::new(ZstdDecoderDictInner { dict_id: None, rep_offsets: [1, 4, 8], tables: None, content: bytes.to_vec() }) }),
    fmt: |bytes| {
        let (dict_id, tables, rep_offsets, content) = parse_formatted_dict_parts(bytes)?;
        Ok(Self { inner: Arc::new(ZstdDecoderDictInner { dict_id: Some(dict_id), rep_offsets, tables: Some(tables), content: content.to_vec() }) })
    }
);
impl ZstdDecoderDictionary {
    /// Returns the dictionary history content bytes.
    pub fn content(&self) -> &[u8] {
        &self.inner.content
    }
    /// Returns `true` if this dictionary was parsed from RFC 8878 §5 formatted dictionary bytes.
    pub fn is_formatted(&self) -> bool {
        self.inner.tables.is_some()
    }
    fn rep_offsets(&self) -> [usize; 3] {
        self.inner.rep_offsets
    }
    fn tables(&self) -> Option<&DictEntropyTables> {
        self.inner.tables.as_ref()
    }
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
    dict: Option<ZstdDecoderDictionary>,
    hdr_buf: [u8; 16],
    hdr_len: u8,
    hdr_need: u8,
    fhd: u8,
    has_checksum: bool,
    last_block: bool,
    rle_byte: u8,
    frame_clean: bool,
    dict_tables_active: u8,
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
            dict: None,
            hdr_buf: [0u8; 16],
            hdr_len: 0,
            hdr_need: 0,
            fhd: 0,
            has_checksum: false,
            last_block: false,
            rle_byte: 0,
            frame_clean: true,
            dict_tables_active: 0,
        }
    }
    fn reset_frame_state(&mut self) {
        if self.frame_clean {
            return;
        }
        (self.hdr_len, self.hdr_need, self.fhd, self.has_checksum, self.fcs, self.frame_window_size, self.max_block_size, self.frame_produced, self.last_block, self.block_rem, self.rle_byte) =
            (0, 0, 0, false, None, 0, MAX_BLOCK_SIZE, 0, false, 0, 0);
        self.ring.reset(0);
        self.hasher.reset();
        self.block_buf.clear();
        self.lit_source = LiteralSource::Decoded { len: 0 };
        self.huff_table.invalidate();
        self.ll_bank.clear_slot();
        self.of_bank.clear_slot();
        self.ml_bank.clear_slot();
        (self.rep_offsets, self.seq_exec, self.frame_clean, self.dict_tables_active) = ([1, 4, 8], None, true, 0);
    }
    #[inline(always)]
    fn prepare_oneshot_frame(&mut self, effective_window: usize, fcs: Option<u64>) {
        (self.frame_window_size, self.max_block_size, self.fcs, self.has_checksum) = (effective_window, effective_window.min(MAX_BLOCK_SIZE), fcs, false);
        (self.frame_produced, self.frame_clean, self.ring.total_written, self.dict_tables_active, self.rep_offsets, self.seq_exec) = (0, false, 0, 0, [1, 4, 8], None);
        self.huff_table.invalidate();
        self.ll_bank.clear_slot();
        self.of_bank.clear_slot();
        self.ml_bank.clear_slot();
    }
    #[inline(always)]
    fn lit_len(&self) -> usize {
        match self.lit_source {
            LiteralSource::Decoded { len } | LiteralSource::Raw { len, .. } | LiteralSource::Rle { len, .. } => len,
        }
    }
    #[inline(always)]
    fn fill_hdr(&mut self, need: usize, input: &[u8], in_pos: &mut usize) -> bool {
        fill_fixed(&mut self.hdr_buf, &mut self.hdr_len, need, input, in_pos)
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
        let (dict_id, fcs, effective_window, _) = parse_frame_header_bytes(self.fhd, &self.hdr_buf[..usize::from(self.hdr_need)], max_window_bytes)?;
        if let Some(frame_did) = dict_id {
            let Some(ref dict) = self.dict else {
                return Err(CE::InvalidData);
            };
            bail_if!(dict.dict_id() != Some(frame_did), CE::InvalidData);
        }
        self.fcs = fcs;
        self.max_block_size = effective_window.min(MAX_BLOCK_SIZE);
        if let Some(ref dict) = self.dict {
            let content = dict.content();
            bail_if!(content.len() > max_window_bytes, CE::DecompressedTooLarge);
            let win_cap = effective_window.max(content.len());
            self.frame_window_size = win_cap;
            self.ring.reset(win_cap);
            self.rep_offsets = dict.rep_offsets();
            self.dict_tables_active = if dict.tables().is_some() { 0b1111 } else { 0 };
        } else {
            self.frame_window_size = effective_window;
            self.ring.cap = effective_window;
            self.dict_tables_active = 0;
        }
        self.hdr_len = 0;
        Ok(())
    }
    #[inline(always)]
    fn active_seq_table<'a>(&'a self, bit: u8, bank: &'a FseBank, dict_tbl: impl FnOnce(&'a DictEntropyTables) -> (&'a [SeqFseEntry], u8)) -> Result<(&'a [SeqFseEntry], u8), CE> {
        if (self.dict_tables_active & bit) != 0
            && let Some(t) = self.dict.as_ref().and_then(ZstdDecoderDictionary::tables)
        {
            return Ok(dict_tbl(t));
        }
        bank.table()
    }
    #[inline(always)]
    fn active_ll_table(&self) -> Result<(&[SeqFseEntry], u8), CE> {
        self.active_seq_table(0b0010, &self.ll_bank, |t| (&t.ll_entries, t.ll_log))
    }
    #[inline(always)]
    fn active_of_table(&self) -> Result<(&[SeqFseEntry], u8), CE> {
        self.active_seq_table(0b0100, &self.of_bank, |t| (&t.of_entries, t.of_log))
    }
    #[inline(always)]
    fn active_ml_table(&self) -> Result<(&[SeqFseEntry], u8), CE> {
        self.active_seq_table(0b1000, &self.ml_bank, |t| (&t.ml_entries, t.ml_log))
    }
    fn decode_huff_literals_into(&self, huff_payload: &[u8], four_streams: bool, dst: &mut [u8]) -> Result<(), CE> {
        let huff = if (self.dict_tables_active & 0b0001) != 0 { &self.dict.as_ref().and_then(ZstdDecoderDictionary::tables).ok_or(CE::InvalidData)?.huff } else { &self.huff_table };
        let regen_size = dst.len();
        if !four_streams {
            huff.decode_stream_into(huff_payload, dst)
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
            huff.decode_4streams_into([st1, st2, st3, st4], dst, q)
        }
    }
    /// Decodes the literals section from `data`. When `direct_out` is `Some(out)` and the block has zero sequences with compressed/treeless literals that fit directly in `out`, decodes straight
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
            self.dict_tables_active &= !0b0001;
            &payload[tree_len..]
        } else {
            bail_if!((self.dict_tables_active & 0b0001) == 0 && !self.huff_table.valid, CE::InvalidData);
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
        let mut configure_bank = |bank: &mut FseBank, bit: u8, mode: u8, predef: (&'static [SeqFseEntry], u8), limits: (usize, u8), kind: SeqKind| -> Result<(), CE> {
            if mode != 3 {
                self.dict_tables_active &= !bit;
                bank.configure_mode(mode, data, &mut pos, predef, limits, kind)
            } else if (self.dict_tables_active & bit) == 0 {
                bank.configure_mode(3, data, &mut pos, predef, limits, kind)
            } else {
                Ok(())
            }
        };
        configure_bank(&mut self.ll_bank, 0b0010, ll_mode, (&PREDEF_LL_SEQ_TABLE.0, 6), (ZSTD_SEQ_TABLES.ll_base.len() - 1, MAX_LL_LOG), SeqKind::Ll)?;
        configure_bank(&mut self.of_bank, 0b0100, of_mode, (&PREDEF_OF_SEQ_TABLE.0, 5), (31, MAX_OF_LOG), SeqKind::Of)?;
        configure_bank(&mut self.ml_bank, 0b1000, ml_mode, (&PREDEF_ML_SEQ_TABLE.0, 6), (ZSTD_SEQ_TABLES.ml_base.len() - 1, MAX_ML_LOG), SeqKind::Ml)?;
        let seq_data = &data[pos..];
        let mut reader = RevBitReader::init(seq_data)?;
        let (_, ll_log) = self.active_ll_table()?;
        let (_, of_log) = self.active_of_table()?;
        let (_, ml_log) = self.active_ml_table()?;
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
    #[inline(always)]
    fn copy_match_fast(ring: &RingWindow, dict_content: &[u8], frame_out_start: usize, op: usize, offset: usize, len: usize, output: &mut [u8]) {
        super::copy_match_with_dict(ring, dict_content, frame_out_start, op, offset, len, output);
    }
    fn step_compressed_exec_from<const RECORD_OUTPUT: bool>(&mut self, block_buf: &[u8], output: &mut [u8], out_pos: &mut usize, frame_out_start: usize) -> Result<bool, CE> {
        let mut exec = self.seq_exec.take().ok_or(CE::InvalidData)?;
        let start_out = *out_pos;
        let out_len = output.len();
        let mut op = start_out;
        let lit_source = self.lit_source;
        let lit_len = self.lit_len();
        let max_block_size = self.max_block_size;
        let frame_window_size = self.frame_window_size as u64;
        let ring_total_base = self.ring.total_written;
        let mut rep = self.rep_offsets;
        let res = (|| -> Result<bool, CE> {
            let dict_content: &[u8] = if !RECORD_OUTPUT { &[] } else { self.dict.as_ref().map_or(&[], ZstdDecoderDictionary::content) };
            let direct_intra_only = !RECORD_OUTPUT || (ring_total_base == 0 && dict_content.is_empty());
            let frame_out_start = if !RECORD_OUTPUT { 0 } else { frame_out_start };
            let hist_base = if !RECORD_OUTPUT { 0 } else { ring_total_base.saturating_add(dict_content.len() as u64) };
            let (ll_entries, of_entries, ml_entries) = if exec.seq_remaining > 0 {
                let (ll_t, _) = self.active_ll_table()?;
                let (of_t, _) = self.active_of_table()?;
                let (ml_t, _) = self.active_ml_table()?;
                bail_if!(ll_t.is_empty() || of_t.is_empty() || ml_t.is_empty() || !ll_t.len().is_power_of_two() || !of_t.len().is_power_of_two() || !ml_t.len().is_power_of_two(), CE::InvalidData);
                bail_if!(exec.ll_state >= ll_t.len() || exec.of_state >= of_t.len() || exec.ml_state >= ml_t.len(), CE::InvalidData);
                (ll_t, of_t, ml_t)
            } else {
                (&[][..], &[][..], &[][..])
            };
            let ll_mask = ll_entries.len().wrapping_sub(1);
            let of_mask = of_entries.len().wrapping_sub(1);
            let ml_mask = ml_entries.len().wrapping_sub(1);
            let seq_data = &block_buf[exec.seq_data_start..];
            let (lit_slice, lit_rle_byte) = match lit_source {
                LiteralSource::Decoded { len } => (Some(&self.literals_buf[..len]), 0u8),
                LiteralSource::Raw { start, len } => (Some(&block_buf[start..start + len]), 0u8),
                LiteralSource::Rle { byte, .. } => (None, byte),
            };
            let (mut reader, mut ll_state, mut of_state, mut ml_state, mut seq_remaining, mut lit_pos, mut block_produced) =
                (exec.reader, exec.ll_state, exec.of_state, exec.ml_state, exec.seq_remaining, exec.lit_pos, exec.block_produced);
            let ring = &self.ring;
            let emit_lits = |output: &mut [u8], op: &mut usize, lit_pos: &mut usize, take: usize| {
                if let Some(src) = lit_slice {
                    output[*op..*op + take].copy_from_slice(&src[*lit_pos..*lit_pos + take]);
                } else {
                    output[*op..*op + take].fill(lit_rle_byte);
                }
                *lit_pos += take;
                *op += take;
            };
            let loop_res = (|| -> Result<bool, CE> {
                // Drain any pending literals/match from a previous partial output step once before the hot loop.
                if exec.pending_lit_rem > 0 {
                    let avail_out = out_len - op;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = exec.pending_lit_rem.min(avail_out);
                    emit_lits(output, &mut op, &mut lit_pos, take);
                    exec.pending_lit_rem -= take;
                    block_produced += take;
                    if exec.pending_lit_rem > 0 {
                        return Ok(false);
                    }
                }
                if exec.pending_match_rem > 0 {
                    let avail_out = out_len - op;
                    if avail_out == 0 {
                        return Ok(false);
                    }
                    let take = exec.pending_match_rem.min(avail_out);
                    Self::copy_match_fast(ring, dict_content, frame_out_start, op, exec.pending_match_offset, take, output);
                    exec.pending_match_rem -= take;
                    block_produced += take;
                    op += take;
                    if exec.pending_match_rem > 0 {
                        return Ok(false);
                    }
                }
                // Tight sequence execution loop (pre-baked SeqFseEntry removes 4 LUT lookups per sequence).
                while seq_remaining > 0 {
                    let ll_entry = ll_entries[ll_state & ll_mask];
                    let of_entry = of_entries[of_state & of_mask];
                    let ml_entry = ml_entries[ml_state & ml_mask];
                    let of_code = of_entry.extra_bits;
                    let ml_nbits = ml_entry.extra_bits;
                    let ll_nbits = ll_entry.extra_bits;
                    let extra_bits = of_code + ml_nbits + ll_nbits;
                    let state_bits = if seq_remaining > 1 { ll_entry.num_bits + ml_entry.num_bits + of_entry.num_bits } else { 0 };
                    let total_bits = extra_bits.saturating_add(state_bits);
                    if reader.bits_in_buf < total_bits {
                        reader.refill(seq_data);
                    }
                    let (of_extra, ml_extra, ll_extra) = if reader.bits_in_buf >= total_bits {
                        (u64::from(reader.read_bits_unchecked_avail(of_code)), reader.read_bits_unchecked_avail(ml_nbits), reader.read_bits_unchecked_avail(ll_nbits))
                    } else {
                        let of_e = u64::from(reader.read_bits(seq_data, of_code)?);
                        let ml_ll = ml_nbits + ll_nbits;
                        if reader.bits_in_buf < ml_ll {
                            reader.refill(seq_data);
                            bail_if!(reader.bits_in_buf < ml_ll, CE::InvalidData);
                        }
                        let extras = (of_e, reader.read_bits_unchecked_avail(ml_nbits), reader.read_bits_unchecked_avail(ll_nbits));
                        if seq_remaining > 1 && reader.bits_in_buf < state_bits {
                            reader.refill(seq_data);
                            bail_if!(reader.bits_in_buf < state_bits, CE::InvalidData);
                        }
                        extras
                    };
                    seq_remaining -= 1;
                    if seq_remaining > 0 {
                        ll_state = usize::from(ll_entry.baseline) + reader.read_bits_unchecked_avail(ll_entry.num_bits) as usize;
                        ml_state = usize::from(ml_entry.baseline) + reader.read_bits_unchecked_avail(ml_entry.num_bits) as usize;
                        of_state = usize::from(of_entry.baseline) + reader.read_bits_unchecked_avail(of_entry.num_bits) as usize;
                    } else {
                        bail_if!(reader.bits_remaining() != 0, CE::InvalidData);
                    }
                    let offset_val = u64::from(of_entry.base) + of_extra;
                    let ml = (ml_entry.base + ml_extra) as usize;
                    let ll = (ll_entry.base + ll_extra) as usize;
                    let actual_offset = if offset_val > 3 {
                        let raw_off = offset_val - 3;
                        bail_if!(raw_off > frame_window_size, CE::InvalidData);
                        let off = raw_off as usize;
                        rep = [off, rep[0], rep[1]];
                        off
                    } else {
                        match offset_val as usize - usize::from(ll != 0) {
                            0 => rep[0],
                            1 => {
                                rep.swap(0, 1);
                                rep[0]
                            }
                            2 => {
                                let off = rep[2];
                                rep = [off, rep[0], rep[1]];
                                off
                            }
                            _ => {
                                bail_if!(rep[0] <= 1, CE::InvalidData);
                                let off = rep[0] - 1;
                                rep = [off, rep[0], rep[1]];
                                off
                            }
                        }
                    };
                    bail_if!(ll > lit_len - lit_pos, CE::InvalidData);
                    let seq_total = ll + ml;
                    let next_block_produced = block_produced + seq_total;
                    bail_if!(next_block_produced > max_block_size, CE::InvalidData);
                    let hist_after_lit = if !RECORD_OUTPUT { ((op + ll) as u64).min(frame_window_size) } else { (hist_base + (op - frame_out_start + ll) as u64).min(frame_window_size) };
                    bail_if!(actual_offset == 0 || (actual_offset as u64) > hist_after_lit, CE::InvalidData);
                    if seq_total <= out_len - op {
                        if ll > 0 {
                            if let Some(src) = lit_slice
                                && ll <= 16
                                && op + 16 <= out_len
                                && lit_pos + 16 <= src.len()
                            {
                                output[op..op + 16].copy_from_slice(&src[lit_pos..lit_pos + 16]);
                                lit_pos += ll;
                                op += ll;
                            } else {
                                emit_lits(output, &mut op, &mut lit_pos, ll);
                            }
                        }
                        if direct_intra_only || actual_offset <= op - frame_out_start {
                            #[inline(always)]
                            fn copy_fixed<const N: usize>(output: &mut [u8], op: usize, off: usize) {
                                let (prev, cur) = output.split_at_mut(op);
                                cur[..N].copy_from_slice(&prev[op - off..op - off + N]);
                            }
                            if ml <= 16 && actual_offset >= 16 && op + 16 <= out_len {
                                copy_fixed::<16>(output, op, actual_offset);
                            } else if ml <= 8 && actual_offset >= 8 && op + 8 <= out_len {
                                copy_fixed::<8>(output, op, actual_offset);
                            } else if ml <= 32 && actual_offset >= 32 && op + 32 <= out_len {
                                copy_fixed::<32>(output, op, actual_offset);
                            } else {
                                super::copy_match_in_output(output, op, actual_offset, ml);
                            }
                        } else {
                            Self::copy_match_fast(ring, dict_content, frame_out_start, op, actual_offset, ml, output);
                        }
                        op += ml;
                        block_produced = next_block_produced;
                        continue;
                    }
                    // Partial output buffer: drain as much of this sequence as fits and yield.
                    let avail = out_len - op;
                    let lit_take = ll.min(avail);
                    if lit_take > 0 {
                        emit_lits(output, &mut op, &mut lit_pos, lit_take);
                        block_produced += lit_take;
                    }
                    exec.pending_lit_rem = ll - lit_take;
                    exec.pending_match_offset = actual_offset;
                    if exec.pending_lit_rem == 0 && ml > 0 {
                        let match_take = ml.min(out_len - op);
                        if match_take > 0 {
                            Self::copy_match_fast(ring, dict_content, frame_out_start, op, actual_offset, match_take, output);
                            (block_produced, op) = (block_produced + match_take, op + match_take);
                        }
                        exec.pending_match_rem = ml - match_take;
                    } else {
                        exec.pending_match_rem = ml;
                    }
                    return Ok(false);
                }
                if lit_pos < lit_len {
                    let rem = lit_len - lit_pos;
                    bail_if!(block_produced + rem > max_block_size, CE::InvalidData);
                    let take = rem.min(out_len - op);
                    if take > 0 {
                        emit_lits(output, &mut op, &mut lit_pos, take);
                        block_produced += take;
                    }
                    if take < rem {
                        exec.pending_lit_rem = rem - take;
                        return Ok(false);
                    }
                }
                Ok(true)
            })();
            (exec.reader, exec.ll_state, exec.of_state, exec.ml_state, exec.seq_remaining, exec.lit_pos, exec.block_produced) = (reader, ll_state, of_state, ml_state, seq_remaining, lit_pos, block_produced);
            loop_res
        })();
        (self.rep_offsets, *out_pos) = (rep, op);
        let done_block = res?;
        if RECORD_OUTPUT && op > start_out {
            self.record_output(&output[start_out..op])?;
        }
        if !done_block {
            self.seq_exec = Some(exec);
        }
        Ok(done_block)
    }
    fn step_compressed_exec(&mut self, output: &mut [u8], out_pos: &mut usize, frame_out_start: usize) -> Result<bool, CE> {
        let block_buf = core::mem::take(&mut self.block_buf);
        let res = self.step_compressed_exec_from::<true>(&block_buf, output, out_pos, frame_out_start);
        self.block_buf = block_buf;
        res
    }
    fn finish_direct_literals(&mut self, output: &[u8], out_pos: &mut usize, written: usize) -> Result<(), CE> {
        let produced = &output[*out_pos..*out_pos + written];
        *out_pos += written;
        if !produced.is_empty() {
            self.record_output(produced)?;
        }
        Ok(())
    }
}
/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 8878 Zstandard decoder with a bounded circular history window.
///
/// ```rust
/// use marbhttp_body::codec::{StreamCodec, ZstdDecoder, ZstdEncoder};
///
/// let mut enc = ZstdEncoder::new();
/// let mut compressed = [0u8; 64];
/// let e = enc.process(b"hello zstd", &mut compressed, true).unwrap();
/// assert!(enc.is_finished());
///
/// let mut dec = ZstdDecoder::new();
/// let mut plain = [0u8; 64];
/// let d = dec.process(&compressed[..e.produced], &mut plain, true).unwrap();
/// assert!(dec.is_finished());
/// assert_eq!(&plain[..d.produced], b"hello zstd");
/// ```
#[derive(Clone, Debug)]
pub struct ZstdDecoder {
    state: ZstdState,
    rle_cache_byte: u8,
    rle_cache_valid: bool,
    skip_rem: u32,
    rle_cache_h4k: u32,
    max_window_bytes: usize,
    inner: Option<Box<ZstdInner>>,
    rle_cache_v: [u64; 4],
}
const _: () = assert!(core::mem::size_of::<ZstdDecoder>() <= 64);
marbhttp_header_secure::impl_default!(ZstdDecoder => Self::new());
impl ZstdDecoder {
    /// Creates a new streaming RFC 8878 Zstandard decoder with the default 8 MiB maximum history window.
    pub fn new() -> Self {
        Self::with_max_window_bytes(DEFAULT_MAX_ZSTD_WINDOW_BYTES)
    }
    /// Creates a new streaming RFC 8878 Zstandard decoder enforcing `max_window_bytes` as the upper bound on frame window allocation.
    pub fn with_max_window_bytes(max_window_bytes: usize) -> Self {
        Self { state: ZstdState::FrameMagic, rle_cache_byte: 0, rle_cache_valid: false, skip_rem: 0, rle_cache_h4k: 0, max_window_bytes, inner: None, rle_cache_v: [0; 4] }
    }
    /// Creates a new streaming RFC 8878 Zstandard decoder pre-loaded with `dict` and the default 8 MiB maximum history window.
    pub fn with_dictionary(dict: ZstdDecoderDictionary) -> Self {
        Self::with_dictionary_and_max_window(dict, DEFAULT_MAX_ZSTD_WINDOW_BYTES)
    }
    /// Creates a new streaming RFC 8878 Zstandard decoder pre-loaded with `dict` and enforcing `max_window_bytes` as the upper bound on frame window and dictionary history allocation.
    pub fn with_dictionary_and_max_window(dict: ZstdDecoderDictionary, max_window_bytes: usize) -> Self {
        let mut inner = ZstdInner::new();
        inner.dict = Some(dict);
        Self { state: ZstdState::FrameMagic, rle_cache_byte: 0, rle_cache_valid: false, skip_rem: 0, rle_cache_h4k: 0, max_window_bytes, inner: Some(Box::new(inner)), rle_cache_v: [0; 4] }
    }
    /// Returns the configured maximum history window size in bytes.
    pub const fn max_window_bytes(&self) -> usize {
        self.max_window_bytes
    }
    /// Returns the attached [`ZstdDecoderDictionary`], if any.
    pub fn dictionary(&self) -> Option<&ZstdDecoderDictionary> {
        self.inner.as_deref().and_then(|i| i.dict.as_ref())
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
        let (_, fcs, effective_window, hdr_used) = match parse_frame_header_bytes(fhd, &input[5..], self.max_window_bytes) {
            Ok(v) => v,
            Err(CE::DecompressedTooLarge) => return Some(Err(CE::DecompressedTooLarge)),
            Err(_) => return None,
        };
        let first_pos = 5 + hdr_used;
        let bh = input.get(first_pos..first_pos + 3)?;
        let pos = first_pos + 3;
        let (last_block, block_type, block_size) = decode_block_header([bh[0], bh[1], bh[2]]);
        let max_blk = effective_window.min(MAX_BLOCK_SIZE);
        if block_type > 2 || block_size > max_blk {
            return None;
        }
        // Ultra-fast single-block Raw/RLE path without allocating ZstdInner.
        if last_block && block_type < 2 {
            if block_size > output.len() {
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
                if has_checksum {
                    if le_u32(input, pos + payload_in) != XxHash64::copy_and_hash_u32(src, &mut output[..block_size]) {
                        return Some(Err(CE::ChecksumMismatch));
                    }
                } else {
                    output[..block_size].copy_from_slice(src);
                }
            } else {
                let byte = input[pos];
                if has_checksum {
                    let got = XxHash64::fill_and_hash_u32_cached(byte, &mut output[..block_size], &mut self.rle_cache_byte, &mut self.rle_cache_valid, &mut self.rle_cache_v, &mut self.rle_cache_h4k);
                    if le_u32(input, pos + payload_in) != got {
                        return Some(Err(CE::ChecksumMismatch));
                    }
                } else {
                    output[..block_size].fill(byte);
                }
            }
            self.state = if is_eof { ZstdState::Done } else { ZstdState::BetweenFrames };
            return Some(Ok(CodecProgress { consumed: total_in, produced: block_size, finished: is_eof }));
        }
        // Single- or multi-block compressed oneshot decode directly into `output` (single-pass header parsing, zero ring-buffer copies).
        // Supports both frames with `Frame_Content_Size` and streaming frames that omit `Frame_Content_Size` (falling back to streaming if `output` is too small).
        if let Some(expected) = fcs {
            if expected > output.len() as u64 {
                return None;
            }
        } else if output.is_empty() && block_size > 0 {
            return None;
        }
        let checksum_len = usize::from(has_checksum) * 4;
        if last_block {
            if pos + block_size + checksum_len != input.len() {
                return None;
            }
        } else if !is_eof {
            return None;
        }
        let inner = ensure_boxed(&mut self.inner, ZstdInner::new);
        inner.prepare_oneshot_frame(effective_window, fcs);
        let mut out_pos = 0usize;
        let mut cur = pos;
        let (mut lb, mut bt, mut bsz) = (last_block, block_type, block_size);
        let res: Result<bool, CE> = (|| {
            loop {
                match bt {
                    0 => {
                        bail_if!(cur + bsz > input.len(), CE::UnexpectedEof);
                        if out_pos + bsz > output.len() {
                            return if fcs.is_some() { Err(CE::InvalidData) } else { Ok(false) };
                        }
                        output[out_pos..out_pos + bsz].copy_from_slice(&input[cur..cur + bsz]);
                        cur += bsz;
                        out_pos += bsz;
                    }
                    1 => {
                        bail_if!(cur + 1 > input.len(), CE::UnexpectedEof);
                        if out_pos + bsz > output.len() {
                            return if fcs.is_some() { Err(CE::InvalidData) } else { Ok(false) };
                        }
                        output[out_pos..out_pos + bsz].fill(input[cur]);
                        cur += 1;
                        out_pos += bsz;
                    }
                    _ => {
                        bail_if!(cur + bsz > input.len(), CE::UnexpectedEof);
                        let block_data = &input[cur..cur + bsz];
                        cur += bsz;
                        if let Some(direct_written) = inner.prepare_compressed_block_from(block_data, Some(&mut output[out_pos..]))? {
                            out_pos += direct_written;
                            if let Some(expected) = fcs {
                                bail_if!(out_pos as u64 > expected, CE::InvalidData);
                            }
                        } else {
                            let done = inner.step_compressed_exec_from::<false>(block_data, output, &mut out_pos, 0)?;
                            if !done {
                                return if fcs.is_some() { Err(CE::InvalidData) } else { Ok(false) };
                            }
                        }
                    }
                }
                if lb {
                    break;
                }
                let Some(h) = input.get(cur..cur + 3) else {
                    return Err(CE::UnexpectedEof);
                };
                cur += 3;
                (lb, bt, bsz) = decode_block_header([h[0], h[1], h[2]]);
                bail_if!(bt > 2 || bsz > max_blk, CE::InvalidData);
            }
            let end_in = cur + checksum_len;
            bail_if!(end_in > input.len(), CE::UnexpectedEof);
            if end_in < input.len() {
                return Ok(false);
            }
            if let Some(expected) = fcs {
                bail_if!(out_pos as u64 != expected, CE::InvalidData);
            }
            if has_checksum {
                bail_if!(le_u32(input, cur) != XxHash64::hash_u32(&output[..out_pos]), CE::ChecksumMismatch);
            }
            Ok(true)
        })();
        match res {
            Err(e) => return Some(Err(e)),
            Ok(false) => return None,
            Ok(true) => {}
        }
        self.state = if is_eof { ZstdState::Done } else { ZstdState::BetweenFrames };
        Some(Ok(CodecProgress { consumed: cur + checksum_len, produced: out_pos, finished: is_eof }))
    }
}
impl StreamCodec for ZstdDecoder {
    fn process(&mut self, input: &[u8], output: &mut [u8], is_eof: bool) -> Result<CodecProgress, CE> {
        if let ZstdState::Errored(e) = self.state {
            return Err(e);
        }
        if matches!(self.state, ZstdState::Done) {
            return super::check_done(input);
        }
        if matches!(self.state, ZstdState::FrameMagic)
            && self.inner.as_deref().is_none_or(|i| i.hdr_len == 0 && i.dict.is_none())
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
        let inner = ensure_boxed(&mut self.inner, ZstdInner::new);
        let (mut in_pos, mut out_pos, mut frame_out_start) = (0usize, 0usize, 0usize);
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
                        frame_out_start = out_pos;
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
                    // Unused bit (bit 4) must be 0; Reserved bit (bit 3) is unsupported; external dict without loaded dictionary is unsupported.
                    bail_if!((fhd & 0x10) != 0, CE::InvalidData);
                    bail_if!((fhd & 0x08) != 0 || ((fhd & 0x03) != 0 && inner.dict.is_none()), CE::UnsupportedMethod);
                    let single_segment = (fhd & 0x20) != 0;
                    let did_len = [0usize, 1, 2, 4][usize::from(fhd & 0x03)];
                    let fcs_len = [usize::from(single_segment), 2, 4, 8][usize::from(fhd >> 6)];
                    inner.fhd = fhd;
                    inner.has_checksum = (fhd & 0x04) != 0;
                    inner.hdr_len = 0;
                    inner.hdr_need = (usize::from(!single_segment) + did_len + fcs_len) as u8;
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
                    let (last_block, block_type, block_size) = decode_block_header([inner.hdr_buf[0], inner.hdr_buf[1], inner.hdr_buf[2]]);
                    inner.hdr_len = 0;
                    inner.last_block = last_block;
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
                    let (avail_in, avail_out) = (input.len() - in_pos, output.len() - out_pos);
                    if avail_in == 0 || avail_out == 0 {
                        return Ok(false);
                    }
                    let take = inner.block_rem.min(avail_in).min(avail_out);
                    let src = &input[in_pos..in_pos + take];
                    output[out_pos..out_pos + take].copy_from_slice(src);
                    inner.record_output(src)?;
                    (in_pos, out_pos, inner.block_rem) = (in_pos + take, out_pos + take, inner.block_rem - take);
                }
                ZstdState::RleBlockByte => {
                    if in_pos >= input.len() {
                        return Ok(false);
                    }
                    (inner.rle_byte, in_pos, state) = (input[in_pos], in_pos + 1, ZstdState::RleBlockEmit);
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
                    inner.record_output_repeated(inner.rle_byte, take)?;
                    (out_pos, inner.block_rem) = (out_pos + take, inner.block_rem - take);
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
                        } else if inner.step_compressed_exec_from::<true>(block_data, output, &mut out_pos, frame_out_start)? {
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
                    if inner.step_compressed_exec(output, &mut out_pos, frame_out_start)? {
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
        if res.is_ok()
            && out_pos > frame_out_start
            && !matches!(state, ZstdState::FrameMagic | ZstdState::SkippableSize | ZstdState::SkippableSkip | ZstdState::Checksum | ZstdState::BetweenFrames | ZstdState::Done | ZstdState::Errored(_))
        {
            inner.ring.push_slice(&output[frame_out_start..out_pos]);
        }
        self.state = state;
        self.skip_rem = skip_rem;
        super::inflate::finish_step(res, is_eof, in_pos, input.len(), out_pos, output.len(), |e| self.state = ZstdState::Errored(e))
    }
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
#[inline(always)]
const fn decode_block_header(h: [u8; 3]) -> (bool, u32, usize) {
    let hv = u32::from_le_bytes([h[0], h[1], h[2], 0]);
    ((hv & 1) != 0, (hv >> 1) & 3, (hv >> 3) as usize)
}
#[inline(always)]
const fn encode_block_header(last: bool, block_type: u32, block_size: usize) -> [u8; 3] {
    let b = ((if last { 1u32 } else { 0u32 }) | (block_type << 1) | ((block_size as u32) << 3)).to_le_bytes();
    [b[0], b[1], b[2]]
}
#[inline(always)]
fn push_zstd_seq(src: &[u8], (anchor, pos): (usize, usize), (best_len, best_dist): (usize, usize), rep: &mut [usize; 3], literals: &mut Vec<u8>, seqs: &mut Vec<ZstdSeq>) {
    let ll = pos - anchor;
    if ll > 0 {
        literals.extend_from_slice(&src[anchor..pos]);
    }
    let offset_val = encode_repeat_offset(rep, best_dist, ll);
    seqs.push(ZstdSeq { ll: ll as u32, ml: best_len as u32, offset_val });
}
#[inline(always)]
fn write_zstd_frame_header<W: super::BitOut>(out: &mut W, checksum: bool, dict_id: Option<u32>, has_dict: bool, content_size: Option<u64>, window_log: u8) {
    out.push_slice(&ZSTD_MAGIC.to_le_bytes());
    let cksum_bit = u8::from(checksum) << 2;
    let did_flag: u8 = match dict_id {
        None => 0,
        Some(id) if id <= 0xFF => 1,
        Some(id) if id <= 0xFFFF => 2,
        Some(_) => 3,
    };
    let (fhd_hi, need_win) = match content_size {
        None => (0x00u8, true),
        Some(sz) if !has_dict && sz <= 255 => (0x20, false),
        Some(sz) if !has_dict && sz <= 65_791 => (0x60, false),
        Some(sz) if sz <= u64::from(u32::MAX) => (0x80, true),
        Some(_) => (0xC0, true),
    };
    out.push_byte(fhd_hi | cksum_bit | did_flag);
    if need_win {
        out.push_byte((window_log.saturating_sub(10)) << 3);
    }
    match dict_id {
        None => {}
        Some(id) if id <= 0xFF => out.push_byte(id as u8),
        Some(id) if id <= 0xFFFF => out.push_slice(&(id as u16).to_le_bytes()),
        Some(id) => out.push_slice(&id.to_le_bytes()),
    }
    match content_size {
        None => {}
        Some(sz) if !has_dict && sz <= 255 => out.push_byte(sz as u8),
        Some(sz) if !has_dict && sz <= 65_791 => out.push_slice(&((sz - 256) as u16).to_le_bytes()),
        Some(sz) if sz <= u64::from(u32::MAX) => out.push_slice(&(sz as u32).to_le_bytes()),
        Some(sz) => out.push_slice(&sz.to_le_bytes()),
    }
}
#[inline(always)]
fn write_zstd_frame_header_slice(dst: &mut [u8], checksum: bool, content_size: Option<u64>, window_log: u8) -> usize {
    let mut out = super::SliceOut::<false>::new(dst);
    write_zstd_frame_header(&mut out, checksum, None, false, content_size, window_log);
    out.pos
}
#[inline(always)]
const fn zstd_frame_header_len(fcs_val: Option<u64>) -> usize {
    match fcs_val {
        None => 6,
        Some(v) if v <= 255 => 6,
        Some(v) if v <= 65_791 => 7,
        Some(v) if v <= u32::MAX as u64 => 10,
        Some(_) => 14,
    }
}
#[inline(always)]
fn zstd_is_rle_or_raw(src: &[u8], level: super::CompressionLevel) -> (bool, bool) {
    let is_rle = !src.is_empty() && (src.len() == 1 || (src[0] == src[1] && src.iter().all(|&b| b == src[0])));
    let is_raw = src.is_empty() || level.is_none() || src.len() < 16;
    (is_rle, is_raw)
}
const ENC_MIN_WINDOW_LOG: u8 = 10;
const ENC_DEFAULT_WINDOW_LOG: u8 = 18;
const ENC_MAX_WINDOW_LOG: u8 = 23; // 8 MiB, matches DEFAULT_MAX_ZSTD_WINDOW_BYTES
const ENC_LARGE_MAX_WINDOW_LOG: u8 = 27; // 128 MiB RFC 8878 interoperability window cap
const LDM_HASH_BITS: usize = 16;
const LDM_MIN_MATCH: usize = 64;
#[derive(Clone, Debug)]
struct ZstdLdmTable {
    table: Vec<u32>,
}
impl ZstdLdmTable {
    fn new() -> Self {
        Self { table: alloc::vec![0u32; 1usize << LDM_HASH_BITS] }
    }
    #[inline(always)]
    fn hash64(src: &[u8]) -> usize {
        let a = u64::from_le_bytes([src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7]]);
        let b = u64::from_le_bytes([src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23]]);
        let c = u64::from_le_bytes([src[32], src[33], src[34], src[35], src[36], src[37], src[38], src[39]]);
        let d = u64::from_le_bytes([src[48], src[49], src[50], src[51], src[52], src[53], src[54], src[55]]);
        let h = (a ^ b.rotate_left(17) ^ c.rotate_left(31) ^ d.rotate_left(47)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (h >> (64 - LDM_HASH_BITS)) as usize
    }
    #[inline(always)]
    fn clear(&mut self) {
        self.table.fill(0);
    }
    #[inline(always)]
    fn probe_and_insert(&mut self, win: &[u8], pos: usize, end: usize, win_base: u32, win_size: usize) -> Option<(usize, usize)> {
        if pos + LDM_MIN_MATCH > end {
            return None;
        }
        let idx = Self::hash64(&win[pos..pos + LDM_MIN_MATCH]);
        let cur = win_base.wrapping_add(pos as u32);
        let prev = self.table[idx];
        self.table[idx] = cur;
        if prev >= win_base && prev < cur {
            let cand = (prev - win_base) as usize;
            let dist = pos - cand;
            if dist > 0 && dist <= win_size && win[cand..cand + LDM_MIN_MATCH] == win[pos..pos + LDM_MIN_MATCH] {
                let max_m = (end - pos).min(131_074);
                return Some((match_len_u64(win, cand, pos, LDM_MIN_MATCH, max_m), dist));
            }
        }
        None
    }
    #[inline(always)]
    fn insert_range(&mut self, win: &[u8], start: usize, len: usize, end: usize, win_base: u32) {
        let mut p = start + 16;
        let lim = (start + len).min(end.saturating_sub(LDM_MIN_MATCH));
        while p < lim {
            let idx = Self::hash64(&win[p..p + LDM_MIN_MATCH]);
            self.table[idx] = win_base.wrapping_add(p as u32);
            p += 16;
        }
    }
}
const ENC_WINDOW_SIZE: usize = 256 * 1024;
const ENC_HASH_BITS: usize = 15;
type ZstdHashChain = HashChain<ENC_HASH_BITS, ENC_WINDOW_SIZE, ENC_WINDOW_SIZE, 131_074>;
#[derive(Clone, Copy, Debug)]
struct FseSymEnc {
    base_offset: u16,
    p: u16,
    split: u16,
    nb_lo: u8,
    nb_hi: u8,
}
const EMPTY_FSE_SYM_ENC: FseSymEnc = FseSymEnc { base_offset: 0, p: 0, split: 0, nb_lo: 0, nb_hi: 0 };
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct FseEncTable<const SYMS: usize, const SIZE: usize> {
    states: [u16; SIZE],
    syms: [FseSymEnc; SYMS],
    acc_log: u8,
}
#[inline(always)]
fn build_huff_rank_idx(rank_count: &[usize; 13], max_bits: u8) -> Option<[usize; 13]> {
    let mut rank_idx = [0usize; 13];
    let mut acc = 0usize;
    for w in 1..=usize::from(max_bits) {
        rank_idx[w] = acc;
        acc += rank_count[w] << (w - 1);
    }
    (acc == (1usize << max_bits)).then_some(rank_idx)
}
#[inline(always)]
const fn build_fse_sym_enc(acc_log: u8, off: u16, p: usize) -> FseSymEnc {
    let hb = (usize::BITS - 1 - p.leading_zeros()) as u8;
    let nb_hi = acc_log - hb;
    let (nb_lo, split) = if p == (1usize << hb) {
        (nb_hi, 0u16)
    } else {
        let lo = nb_hi - 1;
        (lo, (((2 * p) - (1usize << (hb + 1))) << lo) as u16)
    };
    FseSymEnc { base_offset: off, p: p as u16, split, nb_lo, nb_hi }
}
const fn fill_fse_enc_from_dec<const SYMS: usize, const SIZE: usize>(acc_log: u8, dec: &[FseEntry], table_size: usize, syms: &mut [FseSymEnc; SYMS], states: &mut [u16; SIZE]) -> bool {
    let mut counts = [0u16; SYMS];
    let mut i = 0usize;
    while i < table_size {
        let s = dec[i].symbol as usize;
        if s >= SYMS {
            return false;
        }
        counts[s] += 1;
        i += 1;
    }
    let mut cursor = [0u16; SYMS];
    let mut off = 0u16;
    let mut s = 0usize;
    while s < SYMS {
        let p = counts[s] as usize;
        if p >= table_size {
            return false;
        }
        cursor[s] = off;
        syms[s] = if p > 0 { build_fse_sym_enc(acc_log, off, p) } else { EMPTY_FSE_SYM_ENC };
        off = off.wrapping_add(counts[s]);
        s += 1;
    }
    let mut st = 0usize;
    while st < table_size {
        let sym = dec[st].symbol as usize;
        let idx = cursor[sym] as usize;
        states[idx] = st as u16;
        cursor[sym] += 1;
        st += 1;
    }
    true
}
impl<const SYMS: usize, const SIZE: usize> FseEncTable<SYMS, SIZE> {
    const fn from_predef(acc_log: u8, dec: &[FseEntry; SIZE]) -> Self {
        let mut syms = [EMPTY_FSE_SYM_ENC; SYMS];
        let mut states = [0u16; SIZE];
        assert!(fill_fse_enc_from_dec(acc_log, dec, SIZE, &mut syms, &mut states));
        let mut vs = 0usize;
        while vs < SYMS {
            let meta = syms[vs];
            if meta.p > 0 {
                let mut cs = 0usize;
                while cs < SIZE {
                    let nb = if cs < (meta.split as usize) { meta.nb_lo } else { meta.nb_hi };
                    let bits = cs & ((1usize << nb) - 1);
                    let next_st = (cs + SIZE) >> nb;
                    let prev = states[(meta.base_offset as usize) + (next_st - (meta.p as usize))] as usize;
                    let e = dec[prev];
                    assert!(e.symbol as usize == vs && e.num_bits == nb && (e.baseline as usize) + bits == cs);
                    cs += 1;
                }
            }
            vs += 1;
        }
        Self { acc_log, states, syms }
    }
    fn from_dec(acc_log: u8, dec: &[FseEntry]) -> Option<Self> {
        let table_size = 1usize << acc_log;
        if acc_log == 0 || dec.len() < table_size || table_size > SIZE {
            return None;
        }
        let (mut syms, mut states) = ([EMPTY_FSE_SYM_ENC; SYMS], [0u16; SIZE]);
        fill_fse_enc_from_dec(acc_log, dec, table_size, &mut syms, &mut states).then_some(Self { acc_log, states, syms })
    }
    const fn empty() -> Self {
        Self { acc_log: 0, states: [0u16; SIZE], syms: [EMPTY_FSE_SYM_ENC; SYMS] }
    }
    fn build_fse_enc_runtime_into(&mut self, acc_log: u8, probs: &[i16], dec: &mut [FseEntry]) -> bool {
        let table_size = 1usize << acc_log;
        if acc_log == 0 || table_size > SIZE || dec.len() < table_size {
            return false;
        }
        if build_fse_into(&mut dec[..table_size], acc_log, probs).is_err() {
            return false;
        }
        self.acc_log = acc_log;
        self.syms.fill(EMPTY_FSE_SYM_ENC);
        self.states[..table_size].fill(0);
        fill_fse_enc_from_dec(acc_log, &dec[..table_size], table_size, &mut self.syms, &mut self.states)
    }
    fn build_fse_enc_runtime(acc_log: u8, probs: &[i16]) -> Option<Self> {
        let mut table = Self::empty();
        let mut dec = [EMPTY_FSE_ENTRY; SIZE];
        table.build_fse_enc_runtime_into(acc_log, probs, &mut dec).then_some(table)
    }
    #[inline(always)]
    fn init_state(&self, sym: u8) -> (usize, u8) {
        (usize::from(self.states[usize::from(self.syms[usize::from(sym)].base_offset)]), self.acc_log)
    }
    #[inline(always)]
    fn prev_state_with_size(&self, table_size: usize, sym: u8, cur_state: usize) -> (usize, u32, u8) {
        let meta = self.syms[usize::from(sym)];
        let nb = if cur_state < usize::from(meta.split) { meta.nb_lo } else { meta.nb_hi };
        let bits = (cur_state as u32) & ((1u32 << nb) - 1);
        let next_st = (cur_state + table_size) >> nb;
        let prev = usize::from(self.states[usize::from(meta.base_offset) + (next_st - usize::from(meta.p))]);
        (prev, bits, nb)
    }
    #[inline(always)]
    fn prev_state(&self, sym: u8, cur_state: usize) -> (usize, u32, u8) {
        self.prev_state_with_size(1usize << self.acc_log, sym, cur_state)
    }
}
static PREDEF_LL_ENC: FseEncTable<36, 64> = FseEncTable::from_predef(6, &PREDEF_LL_TABLE);
static PREDEF_OF_ENC: FseEncTable<29, 32> = FseEncTable::from_predef(5, &PREDEF_OF_TABLE);
static PREDEF_ML_ENC: FseEncTable<53, 64> = FseEncTable::from_predef(6, &PREDEF_ML_TABLE);
static LL_SMALL_CODE: crate::codec::Aligned64<[u8; 64]> = crate::codec::Aligned64({
    let mut lut = [0u8; 64];
    let mut v = 0usize;
    while v < 64 {
        let mut c = 0usize;
        while c + 1 < 36 && (ZSTD_SEQ_TABLES.ll_base[c + 1] as usize) <= v {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    lut
});
static ML_SMALL_CODE: crate::codec::Aligned64<[u8; 128]> = crate::codec::Aligned64({
    let mut lut = [0u8; 128];
    let mut v = 0usize;
    while v < 128 {
        let ml = v + 3;
        let mut c = 0usize;
        while c + 1 < 53 && (ZSTD_SEQ_TABLES.ml_base[c + 1] as usize) <= ml {
            c += 1;
        }
        lut[v] = c as u8;
        v += 1;
    }
    lut
});
#[inline(always)]
fn encode_ll(ll: usize) -> (u8, u32, u8) {
    let code = if ll < 64 {
        usize::from(LL_SMALL_CODE[ll])
    } else {
        let log2 = (usize::BITS - 1 - ll.leading_zeros()) as usize;
        (19 + log2).min(35)
    };
    (code as u8, (ll - ZSTD_SEQ_TABLES.ll_base[code] as usize) as u32, ZSTD_SEQ_TABLES.ll_bits[code])
}
#[inline(always)]
fn encode_ml(ml: usize) -> (u8, u32, u8) {
    let adj = ml - 3;
    let code = if adj < 128 {
        usize::from(ML_SMALL_CODE[adj])
    } else {
        let log2 = (usize::BITS - 1 - adj.leading_zeros()) as usize;
        (36 + log2).min(52)
    };
    (code as u8, (ml - ZSTD_SEQ_TABLES.ml_base[code] as usize) as u32, ZSTD_SEQ_TABLES.ml_bits[code])
}
#[inline(always)]
fn encode_of(offset_val: u32) -> (u8, u32, u8) {
    let code = (31 - offset_val.leading_zeros()) as u8;
    let extra = offset_val - (1u32 << code);
    (code, extra, code)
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
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct EncHuffTable {
    codes: [u16; 256],
    lens: [u8; 256],
}
impl EncHuffTable {
    fn from_huff_table(huff: &HuffTable) -> Option<Self> {
        if !huff.valid || huff.max_bits == 0 || huff.max_bits > MAX_HUFF_BITS {
            return None;
        }
        let table_size = 1usize << huff.max_bits;
        if huff.entries.len() < table_size {
            return None;
        }
        let (mut codes, mut lens) = ([0u16; 256], [0u8; 256]);
        let mut i = 0usize;
        while i < table_size {
            let e = huff.entries[i];
            if e.num_bits == 0 || e.num_bits > huff.max_bits {
                return None;
            }
            let shift = huff.max_bits - e.num_bits;
            codes[usize::from(e.symbol)] = (i >> shift) as u16;
            lens[usize::from(e.symbol)] = e.num_bits;
            i += 1usize << shift;
        }
        Some(Self { codes, lens })
    }
}
#[derive(Clone, Debug)]
struct ZstdEncoderDictInner {
    dict_id: Option<u32>,
    rep_offsets: [usize; 3],
    prefix: Vec<u8>,
    hc: ZstdHashChain,
    enc_tables: Option<Box<ZstdEncEntropyState>>,
}
/// Reusable, pre-seeded Zstandard dictionary for [`ZstdEncoder`] supporting both raw content-only dictionaries and RFC 8878 §5 formatted dictionaries.
///
/// Cloning is cheap (`Arc`-backed) so one dictionary can be shared across concurrent encoders without re-indexing dictionary history bytes.
#[derive(Clone, Debug)]
pub struct ZstdEncoderDictionary {
    inner: Arc<ZstdEncoderDictInner>,
}
impl_zstd_dict_ctors!(
    ZstdEncoderDictionary,
    "Builds a reusable encoder dictionary from",
    "Builds a raw content-only encoder dictionary",
    "Builds an encoder dictionary from RFC 8878 §5 formatted dictionary bytes",
    raw: |bytes| Ok(Self::build(None, [1, 4, 8], bytes, None)),
    fmt: |bytes| {
        let (dict_id, enc_tables, rep_offsets, content) = parse_formatted_dict_for_encoder(bytes)?;
        Ok(Self::build(Some(dict_id), rep_offsets, content, Some(Box::new(enc_tables))))
    }
);
impl ZstdEncoderDictionary {
    fn build(dict_id: Option<u32>, rep_offsets: [usize; 3], content: &[u8], enc_tables: Option<Box<ZstdEncEntropyState>>) -> Self {
        let prefix = if content.len() > MAX_BLOCK_SIZE { content[content.len() - MAX_BLOCK_SIZE..].to_vec() } else { content.to_vec() };
        let mut hc = ZstdHashChain::new();
        if prefix.len() >= 4 {
            let dict_win = prefix.len().min(MAX_BLOCK_SIZE);
            hc.ensure_tables_for(true, dict_win);
            for pos in 0..prefix.len() - 3 {
                let _ = hc.insert(&prefix, pos, 1, true, dict_win);
            }
        }
        Self { inner: Arc::new(ZstdEncoderDictInner { dict_id, rep_offsets, prefix, hc, enc_tables }) }
    }
    /// Returns the bounded dictionary history prefix retained for match seeding.
    #[inline(always)]
    pub fn prefix(&self) -> &[u8] {
        &self.inner.prefix
    }
}
#[derive(Debug)]
struct ZstdSharedDictInner {
    raw_bytes: Vec<u8>,
    sha256: [u8; 32],
    dict_id: Option<u32>,
    formatted: bool,
    decoder: ZstdDecoderDictionary,
    #[cfg(feature = "std")]
    encoder: std::sync::OnceLock<ZstdEncoderDictionary>,
}
impl ZstdSharedDictInner {
    fn build_encoder(&self) -> ZstdEncoderDictionary {
        if self.formatted {
            ZstdEncoderDictionary::from_formatted_with_max_size(&self.raw_bytes, self.raw_bytes.len()).unwrap_or_else(|_| ZstdEncoderDictionary::build(None, [1, 4, 8], &self.raw_bytes, None))
        } else {
            ZstdEncoderDictionary::build(None, [1, 4, 8], &self.raw_bytes, None)
        }
    }
}
/// Reusable, `Arc`-backed shared Zstandard dictionary for RFC 9842 `dcz` (Dictionary-Compressed Zstandard) encoders, decoders, and transcoders.
///
/// Precomputes the RFC 9842 SHA-256 digest and decoder dictionary once and lazily initializes the encoder hash-chain dictionary on first encode so decode-only callers never pay encoder table allocation costs.
#[derive(Clone, Debug)]
pub struct ZstdSharedDictionary {
    inner: Arc<ZstdSharedDictInner>,
}
impl_zstd_dict_ctors!(
    ZstdSharedDictionary,
    "Builds a reusable shared dictionary from",
    "Builds a raw content-only shared dictionary",
    "Builds a shared dictionary from RFC 8878 §5 formatted dictionary bytes",
    raw: |bytes| {
        let decoder = ZstdDecoderDictionary::from_raw_with_max_size(bytes, bytes.len())?;
        Ok(Self::from_parts(bytes, false, decoder))
    },
    fmt: |bytes| {
        let decoder = ZstdDecoderDictionary::from_formatted_with_max_size(bytes, bytes.len())?;
        Ok(Self::from_parts(bytes, true, decoder))
    }
);
impl ZstdSharedDictionary {
    fn from_parts(bytes: &[u8], formatted: bool, decoder: ZstdDecoderDictionary) -> Self {
        let sha256 = crate::digest::Sha256::digest(bytes);
        let dict_id = decoder.dict_id();
        Self {
            inner: Arc::new(ZstdSharedDictInner {
                raw_bytes: bytes.to_vec(),
                sha256,
                dict_id,
                formatted,
                decoder,
                #[cfg(feature = "std")]
                encoder: std::sync::OnceLock::new(),
            }),
        }
    }
    /// Returns the raw dictionary bytes.
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner.raw_bytes
    }
    /// Returns the precomputed RFC 9842 SHA-256 digest of the dictionary bytes.
    #[inline(always)]
    pub fn sha256(&self) -> [u8; 32] {
        self.inner.sha256
    }
    /// Returns an O(1) cloned handle to the pre-parsed [`ZstdDecoderDictionary`].
    #[inline(always)]
    pub fn decoder_dictionary(&self) -> ZstdDecoderDictionary {
        self.inner.decoder.clone()
    }
    /// Returns a handle to the [`ZstdEncoderDictionary`], lazily initializing and caching its hash-chain tables on first call under `std`.
    pub fn encoder_dictionary(&self) -> ZstdEncoderDictionary {
        #[cfg(feature = "std")]
        {
            self.inner.encoder.get_or_init(|| self.inner.build_encoder()).clone()
        }
        #[cfg(not(feature = "std"))]
        {
            self.inner.build_encoder()
        }
    }
}
fn write_fse_header(out: &mut Vec<u8>, acc_log: u8, probs: &[i16]) {
    let mut bw = LsbBitWriter::new(out);
    bw.put_bits(u32::from(acc_log - 5), 4);
    let mut remaining = (1i32 << acc_log) + 1;
    let mut threshold = 1i32 << acc_log;
    let mut nb_bits = acc_log + 1;
    let mut symbol = 0usize;
    let mut prev_zero = false;
    while remaining > 1 && symbol < probs.len() {
        if prev_zero {
            let mut z = 0usize;
            while symbol < probs.len() && probs[symbol] == 0 {
                z += 1;
                symbol += 1;
            }
            while z >= 3 {
                bw.put_bits(3, 2);
                z -= 3;
            }
            bw.put_bits(z as u32, 2);
            if symbol >= probs.len() {
                break;
            }
        }
        let prob = i32::from(probs[symbol]);
        let count = (prob + 1) as u32;
        let max_small = (2 * threshold - 1 - remaining) as u32;
        let small_bits = nb_bits - 1;
        if count < max_small {
            bw.put_bits(count, small_bits);
        } else if count < threshold as u32 {
            bw.put_bits(count, nb_bits);
        } else {
            bw.put_bits(count + max_small, nb_bits);
        }
        remaining -= if prob < 0 { 1 } else { prob };
        symbol += 1;
        prev_zero = prob == 0;
        advance_fse_threshold(remaining, &mut threshold, &mut nb_bits);
    }
    bw.align_zero();
}
fn normalize_fse_counts(freqs: &[u32], total: u32, acc_log: u8, probs: &mut [i16]) -> bool {
    let table_size = 1i32 << acc_log;
    if total == 0 || freqs.len() > probs.len() {
        return false;
    }
    probs[..freqs.len()].fill(0);
    let (mut sum, mut nz, mut max_sym, mut max_p) = (0i32, 0usize, 0usize, 0i32);
    for (s, &f) in freqs.iter().enumerate() {
        if f == 0 {
            continue;
        }
        nz += 1;
        let mut p = ((u64::from(f) * (table_size as u64) + (u64::from(total) >> 1)) / u64::from(total)) as i32;
        if p == 0 {
            (p, sum) = (-1, sum + 1);
        } else {
            sum += p;
            if p > max_p {
                (max_p, max_sym) = (p, s);
            }
        }
        probs[s] = p as i16;
    }
    if nz < 2 || nz > (table_size as usize) {
        return false;
    }
    let mut diff = table_size - sum;
    if diff > 0 {
        if max_p > 0 {
            probs[max_sym] = (i32::from(probs[max_sym]) + diff) as i16;
        } else if let Some((best_s, _)) = freqs.iter().enumerate().max_by_key(|&(_, &f)| f) {
            probs[best_s] = (1 + diff) as i16;
        }
    } else {
        while diff < 0 {
            let Some((best_s, &best_p)) = probs[..freqs.len()].iter().enumerate().filter(|&(_, &p)| p > 1).max_by_key(|&(_, &p)| p) else {
                return false;
            };
            let take = (i32::from(best_p) - 1).min(-diff);
            probs[best_s] = (i32::from(best_p) - take) as i16;
            diff += take;
        }
    }
    probs[..freqs.len()].iter().all(|&p| i32::from(p) < table_size)
}
fn encode_huff_weights_fse(weights: &[u8], out: &mut Vec<u8>) -> bool {
    let n = weights.len();
    if !(2..=255).contains(&n) {
        return false;
    }
    let mut freqs = [0u32; 12];
    let mut max_w = 0usize;
    for &w in weights {
        let wu = usize::from(w);
        if wu >= 12 {
            return false;
        }
        freqs[wu] += 1;
        if wu > max_w {
            max_w = wu;
        }
    }
    let acc_log = 6u8;
    let mut probs = [0i16; 12];
    if !normalize_fse_counts(&freqs[..=max_w], n as u32, acc_log, &mut probs) {
        return false;
    }
    let Some(enc) = FseEncTable::<12, 64>::build_fse_enc_runtime(acc_log, &probs[..=max_w]) else {
        return false;
    };
    let start = out.len();
    out.push(0); // placeholder for header_byte = comp_len (< 128)
    write_fse_header(out, acc_log, &probs[..=max_w]);
    let mut bw = LsbBitWriter::new(out);
    let mut states = [0usize; 2];
    states[(n - 2) & 1] = enc.init_state(weights[n - 2]).0;
    states[(n - 1) & 1] = enc.init_state(weights[n - 1]).0;
    let mut i = n - 2;
    while i > 0 {
        i -= 1;
        let cur = i & 1;
        let (prev, bits, nb) = enc.prev_state_with_size(1usize << acc_log, weights[i], states[cur]);
        states[cur] = prev;
        bw.put_bits_fast(bits, nb);
    }
    bw.put_bits_fast(states[1] as u32, acc_log);
    bw.put_bits_fast(states[0] as u32, acc_log);
    bw.finish_with_sentinel();
    let comp_len = out.len() - start - 1;
    if comp_len == 0 || comp_len >= 128 {
        out.truncate(start);
        return false;
    }
    out[start] = comp_len as u8;
    true
}
fn encode_huff_stream(data: &[u8], codes: &[u16; 256], bits: &[u8; 256], out: &mut Vec<u8>) {
    out.reserve(data.len() + 8);
    let max_bytes = (data.len() * usize::from(MAX_HUFF_BITS)) / 8 + 16;
    let start = out.len();
    out.resize(start + max_bytes, 0);
    let dst = &mut out[start..];
    let (mut pos, mut bit_buf, mut bit_len, mut i) = (0usize, 0u64, 0u8, data.len());
    while i >= 4 {
        i -= 4;
        let (s3, s2, s1, s0) = (usize::from(data[i + 3]), usize::from(data[i + 2]), usize::from(data[i + 1]), usize::from(data[i]));
        let (l3, l2, l1, l0) = (bits[s3], bits[s2], bits[s1], bits[s0]);
        let combined = u64::from(codes[s3]) | (u64::from(codes[s2]) << l3) | (u64::from(codes[s1]) << (l3 + l2)) | (u64::from(codes[s0]) << (l3 + l2 + l1));
        let n = l3 + l2 + l1 + l0;
        if bit_len + n > 64 {
            let flush = usize::from(bit_len >> 3);
            dst[pos..pos + 8].copy_from_slice(&bit_buf.to_le_bytes());
            pos += flush;
            (bit_buf, bit_len) = (bit_buf >> (flush * 8), bit_len - (flush as u8) * 8);
        }
        (bit_buf, bit_len) = (bit_buf | (combined << bit_len), bit_len + n);
        if bit_len >= 32 {
            dst[pos..pos + 4].copy_from_slice(&(bit_buf as u32).to_le_bytes());
            pos += 4;
            (bit_buf, bit_len) = (bit_buf >> 32, bit_len - 32);
        }
    }
    out.truncate(start + pos);
    let mut bw = LsbBitWriter::from_parts(out, bit_buf, bit_len);
    while i > 0 {
        i -= 1;
        let s = usize::from(data[i]);
        bw.put_bits_fast(u32::from(codes[s]), bits[s]);
    }
    bw.finish_with_sentinel();
}
fn finish_huff_literals_streams(literals: &[u8], (codes, lens): (&[u16; 256], &[u8; 256]), lit_type: u8, total_bits: usize, body_start: usize, raw_total: usize, huff_buf: &mut Vec<u8>) -> Option<usize> {
    let regen_size = literals.len();
    let use_four = regen_size >= 256 || (total_bits / 8 + (huff_buf.len() - body_start) + 4) >= 1024;
    if !use_four {
        encode_huff_stream(literals, codes, lens, huff_buf);
    } else {
        let q = regen_size.div_ceil(4);
        let jt_pos = huff_buf.len();
        huff_buf.extend_from_slice(&[0u8; 6]);
        for i in 0..3 {
            let s_start = huff_buf.len();
            encode_huff_stream(&literals[i * q..(i + 1) * q], codes, lens, huff_buf);
            let s_len = huff_buf.len() - s_start;
            if s_len > usize::from(u16::MAX) {
                return None;
            }
            huff_buf[jt_pos + i * 2..jt_pos + i * 2 + 2].copy_from_slice(&(s_len as u16).to_le_bytes());
        }
        encode_huff_stream(&literals[3 * q..], codes, lens, huff_buf);
    }
    let comp_size = huff_buf.len() - body_start;
    let (hdr_len, size_fmt, comp_shift) = if regen_size < 1024 && comp_size < 1024 {
        (3usize, u64::from(use_four), 14u32)
    } else if use_four && regen_size < 16_384 && comp_size < 16_384 {
        (4usize, 2u64, 18u32)
    } else if use_four && regen_size < 262_144 && comp_size < 262_144 {
        (5usize, 3u64, 22u32)
    } else {
        return None;
    };
    if hdr_len + comp_size >= raw_total {
        return None;
    }
    let hdr_start = 5 - hdr_len;
    let v = u64::from(lit_type) | (size_fmt << 2) | ((regen_size as u64) << 4) | ((comp_size as u64) << comp_shift);
    huff_buf[hdr_start..hdr_start + hdr_len].copy_from_slice(&v.to_le_bytes()[..hdr_len]);
    Some(hdr_start)
}
fn try_build_huff_literals_with_prev(literals: &[u8], prev_huff: Option<&EncHuffTable>, huff_buf: &mut Vec<u8>) -> Option<(usize, Option<EncHuffTable>)> {
    let regen_size = literals.len();
    if !(32..=MAX_BLOCK_SIZE).contains(&regen_size) {
        return None;
    }
    let (mut freqs, mut last_sym, mut nz) = ([0u32; 256], 0usize, 0usize);
    for &b in literals {
        let s = usize::from(b);
        if freqs[s] == 0 {
            nz += 1;
            last_sym = last_sym.max(s);
        }
        freqs[s] += 1;
    }
    if nz < 2 {
        return None;
    }
    let raw_total = (if regen_size < 32 {
        1
    } else if regen_size < 4096 {
        2
    } else {
        3
    }) + regen_size;
    // Estimate tree header cost in bits to compare treeless (type 3) vs fresh tree (type 2).
    let est_tree_bits = if last_sym <= 128 { (1 + last_sym.div_ceil(2)) * 8 } else { 48 * 8 };
    // Evaluate treeless literals (Literals_Block_Type = 3) reusing `prev_huff` before zeroing scratch or building a new tree.
    let repeat_bits = if let Some(ph) = prev_huff {
        let (mut rb, mut min_bits, mut covered) = (0usize, 0usize, true);
        for (s, &f) in freqs[..=last_sym].iter().enumerate() {
            if f > 0 {
                let l = ph.lens[s];
                if l == 0 {
                    covered = false;
                    break;
                }
                let fu = f as usize;
                rb += fu * usize::from(l);
                min_bits += fu * ((regen_size / fu).ilog2() as usize);
            }
        }
        if covered {
            if rb / 8 + 8 < raw_total && rb <= min_bits + est_tree_bits {
                huff_buf.clear();
                huff_buf.resize(5, 0);
                if let Some(hdr_start) = finish_huff_literals_streams(literals, (&ph.codes, &ph.lens), 3, rb, 5, raw_total, huff_buf) {
                    return Some((hdr_start, None));
                }
            }
            Some(rb)
        } else {
            None
        }
    } else {
        None
    };
    let alpha = last_sym + 1;
    let (mut lens, mut huff_a, mut huff_syms) = ([0u8; 256], [0u32; 256], [0u16; 256]);
    super::build_huff_lengths_with_scratch(&freqs[..alpha], MAX_HUFF_BITS, &mut lens[..alpha], &mut huff_a[..alpha], &mut huff_syms[..alpha]);
    let (mut max_bits, mut total_bits) = (0u8, 0usize);
    for s in 0..alpha {
        max_bits = max_bits.max(lens[s]);
        total_bits += (freqs[s] as usize) * usize::from(lens[s]);
    }
    if let (Some(ph), Some(rb)) = (prev_huff, repeat_bits)
        && rb / 8 + 8 < raw_total
        && (max_bits == 0 || max_bits > MAX_HUFF_BITS || rb <= total_bits + est_tree_bits)
    {
        huff_buf.clear();
        huff_buf.resize(5, 0);
        if let Some(hdr_start) = finish_huff_literals_streams(literals, (&ph.codes, &ph.lens), 3, rb, 5, raw_total, huff_buf) {
            return Some((hdr_start, None));
        }
    }
    if max_bits == 0 || max_bits > MAX_HUFF_BITS {
        return None;
    }
    // Quick bailout if Huffman payload + tree cannot beat raw literals.
    if total_bits / 8 + 16 >= raw_total {
        return None;
    }
    let mut weights = [0u8; 256];
    let mut rank_count = [0usize; 13];
    for s in 0..alpha {
        if lens[s] > 0 {
            let w = max_bits + 1 - lens[s];
            weights[s] = w;
            rank_count[usize::from(w)] += 1;
        }
    }
    let mut rank_idx = build_huff_rank_idx(&rank_count, max_bits)?;
    let mut codes = [0u16; 256];
    for s in 0..alpha {
        let w = weights[s];
        if w > 0 {
            let wu = usize::from(w);
            let start = rank_idx[wu];
            rank_idx[wu] = start + (1usize << (wu - 1));
            codes[s] = (start >> (wu - 1)) as u16;
        }
    }
    // Reserve 5 bytes at front for literals section header (returned `hdr_start` slices directly without shifting).
    huff_buf.clear();
    huff_buf.resize(5, 0);
    let tree_start = huff_buf.len();
    let num_weights = last_sym;
    if num_weights <= 128 {
        huff_buf.push((127 + num_weights) as u8);
        let mut i = 0usize;
        while i < num_weights {
            let hi = weights[i] << 4;
            let lo = if i + 1 < num_weights { weights[i + 1] } else { 0 };
            huff_buf.push(hi | lo);
            i += 2;
        }
    } else if !encode_huff_weights_fse(&weights[..num_weights], huff_buf) {
        return None;
    }
    finish_huff_literals_streams(literals, (&codes, &lens), 2, total_bits, tree_start, raw_total, huff_buf).map(|hdr_start| (hdr_start, Some(EncHuffTable { codes, lens })))
}
fn try_build_huff_literals(literals: &[u8], huff_buf: &mut Vec<u8>) -> Option<usize> {
    try_build_huff_literals_with_prev(literals, None, huff_buf).map(|(hdr_start, _)| hdr_start)
}
enum SeqTableMode<'a, const SYMS: usize, const SIZE: usize, const MAX_STATES: usize> {
    Predef(&'static FseEncTable<SYMS, SIZE>),
    Rle,
    Custom(&'a FseEncTable<SYMS, MAX_STATES>),
    Repeat(&'a FseEncTable<SYMS, MAX_STATES>),
}
impl<const SYMS: usize, const SIZE: usize, const MAX_STATES: usize> SeqTableMode<'_, SYMS, SIZE, MAX_STATES> {
    #[inline(always)]
    fn mode_bits(&self) -> u8 {
        match self {
            Self::Predef(_) => 0,
            Self::Rle => 1,
            Self::Custom(_) => 2,
            Self::Repeat(_) => 3,
        }
    }
    #[inline(always)]
    fn init_state(&self, sym: u8) -> (usize, u8) {
        match self {
            Self::Predef(t) => t.init_state(sym),
            Self::Rle => (0, 0),
            Self::Custom(t) | Self::Repeat(t) => t.init_state(sym),
        }
    }
    #[inline(always)]
    fn prev_state(&self, sym: u8, cur_state: usize) -> (usize, u32, u8) {
        match self {
            Self::Predef(t) => t.prev_state_with_size(SIZE, sym, cur_state),
            Self::Rle => (0, 0, 0),
            Self::Custom(t) | Self::Repeat(t) => t.prev_state(sym, cur_state),
        }
    }
    #[inline(always)]
    fn seq_action(&self) -> SeqAction {
        match self {
            Self::Custom(_) => SeqAction::Set,
            Self::Repeat(_) => SeqAction::Keep,
            Self::Predef(_) | Self::Rle => SeqAction::Clear,
        }
    }
}
fn select_seq_fse_mode<'a, const SYMS: usize, const SIZE: usize, const MAX_STATES: usize>(
    freqs: &[u32; SYMS], n_seq: usize, predef: &'static FseEncTable<SYMS, SIZE>, try_adaptive: bool, prev: Option<&'a FseEncTable<SYMS, MAX_STATES>>, custom_slot: &'a mut Option<FseEncTable<SYMS, MAX_STATES>>,
    (dec_scratch, hdr_out): (&mut [FseEntry; 512], &mut Vec<u8>),
) -> SeqTableMode<'a, SYMS, SIZE, MAX_STATES> {
    let (mut nz, mut single_sym, mut max_sym) = (0usize, 0u8, 0usize);
    for (s, &f) in freqs.iter().enumerate() {
        if f > 0 {
            (nz, single_sym, max_sym) = (nz + 1, s as u8, s);
        }
    }
    if nz == 1 && n_seq >= 2 {
        hdr_out.push(single_sym);
        return SeqTableMode::Rle;
    }
    let predef_bits: u64 = freqs[..=max_sym].iter().enumerate().filter(|&(_, &f)| f > 0).map(|(s, &f)| u64::from(f) * u64::from(predef.syms[s].nb_hi)).sum();
    let repeat_bits = prev.and_then(|pt| freqs[..=max_sym].iter().enumerate().filter(|&(_, &f)| f > 0).try_fold(0u64, |acc, (s, &f)| (pt.syms[s].p > 0).then(|| acc + u64::from(f) * u64::from(pt.syms[s].nb_hi))));
    let best_free = match (prev, repeat_bits) {
        (Some(pt), Some(rb)) if rb < predef_bits => (rb, SeqTableMode::Repeat(pt)),
        _ => (predef_bits, SeqTableMode::Predef(predef)),
    };
    if !try_adaptive || n_seq < 64 {
        return best_free.1;
    }
    let max_log = MAX_STATES.trailing_zeros() as u8;
    let target_log = if n_seq >= 4096 {
        max_log
    } else if n_seq >= 1024 {
        (predef.acc_log + 2).min(max_log)
    } else if n_seq >= 256 {
        (predef.acc_log + 1).min(max_log)
    } else {
        predef.acc_log
    };
    let mut probs = [0i16; SYMS];
    if !normalize_fse_counts(&freqs[..=max_sym], n_seq as u32, target_log, &mut probs) {
        return best_free.1;
    }
    let custom = custom_slot.get_or_insert_with(FseEncTable::empty);
    if !custom.build_fse_enc_runtime_into(target_log, &probs[..=max_sym], dec_scratch) {
        return best_free.1;
    }
    let custom_bits: u64 = freqs[..=max_sym].iter().enumerate().filter(|&(_, &f)| f > 0).map(|(s, &f)| u64::from(f) * u64::from(custom.syms[s].nb_hi)).sum();
    let start = hdr_out.len();
    write_fse_header(hdr_out, target_log, &probs[..=max_sym]);
    let hdr_bits = ((hdr_out.len() - start) as u64) * 8;
    if custom_bits + hdr_bits + 16 < best_free.0 {
        SeqTableMode::Custom(custom)
    } else {
        hdr_out.truncate(start);
        best_free.1
    }
}
#[derive(Clone, Copy, Debug)]
struct EncSeq {
    ll_c: u8,
    ml_c: u8,
    of_c: u8,
    ll_nb: u8,
    ml_nb: u8,
    of_nb: u8,
    ll_ex: u16,
    ml_ex: u16,
    of_ex: u32,
}
const DICT_ENTROPY_HUFF: u8 = 1 << 0;
const DICT_ENTROPY_LL: u8 = 1 << 1;
const DICT_ENTROPY_OF: u8 = 1 << 2;
const DICT_ENTROPY_ML: u8 = 1 << 3;
const DICT_ENTROPY_ALL: u8 = DICT_ENTROPY_HUFF | DICT_ENTROPY_LL | DICT_ENTROPY_OF | DICT_ENTROPY_ML;
#[derive(Clone, Copy)]
struct PrevEntropyRef<'a> {
    huff: Option<&'a EncHuffTable>,
    ll: Option<&'a FseEncTable<36, 512>>,
    of: Option<&'a FseEncTable<29, 256>>,
    ml: Option<&'a FseEncTable<53, 512>>,
}
impl<'a> PrevEntropyRef<'a> {
    #[inline(always)]
    fn from_parts(dict_t: Option<&'a ZstdEncEntropyState>, owned: Option<&'a ZstdEncEntropyState>, mask: u8) -> Self {
        Self {
            huff: if mask & DICT_ENTROPY_HUFF != 0 { dict_t.and_then(|t| t.huff.as_ref()) } else { owned.and_then(|e| e.huff.as_ref()) },
            ll: if mask & DICT_ENTROPY_LL != 0 { dict_t.and_then(|t| t.ll.as_ref()) } else { owned.and_then(|e| e.ll.as_ref()) },
            of: if mask & DICT_ENTROPY_OF != 0 { dict_t.and_then(|t| t.of.as_ref()) } else { owned.and_then(|e| e.of.as_ref()) },
            ml: if mask & DICT_ENTROPY_ML != 0 { dict_t.and_then(|t| t.ml.as_ref()) } else { owned.and_then(|e| e.ml.as_ref()) },
        }
    }
    #[inline(always)]
    fn has_seq_tables(&self) -> bool {
        self.ll.is_some() || self.of.is_some() || self.ml.is_some()
    }
}
#[derive(Clone, Copy)]
enum SeqAction {
    Keep,
    Clear,
    Set,
}
impl SeqAction {
    fn apply<const SYMS: usize, const MAX_STATES: usize>(
        self, entropy: &mut Option<Box<ZstdEncEntropyState>>, staging: &mut Option<Box<ZstdEncEntropyState>>, dict_mask: &mut u8, bit: u8,
        slot: impl Fn(&mut ZstdEncEntropyState) -> &mut Option<FseEncTable<SYMS, MAX_STATES>>,
    ) {
        match self {
            Self::Set => {
                *dict_mask &= !bit;
                if let Some(st) = staging.as_deref_mut() {
                    core::mem::swap(slot(entropy.get_or_insert_with(Default::default)), slot(st));
                }
            }
            Self::Clear => {
                *dict_mask &= !bit;
                if let Some(e) = entropy.as_deref_mut() {
                    *slot(e) = None;
                }
            }
            Self::Keep => {}
        }
    }
}
struct ZstdEntropySlot<'a> {
    dict_tables: Option<&'a ZstdEncEntropyState>,
    entropy: &'a mut Option<Box<ZstdEncEntropyState>>,
    staging: &'a mut Option<Box<ZstdEncEntropyState>>,
    dict_mask: &'a mut u8,
}
#[derive(Clone, Copy)]
struct ZstdEntropyUpdate {
    huff: bool,
    ll: SeqAction,
    of: SeqAction,
    ml: SeqAction,
}
impl ZstdEntropyUpdate {
    const fn none() -> Self {
        Self { huff: false, ll: SeqAction::Keep, of: SeqAction::Keep, ml: SeqAction::Keep }
    }
    fn apply_to(self, entropy: &mut Option<Box<ZstdEncEntropyState>>, staging: &mut Option<Box<ZstdEncEntropyState>>, dict_mask: &mut u8) {
        if self.huff {
            *dict_mask &= !DICT_ENTROPY_HUFF;
            if let Some(st) = staging.as_deref_mut() {
                core::mem::swap(&mut entropy.get_or_insert_with(Default::default).huff, &mut st.huff);
            }
        }
        self.ll.apply(entropy, staging, dict_mask, DICT_ENTROPY_LL, |e| &mut e.ll);
        self.of.apply(entropy, staging, dict_mask, DICT_ENTROPY_OF, |e| &mut e.of);
        self.ml.apply(entropy, staging, dict_mask, DICT_ENTROPY_ML, |e| &mut e.ml);
    }
}
#[derive(Clone, Debug, Default)]
struct ZstdEncEntropyState {
    huff: Option<EncHuffTable>,
    ll: Option<FseEncTable<36, 512>>,
    of: Option<FseEncTable<29, 256>>,
    ml: Option<FseEncTable<53, 512>>,
}
impl ZstdEncEntropyState {
    fn clear(&mut self) {
        self.huff = None;
        self.ll = None;
        self.of = None;
        self.ml = None;
    }
}
#[derive(Clone, Debug)]
struct ZstdEncInner {
    window: Vec<u8>,
    block_start: usize,
    win_base: u32,
    dict_slid: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    hc: ZstdHashChain,
    literals: Vec<u8>,
    seqs: Vec<ZstdSeq>,
    enc_seqs: Vec<EncSeq>,
    huff_tmp: Vec<u8>,
    rep_offsets: [usize; 3],
    hasher: XxHash64,
    total_in: u64,
    dict: Option<ZstdEncoderDictionary>,
    oneshot_htab: super::OneshotHtab,
    entropy: Option<Box<ZstdEncEntropyState>>,
    entropy_staging: Option<Box<ZstdEncEntropyState>>,
    ldm_table: Option<Box<ZstdLdmTable>>,
    dict_entropy_mask: u8,
}
const _: () = assert!(core::mem::size_of::<ZstdEncInner>() <= 2800);
impl ZstdEncInner {
    fn new() -> Self {
        Self {
            window: Vec::new(),
            block_start: 0,
            win_base: 1,
            dict_slid: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            hc: ZstdHashChain::new(),
            literals: Vec::new(),
            seqs: Vec::new(),
            enc_seqs: Vec::new(),
            huff_tmp: Vec::new(),
            rep_offsets: [1, 4, 8],
            hasher: XxHash64::new(),
            total_in: 0,
            dict: None,
            oneshot_htab: super::OneshotHtab::new(),
            entropy: None,
            entropy_staging: None,
            ldm_table: None,
            dict_entropy_mask: 0,
        }
    }
    fn seed_from_dict(&mut self) {
        if let Some(ref dict) = self.dict {
            self.dict_slid = 0;
            self.rep_offsets = dict.inner.rep_offsets;
            self.dict_entropy_mask = if dict.inner.enc_tables.is_some() { DICT_ENTROPY_ALL } else { 0 };
        }
    }
    fn reset(&mut self) {
        let used = self.window.len();
        self.window.clear();
        self.out_buf.clear();
        self.literals.clear();
        self.seqs.clear();
        self.huff_tmp.clear();
        (self.block_start, self.dict_slid, self.out_pos, self.rep_offsets, self.total_in) = (0, 0, 0, [1, 4, 8], 0);
        if let Some(ref mut e) = self.entropy {
            e.clear();
        }
        self.dict_entropy_mask = 0;
        let old_base = self.win_base;
        self.hc.reset_advance(&mut self.win_base, used);
        if self.win_base < old_base
            && let Some(ref mut ldm) = self.ldm_table
        {
            ldm.clear();
        }
        self.hasher.reset();
        self.seed_from_dict();
    }
    fn emit_frame_header(&mut self, checksum: bool, content_size: Option<u64>, window_log: u8) {
        let dict_id = self.dict.as_ref().and_then(ZstdEncoderDictionary::dict_id);
        write_zstd_frame_header(&mut self.out_buf, checksum, dict_id, self.dict.is_some(), content_size, window_log);
    }
    #[inline(always)]
    fn push_block_header(out: &mut Vec<u8>, last: bool, block_type: u32, block_size: usize) {
        out.extend_from_slice(&encode_block_header(last, block_type, block_size));
    }
    #[inline(always)]
    fn is_all_same(data: &[u8]) -> Option<u8> {
        let &first = data.first()?;
        if data.len() >= 2 && data[1] != first {
            return None;
        }
        data.iter().all(|&b| b == first).then_some(first)
    }
    fn push_literals_header<W: super::BitOut>(out: &mut W, lit_type: u8, len: usize) {
        if len < 32 {
            out.push_byte(lit_type | ((len as u8) << 3));
        } else if len < 4096 {
            out.push_byte(lit_type | 0x04 | (((len & 0x0F) as u8) << 4));
            out.push_byte((len >> 4) as u8);
        } else {
            out.push_byte(lit_type | 0x0C | (((len & 0x0F) as u8) << 4));
            out.push_byte(((len >> 4) & 0xFF) as u8);
            out.push_byte((len >> 12) as u8);
        }
    }
    #[inline(always)]
    fn probe_rep_offset(win: &[u8], pos: usize, end: usize, win_size: usize, dict_prefix: Option<&[u8]>, dict_slid: usize, r: usize) -> usize {
        if r == 0 || r > win_size {
            return 0;
        }
        if pos >= r {
            let rp = pos - r;
            if win[rp] == win[pos] && win[rp + 1] == win[pos + 1] && win[rp + 2] == win[pos + 2] {
                return match_len_u64(win, rp, pos, 3, (end - pos).min(131_074));
            }
        } else if let Some(prefix) = dict_prefix
            && dict_slid == 0
            && r <= pos + prefix.len()
        {
            let dp = prefix.len() - (r - pos);
            let dlim = (prefix.len() - dp).min(end - pos).min(131_074);
            if dlim >= 3 && prefix[dp..dp + 3] == win[pos..pos + 3] {
                return super::match_len_slices(prefix, dp, win, pos, 3, dlim);
            }
        }
        0
    }
    fn should_split_block(data: &[u8]) -> bool {
        let half = data.len() / 2;
        if half < 8192 {
            return false;
        }
        let stride = (half / 2048).max(1);
        let (mut h1, mut h2) = ([0u16; 256], [0u16; 256]);
        let (mut n1, mut n2) = (0usize, 0usize);
        let mut i = 0;
        while i < half {
            h1[usize::from(data[i])] += 1;
            n1 += 1;
            i += stride;
        }
        let mut j = half;
        while j < data.len() && n2 < n1 {
            h2[usize::from(data[j])] += 1;
            n2 += 1;
            j += stride;
        }
        if n1 == 0 || n2 != n1 {
            return false;
        }
        let mut l1 = 0usize;
        for k in 0..256 {
            l1 += usize::from(h1[k].abs_diff(h2[k]));
        }
        l1 * 5 > n1 * 6
    }
    fn try_compress_block_range(&mut self, start: usize, end: usize, level: super::CompressionLevel, window_log: u8, ldm_enabled: bool, last: bool) -> bool {
        let max_chain = level.max_chain();
        let win_size = 1usize << window_log;
        let raw_len = end - start;
        if raw_len < 16 {
            return false;
        }
        let use_prev = max_chain > 1;
        let hc_win = if last && start == 0 { raw_len.min(win_size) } else { win_size };
        self.hc.ensure_tables_for(use_prev, hc_win);
        if ldm_enabled && self.ldm_table.is_none() {
            self.ldm_table = Some(Box::new(ZstdLdmTable::new()));
        }
        self.literals.clear();
        self.seqs.clear();
        let saved_rep = self.rep_offsets;
        let mut rep = self.rep_offsets;
        let win = &self.window[..end];
        let win_base = self.win_base;
        let mut pos = start;
        let mut anchor = start;
        let mut misses = 0usize;
        let mut matched_bytes = 0usize;
        let dict_inner = self.dict.as_ref().map(|d| &*d.inner);
        let dict_slid = self.dict_slid;
        let mut ldm_ref = if ldm_enabled { self.ldm_table.as_deref_mut() } else { None };
        let lvl = level.as_level();
        while pos + 4 <= end {
            let cand = self.hc.insert(win, pos, win_base, use_prev, win_size);
            let mut best = (0usize, 0usize);
            let dict_prefix = dict_inner.map(|d| d.prefix.as_slice());
            // Probe repeat offsets (rep[0] always; rep[1] and rep[2] at level >= 3).
            let r0 = rep[0];
            let l0 = Self::probe_rep_offset(win, pos, end, win_size, dict_prefix, dict_slid, r0);
            if l0 > 0 {
                best = (l0, r0);
            }
            if lvl >= 3 {
                let r1 = rep[1];
                if r1 != r0 {
                    let l1 = Self::probe_rep_offset(win, pos, end, win_size, dict_prefix, dict_slid, r1);
                    if l1 > best.0 {
                        best = (l1, r1);
                    }
                }
                let r2 = rep[2];
                if r2 != r0 && r2 != r1 {
                    let l2 = Self::probe_rep_offset(win, pos, end, win_size, dict_prefix, dict_slid, r2);
                    if l2 > best.0 {
                        best = (l2, r2);
                    }
                }
            }
            if let Some(ldm) = ldm_ref.as_deref_mut()
                && let Some((llen, ldist)) = ldm.probe_and_insert(win, pos, end, win_base, win_size)
                && llen > best.0
            {
                best = (llen, ldist);
            }
            let (mut best_len, mut best_dist) =
                self.hc.probe_with_dict(win, (pos, win_base, cand), best, dict_inner.map(|d| (&d.hc, d.prefix.as_slice(), dict_slid)), false, super::ProbeLimits { max_chain, max_dist: win_size });
            // Lazy matching at High (1-byte) and Best (full lazy2) levels for stronger compression ratio.
            if lvl >= 7 && best_len >= 4 {
                if let Some(next_best) = self.hc.try_lazy_match(win, (pos, end, win_base), use_prev, max_chain, (best_len, best_len), win_size) {
                    pos += 1;
                    (best_len, best_dist) = next_best;
                    if lvl >= 9
                        && let Some(next2) = self.hc.try_lazy_match(win, (pos, end, win_base), use_prev, max_chain, (best_len, best_len), win_size)
                    {
                        pos += 1;
                        (best_len, best_dist) = next2;
                    }
                } else if lvl >= 9
                    && pos + 6 <= end
                    && let Some(next2) = self.hc.try_lazy_match(win, (pos + 1, end, win_base), use_prev, max_chain, (best_len + 1, best_len + 1), win_size)
                {
                    pos += 2;
                    (best_len, best_dist) = next2;
                }
            }
            let is_rep = best_dist == rep[0] || (lvl >= 3 && (best_dist == rep[1] || best_dist == rep[2]));
            if best_len >= 4 || (best_len >= 3 && is_rep) {
                misses = 0;
                matched_bytes += best_len;
                push_zstd_seq(win, (anchor, pos), (best_len, best_dist), &mut rep, &mut self.literals, &mut self.seqs);
                // Insert a few intermediate positions into hash table for better chaining
                self.hc.insert_intermediate(win, pos, best_len, win_base, use_prev, win_size);
                if let Some(ldm) = ldm_ref.as_deref_mut() {
                    ldm.insert_range(win, pos, best_len, end, win_base);
                }
                pos += best_len;
                anchor = pos;
            } else {
                misses += 1;
                pos += if lvl >= 9 { 1 } else { 1 + (misses >> 5).min(31) };
            }
        }
        let lz_ok = !self.seqs.is_empty() && matched_bytes > self.seqs.len() * 2 + 8;
        if !lz_ok {
            if raw_len < level.zstd_huff_min_literals() {
                self.rep_offsets = saved_rep;
                return false;
            }
            self.seqs.clear();
            self.literals.clear();
            self.literals.extend_from_slice(&win[start..end]);
            rep = saved_rep;
        } else if anchor < end {
            self.literals.extend_from_slice(&win[anchor..end]);
        }
        let dict_tables = self.dict.as_ref().and_then(|d| d.inner.enc_tables.as_deref());
        let slot = ZstdEntropySlot { dict_tables, entropy: &mut self.entropy, staging: &mut self.entropy_staging, dict_mask: &mut self.dict_entropy_mask };
        if !Self::try_emit_compressed_into_vec(&mut self.out_buf, &self.literals, &self.seqs, raw_len, u32::from(last), level, (&mut self.huff_tmp, &mut self.enc_seqs, slot)) {
            self.rep_offsets = saved_rep;
            return false;
        }
        self.rep_offsets = rep;
        true
    }
    #[inline(always)]
    fn emit_compressed_block_dispatch(
        literals: &[u8], seqs: &[ZstdSeq], level: super::CompressionLevel, (huff_tmp, enc_seqs): (&mut Vec<u8>, &mut Vec<EncSeq>), prev_entropy: PrevEntropyRef<'_>, staging: &mut Option<Box<ZstdEncEntropyState>>,
        out: &mut Vec<u8>,
    ) -> ZstdEntropyUpdate {
        let has_repeat_seq = prev_entropy.has_seq_tables();
        if !level.zstd_use_adaptive_fse() && !has_repeat_seq && literals.len() < level.zstd_huff_min_literals() {
            Self::emit_raw_or_rle_literals(literals, out);
            Self::emit_sequences_predefined(seqs, out);
            let mut upd = ZstdEntropyUpdate::none();
            if !seqs.is_empty() {
                (upd.ll, upd.of, upd.ml) = (SeqAction::Clear, SeqAction::Clear, SeqAction::Clear);
            }
            upd
        } else {
            Self::emit_compressed_block(literals, seqs, level, (huff_tmp, enc_seqs), prev_entropy, staging, out)
        }
    }
    #[cold]
    #[inline(never)]
    fn try_emit_compressed_into_vec(
        dst: &mut Vec<u8>, literals: &[u8], seqs: &[ZstdSeq], raw_len: usize, last_bit: u32, level: super::CompressionLevel, (huff_tmp, enc_seqs, slot): (&mut Vec<u8>, &mut Vec<EncSeq>, ZstdEntropySlot<'_>),
    ) -> bool {
        let hdr_pos = dst.len();
        let need = 3 + literals.len() + seqs.len() * 4 + 16;
        if dst.capacity() - hdr_pos < need {
            dst.reserve(need);
        }
        dst.extend_from_slice(&[0u8; 3]);
        let prev = PrevEntropyRef::from_parts(slot.dict_tables, slot.entropy.as_deref(), *slot.dict_mask);
        let upd = Self::emit_compressed_block_dispatch(literals, seqs, level, (huff_tmp, enc_seqs), prev, slot.staging, dst);
        let comp_len = dst.len() - (hdr_pos + 3);
        if comp_len >= raw_len {
            dst.truncate(hdr_pos);
            return false;
        }
        upd.apply_to(slot.entropy, slot.staging, slot.dict_mask);
        dst[hdr_pos..hdr_pos + 3].copy_from_slice(&encode_block_header(last_bit != 0, 2, comp_len));
        true
    }
    #[inline(always)]
    fn push_seq_count<W: super::BitOut>(out: &mut W, n_seq: usize) {
        if n_seq < 128 {
            out.push_byte(n_seq as u8);
        } else if n_seq < 0x7F00 {
            out.push_byte(((n_seq >> 8) + 128) as u8);
            out.push_byte((n_seq & 0xFF) as u8);
        } else {
            let adj = n_seq - 0x7F00;
            out.push_byte(255);
            out.push_byte((adj & 0xFF) as u8);
            out.push_byte((adj >> 8) as u8);
        }
    }
    #[inline(always)]
    fn put_seq_extras<W: super::BitOut>(bw: &mut LsbBitWriter<'_, W>, (ll_ex, ll_nb): (u32, u8), (ml_ex, ml_nb): (u32, u8), (of_ex, of_nb): (u32, u8)) {
        bw.put_bits_fast(ll_ex | (ml_ex << ll_nb), ll_nb + ml_nb);
        bw.put_bits_fast(of_ex, of_nb);
    }
    #[inline(always)]
    fn emit_fse_seq_loop<W: super::BitOut, S: Copy>(
        seqs: &[S], out: &mut W, mut decode_seq: impl FnMut(S) -> ((u8, u32, u8), (u8, u32, u8), (u8, u32, u8)), init_states: impl FnOnce(u8, u8, u8) -> ((usize, u8), (usize, u8), (usize, u8)),
        mut step_states: impl FnMut((u8, u8, u8), (usize, usize, usize)) -> ((usize, u32, u8), (usize, u32, u8), (usize, u32, u8)),
    ) {
        let mut bw = LsbBitWriter::new(out);
        let mut idx = seqs.len() - 1;
        let ((ll_c, ll_ex, ll_nb), (ml_c, ml_ex, ml_nb), (of_c, of_ex, of_nb)) = decode_seq(seqs[idx]);
        let ((mut ll_st, ll_log), (mut ml_st, ml_log), (mut of_st, of_log)) = init_states(ll_c, ml_c, of_c);
        Self::put_seq_extras(&mut bw, (ll_ex, ll_nb), (ml_ex, ml_nb), (of_ex, of_nb));
        while idx > 0 {
            idx -= 1;
            let ((ll_c, ll_ex, ll_nb), (ml_c, ml_ex, ml_nb), (of_c, of_ex, of_nb)) = decode_seq(seqs[idx]);
            let ((next_ll, ll_bits, ll_b), (next_ml, ml_bits, ml_b), (next_of, of_bits, of_b)) = step_states((ll_c, ml_c, of_c), (ll_st, ml_st, of_st));
            (ll_st, ml_st, of_st) = (next_ll, next_ml, next_of);
            let fse_bits = of_bits | (ml_bits << of_b) | (ll_bits << (of_b + ml_b));
            bw.put_bits_fast(fse_bits, of_b + ml_b + ll_b);
            Self::put_seq_extras(&mut bw, (ll_ex, ll_nb), (ml_ex, ml_nb), (of_ex, of_nb));
        }
        bw.put_bits_fast((ml_st as u32) | ((of_st as u32) << ml_log) | ((ll_st as u32) << (ml_log + of_log)), ml_log + of_log + ll_log);
        bw.finish_with_sentinel();
    }
    #[inline(always)]
    fn emit_sequences_predefined<W: super::BitOut>(seqs: &[ZstdSeq], out: &mut W) {
        let n_seq = seqs.len();
        if n_seq == 0 {
            out.push_byte(0);
            return;
        }
        Self::push_seq_count(out, n_seq);
        // Predefined FSE tables for LL (0), OF (0), ML (0).
        out.push_byte(0x00);
        // Sequences bitstream (written forward in reverse sequence order for RevBitReader)
        Self::emit_fse_seq_loop(
            seqs,
            out,
            |s| (encode_ll(s.ll as usize), encode_ml(s.ml as usize), encode_of(s.offset_val)),
            |ll_c, ml_c, of_c| (PREDEF_LL_ENC.init_state(ll_c), PREDEF_ML_ENC.init_state(ml_c), PREDEF_OF_ENC.init_state(of_c)),
            |(ll_c, ml_c, of_c), (ll_st, ml_st, of_st)| (PREDEF_LL_ENC.prev_state_with_size(64, ll_c, ll_st), PREDEF_ML_ENC.prev_state_with_size(64, ml_c, ml_st), PREDEF_OF_ENC.prev_state_with_size(32, of_c, of_st)),
        );
    }
    #[inline(always)]
    fn emit_raw_or_rle_literals<W: super::BitOut>(literals: &[u8], out: &mut W) {
        if literals.len() >= 4
            && let Some(b) = Self::is_all_same(literals)
        {
            Self::push_literals_header(out, 1, literals.len());
            out.push_byte(b);
        } else {
            Self::push_literals_header(out, 0, literals.len());
            out.push_slice(literals);
        }
    }
    #[inline(always)]
    fn emit_block_literals<W: super::BitOut>(literals: &[u8], level: super::CompressionLevel, prev_huff: Option<&EncHuffTable>, huff_tmp: &mut Vec<u8>, out: &mut W) -> Option<EncHuffTable> {
        if literals.len() >= level.zstd_huff_min_literals()
            && Self::is_all_same(literals).is_none()
            && let Some((hdr_start, new_huff)) = try_build_huff_literals_with_prev(literals, prev_huff, huff_tmp)
        {
            out.push_slice(&huff_tmp[hdr_start..]);
            return new_huff;
        }
        Self::emit_raw_or_rle_literals(literals, out);
        None
    }
    fn emit_compressed_block_predef<W: super::BitOut>(literals: &[u8], seqs: &[ZstdSeq], level: super::CompressionLevel, huff_tmp: &mut Vec<u8>, out: &mut W) {
        let _ = Self::emit_block_literals(literals, level, None, huff_tmp, out);
        Self::emit_sequences_predefined(seqs, out);
    }
    #[inline(never)]
    fn emit_compressed_block(
        literals: &[u8], seqs: &[ZstdSeq], level: super::CompressionLevel, (huff_tmp, enc_seqs): (&mut Vec<u8>, &mut Vec<EncSeq>), prev_entropy: PrevEntropyRef<'_>, staging: &mut Option<Box<ZstdEncEntropyState>>,
        out: &mut Vec<u8>,
    ) -> ZstdEntropyUpdate {
        let mut upd = ZstdEntropyUpdate::none();
        // 1. Literals section (RLE if all identical and >= 4 bytes, Treeless/Huffman if profitable, else Raw)
        if let Some(h) = Self::emit_block_literals(literals, level, prev_entropy.huff, huff_tmp, out) {
            staging.get_or_insert_with(Default::default).huff = Some(h);
            upd.huff = true;
        }
        // 2. Sequences section
        let try_adaptive = level.zstd_use_adaptive_fse();
        let has_repeat_seq = prev_entropy.has_seq_tables();
        if !try_adaptive && !has_repeat_seq {
            Self::emit_sequences_predefined(seqs, out);
            return upd;
        }
        let n_seq = seqs.len();
        if n_seq == 0 {
            out.push(0);
            return upd;
        }
        Self::push_seq_count(out, n_seq);
        Self::emit_sequences_adaptive(seqs, try_adaptive, (huff_tmp, enc_seqs), prev_entropy, staging, &mut upd, out);
        upd
    }
    #[cold]
    #[inline(never)]
    fn emit_sequences_adaptive(
        seqs: &[ZstdSeq], try_adaptive: bool, (huff_tmp, enc_seqs): (&mut Vec<u8>, &mut Vec<EncSeq>), prev_entropy: PrevEntropyRef<'_>, staging: &mut Option<Box<ZstdEncEntropyState>>, upd: &mut ZstdEntropyUpdate,
        out: &mut Vec<u8>,
    ) {
        let n_seq = seqs.len();
        // High/Best or repeat-table path: encode sequences once while collecting frequencies, then select Predefined, RLE, Repeat, or adaptive FSE tables.
        let mut ll_freqs = [0u32; 36];
        let mut ml_freqs = [0u32; 53];
        let mut of_freqs = [0u32; 29];
        enc_seqs.clear();
        enc_seqs.reserve(n_seq);
        for seq in seqs {
            let (ll_c, ll_ex, ll_nb) = encode_ll(seq.ll as usize);
            let (ml_c, ml_ex, ml_nb) = encode_ml(seq.ml as usize);
            let (of_c, of_ex, of_nb) = encode_of(seq.offset_val);
            ll_freqs[usize::from(ll_c)] += 1;
            ml_freqs[usize::from(ml_c)] += 1;
            if usize::from(of_c) < 29 {
                of_freqs[usize::from(of_c)] += 1;
            }
            enc_seqs.push(EncSeq { ll_c, ml_c, of_c, ll_nb, ml_nb, of_nb, ll_ex: ll_ex as u16, ml_ex: ml_ex as u16, of_ex });
        }
        huff_tmp.clear();
        let st = staging.get_or_insert_with(Default::default);
        let mut dec_scratch = [EMPTY_FSE_ENTRY; 512];
        let ll_mode = select_seq_fse_mode(&ll_freqs, n_seq, &PREDEF_LL_ENC, try_adaptive, prev_entropy.ll, &mut st.ll, (&mut dec_scratch, huff_tmp));
        let of_mode = select_seq_fse_mode(&of_freqs, n_seq, &PREDEF_OF_ENC, try_adaptive, prev_entropy.of, &mut st.of, (&mut dec_scratch, huff_tmp));
        let ml_mode = select_seq_fse_mode(&ml_freqs, n_seq, &PREDEF_ML_ENC, try_adaptive, prev_entropy.ml, &mut st.ml, (&mut dec_scratch, huff_tmp));
        let modes_byte = (ll_mode.mode_bits() << 6) | (of_mode.mode_bits() << 4) | (ml_mode.mode_bits() << 2);
        out.push(modes_byte);
        out.extend_from_slice(huff_tmp);
        Self::emit_fse_seq_loop(
            enc_seqs,
            out,
            |s| ((s.ll_c, u32::from(s.ll_ex), s.ll_nb), (s.ml_c, u32::from(s.ml_ex), s.ml_nb), (s.of_c, s.of_ex, s.of_nb)),
            |ll_c, ml_c, of_c| (ll_mode.init_state(ll_c), ml_mode.init_state(ml_c), of_mode.init_state(of_c)),
            |(ll_c, ml_c, of_c), (ll_st, ml_st, of_st)| (ll_mode.prev_state(ll_c, ll_st), ml_mode.prev_state(ml_c, ml_st), of_mode.prev_state(of_c, of_st)),
        );
        upd.ll = ll_mode.seq_action();
        upd.of = of_mode.seq_action();
        upd.ml = ml_mode.seq_action();
    }
    fn emit_block_range(&mut self, start: usize, end: usize, level: super::CompressionLevel, window_log: u8, ldm_enabled: bool, last: bool) {
        let raw_len = end - start;
        if raw_len == 0 {
            Self::push_block_header(&mut self.out_buf, last, 0, 0);
            return;
        }
        let max_chain = level.max_chain();
        if max_chain > 0
            && raw_len >= 4
            && let Some(b) = Self::is_all_same(&self.window[start..end])
        {
            Self::push_block_header(&mut self.out_buf, last, 1, raw_len);
            self.out_buf.push(b);
        } else if max_chain > 0 && self.try_compress_block_range(start, end, level, window_log, ldm_enabled, last) {
            // Compressed block and its 3-byte header were written directly into `self.out_buf`.
        } else {
            Self::push_block_header(&mut self.out_buf, last, 0, raw_len);
            self.out_buf.extend_from_slice(&self.window[start..end]);
        }
    }
    fn flush_block(&mut self, level: super::CompressionLevel, window_log: u8, ldm_enabled: bool, last: bool) {
        let start = self.block_start;
        let end = self.window.len();
        let raw_len = end - start;
        if raw_len == 0 {
            Self::push_block_header(&mut self.out_buf, last, 0, 0);
            return;
        }
        if level.max_chain() > 0 && level.as_level() >= 6 && raw_len >= 16_384 && Self::should_split_block(&self.window[start..end]) {
            let mid = start + raw_len / 2;
            self.emit_block_range(start, mid, level, window_log, ldm_enabled, false);
            self.emit_block_range(mid, end, level, window_log, ldm_enabled, last);
        } else {
            self.emit_block_range(start, end, level, window_log, ldm_enabled, last);
        }
        let old_base = self.win_base;
        self.hc.slide_window_tracked(&mut self.window, &mut self.block_start, &mut self.win_base, &mut self.dict_slid, 1usize << window_log);
        if self.win_base < old_base
            && let Some(ref mut ldm) = self.ldm_table
        {
            ldm.clear();
        }
    }
    #[inline(always)]
    fn finish_oneshot_frame(src: &[u8], mut pos: usize, checksum: bool, dst: &mut [u8]) -> usize {
        if checksum {
            dst[pos..pos + 4].copy_from_slice(&XxHash64::hash_u32(src).to_le_bytes());
            pos += 4;
        }
        pos
    }
    #[inline(always)]
    fn write_oneshot_raw_block(src: &[u8], p: usize, dst: &mut [u8]) -> usize {
        dst[p..p + 3].copy_from_slice(&encode_block_header(true, 0, src.len()));
        dst[p + 3..p + 3 + src.len()].copy_from_slice(src);
        p + 3 + src.len()
    }
    fn write_oneshot_raw_or_rle_direct(src: &[u8], fcs_val: Option<u64>, window_log: u8, checksum: bool, is_rle: bool, dst: &mut [u8]) -> usize {
        let p = write_zstd_frame_header_slice(dst, checksum, fcs_val, window_log);
        let end_pos = if is_rle {
            dst[p..p + 3].copy_from_slice(&encode_block_header(true, 1, src.len()));
            dst[p + 3] = src[0];
            p + 4
        } else {
            Self::write_oneshot_raw_block(src, p, dst)
        };
        Self::finish_oneshot_frame(src, end_pos, checksum, dst)
    }
    #[inline]
    fn emit_oneshot_compressed_direct(
        src: &[u8], (fcs_val, window_log, level, checksum): (Option<u64>, u8, super::CompressionLevel, bool), (anchor, matched_bytes): (usize, usize),
        (literals, seqs, huff_tmp): (&mut Vec<u8>, &[ZstdSeq], &mut Vec<u8>), dst: &mut [u8],
    ) -> usize {
        let checksum_len = usize::from(checksum) * 4;
        let p = write_zstd_frame_header_slice(dst, checksum, fcs_val, window_log);
        let mut end_pos = 0usize;
        if !seqs.is_empty() && matched_bytes > seqs.len() * 2 + 8 {
            if anchor < src.len() {
                literals.extend_from_slice(&src[anchor..]);
            }
            let max_comp = literals.len() + seqs.len() * 10 + 16;
            if dst.len() - (p + 3) >= max_comp + checksum_len {
                let mut direct = super::SliceOut::<false>::new(&mut dst[p + 3..]);
                Self::emit_compressed_block_predef(literals, seqs, level, huff_tmp, &mut direct);
                let comp_len = direct.pos;
                if comp_len < src.len() {
                    dst[p..p + 3].copy_from_slice(&encode_block_header(true, 2, comp_len));
                    end_pos = p + 3 + comp_len;
                }
            }
        } else if src.len() >= level.zstd_huff_min_literals()
            && let Some(hdr_start) = try_build_huff_literals(src, huff_tmp)
            && (huff_tmp.len() - hdr_start) + 1 < src.len()
        {
            let hslice = &huff_tmp[hdr_start..];
            let hlen = hslice.len();
            dst[p..p + 3].copy_from_slice(&encode_block_header(true, 2, hlen + 1));
            dst[p + 3..p + 3 + hlen].copy_from_slice(hslice);
            dst[p + 3 + hlen] = 0;
            end_pos = p + 3 + hlen + 1;
        }
        if end_pos == 0 {
            end_pos = Self::write_oneshot_raw_block(src, p, dst);
        }
        Self::finish_oneshot_frame(src, end_pos, checksum, dst)
    }
    fn try_encode_buffered_oneshot(&mut self, (level, window_log, checksum, ldm_enabled): (super::CompressionLevel, u8, bool, bool), content_size: Option<u64>, output: &mut [u8], out_pos: &mut usize) -> Option<bool> {
        let src_len = self.window.len();
        if src_len > MAX_BLOCK_SIZE {
            return None;
        }
        let fcs_val = content_size.or_else(|| (src_len <= 4096).then_some(src_len as u64));
        let checksum_len = usize::from(checksum) * 4;
        let hdr_len = zstd_frame_header_len(fcs_val);
        let (is_rle, is_raw) = zstd_is_rle_or_raw(&self.window, level);
        if is_rle || is_raw {
            let needed = hdr_len + 3 + if is_rle { 1 } else { src_len } + checksum_len;
            if *out_pos == 0 && output.len() >= needed {
                *out_pos = Self::write_oneshot_raw_or_rle_direct(&self.window, fcs_val, window_log, checksum, is_rle, output);
                return Some(true);
            }
            self.out_buf.resize(needed, 0);
            let p = Self::write_oneshot_raw_or_rle_direct(&self.window, fcs_val, window_log, checksum, is_rle, &mut self.out_buf);
            self.out_buf.truncate(p);
            return Some(false);
        }
        if ldm_enabled || level.as_level() >= 7 || (level.as_level() >= 4 && src_len > super::ONESHOT_LZ77_MAX_U16_LEN) {
            return None;
        }
        let needed = hdr_len + 3 + src_len + checksum_len;
        self.literals.clear();
        self.seqs.clear();
        let mut rep = [1usize, 4, 8];
        let (src, literals, seqs, htab) = (&self.window, &mut self.literals, &mut self.seqs, &mut self.oneshot_htab);
        let (anchor, matched_bytes) = htab.scan::<31, true>(src, 0, |anchor, pos, best_len, best_dist| {
            push_zstd_seq(src, (anchor, pos), (best_len, best_dist), &mut rep, literals, seqs);
            rep[0]
        });
        if *out_pos == 0 && output.len() >= needed {
            *out_pos = Self::emit_oneshot_compressed_direct(src, (fcs_val, window_log, level, checksum), (anchor, matched_bytes), (literals, seqs, &mut self.huff_tmp), output);
            return Some(true);
        }
        self.out_buf.resize(needed, 0);
        let end_pos = Self::emit_oneshot_compressed_direct(src, (fcs_val, window_log, level, checksum), (anchor, matched_bytes), (literals, seqs, &mut self.huff_tmp), &mut self.out_buf);
        self.out_buf.truncate(end_pos);
        Some(false)
    }
    fn drain_out(&mut self, output: &mut [u8], out_pos: &mut usize) {
        drain_vec_out(&mut self.out_buf, &mut self.out_pos, output, out_pos);
    }
}
/// Pure-Rust, zero-dependency, `no_std` + `alloc` streaming RFC 8878 Zstandard encoder implementing [`StreamCodec`] with Raw, RLE, and LZ77+FSE Compressed blocks and optional XXH64 checksum.
///
/// ```rust
/// use marbhttp_body::codec::{CompressionLevel, StreamCodec, ZstdDecoder, ZstdEncoder};
///
/// let mut enc = ZstdEncoder::with_level(CompressionLevel::Fast).with_content_size(14);
/// let mut wire = [0u8; 64];
/// let e = enc.process(b"zstd roundtrip", &mut wire, true).unwrap();
/// assert!(enc.is_finished());
///
/// let mut dec = ZstdDecoder::new();
/// let mut out = [0u8; 64];
/// let d = dec.process(&wire[..e.produced], &mut out, true).unwrap();
/// assert_eq!(&out[..d.produced], b"zstd roundtrip");
/// ```
#[derive(Clone, Debug)]
pub struct ZstdEncoder {
    state: ZstdEncState,
    level: super::CompressionLevel,
    checksum: bool,
    window_log: u8,
    ldm: bool,
    content_size: Option<u64>,
    inner: Option<Box<ZstdEncInner>>,
}
#[inline(always)]
fn encode_repeat_offset(rep: &mut [usize; 3], best_dist: usize, ll: usize) -> u32 {
    if ll > 0 && best_dist == rep[0] {
        1
    } else if best_dist == rep[1] {
        rep.swap(0, 1);
        if ll > 0 {
            2
        } else {
            1
        }
    } else if best_dist == rep[2] {
        *rep = [best_dist, rep[0], rep[1]];
        if ll > 0 {
            3
        } else {
            2
        }
    } else {
        let val = if ll == 0 && rep[0] > 1 && best_dist == rep[0] - 1 { 3 } else { (best_dist + 3) as u32 };
        *rep = [best_dist, rep[0], rep[1]];
        val
    }
}
const _: () = assert!(core::mem::size_of::<ZstdEncoder>() <= 32);
marbhttp_header_secure::impl_default!(ZstdEncoder => Self::new());
impl ZstdEncoder {
    /// Creates a new streaming RFC 8878 Zstandard encoder using [`super::CompressionLevel::Default`] with XXH64 content checksum enabled.
    pub fn new() -> Self {
        Self::with_level(super::CompressionLevel::Default)
    }
    /// Creates a new streaming RFC 8878 Zstandard encoder with the given [`super::CompressionLevel`] and XXH64 content checksum enabled.
    pub fn with_level(level: super::CompressionLevel) -> Self {
        let window_log = if level.as_level() >= 6 { 22 } else { ENC_DEFAULT_WINDOW_LOG };
        Self { state: ZstdEncState::Header, level, checksum: true, window_log, ldm: false, content_size: None, inner: None }
    }
    /// Configures the RFC 8878 LZ77 sliding window size as a power of two (`10..=23`, i.e., 1 KiB to 8 MiB, clamped to `10..=23` to stay within [`DEFAULT_MAX_ZSTD_WINDOW_BYTES`]).
    pub const fn with_window_log(mut self, window_log: u8) -> Self {
        self.window_log = if window_log < ENC_MIN_WINDOW_LOG {
            ENC_MIN_WINDOW_LOG
        } else if window_log > ENC_MAX_WINDOW_LOG {
            ENC_MAX_WINDOW_LOG
        } else {
            window_log
        };
        self
    }
    /// Configures an extended RFC 8878 LZ77 sliding window size as a power of two (`10..=27`, i.e., 1 KiB to 128 MiB, clamped to `10..=27`).
    ///
    /// Decoders consuming frames with `window_log > 23` must raise their window limit via [`ZstdDecoder::with_max_window_bytes`].
    pub const fn with_large_window_log(mut self, window_log: u8) -> Self {
        self.window_log = if window_log < ENC_MIN_WINDOW_LOG {
            ENC_MIN_WINDOW_LOG
        } else if window_log > ENC_LARGE_MAX_WINDOW_LOG {
            ENC_LARGE_MAX_WINDOW_LOG
        } else {
            window_log
        };
        self
    }
    /// Enables or disables Long Distance Matching (LDM) for finding >= 64-byte matches across large sliding windows (default: `false`).
    pub const fn with_long_distance_matching(mut self, enabled: bool) -> Self {
        self.ldm = enabled;
        self
    }
    /// Returns whether Long Distance Matching (LDM) is enabled.
    pub const fn long_distance_matching(&self) -> bool {
        self.ldm
    }
    /// Returns the configured RFC 8878 window log (`10..=27`).
    pub const fn window_log(&self) -> u8 {
        self.window_log
    }
    /// Configures whether the 32-bit RFC 8878 XXH64 content checksum trailer is emitted (default: `true`).
    pub const fn with_checksum(mut self, checksum: bool) -> Self {
        self.checksum = checksum;
        self
    }
    /// Configures an explicit RFC 8878 `Frame_Content_Size` header field.
    ///
    /// If the total number of input bytes fed before EOF does not match `content_size`, [`StreamCodec::process`] returns [`CodecError::LengthMismatch`](super::CodecError::LengthMismatch).
    pub const fn with_content_size(mut self, content_size: u64) -> Self {
        self.content_size = Some(content_size);
        self
    }
    /// Attaches a reusable [`ZstdEncoderDictionary`] to seed history matching and emit `Dictionary_ID` headers when present.
    pub fn with_dictionary(mut self, dict: ZstdEncoderDictionary) -> Self {
        let inner = ensure_boxed(&mut self.inner, ZstdEncInner::new);
        inner.dict = Some(dict);
        inner.seed_from_dict();
        self
    }
    /// Returns the attached [`ZstdEncoderDictionary`], if any.
    pub fn dictionary(&self) -> Option<&ZstdEncoderDictionary> {
        self.inner.as_deref().and_then(|i| i.dict.as_ref())
    }
    /// Returns the configured [`super::CompressionLevel`].
    pub const fn level(&self) -> super::CompressionLevel {
        self.level
    }
    /// Returns whether the 32-bit XXH64 content checksum trailer is enabled.
    pub const fn checksum(&self) -> bool {
        self.checksum
    }
    #[inline]
    fn try_encode_oneshot(&mut self, input: &[u8], output: &mut [u8]) -> Option<Result<CodecProgress, CE>> {
        if let Some(expected) = self.content_size
            && input.len() as u64 != expected
        {
            return Some(Err(CE::LengthMismatch));
        }
        if input.len() > u32::MAX as usize {
            return None;
        }
        let (fcs_val, single_seg, checksum_len) = (self.content_size.unwrap_or(input.len() as u64), input.len() <= MAX_BLOCK_SIZE, usize::from(self.checksum) * 4);
        let hdr_len = zstd_frame_header_len(Some(fcs_val));
        // Ultra-fast single-block Raw/RLE path without allocating ZstdEncInner.
        if single_seg {
            let (is_rle, is_raw) = zstd_is_rle_or_raw(input, self.level);
            if is_rle || is_raw {
                let payload_len = if is_rle { 1 } else { input.len() };
                if output.len() < hdr_len + 3 + payload_len + checksum_len {
                    return None;
                }
                let p = ZstdEncInner::write_oneshot_raw_or_rle_direct(input, Some(fcs_val), self.window_log, self.checksum, is_rle, output);
                self.state = ZstdEncState::Done;
                return Some(Ok(CodecProgress { consumed: input.len(), produced: p, finished: true }));
            }
        }
        // High/best levels, LDM, default payloads > 64 KiB, or multi-block payloads use continuous ZstdHashChain in the streaming path.
        if !single_seg || self.ldm || self.level.as_level() >= 7 || (self.level.as_level() >= 4 && input.len() > super::ONESHOT_LZ77_MAX_U16_LEN) {
            return None;
        }
        // Lean direct single-block compressed oneshot path directly into `output` when room is guaranteed.
        let (level, checksum) = (self.level, self.checksum);
        if output.len() < hdr_len + 3 + input.len() + checksum_len {
            return None;
        }
        let inner = ensure_boxed(&mut self.inner, ZstdEncInner::new);
        inner.literals.clear();
        inner.seqs.clear();
        let mut rep = [1usize, 4, 8];
        let (literals, seqs, htab) = (&mut inner.literals, &mut inner.seqs, &mut inner.oneshot_htab);
        let (anchor, matched_bytes) = htab.scan::<31, true>(input, 0, |anchor, pos, best_len, best_dist| {
            push_zstd_seq(input, (anchor, pos), (best_len, best_dist), &mut rep, literals, seqs);
            rep[0]
        });
        let end_pos = ZstdEncInner::emit_oneshot_compressed_direct(input, (Some(fcs_val), self.window_log, level, checksum), (anchor, matched_bytes), (literals, seqs, &mut inner.huff_tmp), output);
        self.state = ZstdEncState::Done;
        Some(Ok(CodecProgress { consumed: input.len(), produced: end_pos, finished: true }))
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
        if matches!(self.state, ZstdEncState::Header)
            && is_eof
            && self.inner.as_deref().is_none_or(|i| i.dict.is_none() && i.window.is_empty() && i.out_buf.is_empty())
            && let Some(res) = self.try_encode_oneshot(input, output)
        {
            if let Err(e) = res {
                self.state = ZstdEncState::Errored(e);
            }
            return res;
        }
        let (level, checksum, window_log, ldm, content_size, mut state) = (self.level, self.checksum, self.window_log, self.ldm, self.content_size, self.state);
        let block_max = MAX_BLOCK_SIZE.min(1usize << window_log);
        let inner = ensure_boxed(&mut self.inner, ZstdEncInner::new);
        let (mut in_pos, mut out_pos) = (0usize, 0usize);
        let res: Result<bool, CE> = (|| loop {
            inner.drain_out(output, &mut out_pos);
            if inner.out_pos < inner.out_buf.len() {
                return Ok(false);
            }
            match state {
                ZstdEncState::Header | ZstdEncState::Streaming => {
                    if in_pos < input.len() {
                        let pending = inner.window.len() - inner.block_start;
                        let room = block_max - pending;
                        let take = room.min(input.len() - in_pos);
                        let chunk = &input[in_pos..in_pos + take];
                        inner.window.extend_from_slice(chunk);
                        if checksum {
                            inner.hasher.update(chunk);
                        }
                        inner.total_in = inner.total_in.saturating_add(take as u64);
                        in_pos += take;
                        if inner.window.len() - inner.block_start == block_max && (in_pos < input.len() || !is_eof) {
                            if matches!(state, ZstdEncState::Header) {
                                inner.emit_frame_header(checksum, content_size, window_log);
                                state = ZstdEncState::Streaming;
                            }
                            inner.flush_block(level, window_log, ldm, false);
                        }
                        continue;
                    }
                    if is_eof {
                        if let Some(expected) = content_size
                            && inner.total_in != expected
                        {
                            return Err(CE::LengthMismatch);
                        }
                        if matches!(state, ZstdEncState::Header)
                            && inner.dict.is_none()
                            && inner.block_start == 0
                            && inner.out_buf.is_empty()
                            && let Some(done_direct) = inner.try_encode_buffered_oneshot((level, window_log, checksum, ldm), content_size, output, &mut out_pos)
                        {
                            if done_direct {
                                state = ZstdEncState::Done;
                                return Ok(true);
                            }
                            state = ZstdEncState::Finishing;
                            continue;
                        }
                        if matches!(state, ZstdEncState::Header) {
                            inner.emit_frame_header(checksum, content_size, window_log);
                        }
                        inner.flush_block(level, window_log, ldm, true);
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
        let (level, checksum, window_log, ldm, content_size, mut state) = (self.level, self.checksum, self.window_log, self.ldm, self.content_size, self.state);
        let inner = ensure_boxed(&mut self.inner, ZstdEncInner::new);
        let mut out_pos = 0usize;
        if matches!(state, ZstdEncState::Header) {
            inner.emit_frame_header(checksum, content_size, window_log);
            state = ZstdEncState::Streaming;
        }
        if matches!(state, ZstdEncState::Streaming) && inner.window.len() > inner.block_start {
            inner.flush_block(level, window_log, ldm, false);
        }
        inner.drain_out(output, &mut out_pos);
        let finished = inner.out_pos == inner.out_buf.len();
        self.state = state;
        Ok(CodecProgress { consumed: 0, produced: out_pos, finished })
    }
    fn is_finished(&self) -> bool {
        matches!(self.state, ZstdEncState::Done)
    }
    fn reset(&mut self) {
        self.state = ZstdEncState::Header;
        if let Some(inner) = self.inner.as_deref_mut()
            && !(inner.window.is_empty() && inner.out_buf.is_empty() && inner.total_in == 0 && inner.dict.is_none())
        {
            inner.reset();
        }
    }
}
