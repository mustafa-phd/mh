//! RFC 7541 HPACK decoder with HPACK-bomb defense, prefix/tail block caching, and inline-first scratch decoding.

use super::{
    admit_or_init_sig, decode_int, decode_int_fast, next_seed64, pick_evict_slot, split_hpack_str_at, static_entry_meta, static_span_header,
    table::{compute_fast_req, DynamicTable, FastReqCache, HeaderBlockScratch, EMPTY_FAST_REQ},
    DEFAULT_HEADER_TABLE_SIZE, DYN_META_IS_PRIORITY, HPACK_ENTRY_OVERHEAD, NO_REQ_TABLE_SIZE_UPDATE, RK_AUTH, RK_CL, RK_METHOD, RK_OTHER, RK_PATH, RK_REG, RK_SCHEME, SPAN_NONE, STATIC_FAST_CAP, STATIC_LEN,
    STATIC_META_U32, STATIC_PACKED_BUF, ZERO_SPAN,
};
use crate::{error::H2Error, sched::next_seed32};
use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};
use marbhttp_header_secure::{
    binary_http::{
        copy_padded_32, copy_short_inline, copy_short_padded, eq_bytes_swar, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, pack_prov, read_u32_ne,
        read_u64_ne, StringCodecError, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
    },
    host_valid,
    huffman::{huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    impl_default, Header as SpanHeader, Span,
};

const BLOCK_WIRE_MAX: usize = 256;
const BLOCK_DEC_MAX: usize = 384;
const DEC_CACHE_SLOTS: usize = 8;
const DEC_RECENT_SIGS: usize = 8;
const BF_REQ_VALID: u8 = 1;
const BF_TAIL_REG: u8 = 2;

static BLOCK_STAMP: AtomicU32 = AtomicU32::new(4);

#[inline(always)]
fn next_block_stamp(seed: u32) -> u64 {
    ((seed as u64) << 32) | ((BLOCK_STAMP.fetch_add(4, Ordering::Relaxed) & !3) as u64)
}

#[inline(always)]
fn quick_wire_sig(block: &[u8], dyn_gen: u64, seed: u64) -> u64 {
    let len = block.len();
    let (a, b, c) = if len >= 8 {
        (read_u64_ne(block), read_u64_ne(&block[len - 8..]), read_u64_ne(&block[len >> 1..]))
    } else if len >= 4 {
        (read_u32_ne(block) as u64, read_u32_ne(&block[len - 4..]) as u64, 0)
    } else if len > 0 {
        ((block[0] as u64) | ((block[len - 1] as u64) << 8), 0, 0)
    } else {
        (0, 0, 0)
    };
    (a ^ b.rotate_left(17) ^ c.rotate_left(37) ^ seed ^ ((len as u64) << 48) ^ dyn_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_mul(0xBF58_476D_1CE4_E5B9)
}

#[inline(always)]
fn quick_shape_sig(block: &[u8], hpos: usize, dyn_gen: u64, seed: u64) -> u64 {
    let len = block.len();
    let head = if len >= 2 { (block[0] as u64) | ((block[1] as u64) << 8) } else { block.first().copied().unwrap_or(0) as u64 };
    let tail = if len >= 4 { read_u32_ne(&block[len - 4..]) as u64 } else { 0 };
    (head ^ tail.rotate_left(19) ^ ((hpos as u64) << 40) ^ seed ^ dyn_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_mul(0x94D0_49BB_1331_11EB)
}

#[inline(always)]
fn first_diff_pos(a: &[u8], b: &[u8]) -> usize {
    let n = a.len().min(b.len());
    let mut i = 0usize;
    while i + 8 <= n {
        let d = read_u64_ne(&a[i..]) ^ read_u64_ne(&b[i..]);
        if d != 0 {
            let bo = if cfg!(target_endian = "little") { d.trailing_zeros() } else { d.leading_zeros() } as usize >> 3;
            return i + bo;
        }
        i += 8;
    }
    while i < n {
        if a[i] != b[i] {
            return i;
        }
        i += 1;
    }
    n
}

#[inline(always)]
fn copy_hdrs_fast(dst: &mut [SpanHeader; 24], src: &[SpanHeader; 16], len: usize) {
    let mut i = 0usize;
    while i < len {
        dst[i..i + 4].copy_from_slice(&src[i..i + 4]);
        i += 4;
    }
}

#[inline(always)]
fn decode_lit_prefix(block: &[u8], pos: usize) -> Result<Option<(usize, usize, u8)>, H2Error> {
    let b = block[pos];
    if b < 0x20 {
        let (idx, ni) = decode_int_fast::<4>(block, pos)?;
        Ok(Some((idx, pos + ni, b >> 4)))
    } else if (b & 0xC0) == 0x40 {
        let (idx, ni) = decode_int_fast::<6>(block, pos)?;
        Ok(Some((idx, pos + ni, 2u8)))
    } else if (b & 0x80) != 0 {
        Ok(None)
    } else {
        Err(H2Error::InvalidDynamicTableSizeUpdate)
    }
}

#[inline(always)]
fn record_priority_span(prio_val: &mut Span, val_span: Span) {
    if prio_val.off == u32::MAX {
        *prio_val = val_span;
    }
}

#[inline(always)]
fn classify_lit_name(nb: &[u8], clean_n: bool) -> (u8, u8, bool) {
    let nl = nb.len();
    let non_forb = clean_n && nl > 0 && nb != b"te" && !is_forbidden_header_name(nb);
    let rk = if non_forb {
        if nl == 4 && nb == b"host" {
            RK_OTHER
        } else if nl == 14 && nb == b"content-length" {
            RK_CL
        } else {
            RK_REG
        }
    } else if nb == b":path" {
        RK_PATH
    } else if nb == b":authority" {
        RK_AUTH
    } else {
        RK_OTHER
    };
    (u8::from(clean_n) | (u8::from(non_forb) << 2), rk, nl == 8 && nb == b"priority")
}

#[inline(always)]
const fn map_str_err(e: StringCodecError) -> H2Error {
    match e {
        StringCodecError::IntegerOverflow => H2Error::IntegerOverflow,
        StringCodecError::TooLarge => H2Error::HeaderListTooLarge,
        StringCodecError::InvalidHuffman => H2Error::InvalidHuffman,
        _ => H2Error::CompressionError,
    }
}

#[inline(always)]
const fn pack_lit_meta(name_prov: u8, rk: u8, v_ok: bool, p_ok: bool, is_prio: bool) -> u8 {
    name_prov | ((v_ok as u8) << 1) | ((p_ok as u8) << 3) | ((rk & 7) << 4) | ((is_prio as u8) << 7)
}

#[inline(always)]
fn classify_lit_value(rk: u8, vb: &[u8], vf: u8, v_huff: bool) -> (bool, bool) {
    if rk == RK_AUTH {
        let po = host_valid(vb);
        (po || (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), po)
    } else if rk == RK_PATH {
        let po = (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (!v_huff && is_valid_strict_pchar(vb));
        (po || (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), po)
    } else {
        ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), false)
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct BlockSlot {
    stamp: u64,
    dyn_gen: u64,
    dyn_gen_mask: u64,
    mut_mask: u64,
    wire_len: u16,
    list_size: u16,
    dec_len: u16,
    max_name_len: u16,
    never_indexed_mask: u16,
    ins_mask: u16,
    hdr_len: u8,
    flags: u8,
    tail_vpos: u8,
    _pad: u8,
    wire: [u8; BLOCK_WIRE_MAX],
    rk_packed: u64,
    prov: u64,
    priority_val: Span,
    fast_req: FastReqCache,
    hdr_wire_off: [u8; 16],
    hdr_name_wlen: [u8; 16],
    hdr_meta: [u8; 16],
    headers: [SpanHeader; 16],
    dec: [u8; BLOCK_DEC_MAX + FIELD_BLOCK_INLINE_PAD],
}

#[derive(Clone, Debug)]
struct DecCache {
    used: u8,
    next_evict: u8,
    recent_pos: u8,
    _pad: u8,
    seed: u32,
    last_replace_gen: u64,
    last_replace_key: u64,
    lens: [u16; DEC_CACHE_SLOTS],
    recent_sigs: [u64; DEC_RECENT_SIGS],
    slot0: BlockSlot,
    extra: Option<Box<[BlockSlot; DEC_CACHE_SLOTS - 1]>>,
}

impl DecCache {
    #[inline(always)]
    fn slot(&self, idx: usize) -> &BlockSlot {
        if idx == 0 {
            &self.slot0
        } else if let Some(ex) = self.extra.as_deref() {
            &ex[(idx - 1) & (DEC_CACHE_SLOTS - 1)]
        } else {
            &self.slot0
        }
    }

    #[inline(always)]
    fn slot_mut(&mut self, idx: usize) -> &mut BlockSlot {
        if idx == 0 {
            &mut self.slot0
        } else {
            let ex = self.extra.get_or_insert_with(|| Box::new([EMPTY_BLOCK_SLOT; DEC_CACHE_SLOTS - 1]));
            &mut ex[(idx - 1) & (DEC_CACHE_SLOTS - 1)]
        }
    }

    #[inline]
    fn promote_to_slot0(&mut self, idx: usize) {
        if idx > 0
            && let Some(ex) = self.extra.as_deref_mut()
        {
            core::mem::swap(&mut self.slot0, &mut ex[(idx - 1) & (DEC_CACHE_SLOTS - 1)]);
            self.lens.swap(0, idx);
        }
    }

    #[inline]
    fn clear_slots(&mut self, reset_meta: bool) {
        self.lens = [0; DEC_CACHE_SLOTS];
        self.slot0.wire_len = 0;
        if let Some(ex) = self.extra.as_deref_mut() {
            for s in ex.iter_mut() {
                s.wire_len = 0;
            }
        }
        if reset_meta {
            (self.used, self.next_evict, self.recent_pos) = (0, 0, 0);
            self.recent_sigs = [0; DEC_RECENT_SIGS];
            (self.last_replace_gen, self.last_replace_key) = (u64::MAX, 0);
        }
    }
}

const EMPTY_BLOCK_SLOT: BlockSlot = BlockSlot {
    stamp: 0,
    dyn_gen: 0,
    dyn_gen_mask: 0,
    mut_mask: 0,
    wire_len: 0,
    list_size: 0,
    dec_len: 0,
    max_name_len: 0,
    never_indexed_mask: 0,
    ins_mask: 0,
    hdr_len: 0,
    flags: 0,
    tail_vpos: 0,
    _pad: 0,
    wire: [0; BLOCK_WIRE_MAX],
    rk_packed: 0,
    prov: 0,
    priority_val: SPAN_NONE,
    fast_req: EMPTY_FAST_REQ,
    hdr_wire_off: [0; 16],
    hdr_name_wlen: [0; 16],
    hdr_meta: [0; 16],
    headers: [SpanHeader { name: ZERO_SPAN, value: ZERO_SPAN }; 16],
    dec: [0; BLOCK_DEC_MAX + FIELD_BLOCK_INLINE_PAD],
};

type LitMiss = (usize, usize, usize, u8, u8, bool, u8);

/// RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    protocol_max_table_size: usize,
    required_table_size_update: usize,
    dyn_gen: u64,
    last_dec_sig: u64,
    hash_seed: u64,
    dyn_priority_count: u16,
    cache: Option<Box<DecCache>>,
}

impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackDecoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the underlying dynamic table.";
        #[inline] const protocol_max_table_size(&self) -> usize => self.protocol_max_table_size, "Returns the active protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
    }

    /// Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`.
    #[inline]
    pub const fn new(protocol_max_table_size: usize) -> Self {
        Self {
            dynamic: DynamicTable::new(protocol_max_table_size),
            protocol_max_table_size,
            required_table_size_update: NO_REQ_TABLE_SIZE_UPDATE,
            dyn_gen: 0,
            last_dec_sig: 0,
            hash_seed: 0,
            dyn_priority_count: 0,
            cache: None,
        }
    }

    /// Creates a new HPACK decoder with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`].
    #[inline]
    pub const fn with_seed(protocol_max_table_size: usize, seed: u64) -> Self {
        let mut s = Self::new(protocol_max_table_size);
        s.hash_seed = seed | 1;
        s
    }

    #[inline(always)]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.hash_seed
    }

    #[inline]
    pub(crate) fn reset_for_upgrade(&mut self, protocol_max_table_size: usize) {
        self.dynamic.arena.clear();
        self.dynamic.set_max_size(protocol_max_table_size);
        self.protocol_max_table_size = protocol_max_table_size;
        self.required_table_size_update = NO_REQ_TABLE_SIZE_UPDATE;
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        self.last_dec_sig = 0;
        self.dyn_priority_count = 0;
        if let Some(c) = self.cache.as_deref_mut() {
            c.clear_slots(true);
        }
    }

    #[cold]
    #[inline(never)]
    fn account_evictions_before(dynamic: &DynamicTable, dyn_priority_count: &mut u16, limit: usize) {
        if limit == 0 {
            *dyn_priority_count = 0;
            return;
        }
        let (mut size, mut idx) = (dynamic.size(), 0usize);
        while size > limit && *dyn_priority_count > 0 {
            let Some(e) = dynamic.arena.get_oldest_meta(idx) else { break };
            if (e.meta & DYN_META_IS_PRIORITY) != 0 {
                *dyn_priority_count -= 1;
            }
            size = size.saturating_sub(e.size());
            idx += 1;
        }
    }

    #[inline(always)]
    fn account_evictions_for_insert(dynamic: &DynamicTable, dyn_priority_count: &mut u16, esz: usize) {
        let max_sz = dynamic.max_size();
        if *dyn_priority_count > 0 {
            if esz > max_sz {
                *dyn_priority_count = 0;
            } else if dynamic.size() + esz > max_sz {
                Self::account_evictions_before(dynamic, dyn_priority_count, max_sz - esz);
            }
        }
    }

    #[inline]
    fn insert_dyn_packed_tracked(dynamic: &mut DynamicTable, dyn_priority_count: &mut u16, pair: &[u8], nlen: usize, meta: u8) {
        Self::account_evictions_for_insert(dynamic, dyn_priority_count, pair.len().saturating_add(HPACK_ENTRY_OVERHEAD));
        if dynamic.arena.insert_packed(pair, nlen, meta, true).is_some() && (meta & DYN_META_IS_PRIORITY) != 0 {
            *dyn_priority_count = dyn_priority_count.saturating_add(1);
        }
    }

    #[inline(always)]
    fn set_dyn_max_size_tracked(&mut self, new_max: usize) {
        if self.dyn_priority_count > 0 && new_max < self.dynamic.size() {
            Self::account_evictions_before(&self.dynamic, &mut self.dyn_priority_count, new_max);
        }
        self.dynamic.set_max_size(new_max);
    }

    /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory size update when reduced.
    #[inline]
    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = max_size;
        if max_size < self.dynamic.max_size() {
            self.set_dyn_max_size_tracked(max_size);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.required_table_size_update = self.required_table_size_update.min(max_size);
            if let Some(c) = self.cache.as_deref_mut() {
                c.clear_slots(false);
            }
        } else if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE {
            self.required_table_size_update = self.required_table_size_update.min(max_size);
        }
    }

    #[inline]
    pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = self.protocol_max_table_size.max(max_size);
        if max_size > self.dynamic.max_size() {
            self.dynamic.set_max_size(max_size);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
        }
    }

    #[inline(always)]
    fn get_or_alloc_cache(slot: &mut Option<Box<DecCache>>, hash_seed: u64) -> &mut DecCache {
        match slot {
            Some(c) => c,
            None => Self::alloc_cache(slot, hash_seed),
        }
    }

    #[cold]
    #[inline(never)]
    fn alloc_cache(slot: &mut Option<Box<DecCache>>, hash_seed: u64) -> &mut DecCache {
        let seed = if hash_seed != 0 { (hash_seed ^ (hash_seed >> 32)) as u32 | 1 } else { next_seed32() };
        slot.insert(Box::new(DecCache {
            used: 0,
            next_evict: 0,
            recent_pos: 0,
            _pad: 0,
            seed,
            last_replace_gen: u64::MAX,
            last_replace_key: 0,
            lens: [0; DEC_CACHE_SLOTS],
            recent_sigs: [0; DEC_RECENT_SIGS],
            slot0: EMPTY_BLOCK_SLOT,
            extra: None,
        }))
    }

    #[inline]
    fn replay_block_inserts(dynamic: &mut DynamicTable, dyn_priority_count: &mut u16, slot: &BlockSlot) -> bool {
        let (max_sz, mut mask) = (dynamic.max_size(), slot.ins_mask);
        if max_sz == 0 {
            dynamic.arena.clear();
            *dyn_priority_count = 0;
            return true;
        }
        let (mut acc, mut surv, mut evicted) = (0usize, 0u16, false);
        while mask != 0 {
            let i = 15 - (mask.leading_zeros() as usize);
            mask &= !(1u16 << i);
            let h = slot.headers[i];
            let esz = (h.name.len + h.value.len) as usize + HPACK_ENTRY_OVERHEAD;
            if acc + esz > max_sz {
                evicted = true;
                break;
            }
            acc += esz;
            surv |= 1u16 << i;
        }
        if evicted {
            dynamic.arena.clear();
            *dyn_priority_count = 0;
        }
        while surv != 0 {
            let i = surv.trailing_zeros() as usize;
            surv &= surv - 1;
            let (h, meta) = (slot.headers[i], slot.hdr_meta[i]);
            let (off, nl, tot) = (h.name.off as usize, h.name.len as usize, (h.name.len + h.value.len) as usize);
            Self::insert_dyn_packed_tracked(dynamic, dyn_priority_count, &slot.dec[off..off + tot], nl, meta);
        }
        evicted
    }

    #[inline(always)]
    fn decode_str_inline(raw: &[u8], huff: bool, empty_huff_flags: u8, ibuf: &mut [u8], pos: usize) -> Result<Option<(usize, u8)>, H2Error> {
        let rl = raw.len();
        if huff && rl != 0 {
            match huffman_decode_into_slice_checked(raw, &mut ibuf[pos..FIELD_BLOCK_INLINE_BUF]) {
                Ok(v) => Ok(Some(v)),
                Err(HuffmanError::OutputTooLarge) => Ok(None),
                Err(_) => Err(H2Error::InvalidHuffman),
            }
        } else {
            if pos + rl > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            copy_short_inline(&mut ibuf[pos..pos + rl], raw);
            Ok(Some((rl, if huff { empty_huff_flags } else { 0 })))
        }
    }

    #[inline(never)]
    fn decode_lit_other_inline(
        dynamic: &DynamicTable, block: &[u8], (pos, mut vpos): (usize, usize), index: usize, mode: u8, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize,
    ) -> Result<Option<LitMiss>, H2Error> {
        let (nlen, name_prov, rk, is_prio, r_dyn) = if index == 0 {
            let (raw_n, np, n_huff) = split_hpack_str_at(block, vpos)?;
            vpos = np;
            let Some((nl, nf)) = Self::decode_str_inline(raw_n, n_huff, 0, ibuf, bpos)? else { return Ok(None) };
            let nb = &ibuf[bpos..bpos + nl];
            let (np, rk, is_p) = classify_lit_name(nb, (nf & HUFF_FLAG_CLEAN_NAME) != 0 || (!n_huff && is_valid_strict_header_name(nb)));
            (nl, np, rk, is_p, false)
        } else {
            let (padded, off, _, nl, meta) = dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
            if bpos + nl > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            copy_short_padded(ibuf, bpos, padded, off, nl);
            (nl, meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0, true)
        };
        let nwlen = u8::try_from(vpos.saturating_sub(pos)).unwrap_or(0);
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        let vstart = bpos + nlen;
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
        let (v_ok, p_ok) = classify_lit_value(rk, &ibuf[vstart..vstart + vlen], vf, v_huff);
        Ok(Some((next_pos, nlen, nlen + vlen, pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio), mode, r_dyn, nwlen)))
    }

    #[inline(always)]
    fn decode_lit_inline(dynamic: &DynamicTable, block: &[u8], pos: usize, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize) -> Result<Option<LitMiss>, H2Error> {
        let Some((index, vpos, mode)) = decode_lit_prefix(block, pos)? else { return Ok(None) };
        if index.wrapping_sub(1) < STATIC_LEN {
            let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
            let (o, nlen, _, pf, raw_rk) = static_entry_meta(index);
            if bpos + nlen > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
            let (name_prov, rk, vstart) = (pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), if raw_rk.wrapping_sub(1) < 2 { RK_OTHER } else { raw_rk }, bpos + nlen);
            let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
            let (v_ok, p_ok) = classify_lit_value(rk, &ibuf[vstart..vstart + vlen], vf, v_huff);
            let nwlen = u8::try_from(vpos.saturating_sub(pos)).unwrap_or(0);
            return Ok(Some((next_pos, nlen, nlen + vlen, pack_lit_meta(name_prov, rk, v_ok, p_ok, false), mode, false, nwlen)));
        }
        Self::decode_lit_other_inline(dynamic, block, (pos, vpos), index, mode, ibuf, bpos)
    }

    #[inline(always)]
    fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (padded, off, total, nlen, meta) = if index <= STATIC_LEN {
            let (off, nlen, total, pf, _) = static_entry_meta(index);
            (&STATIC_PACKED_BUF[..], off, total, nlen, pf)
        } else {
            self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?
        };
        *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD);
        ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
        scratch.block.push_packed_pair_padded(padded, off, total, nlen, meta & 0x0F);
        if self.dyn_priority_count != 0
            && (meta & DYN_META_IS_PRIORITY) != 0
            && let Some(h) = scratch.block.headers().last()
        {
            record_priority_span(&mut scratch.priority_val, h.value);
        }
        Ok(())
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    #[inline(always)]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let (max_list, len) = (max_header_list_size.min(u32::MAX as usize), block.len());
        if len.wrapping_sub(1) < STATIC_FAST_CAP && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && max_list >= STATIC_FAST_CAP * 60 {
            if (scratch.static_len as usize) == len
                && if len == 6 {
                    ((u32::from_ne_bytes([scratch.static_indices[0], scratch.static_indices[1], scratch.static_indices[2], scratch.static_indices[3]]) ^ u32::from_ne_bytes([block[0], block[1], block[2], block[3]]))
                        | ((u16::from_ne_bytes([scratch.static_indices[4], scratch.static_indices[5]]) ^ u16::from_ne_bytes([block[4], block[5]])) as u32))
                        == 0
                } else {
                    eq_bytes_swar(&scratch.static_indices[..len], block)
                }
            {
                return Ok(());
            }
            if let Some(parts) = scratch.prepare_inline() {
                let mut ok = true;
                for i in 0..len {
                    let b = block[i];
                    let idx0 = b.wrapping_sub(0x81);
                    ok &= idx0 < 61;
                    parts.headers[i] = static_span_header(STATIC_META_U32[(idx0.wrapping_add(1) & 63) as usize]);
                }
                if ok {
                    (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (0, len, 0);
                    scratch.static_indices[..len].copy_from_slice(block);
                    (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask) = (0, len as u8, SPAN_NONE, 0);
                    scratch.reset_fast_meta();
                    return Ok(());
                }
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed, scratch.block_stamp, scratch.static_len) = (0, 0, 0, 0, 0);
                scratch.reset_fast_meta();
            }
        }
        self.decode_loop(block, max_list, scratch)
    }

    #[inline(always)]
    pub(crate) fn decode_for_conn(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        self.decode_loop(block, max_header_list_size.min(u32::MAX as usize), scratch)
    }

    #[cold]
    #[inline(never)]
    fn decode_leading_size_updates(&mut self, block: &[u8]) -> Result<usize, H2Error> {
        let (mut pos, mut updates) = (0usize, 0u8);
        while pos < block.len() && (block[pos] & 0xE0) == 0x20 {
            updates += 1;
            ensure!(updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
            let (new_max, n) = decode_int(&block[pos..], 5)?;
            pos += n;
            ensure!(new_max <= self.protocol_max_table_size, H2Error::InvalidDynamicTableSizeUpdate);
            self.set_dyn_max_size_tracked(new_max);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE && new_max <= self.required_table_size_update {
                self.required_table_size_update = NO_REQ_TABLE_SIZE_UPDATE;
            }
        }
        ensure!(self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, H2Error::InvalidDynamicTableSizeUpdate);
        Ok(pos)
    }

    #[cold]
    #[inline(never)]
    fn insert_dyn_cold(dynamic: &mut DynamicTable, dyn_priority_count: &mut u16, dyn_gen: &mut u64, buf: &[u8], name_span: Span, val_span: Span, packed: u32) {
        let ((name_prov, vf, name_known, is_prio), mut rk, (nb, vb)) =
            (((packed & 0xFF) as u8, ((packed >> 8) & 0xFF) as u8, (packed & (1 << 16)) != 0, (packed & (1 << 17)) != 0), ((packed >> 20) & 7) as u8, (name_span.as_slice(buf), val_span.as_slice(buf)));
        let np = if name_known {
            name_prov & (PROV_VALID_NAME | PROV_NON_FORBIDDEN)
        } else {
            let (p, r, _) = classify_lit_name(nb, (name_prov & PROV_VALID_NAME) != 0 || is_valid_strict_header_name(nb));
            rk = r;
            p
        };
        let (vc, pc) =
            ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || is_valid_strict_header_value(vb), if rk == RK_AUTH { host_valid(vb) } else { (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (rk == RK_PATH && is_valid_strict_pchar(vb)) });
        let meta = pack_lit_meta(np, rk, vc, pc, is_prio);
        if val_span.off == name_span.off + name_span.len {
            let s = name_span.off as usize;
            Self::insert_dyn_packed_tracked(dynamic, dyn_priority_count, &buf[s..s + (name_span.len + val_span.len) as usize], name_span.len as usize, meta);
        } else {
            Self::account_evictions_for_insert(dynamic, dyn_priority_count, nb.len().saturating_add(vb.len()).saturating_add(HPACK_ENTRY_OVERHEAD));
            if dynamic.insert_with_meta(nb, vb, meta).is_some() && is_prio {
                *dyn_priority_count = dyn_priority_count.saturating_add(1);
            }
        }
        *dyn_gen = dyn_gen.wrapping_add(1);
    }

    #[cold]
    #[inline(never)]
    fn clear_err(scratch: &mut HeaderBlockScratch, e: H2Error) -> H2Error {
        scratch.clear();
        e
    }

    #[inline(never)]
    fn copy_block_slot(slot: &BlockSlot, scratch: &mut HeaderBlockScratch) {
        let Some(parts) = scratch.prepare_inline() else { return };
        let (dl, hl) = (slot.dec_len as usize, slot.hdr_len as usize);
        copy_padded_32(parts.buf, &slot.dec, dl);
        copy_hdrs_fast(parts.headers, &slot.headers, hl);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (dl, hl, slot.prov);
        (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len, scratch.fast_req, scratch.fast_req_valid) =
            (slot.stamp, 0, slot.priority_val, slot.never_indexed_mask as u32, slot.max_name_len, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0);
        (scratch.lazy_flags, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl) = (0, 0, 0, u8::MAX);
    }

    #[cold]
    #[inline(never)]
    fn replay_block_slot(&mut self, slot_idx: usize, rkey: u64) {
        let Self { dynamic, cache, dyn_priority_count, dyn_gen, .. } = self;
        let Some(dc) = cache.as_deref_mut() else { return };
        let evicted = Self::replay_block_inserts(dynamic, dyn_priority_count, dc.slot(slot_idx));
        *dyn_gen = dyn_gen.wrapping_add(1);
        if evicted {
            (dc.last_replace_gen, dc.last_replace_key) = (*dyn_gen, rkey);
        }
    }

    #[inline(always)]
    fn try_decode_tail_fast(slot: &BlockSlot, block: &[u8], tv: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        if (slot.flags & BF_TAIL_REG) != 0
            && slot.stamp != 0
            && (scratch.block_stamp & !3) == slot.stamp
            && !scratch.slow_dirty
            && scratch.block.len() <= 16
            && ((slot.flags & BF_REQ_VALID) == 0 || scratch.fast_req_valid)
        {
            let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, tv)?;
            if next_pos != block.len() {
                return Ok(false);
            }
            let hl = slot.hdr_len as usize;
            let k = hl - 1;
            let vstart = slot.headers[k].value.off as usize;
            if let Some(parts) = scratch.block.inline_parts_mut()
                && vstart <= FIELD_BLOCK_INLINE_BUF
            {
                let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)? else { return Ok(false) };
                let new_bpos = vstart + vlen;
                if new_bpos <= FIELD_BLOCK_INLINE_BUF && new_bpos + hl * HPACK_ENTRY_OVERHEAD <= max_list && ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(&parts.buf[vstart..new_bpos])))
                {
                    parts.headers[k].value.len = vlen as u32;
                    (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (new_bpos, hl, slot.prov);
                    scratch.block_stamp = slot.stamp | 1;
                    if (slot.flags & BF_REQ_VALID) != 0 {
                        scratch.fast_req.dec_len = new_bpos as u16;
                    }
                    return Ok(true);
                }
            }
        }
        Self::try_decode_varied_at(slot, block, (slot.hdr_len - 1) as usize, tv, max_list, scratch)
    }

    #[inline(never)]
    fn try_decode_varied_at(slot: &BlockSlot, block: &[u8], k: usize, vpos: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let (hl, slen, blen) = (slot.hdr_len as usize, slot.wire_len as usize, block.len());
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        let is_tail = k + 1 == hl;
        if is_tail {
            if next_pos != blen {
                return Ok(false);
            }
        } else {
            let slot_suf_off = slot.hdr_wire_off[k + 1] as usize;
            let suf_wlen = slen - slot_suf_off;
            if blen != next_pos + suf_wlen || (suf_wlen > 0 && !eq_bytes_swar(&slot.wire[slot_suf_off..slen], &block[next_pos..])) {
                return Ok(false);
            }
        }
        let old_h = slot.headers[k];
        let (vstart, old_vlen) = (old_h.value.off as usize, old_h.value.len as usize);
        let suf_dec_start = vstart + old_vlen;
        let suf_dec_len = (slot.dec_len as usize) - suf_dec_start;
        let same_prefix = is_tail && slot.stamp != 0 && (scratch.block_stamp & !3) == slot.stamp && !scratch.slow_dirty && scratch.block.len() <= 16;
        let Some(parts) = scratch.prepare_inline() else { return Ok(false) };
        if vstart > FIELD_BLOCK_INLINE_BUF {
            return Ok(false);
        }
        if !same_prefix {
            copy_padded_32(parts.buf, &slot.dec, vstart);
            copy_hdrs_fast(parts.headers, &slot.headers, hl);
        }
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)? else { return Ok(false) };
        let new_suf_start = vstart + vlen;
        let new_bpos = new_suf_start + suf_dec_len;
        if new_bpos > FIELD_BLOCK_INLINE_BUF || new_bpos + hl * HPACK_ENTRY_OVERHEAD > max_list {
            return Ok(false);
        }
        if !is_tail && suf_dec_len > 0 {
            copy_short_inline(&mut parts.buf[new_suf_start..new_bpos], &slot.dec[suf_dec_start..slot.dec_len as usize]);
        }
        let val_span = Span { off: vstart as u32, len: vlen as u32 };
        parts.headers[k].value = val_span;
        let delta = (vlen as i32) - (old_vlen as i32);
        if !is_tail && delta != 0 {
            for h in &mut parts.headers[k + 1..hl] {
                h.name.off = (h.name.off as i32 + delta) as u32;
                h.value.off = (h.value.off as i32 + delta) as u32;
            }
        }
        let tmeta = slot.hdr_meta[k];
        let rk = (tmeta >> 4) & 7;
        let vb = &parts.buf[vstart..new_suf_start];
        let (v_ok, p_ok) = if rk == RK_REG { ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), false) } else { classify_lit_value(rk, vb, vf, v_huff) };
        let meta = (tmeta & !(2 | 8)) | (u8::from(v_ok) << 1) | (u8::from(p_ok) << 3);
        let prov = (slot.prov & !(0x0001_0001_0001_0001u64 << k)) | (pack_prov(meta) << k);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (new_bpos, hl, prov);
        let mut prio_val = slot.priority_val;
        if (meta & DYN_META_IS_PRIORITY) != 0 {
            if prio_val.off == u32::MAX || prio_val.off == old_h.value.off {
                prio_val = val_span;
            }
        } else if !is_tail && prio_val.off != u32::MAX && prio_val.off >= suf_dec_start as u32 {
            prio_val.off = (prio_val.off as i32 + delta) as u32;
        }
        let fast_ok = (slot.flags & BF_REQ_VALID) != 0
            && new_bpos <= u16::MAX as usize
            && match rk {
                RK_REG => k >= 4 && v_ok && (tmeta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_NON_FORBIDDEN),
                RK_PATH => p_ok && vb.first() == Some(&b'/') && vb.get(1) != Some(&b'/'),
                RK_AUTH => p_ok,
                _ => false,
            };
        (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len) =
            (if is_tail { slot.stamp | 1 } else { 0 }, 0, prio_val, slot.never_indexed_mask as u32, slot.max_name_len);
        if fast_ok {
            if same_prefix && scratch.fast_req_valid {
                scratch.fast_req.dec_len = new_bpos as u16;
            } else {
                let mut fr = slot.fast_req;
                if delta != 0 && !is_tail {
                    for s in [&mut fr.method, &mut fr.scheme, &mut fr.authority, &mut fr.path] {
                        if s.off >= suf_dec_start as u32 {
                            s.off = (s.off as i32 + delta) as u32;
                        }
                    }
                }
                if rk == RK_PATH {
                    fr.path = val_span;
                } else if rk == RK_AUTH {
                    fr.authority = val_span;
                }
                fr.dec_len = new_bpos as u16;
                (scratch.fast_req, scratch.fast_req_valid, scratch.lazy_flags) = (fr, true, 0);
            }
        } else {
            (scratch.fast_req_valid, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl, scratch.lazy_flags) = (false, slot.rk_packed, prov, u8::MAX, 3);
        }
        Ok(true)
    }

    #[inline(never)]
    fn try_decode_prefix_mid_suffix(slot: &BlockSlot, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let (hl, slen, blen) = (slot.hdr_len as usize, slot.wire_len as usize, block.len());
        let diff_pos = first_diff_pos(&slot.wire[..slen], block);
        let mut k = 0usize;
        while k + 1 < hl && (slot.hdr_wire_off[k + 1] as usize) <= diff_pos {
            k += 1;
        }
        let nwlen = slot.hdr_name_wlen[k] as usize;
        let vpos = (slot.hdr_wire_off[k] as usize) + nwlen;
        if nwlen == 0 || diff_pos < vpos || vpos >= blen {
            return Ok(false);
        }
        Self::try_decode_varied_at(slot, block, k, vpos, max_list, scratch)
    }

    #[inline(always)]
    fn finish_slot_hit(&mut self, slot_idx: usize, scratch: &mut HeaderBlockScratch) {
        let Some(cache) = self.cache.as_deref_mut() else { return };
        let slot = cache.slot(slot_idx);
        let (stamp, need_replay) = (slot.stamp, slot.mut_mask != 0 && ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ slot.stamp)) != 0);
        if scratch.block_stamp != stamp {
            Self::copy_block_slot(slot, scratch);
        }
        if slot_idx > 0 {
            cache.promote_to_slot0(slot_idx);
        }
        if need_replay {
            self.replay_block_slot(0, stamp);
        }
    }

    #[inline(never)]
    fn decode_loop_other_slots(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(cache) = self.cache.as_deref_mut() {
            let used = cache.used as usize;
            for idx in 1..used {
                if (cache.lens[idx] as usize) == len {
                    let slot = cache.slot(idx);
                    if ((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask) == 0 && max_list >= (slot.list_size as usize) && eq_bytes_swar(&slot.wire[..len], block) {
                        self.finish_slot_hit(idx, scratch);
                        return Ok(());
                    }
                }
            }
            if self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20 {
                let (b0, blast) = (block[0], block[len - 1]);
                for idx in 0..used {
                    let slot = cache.slot(idx);
                    let slen = cache.lens[idx] as usize;
                    if slen == 0 || slot.ins_mask != 0 || slot.hdr_len < 2 || ((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask) != 0 || (slot.wire[0] != b0 && slot.wire[slen - 1] != blast) {
                        continue;
                    }
                    let tv = slot.tail_vpos as usize;
                    let res = if tv > 0 && len > tv && eq_bytes_swar(&slot.wire[..tv], &block[..tv]) {
                        Self::try_decode_tail_fast(slot, block, tv, max_list, scratch)
                    } else {
                        Self::try_decode_prefix_mid_suffix(slot, block, max_list, scratch)
                    };
                    match res {
                        Ok(true) => {
                            cache.promote_to_slot0(idx);
                            return Ok(());
                        }
                        Ok(false) => {}
                        Err(e) => return Err(Self::clear_err(scratch, e)),
                    }
                }
            }
        }
        self.decode_loop_miss(block, max_list, self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, scratch)
    }

    #[inline(always)]
    fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if len.wrapping_sub(1) < BLOCK_WIRE_MAX
            && let Some(cache) = self.cache.as_deref()
        {
            let slot = &cache.slot0;
            if ((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask) == 0 {
                let exact_tail = (slot.wire_len as usize) == len && max_list >= (slot.list_size as usize) && slot.wire[len - 1] == block[len - 1];
                if exact_tail && eq_bytes_swar(&slot.wire[..len], block) {
                    if scratch.block_stamp != slot.stamp {
                        Self::copy_block_slot(slot, scratch);
                    }
                    if slot.mut_mask != 0 && ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ slot.stamp)) != 0 {
                        let stamp = slot.stamp;
                        self.replay_block_slot(0, stamp);
                    }
                    return Ok(());
                }
                let tv = slot.tail_vpos as usize;
                if tv > 0 && len > tv && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20 && eq_bytes_swar(&slot.wire[..tv], &block[..tv]) {
                    match Self::try_decode_tail_fast(slot, block, tv, max_list, scratch) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {}
                        Err(e) => return Err(Self::clear_err(scratch, e)),
                    }
                }
            }
            return self.decode_loop_other_slots(block, max_list, scratch);
        }
        self.decode_loop_miss(block, max_list, len.wrapping_sub(1) < BLOCK_WIRE_MAX && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, scratch)
    }

    #[cold]
    #[inline(never)]
    fn cache_block_slot(
        cache: &mut Option<Box<DecCache>>, hash_seed: u64, (block, ibuf, ihdrs): (&[u8], &[u8], &[SpanHeader]), (dyn_gen, prov, rk_packed, prio_val, fast_req): (u64, u64, u64, Span, FastReqCache),
        (reads_dyn, req_valid, max_nl, ni_mask, ins_mask): (bool, bool, u16, u16, u16), (hdr_wire_off, hdr_name_wlen, hdr_meta): ([u8; 16], [u8; 16], [u8; 16]),
    ) -> u64 {
        let dc = Self::get_or_alloc_cache(cache, hash_seed);
        if let Some(dst) = pick_evict_slot::<DEC_CACHE_SLOTS>(&mut dc.used, &mut dc.next_evict) {
            dc.lens[dst] = dc.lens[0];
            let prev = dc.slot0;
            *dc.slot_mut(dst) = prev;
        }
        let (stamp, bpos, hpos) = (next_block_stamp(dc.seed), ibuf.len(), ihdrs.len());
        let tail_vpos = if ins_mask == 0 && hpos >= 2 && hdr_name_wlen[hpos - 1] > 0 { hdr_wire_off[hpos - 1].saturating_add(hdr_name_wlen[hpos - 1]) } else { 0 };
        let tail_reg = tail_vpos > 0
            && hpos > 4
            && ((hdr_meta[hpos - 1] >> 4) & 7) == RK_REG
            && (hdr_meta[hpos - 1] & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN | PROV_VALID_PCHAR | DYN_META_IS_PRIORITY)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
        let flags = (u8::from(req_valid) * BF_REQ_VALID) | (u8::from(tail_reg) * BF_TAIL_REG);
        dc.lens[0] = block.len() as u16;
        let s = &mut dc.slot0;
        (s.stamp, s.dyn_gen, s.dyn_gen_mask, s.mut_mask) = (stamp, dyn_gen, if reads_dyn { u64::MAX } else { 0 }, if ins_mask != 0 { u64::MAX } else { 0 });
        (s.rk_packed, s.prov, s.priority_val, s.fast_req) = (rk_packed, prov, prio_val, fast_req);
        (s.wire_len, s.dec_len, s.list_size, s.max_name_len) = (block.len() as u16, bpos as u16, (bpos + hpos * HPACK_ENTRY_OVERHEAD) as u16, max_nl);
        (s.never_indexed_mask, s.ins_mask, s.hdr_len, s.flags, s.tail_vpos) = (ni_mask, ins_mask, hpos as u8, flags, tail_vpos);
        (s.hdr_wire_off, s.hdr_name_wlen, s.hdr_meta) = (hdr_wire_off, hdr_name_wlen, hdr_meta);
        s.headers[..hpos].copy_from_slice(ihdrs);
        s.wire[..block.len()].copy_from_slice(block);
        s.dec[..bpos].copy_from_slice(ibuf);
        stamp
    }

    #[inline(never)]
    fn decode_loop_miss(&mut self, block: &[u8], max_list: usize, can_cache: bool, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let pos = if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) {
            self.decode_leading_size_updates(block).map_err(|e| Self::clear_err(scratch, e))?
        } else {
            0
        };
        struct FastMetaAcc {
            prov: u64,
            rk_packed: u64,
            max_nl: u16,
            hi_ok: bool,
            hi_cl: Option<usize>,
        }
        impl FastMetaAcc {
            #[inline(always)]
            fn record(&mut self, hpos: usize, flags: u8, rk: u8, nlen: usize) {
                if hpos < 16 {
                    self.prov |= pack_prov(flags) << hpos;
                    self.rk_packed |= (rk as u64) << (hpos * 4);
                } else if rk == RK_CL && self.hi_cl.is_none() {
                    self.hi_cl = Some(hpos);
                } else {
                    self.hi_ok &= rk == RK_REG && (flags & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
                }
                self.max_nl = self.max_nl.max(nlen as u16);
            }
        }
        let (mut pos, mut bpos, mut hpos, mut fm) = (pos, 0usize, 0usize, FastMetaAcc { prov: 0, rk_packed: 0, max_nl: 0, hi_ok: true, hi_cl: None });
        let max_fast_hdrs = if FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_HDRS * HPACK_ENTRY_OVERHEAD <= max_list {
            FIELD_BLOCK_INLINE_HDRS
        } else if FIELD_BLOCK_INLINE_BUF + 16 * HPACK_ENTRY_OVERHEAD <= max_list {
            16
        } else {
            0
        };
        if max_fast_hdrs > 0 {
            if scratch.slow_dirty {
                scratch.clear();
            }
            if let Some(parts) = scratch.block.inline_parts_mut() {
                let (ibuf, ihdrs, mut reads_dyn, mut ins_mask, mut ni_mask, mut prio_val) = (parts.buf, parts.headers, false, 0u16, 0u32, SPAN_NONE);
                let (mut hdr_wire_off, mut hdr_name_wlen, mut hdr_meta, mut prev_pos) = ([0u8; 16], [0u8; 16], [0u8; 16], 0usize);
                let Self { dynamic, cache, dyn_priority_count, dyn_gen, last_dec_sig, hash_seed, .. } = self;
                let res: Result<(), H2Error> = (|| {
                    while pos < block.len() && hpos < max_fast_hdrs {
                        let bx = block[pos];
                        if bx.wrapping_sub(0x81) < 126 {
                            let (entries, dyn_buf, head, count) = dynamic.arena.ring_parts();
                            let (count, emask, top) = (if entries.is_empty() { 0 } else { count }, entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1));
                            loop {
                                let b = block[pos];
                                if b.wrapping_sub(0x81) >= 126 {
                                    break;
                                }
                                prev_pos = pos;
                                if hpos < 16 {
                                    hdr_wire_off[hpos] = pos as u8;
                                    hdr_name_wlen[hpos] = 0;
                                }
                                let idx = (b & 0x7F) as usize;
                                let (total, nlen, flags, rk) = if idx <= STATIC_LEN {
                                    let (o, nlen, total, pf, rk) = static_entry_meta(idx);
                                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                                        return Ok(());
                                    }
                                    ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
                                    (total, nlen, pf, rk)
                                } else {
                                    reads_dyn = true;
                                    let dyn_idx = idx - STATIC_LEN - 1;
                                    if dyn_idx >= count {
                                        return Err(H2Error::InvalidTableIndex);
                                    }
                                    let e = entries[top.wrapping_sub(dyn_idx) & emask];
                                    let total = (e.name_len + e.val_len) as usize;
                                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                                        return Ok(());
                                    }
                                    copy_short_padded(ibuf, bpos, dyn_buf, e.off as usize, total);
                                    if (e.meta & DYN_META_IS_PRIORITY) != 0 {
                                        record_priority_span(&mut prio_val, Span { off: (bpos + e.name_len as usize) as u32, len: e.val_len });
                                    }
                                    (total, e.name_len as usize, e.meta & 0x0F, (e.meta >> 4) & 7)
                                };
                                ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 } };
                                fm.record(hpos, flags, rk, nlen);
                                bpos += total;
                                hpos += 1;
                                pos += 1;
                                if pos >= block.len() || hpos >= max_fast_hdrs {
                                    break;
                                }
                            }
                            continue;
                        }
                        prev_pos = pos;
                        let Some((next_pos, nlen, total, meta, mode, r_dyn, nwlen)) = Self::decode_lit_inline(dynamic, block, pos, ibuf, bpos)? else { break };
                        reads_dyn |= r_dyn;
                        if hpos < 16 {
                            hdr_wire_off[hpos] = pos as u8;
                            hdr_name_wlen[hpos] = if mode != 2 { nwlen } else { 0 };
                            hdr_meta[hpos] = meta;
                        }
                        let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                        ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                        fm.record(hpos, meta, (meta >> 4) & 7, nlen);
                        ni_mask |= ((mode & 1) as u32) << hpos;
                        if (meta & DYN_META_IS_PRIORITY) != 0 {
                            record_priority_span(&mut prio_val, val_span);
                        }
                        let name_off = bpos;
                        bpos += total;
                        pos = next_pos;
                        if mode == 2 {
                            if hpos < 16 {
                                ins_mask |= 1u16 << hpos;
                            }
                            Self::insert_dyn_packed_tracked(dynamic, dyn_priority_count, &ibuf[name_off..bpos], nlen, meta);
                            *dyn_gen = dyn_gen.wrapping_add(1);
                        }
                        hpos += 1;
                    }
                    Ok(())
                })();
                if let Err(e) = res {
                    return Err(Self::clear_err(scratch, e));
                }
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (bpos, hpos, fm.prov);
                (scratch.block_stamp, scratch.static_len, scratch.never_indexed_mask, scratch.priority_val, scratch.max_name_len) = (0, 0, ni_mask, prio_val, fm.max_nl);
                if pos == block.len() {
                    (scratch.fast_req_valid, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl, scratch.lazy_flags) =
                        (false, fm.rk_packed, fm.prov, fm.hi_cl.map_or(u8::MAX, |c| c as u8), 1 | (u8::from(fm.hi_ok) << 1));
                    if can_cache && hpos <= 16 && bpos <= BLOCK_DEC_MAX && !(reads_dyn && ins_mask != 0) {
                        if *hash_seed == 0 {
                            *hash_seed = next_seed64();
                        }
                        let dkey = if reads_dyn { *dyn_gen } else { 0 };
                        let sig_slice = if hpos > 1 && prev_pos > 0 { &block[..prev_pos] } else { block };
                        let sig = quick_wire_sig(sig_slice, dkey, *hash_seed) | 1;
                        let shape_sig = if hpos > 1 && ins_mask == 0 { quick_shape_sig(block, hpos, dkey, *hash_seed) | 1 } else { 0 };
                        let seed = *hash_seed;
                        if admit_or_init_sig(cache, last_dec_sig, sig, shape_sig, |c| Self::alloc_cache(c, seed), |dc| (&mut dc.recent_sigs, &mut dc.recent_pos)) {
                            let freq = compute_fast_req(&ihdrs[..hpos], &ibuf[..bpos], fm.prov, fm.rk_packed, fm.hi_ok, fm.hi_cl);
                            (scratch.fast_req, scratch.fast_req_valid, scratch.lazy_flags) = (freq.unwrap_or(EMPTY_FAST_REQ), freq.is_some(), 0);
                            let stamp = Self::cache_block_slot(
                                cache,
                                *hash_seed,
                                (block, &ibuf[..bpos], &ihdrs[..hpos]),
                                (*dyn_gen, fm.prov, fm.rk_packed, prio_val, scratch.fast_req),
                                (reads_dyn, freq.is_some(), fm.max_nl, ni_mask as u16, ins_mask),
                                (hdr_wire_off, hdr_name_wlen, hdr_meta),
                            );
                            scratch.block_stamp = stamp;
                        }
                    }
                    return Ok(());
                }
                return self.decode_loop_slow(block, (pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list), scratch);
            }
        }
        scratch.clear();
        self.decode_loop_slow(block, (pos, 0, max_list), scratch)
    }

    #[inline(never)]
    fn decode_loop_slow(&mut self, block: &[u8], (mut pos, mut list_size, max_list): (usize, usize, usize), scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        (scratch.block_stamp, scratch.slow_dirty) = (0, true);
        scratch.reset_fast_meta();
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                let (index, n) = decode_int_fast::<7>(block, pos)?;
                pos += n;
                self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
                continue;
            }
            let Some((index, next_pos, mode)) = decode_lit_prefix(block, pos)? else { return Err(H2Error::InvalidDynamicTableSizeUpdate) };
            pos = next_pos;
            let rem_budget = max_list.saturating_sub(list_size);
            ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
            let max_kv = rem_budget - HPACK_ENTRY_OVERHEAD;
            let (name_span, name_prov, name_known, rk, is_prio) = if index != 0 && index <= STATIC_LEN {
                let (o, nl, _, pf, raw_rk) = static_entry_meta(index);
                ensure!(nl <= max_kv, H2Error::HeaderListTooLarge);
                (scratch.block.append_bytes_padded(&STATIC_PACKED_BUF, o, nl), pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk }, false)
            } else if index == 0 {
                let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv).map_err(map_str_err)?;
                pos += n;
                let clean_n = (nf & HUFF_FLAG_CLEAN_NAME) != 0 && span.len != 0;
                let (np, rk, is_p) = classify_lit_name(span.as_slice(scratch.block.buffer()), clean_n);
                (span, np, clean_n, rk, is_p)
            } else {
                let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
                ensure!(nlen <= max_kv, H2Error::HeaderListTooLarge);
                (scratch.block.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0)
            };
            let (val_span, n, vf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv - name_span.len as usize).map_err(map_str_err)?;
            pos += n;
            list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
            scratch.block.push_span_header_provenance(
                SpanHeader { name: name_span, value: val_span },
                (name_prov & PROV_VALID_NAME) != 0,
                (vf & HUFF_FLAG_CLEAN_VALUE) != 0,
                (name_prov & PROV_NON_FORBIDDEN) != 0,
                (vf & HUFF_FLAG_CLEAN_PCHAR) != 0,
                (mode & 1) != 0,
            );
            if is_prio {
                record_priority_span(&mut scratch.priority_val, val_span);
            }
            if mode == 2 {
                Self::insert_dyn_cold(
                    &mut self.dynamic,
                    &mut self.dyn_priority_count,
                    &mut self.dyn_gen,
                    scratch.block.buffer(),
                    name_span,
                    val_span,
                    (name_prov as u32) | ((vf as u32) << 8) | (u32::from(name_known) << 16) | (u32::from(is_prio) << 17) | ((rk as u32) << 20),
                );
            }
        }
        scratch.reset_fast_meta();
        Ok(())
    }
}
