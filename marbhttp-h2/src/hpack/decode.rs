//! RFC 7541 HPACK decoder with HPACK-bomb defense, prefix/tail block caching, and inline-first scratch decoding.

use super::{
    decode_int, decode_int_fast, eq_bounded, next_seed64, split_hpack_str_at, static_entry_meta, static_span_header,
    table::{DynamicTable, HeaderBlockScratch, EMPTY_FAST_REQ},
    BLOCK_HDR_MAX, CACHE_RECENT_LEN, CACHE_WAYS, DEC_CACHE_SETS, DEC_CACHE_SLOTS, DEFAULT_HEADER_TABLE_SIZE, DYN_META_IS_PRIORITY, HPACK_ENTRY_OVERHEAD, NO_REQ_TABLE_SIZE_UPDATE, RK_AUTH, RK_CL, RK_METHOD, RK_OTHER,
    RK_PATH, RK_REG, RK_SCHEME, SPAN_NONE, STATIC_FAST_CAP, STATIC_LEN, STATIC_META_U32, STATIC_PACKED_BUF,
};
use crate::{error::H2Error, sched::next_seed32};
use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use marbhttp_header_secure::{
    _swar::hash_bytes_wy,
    binary_http::{
        copy_padded_32, copy_short_inline, copy_short_padded, eq_bytes_swar, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, pack_prov, FastReqAcc,
        FastReqCache, Lru4SectionArena, StringCodecError, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
    },
    host_valid,
    huffman::{huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    impl_default, Header as SpanHeader, Span,
};

const BLOCK_WIRE_MAX: usize = 4096;
const DEC_POOL_MAX: usize = 16 * 1024;
const DEC_AUX_MAX: usize = DEC_CACHE_SLOTS * 8;
const WIRE_INLINE_MAX: usize = 128;
const TAIL_CACHE_SLOTS: usize = 128;
const TAIL_RAW_MAX: usize = 20;
const TAIL_DEC_MAX: usize = 26;
const BF_REQ_VALID: u8 = 1;
const BF_TAIL_REG: u8 = 2;
const BF_PRIO_MULTI: u8 = 4;
const BF_READS_DYN: u8 = 8;

static BLOCK_STAMP: AtomicU32 = AtomicU32::new(4);

#[derive(Clone, Copy)]
struct FastMetaAcc {
    prov: u64,
    acc: FastReqAcc,
    req: FastReqCache,
}

impl FastMetaAcc {
    #[inline(always)]
    const fn new() -> Self {
        Self { prov: 0, acc: FastReqAcc::new(), req: EMPTY_FAST_REQ }
    }

    #[inline(always)]
    fn record(&mut self, hpos: usize, flags: u8, rk: u8, nlen: usize, val_span: Span, vb: &[u8]) {
        if hpos < 16 {
            self.prov |= pack_prov(flags) << hpos;
        }
        let val_ok = (flags & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
        let pchar = (flags & PROV_VALID_PCHAR) != 0;
        let path_ok = pchar && vb.first() == Some(&b'/') && vb.get(1) != Some(&b'/');
        self.acc.push_field::<true>(&mut self.req, hpos, rk, nlen as u32, val_span, (val_ok, pchar, path_ok, false));
    }

    #[inline]
    fn finish(mut self, buf: &[u8], hdr_len: usize) -> (FastReqCache, bool) {
        let valid = self.acc.finish(&mut self.req, buf, hdr_len);
        (if valid { self.req } else { EMPTY_FAST_REQ }, valid)
    }
}

#[inline(always)]
fn wire_sig(block: &[u8], dyn_gen: u64, seed: u64) -> u64 {
    hash_bytes_wy::<false>(block, seed ^ dyn_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1
}

#[inline(always)]
fn decode_lit_prefix(block: &[u8], pos: usize) -> Result<Option<(usize, usize, u8)>, H2Error> {
    let b = block[pos];
    if b < 0x20 {
        decode_int_fast::<4>(block, pos).map(|(idx, ni)| Some((idx, pos + ni, b >> 4)))
    } else if (b & 0xC0) == 0x40 {
        decode_int_fast::<6>(block, pos).map(|(idx, ni)| Some((idx, pos + ni, 2u8)))
    } else if (b & 0x80) != 0 {
        Ok(None)
    } else {
        Err(H2Error::InvalidDynamicTableSizeUpdate)
    }
}

#[inline(always)]
fn record_priority_span(prio_val: &mut Span, prio_multi: &mut bool, val_span: Span) {
    if prio_val.off == u32::MAX {
        *prio_val = val_span;
    } else {
        *prio_multi = true;
    }
}

#[inline]
fn classify_lit_name(nb: &[u8], clean_n: bool) -> (u8, u8, bool) {
    let non_forb = clean_n && !nb.is_empty() && nb != b"te" && !is_forbidden_header_name(nb);
    let rk = match nb {
        b"host" => RK_OTHER,
        b"content-length" if non_forb => RK_CL,
        _ if non_forb => RK_REG,
        b":path" => RK_PATH,
        b":authority" => RK_AUTH,
        _ => RK_OTHER,
    };
    (u8::from(clean_n) | (u8::from(non_forb) << 2), rk, nb == b"priority")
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
    let v_clean = (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb));
    if rk == RK_AUTH {
        let po = host_valid(vb);
        (po || v_clean, po)
    } else if rk == RK_PATH {
        let po = (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (!v_huff && is_valid_strict_pchar(vb));
        (po || v_clean, po)
    } else {
        (v_clean, false)
    }
}

#[derive(Clone, Copy, Debug)]
struct DecAuxEntry {
    hdr: SpanHeader,
    meta: u8,
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct BlockSlot {
    stamp: u64,
    dyn_gen: u64,
    ins_mask: u64,
    wire_sig: u64,
    list_size: u32,
    wire_len: u16,
    tail_vpos: u16,
    dec_len: u16,
    wire_off: u16,
    buf_len: u16,
    aux_off: u16,
    buf_off: u32,
    hdr_len: u8,
    flags: u8,
    never_indexed_mask: u64,
    prov: u64,
    priority_val: Span,
    fast_req: FastReqCache,
}

const _: () = {
    assert!(core::mem::size_of::<BlockSlot>() == 128);
    assert!(core::mem::offset_of!(BlockSlot, wire_len) < 64);
    assert!(core::mem::offset_of!(BlockSlot, tail_vpos) < 64);
};

impl BlockSlot {
    const EMPTY: Self = Self {
        stamp: 0,
        dyn_gen: 0,
        ins_mask: 0,
        wire_sig: 0,
        list_size: 0,
        wire_len: 0,
        tail_vpos: 0,
        dec_len: 0,
        wire_off: 0,
        buf_len: 0,
        aux_off: 0,
        buf_off: 0,
        hdr_len: 0,
        flags: 0,
        never_indexed_mask: 0,
        prov: 0,
        priority_val: SPAN_NONE,
        fast_req: EMPTY_FAST_REQ,
    };
    #[inline(always)]
    const fn dyn_gen_mask(&self) -> u64 {
        0u64.wrapping_sub(((self.flags & BF_READS_DYN) != 0) as u64)
    }
}

super::impl_lru4_arena_slot!(BlockSlot, is_live: |s| s.wire_len != 0, invalidate: |s| s.wire_len = 0, aux_len: hdr_len);

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MruHdr {
    stamp: u64,
    dyn_gen: u64,
    dyn_gen_mask: u64,
    ins_replay_mask: u64,
    list_size: u32,
    inline_wire_len: u16,
    tail_vpos: u16,
    tail_vstart: u16,
    max_val_bound: u16,
    slot_idx: u8,
    hdr_len: u8,
    flags: u8,
}

impl MruHdr {
    const EMPTY: Self = Self { stamp: 0, dyn_gen: 0, dyn_gen_mask: 0, ins_replay_mask: 0, list_size: 0, inline_wire_len: u16::MAX, tail_vpos: 0, tail_vstart: 0, max_val_bound: 0, slot_idx: 0, hdr_len: 0, flags: 0 };
}

#[derive(Clone, Copy, Debug)]
#[repr(C, align(64))]
struct TailValEntry {
    lb: u8,
    dec_len: u8,
    raw: [u8; TAIL_RAW_MAX],
    dec: [u8; TAIL_DEC_MAX],
}

impl TailValEntry {
    const EMPTY: Self = Self { lb: 0, dec_len: 0, raw: [0; TAIL_RAW_MAX], dec: [0; TAIL_DEC_MAX] };
}

#[inline(always)]
fn tail_val_idx(raw: &[u8], seed: u32) -> usize {
    ((hash_bytes_wy::<false>(raw, (seed as u64) | 1) >> 32) as usize) & (TAIL_CACHE_SLOTS - 1)
}
#[inline(always)]
fn tail_val_lookup<'a>(table: &'a [TailValEntry], idx0: usize, lb: u8, raw: &[u8]) -> Option<&'a [u8]> {
    let rl = raw.len();
    for p in 0..4 {
        let e = &table[(idx0 + p) & (TAIL_CACHE_SLOTS - 1)];
        if e.lb == lb && eq_bounded::<0, TAIL_RAW_MAX>(&e.raw[..rl], raw) {
            return Some(&e.dec[..e.dec_len as usize]);
        }
    }
    None
}

#[cold]
#[inline(never)]
fn tail_val_insert(slot: &mut Option<Box<[TailValEntry]>>, idx0: usize, lb: u8, raw: &[u8], dec: &[u8]) {
    let table = slot.get_or_insert_with(|| alloc::vec![TailValEntry::EMPTY; TAIL_CACHE_SLOTS].into_boxed_slice());
    let mut dst = idx0;
    for p in 0..4 {
        let i = (idx0 + p) & (TAIL_CACHE_SLOTS - 1);
        if table[i].lb == 0 {
            dst = i;
            break;
        }
    }
    let e = &mut table[dst];
    (e.lb, e.dec_len) = (lb, dec.len() as u8);
    e.raw[..raw.len()].copy_from_slice(raw);
    e.dec[..dec.len()].copy_from_slice(dec);
}

#[derive(Clone, Debug)]
#[repr(C, align(64))]
struct DecCache {
    mru: MruHdr,
    last_replace_gen: u64,
    last_replace_key: u64,
    mru_wire: [u8; WIRE_INLINE_MAX],
    seed: u32,
    arena: Lru4SectionArena<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>,
    recent_exact: [u16; CACHE_RECENT_LEN],
    tail_vals: Option<Box<[TailValEntry]>>,
}

impl DecCache {
    fn new(hash_seed: u64) -> Self {
        let seed = if hash_seed != 0 { (hash_seed ^ (hash_seed >> 32)) as u32 | 1 } else { next_seed32() };
        Self { mru: MruHdr::EMPTY, last_replace_gen: u64::MAX, last_replace_key: 0, mru_wire: [0; WIRE_INLINE_MAX], seed, arena: Lru4SectionArena::new(), recent_exact: [0; CACHE_RECENT_LEN], tail_vals: None }
    }

    #[inline]
    fn set_mru(&mut self, slot_idx: usize) {
        let slot = &self.arena.slots[slot_idx];
        let (wl, hl) = (slot.wire_len as usize, slot.hdr_len as usize);
        let tail_vstart = if (slot.flags & BF_TAIL_REG) != 0 && hl > 0 { self.slot_aux(slot, hl)[hl - 1].hdr.value.off as u16 } else { 0 };
        self.mru = MruHdr {
            stamp: slot.stamp,
            dyn_gen: slot.dyn_gen,
            dyn_gen_mask: slot.dyn_gen_mask(),
            ins_replay_mask: 0u64.wrapping_sub(u64::from(slot.ins_mask != 0)),
            list_size: slot.list_size,
            inline_wire_len: if wl.wrapping_sub(1) < WIRE_INLINE_MAX { slot.wire_len } else { u16::MAX },
            tail_vpos: if wl <= WIRE_INLINE_MAX { slot.tail_vpos } else { 0 },
            tail_vstart,
            max_val_bound: slot.fast_req.max_val_bound,
            slot_idx: slot_idx as u8,
            hdr_len: slot.hdr_len,
            flags: slot.flags,
        };
        let copy_len = wl.min(WIRE_INLINE_MAX);
        if copy_len > 0 {
            let off = (slot.buf_off as usize) + (slot.wire_off as usize);
            self.mru_wire[..copy_len].copy_from_slice(&self.arena.buf[off..off + copy_len]);
        }
    }

    #[inline(always)]
    fn slot_buf(&self, slot: &BlockSlot) -> &[u8] {
        &self.arena.buf[slot.buf_off as usize..slot.buf_off as usize + slot.buf_len as usize]
    }
    #[inline(always)]
    fn slot_wire<'a>(&'a self, slot: &'a BlockSlot) -> &'a [u8] {
        let off = slot.buf_off as usize + slot.wire_off as usize;
        &self.arena.buf[off..off + slot.wire_len as usize]
    }
    #[inline(always)]
    fn slot_aux(&self, slot: &BlockSlot, len: usize) -> &[DecAuxEntry] {
        &self.arena.aux[slot.aux_off as usize..slot.aux_off as usize + len]
    }
    #[inline]
    fn clear_slots(&mut self, reset_meta: bool) {
        self.arena.clear_all(reset_meta);
        self.mru = MruHdr::EMPTY;
        if reset_meta {
            (self.last_replace_gen, self.last_replace_key) = (u64::MAX, 0);
            self.recent_exact.fill(0);
            self.tail_vals = None;
        }
    }
}

#[inline]
fn decode_int_streaming(buf: &[u8], prefix_bits: u8) -> Result<Option<(usize, usize)>, H2Error> {
    match decode_int(buf, prefix_bits) {
        Ok(v) => Ok(Some(v)),
        Err(H2Error::CompressionError) => Ok(None),
        Err(e) => Err(e),
    }
}

fn inspect_str_len(buf: &[u8], pos: usize, rem: usize) -> Result<Option<(usize, usize)>, H2Error> {
    let Some(&b0) = buf.get(pos) else { return Ok(None) };
    let Some((len, n)) = decode_int_streaming(&buf[pos..], 7)? else { return Ok(None) };
    let huff = (b0 & 0x80) != 0;
    ensure!(len <= if huff { rem.saturating_mul(30).saturating_add(7) / 8 } else { rem }, H2Error::HeaderListTooLarge);
    let rem_next = rem.checked_sub(if huff { len.saturating_mul(8).saturating_sub(7) / 30 } else { len }).ok_or(H2Error::HeaderListTooLarge)?;
    let end = pos.checked_add(n).and_then(|p| p.checked_add(len)).ok_or(H2Error::HeaderListTooLarge)?;
    Ok((end <= buf.len()).then_some((end, rem_next)))
}

fn inspect_hpack_item_len(buf: &[u8], max_list: usize, list_size: usize) -> Result<Option<usize>, H2Error> {
    let Some(&b) = buf.first() else { return Ok(None) };
    if (b & 0x80) != 0 || (b & 0xE0) == 0x20 {
        return Ok(decode_int_streaming(buf, if (b & 0x80) != 0 { 7 } else { 5 })?.map(|(_, n)| n));
    }
    let Some((idx, mut pos)) = decode_int_streaming(buf, if (b & 0xC0) == 0x40 { 6 } else { 4 })? else { return Ok(None) };
    let mut rem = max_list.checked_sub(list_size.saturating_add(HPACK_ENTRY_OVERHEAD)).ok_or(H2Error::HeaderListTooLarge)?;
    if idx == 0 {
        let Some((next, r)) = inspect_str_len(buf, pos, rem)? else { return Ok(None) };
        (pos, rem) = (next, r);
    }
    Ok(inspect_str_len(buf, pos, rem)?.map(|(end, _)| end))
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HpackStreamState {
    seen_header: bool,
    size_updates: u8,
    list_size: usize,
    pub(crate) total_wire_bytes: usize,
    tail_pos: usize,
    tail: Vec<u8>,
}

type LitMiss = (usize, usize, usize, u8, u8, bool, u16);

/// RFC 7541 HPACK decoder with HPACK-bomb defense and inline-first reusable scratch decoding.
///
/// ```
/// use marbhttp_h2::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder};
/// let (mut enc, mut dec, mut scratch, mut wire) = (HpackEncoder::default(), HpackDecoder::default(), HeaderBlockScratch::new(), Vec::new());
/// enc.encode_into(&[(b":status", b"200"), (b"content-type", b"text/plain")], &mut wire);
/// dec.decode_into(&wire, &mut scratch, 8192).unwrap();
/// assert_eq!(scratch.iter().collect::<Vec<_>>(), vec![(b":status".as_slice(), b"200".as_slice()), (b"content-type".as_slice(), b"text/plain".as_slice())]);
/// ```
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    protocol_max_table_size: u32,
    required_table_size_update: u32,
    dyn_gen: u64,
    hash_seed: u64,
    cache: Option<Box<DecCache>>,
}

impl_default!(HpackDecoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackDecoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the underlying dynamic table.";
        #[inline] const protocol_max_table_size(&self) -> usize => self.protocol_max_table_size as usize, "Returns the active protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound.";
    }

    #[inline(always)]
    const fn clamp_table_size_u32(sz: usize) -> u32 {
        if sz >= NO_REQ_TABLE_SIZE_UPDATE as usize {
            NO_REQ_TABLE_SIZE_UPDATE - 1
        } else {
            sz as u32
        }
    }
    /// Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`.
    #[inline]
    pub const fn new(protocol_max_table_size: usize) -> Self {
        let cap = Self::clamp_table_size_u32(protocol_max_table_size);
        Self { dynamic: DynamicTable::new(cap as usize), protocol_max_table_size: cap, required_table_size_update: NO_REQ_TABLE_SIZE_UPDATE, dyn_gen: 0, hash_seed: 0, cache: None }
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
        let cap = Self::clamp_table_size_u32(protocol_max_table_size);
        if !self.dynamic.is_empty() {
            self.dynamic.arena.clear();
        }
        if self.dynamic.max_size() != cap as usize {
            self.dynamic.set_max_size(cap as usize);
        }
        (self.protocol_max_table_size, self.required_table_size_update, self.dyn_gen) = (cap, NO_REQ_TABLE_SIZE_UPDATE, self.dyn_gen.wrapping_add(1));
        if let Some(c) = self.cache.as_deref_mut() {
            c.clear_slots(true);
        }
    }

    /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory size update when reduced.
    #[inline]
    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        let cap = Self::clamp_table_size_u32(max_size);
        self.protocol_max_table_size = cap;
        if (cap as usize) < self.dynamic.max_size() {
            self.dynamic.set_max_size(cap as usize);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.required_table_size_update = self.required_table_size_update.min(cap);
            if let Some(c) = self.cache.as_deref_mut() {
                c.clear_slots(false);
            }
        } else if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE {
            self.required_table_size_update = self.required_table_size_update.min(cap);
        }
    }

    #[inline]
    pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) {
        let cap = Self::clamp_table_size_u32(max_size);
        self.protocol_max_table_size = self.protocol_max_table_size.max(cap);
        if (cap as usize) > self.dynamic.max_size() {
            self.dynamic.set_max_size(cap as usize);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
        }
    }

    #[inline]
    fn replay_block_inserts(dynamic: &mut DynamicTable, cache: &DecCache, slot: &BlockSlot) -> bool {
        let (max_sz, mut mask) = (dynamic.max_size(), slot.ins_mask);
        if max_sz == 0 {
            dynamic.arena.clear();
            return true;
        }
        let (aux, dec) = (cache.slot_aux(slot, slot.hdr_len as usize), &cache.slot_buf(slot)[..slot.dec_len as usize]);
        let (mut acc, mut surv, mut evicted) = (0usize, 0u64, false);
        while mask != 0 {
            let i = 63 - (mask.leading_zeros() as usize);
            mask &= !(1u64 << i);
            let h = aux[i].hdr;
            let esz = (h.name.len + h.value.len) as usize + HPACK_ENTRY_OVERHEAD;
            if acc + esz > max_sz {
                evicted = true;
                break;
            }
            acc += esz;
            surv |= 1u64 << i;
        }
        if evicted {
            dynamic.arena.clear();
        }
        while surv != 0 {
            let i = surv.trailing_zeros() as usize;
            surv &= surv - 1;
            let (h, meta) = (aux[i].hdr, aux[i].meta);
            let (off, nl, tot) = (h.name.off as usize, h.name.len as usize, (h.name.len + h.value.len) as usize);
            dynamic.arena.insert_packed(&dec[off..off + tot], nl, meta, true);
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

    #[inline]
    fn decode_lit_inline(dynamic: &DynamicTable, block: &[u8], pos: usize, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize) -> Result<Option<LitMiss>, H2Error> {
        let Some((index, mut vpos, mode)) = decode_lit_prefix(block, pos)? else { return Ok(None) };
        let (nlen, name_prov, rk, is_prio, r_dyn) = if index.wrapping_sub(1) < STATIC_LEN {
            let (o, nl, _, pf, raw_rk) = static_entry_meta(index);
            if bpos + nl > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
            (nl, pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), if raw_rk.wrapping_sub(1) < 2 { RK_OTHER } else { raw_rk }, false, false)
        } else if index == 0 {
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
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        let vstart = bpos + nlen;
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
        let (v_ok, p_ok) = classify_lit_value(rk, &ibuf[vstart..vstart + vlen], vf, v_huff);
        Ok(Some((next_pos, nlen, nlen + vlen, pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio), mode, r_dyn, u16::try_from(vpos).unwrap_or(0))))
    }

    #[inline]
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
        if (meta & DYN_META_IS_PRIORITY) != 0
            && let Some(h) = scratch.block.headers().last()
        {
            scratch.record_priority_span(h.value);
        }
        Ok(())
    }

    #[inline(always)]
    fn pack_static_key(block: &[u8]) -> u64 {
        if let Some(&c) = block.first_chunk::<6>() {
            (6u64 << 56) | (u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64) | ((u16::from_le_bytes([c[4], c[5]]) as u64) << 32)
        } else {
            let mut raw = [0u8; 8];
            raw[..block.len()].copy_from_slice(block);
            raw[7] = block.len() as u8;
            u64::from_le_bytes(raw)
        }
    }

    #[cold]
    #[inline(never)]
    fn decode_static_populate(&mut self, block: &[u8], key: u64, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(parts) = scratch.prepare_inline() {
            let mut ok = true;
            for i in 0..len {
                let idx0 = block[i].wrapping_sub(0x81);
                ok &= idx0 < 61;
                parts.headers[i] = static_span_header(STATIC_META_U32[(idx0.wrapping_add(1) & 63) as usize]);
            }
            if ok {
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (0, len, 0);
                (scratch.block_stamp, scratch.static_key, scratch.priority_val, scratch.priority_multi, scratch.never_indexed_mask, scratch.fast_req_valid) = (0, key, SPAN_NONE, false, 0, false);
                return Ok(());
            }
            scratch.clear_cold();
        }
        self.decode_loop_outlined(block, max_list, scratch)
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    #[inline(always)]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        if self.cache.is_some() {
            return if self.try_mru_decode::<false>(block, max_header_list_size, scratch) { Ok(()) } else { self.decode_loop_outlined(block, max_list, scratch) };
        }
        if block.len().wrapping_sub(1) < STATIC_FAST_CAP && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && max_header_list_size >= STATIC_FAST_CAP * 60 {
            let key = Self::pack_static_key(block);
            return if scratch.static_key == key { Ok(()) } else { self.decode_static_populate(block, key, max_list, scratch) };
        }
        self.decode_loop_outlined(block, max_list, scratch)
    }

    #[inline(always)]
    pub(crate) fn decode_for_conn(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        if self.try_mru_decode::<true>(block, max_list, scratch) {
            Ok(())
        } else {
            self.decode_loop_outlined(block, max_list, scratch)
        }
    }

    #[inline]
    fn decode_lit_entry(&mut self, block: &[u8], start_pos: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<usize, H2Error> {
        let Some((index, mut pos, mode)) = decode_lit_prefix(block, start_pos)? else { return Err(H2Error::InvalidDynamicTableSizeUpdate) };
        let hpos = scratch.len();
        let rem_budget = max_list.saturating_sub(*list_size);
        ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
        let max_kv = rem_budget - HPACK_ENTRY_OVERHEAD;
        let (name_span, name_prov, rk, is_prio) = if index != 0 && index <= STATIC_LEN {
            let (o, nl, _, pf, raw_rk) = static_entry_meta(index);
            ensure!(nl <= max_kv, H2Error::HeaderListTooLarge);
            (scratch.block.append_bytes_padded(&STATIC_PACKED_BUF[..], o, nl), pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk }, false)
        } else if index == 0 {
            let n_huff = block.get(pos).is_some_and(|&x| (x & 0x80) != 0);
            let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv).map_err(map_str_err)?;
            pos += n;
            let nb = span.as_slice(scratch.block.buffer());
            let clean_n = if (nf & HUFF_FLAG_CLEAN_NAME) != 0 { span.len != 0 } else { !n_huff && is_valid_strict_header_name(nb) };
            let (np, rk, is_p) = classify_lit_name(nb, clean_n);
            (span, np, rk, is_p)
        } else {
            let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
            ensure!(nlen <= max_kv, H2Error::HeaderListTooLarge);
            (scratch.block.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0)
        };
        let v_huff = block.get(pos).is_some_and(|&x| (x & 0x80) != 0);
        let (val_span, n, vf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv - name_span.len as usize).map_err(map_str_err)?;
        pos += n;
        *list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
        let (v_ok, p_ok) = classify_lit_value(rk, val_span.as_slice(scratch.block.buffer()), vf, v_huff);
        let never_indexed = (mode & 1) != 0;
        scratch.block.push_span_header_provenance(SpanHeader { name: name_span, value: val_span }, (name_prov & PROV_VALID_NAME) != 0, v_ok, (name_prov & PROV_NON_FORBIDDEN) != 0, p_ok, never_indexed);
        if never_indexed && hpos < BLOCK_HDR_MAX {
            scratch.never_indexed_mask |= 1u64 << hpos;
        }
        if is_prio {
            scratch.record_priority_span(val_span);
        }
        if mode == 2 {
            let buf = scratch.block.buffer();
            self.dynamic.insert_with_meta(name_span.as_slice(buf), val_span.as_slice(buf), pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio));
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
        }
        Ok(pos)
    }

    fn apply_size_update(&mut self, new_max: usize) -> Result<(), H2Error> {
        ensure!(new_max <= self.protocol_max_table_size as usize, H2Error::InvalidDynamicTableSizeUpdate);
        self.dynamic.set_max_size(new_max);
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE && new_max <= self.required_table_size_update as usize {
            self.required_table_size_update = NO_REQ_TABLE_SIZE_UPDATE;
        }
        Ok(())
    }

    fn decode_stream_item(&mut self, state: &mut HpackStreamState, item: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let b = item[0];
        if (b & 0xE0) == 0x20 {
            ensure!(!state.seen_header, H2Error::InvalidDynamicTableSizeUpdate);
            state.size_updates = state.size_updates.saturating_add(1);
            ensure!(state.size_updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
            return self.apply_size_update(decode_int(item, 5)?.0);
        }
        if !state.seen_header {
            ensure!(self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, H2Error::InvalidDynamicTableSizeUpdate);
            state.seen_header = true;
        }
        if (b & 0x80) != 0 {
            ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
            return self.decode_indexed_nonzero(decode_int_fast::<7>(item, 0)?.0, &mut state.list_size, max_list, scratch);
        }
        self.decode_lit_entry(item, 0, &mut state.list_size, max_list, scratch).map(|_| ())
    }

    pub(crate) fn decode_stream_fragment(&mut self, state: &mut HpackStreamState, frag: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        (scratch.block_stamp, scratch.fast_req_valid, scratch.slow_dirty) = (0, false, true);
        if frag.is_empty() {
            return Ok(());
        }
        let (mut pos, buf) = if state.tail_pos < state.tail.len() {
            state.tail.extend_from_slice(frag);
            (state.tail_pos, Some(core::mem::take(&mut state.tail)))
        } else {
            (0, None)
        };
        let slice = buf.as_deref().unwrap_or(frag);
        let res: Result<(), H2Error> = (|| {
            while let Some(item_len) = inspect_hpack_item_len(&slice[pos..], max_list, state.list_size)? {
                self.decode_stream_item(state, &slice[pos..pos + item_len], max_list, scratch)?;
                pos += item_len;
            }
            Ok(())
        })();
        if let Some(mut b) = buf {
            if res.is_err() || pos >= b.len() {
                b.clear();
                state.tail_pos = 0;
            } else {
                state.tail_pos = pos;
            }
            state.tail = b;
        } else if res.is_ok() && pos < slice.len() {
            state.tail.extend_from_slice(&slice[pos..]);
            state.tail_pos = 0;
        }
        res.map_err(|e| Self::clear_err(scratch, e))
    }

    pub(crate) fn finish_stream(&mut self, state: &mut HpackStreamState, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        ensure!(state.tail_pos >= state.tail.len(), Self::clear_err(scratch, H2Error::CompressionError));
        ensure!(self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, Self::clear_err(scratch, H2Error::InvalidDynamicTableSizeUpdate));
        Ok(())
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
            self.apply_size_update(new_max)?;
        }
        ensure!(self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, H2Error::InvalidDynamicTableSizeUpdate);
        Ok(pos)
    }

    #[cold]
    #[inline(never)]
    fn clear_err(scratch: &mut HeaderBlockScratch, e: H2Error) -> H2Error {
        scratch.clear();
        e
    }

    #[inline(always)]
    fn copy_slot_inline(cache: &DecCache, slot: &BlockSlot, copy_len: usize, hl: usize, set_full: bool, scratch: &mut HeaderBlockScratch) -> bool {
        let Some(p) = scratch.prepare_inline() else { return false };
        copy_padded_32(p.buf, cache.slot_buf(slot), copy_len);
        for (d, s) in p.headers[..hl].iter_mut().zip(cache.slot_aux(slot, hl)) {
            *d = s.hdr;
        }
        *p.prov_packed = slot.prov;
        if set_full {
            (*p.buf_len, *p.hdr_len, scratch.block_stamp) = (copy_len, hl, slot.stamp);
        }
        (scratch.static_key, scratch.never_indexed_mask, scratch.priority_val, scratch.priority_multi, scratch.fast_req, scratch.fast_req_valid) =
            (0, slot.never_indexed_mask, slot.priority_val, (slot.flags & BF_PRIO_MULTI) != 0, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0);
        true
    }

    #[inline(never)]
    fn copy_block_slot(cache: &DecCache, slot: &BlockSlot, scratch: &mut HeaderBlockScratch) {
        let _ = Self::copy_slot_inline(cache, slot, slot.dec_len as usize, slot.hdr_len as usize, true, scratch);
    }

    #[cold]
    #[inline(never)]
    fn finish_slot_hit(&mut self, slot_idx: usize, scratch: &mut HeaderBlockScratch, need_copy: bool, need_replay: bool) {
        let Self { dynamic, cache, dyn_gen, .. } = self;
        let Some(dc) = cache.as_deref_mut() else { return };
        let slot = &dc.arena.slots[slot_idx];
        let stamp = slot.stamp;
        if need_copy {
            Self::copy_block_slot(dc, slot, scratch);
        }
        if need_replay {
            let evicted = Self::replay_block_inserts(dynamic, dc, &dc.arena.slots[slot_idx]);
            *dyn_gen = dyn_gen.wrapping_add(1);
            if evicted {
                (dc.last_replace_gen, dc.last_replace_key) = (*dyn_gen, stamp);
            }
        }
    }

    #[inline(never)]
    fn decode_loop_other_slots(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        let mut pre_wsig = None;
        let mut hit = None;
        if let Some(cache) = self.cache.as_deref_mut() {
            let seed = if self.hash_seed != 0 { self.hash_seed } else { (cache.seed as u64) | 1 };
            let wsig = wire_sig(block, 0, seed);
            if self.hash_seed != 0 {
                pre_wsig = Some(wsig);
            }
            let (set, tag) = (Lru4SectionArena::<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>::set_of(wsig), Lru4SectionArena::<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>::tag_of(wsig));
            if cache.arena.has_tag_in_set(set, tag) {
                for ord in 0..CACHE_WAYS {
                    let idx = cache.arena.slot_idx(set, ord);
                    let slot = &cache.arena.slots[idx];
                    if cache.arena.tags[idx] == tag
                        && (slot.wire_len as usize) == len
                        && slot.wire_sig == wsig
                        && ((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask()) == 0
                        && max_list >= (slot.list_size as usize)
                        && eq_bytes_swar(cache.slot_wire(slot), block)
                    {
                        let (stamp, need_replay) = (slot.stamp, slot.ins_mask != 0 && ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ slot.stamp)) != 0);
                        cache.arena.promote(set, ord);
                        cache.set_mru(idx);
                        hit = Some((idx, scratch.block_stamp != stamp, need_replay));
                        break;
                    }
                }
            }
        }
        if let Some((idx, need_copy, need_replay)) = hit {
            if need_copy || need_replay {
                self.finish_slot_hit(idx, scratch, need_copy, need_replay);
            }
            return Ok(());
        }
        self.decode_loop_miss(block, max_list, self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, pre_wsig, scratch)
    }

    #[cold]
    #[inline(never)]
    fn copy_mru_tail_prefix_cold(cache: &DecCache, m: &MruHdr, scratch: &mut HeaderBlockScratch) -> bool {
        let slot = &cache.arena.slots[(m.slot_idx as usize) & (DEC_CACHE_SLOTS - 1)];
        Self::copy_slot_inline(cache, slot, m.tail_vstart as usize, m.hdr_len as usize, false, scratch)
    }

    #[inline]
    fn try_decode_mru_tail_fast(cache: &mut DecCache, m: &MruHdr, block: &[u8], tv: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let lb = block[tv];
        let raw_len = (lb & 0x7F) as usize;
        if (m.flags & BF_TAIL_REG) == 0 || raw_len >= 127 || tv + 1 + raw_len != block.len() {
            return Ok(false);
        }
        let same_prefix = (scratch.block_stamp & !3) == m.stamp && (scratch.fast_req_valid || (m.flags & BF_REQ_VALID) == 0);
        if !same_prefix && !Self::copy_mru_tail_prefix_cold(cache, m, scratch) {
            return Ok(false);
        }
        let (raw_v, v_huff, hl, vstart) = (&block[tv + 1..], (lb & 0x80) != 0, m.hdr_len as usize, m.tail_vstart as usize);
        let can_cache_val = v_huff && raw_len.wrapping_sub(1) < TAIL_RAW_MAX;
        let tail_idx = if can_cache_val { tail_val_idx(raw_v, cache.seed) } else { 0 };
        if can_cache_val
            && let Some(tv_table) = cache.tail_vals.as_deref()
            && let Some(dec) = tail_val_lookup(tv_table, tail_idx, lb, raw_v)
        {
            let Some(parts) = scratch.block.try_inline_parts_mut() else { return Ok(false) };
            let vlen = dec.len();
            let new_bpos = vstart + vlen;
            if new_bpos <= FIELD_BLOCK_INLINE_BUF && new_bpos + hl * HPACK_ENTRY_OVERHEAD <= max_list {
                copy_short_inline(&mut parts.buf[vstart..new_bpos], dec);
                if let Some(h) = parts.headers.get_mut(hl - 1) {
                    h.value.len = vlen as u32;
                }
                (*parts.buf_len, *parts.hdr_len) = (new_bpos, hl);
                scratch.block_stamp = m.stamp | 1;
                scratch.fast_req.max_val_bound = m.max_val_bound.max(vlen as u16);
                return Ok(true);
            }
            scratch.clear_cold();
            return Ok(false);
        }
        Self::decode_mru_tail_miss(cache, m, (raw_v, lb, tail_idx, can_cache_val), max_list, scratch)
    }

    #[cold]
    #[inline(never)]
    fn decode_mru_tail_miss(cache: &mut DecCache, m: &MruHdr, (raw_v, lb, tail_idx, can_cache_val): (&[u8], u8, usize, bool), max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let Some(parts) = scratch.block.try_inline_parts_mut() else { return Ok(false) };
        let (v_huff, hl, vstart) = ((lb & 0x80) != 0, m.hdr_len as usize, m.tail_vstart as usize);
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)? else {
            scratch.clear_cold();
            return Ok(false);
        };
        let new_bpos = vstart + vlen;
        if new_bpos + hl * HPACK_ENTRY_OVERHEAD <= max_list && ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(&parts.buf[vstart..new_bpos]))) {
            if can_cache_val && vlen <= TAIL_DEC_MAX {
                tail_val_insert(&mut cache.tail_vals, tail_idx, lb, raw_v, &parts.buf[vstart..new_bpos]);
            }
            if let Some(h) = parts.headers.get_mut(hl - 1) {
                h.value.len = vlen as u32;
            }
            (*parts.buf_len, *parts.hdr_len) = (new_bpos, hl);
            scratch.block_stamp = m.stamp | 1;
            scratch.fast_req.max_val_bound = m.max_val_bound.max(vlen as u16);
            return Ok(true);
        }
        scratch.clear_cold();
        Ok(false)
    }

    #[inline(never)]
    fn decode_loop_outlined(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(cache) = self.cache.as_deref_mut()
            && len.wrapping_sub(1) < BLOCK_WIRE_MAX
        {
            let m = cache.mru;
            let tv = m.tail_vpos as usize;
            if len <= WIRE_INLINE_MAX
                && tv > 0
                && len > tv
                && ((m.dyn_gen ^ self.dyn_gen) & m.dyn_gen_mask) == 0
                && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE
                && let (Some(mw), Some(bw)) = (cache.mru_wire.get(..tv), block.get(..tv))
                && eq_bounded::<0, 128>(mw, bw)
                && Self::try_decode_mru_tail_fast(cache, &m, block, tv, max_list, scratch).map_err(|e| Self::clear_err(scratch, e))?
            {
                return Ok(());
            }
            return self.decode_loop_other_slots(block, max_list, scratch);
        }
        self.decode_loop_miss(block, max_list, len.wrapping_sub(1) < BLOCK_WIRE_MAX && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, None, scratch)
    }

    #[inline(always)]
    fn try_mru_decode<const CHECK_LAST: bool>(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> bool {
        let Some(cache) = self.cache.as_deref() else { return false };
        let len = block.len();
        let m = &cache.mru;
        if (m.inline_wire_len as usize) == len
            && let Some(w) = cache.mru_wire.get(..len)
            && (!CHECK_LAST || w.last_chunk::<4>() == block.last_chunk::<4>())
            && ((m.dyn_gen ^ self.dyn_gen) & m.dyn_gen_mask) == 0
            && max_list >= (m.list_size as usize)
            && eq_bounded::<0, 128>(w, block)
        {
            let need_copy = scratch.block_stamp != m.stamp;
            let need_replay = (((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ m.stamp)) & m.ins_replay_mask) != 0;
            if need_copy || need_replay {
                let idx = (m.slot_idx as usize) & (DEC_CACHE_SLOTS - 1);
                self.finish_slot_hit(idx, scratch, need_copy, need_replay);
            }
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn cache_block_slot(
        (cache, hash_seed): (&mut Option<Box<DecCache>>, &mut u64), pre_wsig: Option<u64>, (block, ibuf, ihdrs, hdr_meta): (&[u8], &[u8], &[SpanHeader], &[u8]),
        (dyn_gen, prov, prio_val, prio_multi, fast_req): (u64, u64, Span, bool, FastReqCache), (reads_dyn, req_valid, ni_mask, ins_mask, prev_pos, last_vpos): (bool, bool, u64, u64, usize, u16),
    ) -> u64 {
        if *hash_seed == 0 {
            *hash_seed = next_seed64();
        }
        let (hpos, bpos, seed) = (ihdrs.len(), ibuf.len(), *hash_seed);
        let wsig = pre_wsig.unwrap_or_else(|| wire_sig(block, 0, seed));
        let set = Lru4SectionArena::<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>::set_of(wsig);
        let dc = crate::get_or_alloc_boxed(cache, || DecCache::new(seed));
        let victim = dc.arena.victim_idx(set);
        if dc.arena.slots[victim].wire_len != 0 {
            let sig_slice = if hpos > 1 && prev_pos > 0 { &block[..prev_pos] } else { block };
            let admit_sig = if !reads_dyn && sig_slice.len() == block.len() { Some(wsig) } else { None }.unwrap_or_else(|| wire_sig(sig_slice, if reads_dyn { dyn_gen } else { 0 }, seed));
            if !super::check_or_insert_recent(&mut dc.recent_exact, admit_sig) {
                return 0;
            }
        }
        let stamp = ((dc.seed as u64) << 32) | (((BLOCK_STAMP.fetch_add(8, Ordering::Relaxed) & !3) | 4) as u64);
        let tail_vpos = if ins_mask == 0 && hpos >= 2 { last_vpos } else { 0 };
        let tail_reg = tail_vpos > 0
            && hpos >= 5
            && ((hdr_meta[hpos - 1] >> 4) & 7) == RK_REG
            && (hdr_meta[hpos - 1] & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN | PROV_VALID_PCHAR | DYN_META_IS_PRIORITY)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
        let flags = (u8::from(req_valid) * BF_REQ_VALID) | (u8::from(tail_reg) * BF_TAIL_REG) | (u8::from(prio_multi) * BF_PRIO_MULTI) | (u8::from(reads_dyn) * BF_READS_DYN);
        let wire_off = bpos + FIELD_BLOCK_INLINE_PAD;
        let need = wire_off + block.len();
        if !dc.arena.ensure_space(victim, need, hpos, DEC_POOL_MAX, DEC_AUX_MAX) {
            dc.mru = MruHdr::EMPTY;
            return 0;
        }
        let (buf_off, aux_off) = (dc.arena.buf.len(), dc.arena.aux.len());
        dc.arena.buf.reserve(need);
        dc.arena.buf.extend_from_slice(ibuf);
        dc.arena.buf.resize(buf_off + wire_off, 0);
        dc.arena.buf.extend_from_slice(block);
        dc.arena.aux.reserve(hpos);
        dc.arena.aux.extend((0..hpos).map(|i| DecAuxEntry { hdr: ihdrs[i], meta: hdr_meta[i] }));
        dc.arena.slots[victim] = BlockSlot {
            stamp,
            dyn_gen,
            ins_mask,
            wire_sig: wsig,
            list_size: (bpos + hpos * HPACK_ENTRY_OVERHEAD) as u32,
            wire_len: block.len() as u16,
            tail_vpos,
            dec_len: bpos as u16,
            wire_off: wire_off as u16,
            buf_len: need as u16,
            aux_off: aux_off as u16,
            buf_off: buf_off as u32,
            hdr_len: hpos as u8,
            flags,
            never_indexed_mask: ni_mask,
            prov,
            priority_val: prio_val,
            fast_req,
        };
        dc.arena.set_tag(victim, wsig);
        dc.arena.promote_victim(set);
        dc.set_mru(victim);
        stamp
    }

    #[inline(never)]
    fn decode_loop_miss(&mut self, block: &[u8], max_list: usize, can_cache: bool, pre_wsig: Option<u64>, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let pos = if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) {
            self.decode_leading_size_updates(block).map_err(|e| Self::clear_err(scratch, e))?
        } else {
            0
        };
        let (mut pos, mut bpos, mut hpos, mut fm, mut hdr_meta, mut prev_pos, mut last_vpos) = (pos, 0usize, 0usize, FastMetaAcc::new(), [0u8; FIELD_BLOCK_INLINE_HDRS], 0usize, 0u16);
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
                let (ibuf, ihdrs, mut reads_dyn, mut ins_mask, mut ni_mask, mut prio_val, mut prio_multi) = (parts.buf, parts.headers, false, 0u64, 0u64, SPAN_NONE, false);
                let Self { dynamic, cache, dyn_gen, hash_seed, .. } = self;
                let res: Result<(), H2Error> = (|| {
                    while pos < block.len() && hpos < max_fast_hdrs {
                        if (block[pos] & 0x80) != 0 && block[pos] != 0x80 {
                            let (entries, dyn_buf, head, count) = dynamic.arena.ring_parts();
                            let (count, emask, top) = (if entries.is_empty() { 0 } else { count }, entries.len().wrapping_sub(1), head.wrapping_add(count).wrapping_sub(1));
                            while pos < block.len() && hpos < max_fast_hdrs && (block[pos] & 0x80) != 0 && block[pos] != 0x80 {
                                (prev_pos, last_vpos) = (pos, 0);
                                let (idx, step) = if block[pos] != 0xFF {
                                    ((block[pos] & 0x7F) as usize, 1usize)
                                } else if let Some(&b1) = block.get(pos + 1)
                                    && b1 < 0x80
                                {
                                    (127 + (b1 as usize), 2usize)
                                } else {
                                    decode_int(&block[pos..], 7)?
                                };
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
                                    ensure!(dyn_idx < count, H2Error::InvalidTableIndex);
                                    let e = entries[top.wrapping_sub(dyn_idx) & emask];
                                    let total = (e.name_len + e.val_len) as usize;
                                    if bpos + total > FIELD_BLOCK_INLINE_BUF {
                                        return Ok(());
                                    }
                                    copy_short_padded(ibuf, bpos, dyn_buf, e.off as usize, total);
                                    if (e.meta & DYN_META_IS_PRIORITY) != 0 {
                                        record_priority_span(&mut prio_val, &mut prio_multi, Span { off: (bpos + e.name_len as usize) as u32, len: e.val_len });
                                    }
                                    (total, e.name_len as usize, e.meta & 0x0F, (e.meta >> 4) & 7)
                                };
                                let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                                ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                                fm.record(hpos, flags, rk, nlen, val_span, &ibuf[bpos + nlen..bpos + total]);
                                (bpos, hpos, pos) = (bpos + total, hpos + 1, pos + step);
                            }
                            continue;
                        }
                        prev_pos = pos;
                        let Some((next_pos, nlen, total, meta, mode, r_dyn, vpos)) = Self::decode_lit_inline(dynamic, block, pos, ibuf, bpos)? else { break };
                        reads_dyn |= r_dyn;
                        last_vpos = if mode != 2 { vpos } else { 0 };
                        hdr_meta[hpos] = meta;
                        let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                        ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                        fm.record(hpos, meta, (meta >> 4) & 7, nlen, val_span, &ibuf[bpos + nlen..bpos + total]);
                        ni_mask |= ((mode & 1) as u64) << hpos;
                        if (meta & DYN_META_IS_PRIORITY) != 0 {
                            record_priority_span(&mut prio_val, &mut prio_multi, val_span);
                        }
                        if mode == 2 {
                            ins_mask |= 1u64 << hpos;
                            dynamic.arena.insert_packed(&ibuf[bpos..bpos + total], nlen, meta, true);
                            *dyn_gen = dyn_gen.wrapping_add(1);
                        }
                        (bpos, pos, hpos) = (bpos + total, next_pos, hpos + 1);
                    }
                    Ok(())
                })();
                if let Err(e) = res {
                    return Err(Self::clear_err(scratch, e));
                }
                (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (bpos, hpos, fm.prov);
                (scratch.block_stamp, scratch.static_key, scratch.never_indexed_mask, scratch.priority_val, scratch.priority_multi) = (0, 0, ni_mask, prio_val, prio_multi);
                if pos == block.len() {
                    let prov = fm.prov;
                    let (freq, freq_ok) = fm.finish(&ibuf[..bpos], hpos);
                    (scratch.fast_req, scratch.fast_req_valid) = (freq, freq_ok);
                    if can_cache && !(reads_dyn && ins_mask != 0) {
                        scratch.block_stamp = Self::cache_block_slot(
                            (cache, hash_seed),
                            pre_wsig,
                            (block, &ibuf[..bpos], &ihdrs[..hpos], &hdr_meta[..hpos]),
                            (*dyn_gen, prov, prio_val, prio_multi, scratch.fast_req),
                            (reads_dyn, freq_ok, ni_mask, ins_mask, prev_pos, last_vpos),
                        );
                    }
                    return Ok(());
                }
                return self.decode_loop_slow(block, pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list, scratch).map_err(|e| Self::clear_err(scratch, e));
            }
        }
        scratch.clear();
        self.decode_loop_slow(block, pos, 0, max_list, scratch).map_err(|e| Self::clear_err(scratch, e))
    }

    #[cold]
    #[inline(never)]
    fn decode_loop_slow(&mut self, block: &[u8], mut pos: usize, mut list_size: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        (scratch.block_stamp, scratch.fast_req_valid, scratch.slow_dirty) = (0, false, true);
        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                let (index, n) = decode_int_fast::<7>(block, pos)?;
                pos += n;
                self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
            } else {
                pos = self.decode_lit_entry(block, pos, &mut list_size, max_list, scratch)?;
            }
        }
        Ok(())
    }
}
