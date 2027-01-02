//! RFC 7541 HPACK decoder with HPACK-bomb defense, prefix/tail block caching, and inline-first scratch decoding.

use super::{
    decode_int, decode_int_fast, eq_bounded, fast_tail_hash, split_hpack_str_at, static_entry_meta, static_span_header,
    table::{DynamicTable, HeaderBlockScratch, EMPTY_FAST_REQ},
    TailCacheEntry, BLOCK_HDR_MAX, CACHE_RECENT_LEN, CACHE_SETS, CACHE_SLOTS, DEFAULT_HEADER_TABLE_SIZE, DYN_META_IS_PRIORITY, HPACK_ENTRY_OVERHEAD, NO_REQ_TABLE_SIZE_UPDATE, RK_AUTH, RK_CL, RK_OTHER, RK_PATH, RK_REG,
    SPAN_NONE, STATIC_FAST_CAP, STATIC_LEN, STATIC_META_U32, STATIC_PACKED_BUF,
};
use crate::{error::H2Error, sched::next_seed32};
use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use marbhttp_header_secure::{
    _swar::hash_bytes_wy,
    binary_http::{
        copy_padded_32, copy_short_inline, copy_short_padded, eq_bytes_swar, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, next_intmap_seed, pack_prov,
        FastReqAcc, FastReqCache, Lru4SectionArena, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
    },
    host_valid,
    huffman::{huffman_decode, huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    impl_default, Header as SpanHeader, Span,
};
const BLOCK_WIRE_MAX: usize = 4096;
const DEC_POOL_MAX: usize = 16 * 1024;
const DEC_AUX_MAX: usize = CACHE_SLOTS * 8;
const WIRE_INLINE_MAX: usize = 128;
const TAIL_CACHE_SLOTS: usize = 256;
const TAIL_RAW_MAX: usize = 20;
const TAIL_DEC_MAX: usize = 26;
const BF_REQ_VALID: u8 = 1;
const BF_TAIL_REG: u8 = 2;
const BF_PRIO_MULTI: u8 = 4;
const BF_READS_DYN: u8 = 8;
static BLOCK_STAMP: AtomicU32 = AtomicU32::new(4);
#[inline(always)]
fn wire_sig(block: &[u8], dyn_gen: u64, seed: u64) -> u64 {
    hash_bytes_wy::<false>(block, seed ^ dyn_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1
}
#[inline(always)]
fn decode_lit_prefix(block: &[u8], pos: usize) -> Result<Option<(usize, usize, u8)>, H2Error> {
    match block[pos] {
        b if b < 0x20 => decode_int_fast::<4>(block, pos).map(|(idx, ni)| Some((idx, pos + ni, b >> 4))),
        b if (b & 0xC0) == 0x40 => decode_int_fast::<6>(block, pos).map(|(idx, ni)| Some((idx, pos + ni, 2u8))),
        b if (b & 0x80) != 0 => Ok(None),
        _ => Err(H2Error::InvalidDynamicTableSizeUpdate),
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
const fn pack_lit_meta(name_prov: u8, rk: u8, v_ok: bool, p_ok: bool, is_prio: bool) -> u8 {
    name_prov | ((v_ok as u8) << 1) | ((p_ok as u8) << 3) | ((rk & 7) << 4) | ((is_prio as u8) << 7)
}
#[inline(always)]
fn classify_lit_value(rk: u8, vb: &[u8], vf: u8, v_huff: bool) -> (bool, bool) {
    let v_clean = (vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb));
    let po = match rk {
        RK_AUTH => host_valid(vb),
        RK_PATH => (vf & HUFF_FLAG_CLEAN_PCHAR) != 0 || (!v_huff && is_valid_strict_pchar(vb)),
        _ => false,
    };
    (po || v_clean, po)
}
#[derive(Clone, Copy, Debug)]
struct DecAuxEntry {
    hdr: SpanHeader,
    meta: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SlotLoc {
    dec_len: u16,
    wire_off: u16,
    buf_len: u16,
    aux_off: u16,
    buf_off: u32,
    hdr_len: u8,
    flags: u8,
}
impl SlotLoc {
    const EMPTY: Self = Self { dec_len: 0, wire_off: 0, buf_len: 0, aux_off: 0, buf_off: 0, hdr_len: 0, flags: 0 };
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
    loc: SlotLoc,
    never_indexed_mask: u64,
    prov: u64,
    priority_val: Span,
    fast_req: FastReqCache,
}
const _: () = assert!(core::mem::size_of::<BlockSlot>() == 128 && core::mem::offset_of!(BlockSlot, wire_len) < 64 && core::mem::offset_of!(BlockSlot, tail_vpos) < 64);
impl BlockSlot {
    const EMPTY: Self = {
        let (stamp, dyn_gen, ins_mask, wire_sig, list_size, wire_len, tail_vpos, never_indexed_mask, prov) = (0, 0, 0, 0, 0, 0, 0, 0, 0);
        Self { stamp, dyn_gen, ins_mask, wire_sig, list_size, wire_len, tail_vpos, loc: SlotLoc::EMPTY, never_indexed_mask, prov, priority_val: SPAN_NONE, fast_req: EMPTY_FAST_REQ }
    };
    #[inline(always)]
    const fn dyn_gen_mask(&self) -> u64 {
        0u64.wrapping_sub(((self.loc.flags & BF_READS_DYN) != 0) as u64)
    }
}
impl marbhttp_header_secure::binary_http::Lru4ArenaSlot for BlockSlot {
    const EMPTY: Self = Self::EMPTY;
    fn is_live(&self) -> bool {
        self.wire_len != 0
    }
    fn invalidate(&mut self) {
        self.wire_len = 0;
    }
    fn buf_span(&self) -> (usize, usize) {
        (self.loc.buf_off as usize, self.loc.buf_len as usize)
    }
    fn aux_span(&self) -> (usize, usize) {
        (self.loc.aux_off as usize, self.loc.hdr_len as usize)
    }
    fn set_buf_off(&mut self, new_off: usize) {
        self.loc.buf_off = new_off as u32;
    }
    fn set_aux_off(&mut self, new_off: usize) {
        self.loc.aux_off = new_off as u16;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MruHdr {
    stamp: u64,
    dyn_gen: u64,
    dyn_gen_mask: u64,
    list_size: u32,
    inline_wire_len: u16,
    slot_idx: u8,
    has_ins: u8,
}
impl MruHdr {
    const EMPTY: Self = Self { stamp: 0, dyn_gen: 0, dyn_gen_mask: 0, list_size: 0, inline_wire_len: u16::MAX, slot_idx: 0, has_ins: 0 };
}
type TailValEntry = TailCacheEntry<TAIL_RAW_MAX, TAIL_DEC_MAX>;
#[inline(always)]
fn eq_wire_128(a: &[u8], b: &[u8]) -> bool {
    if a.len() <= 16 {
        if let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<8>(), b.first_chunk::<8>(), a.last_chunk::<8>(), b.last_chunk::<8>()) {
            return ((u64::from_ne_bytes(*fa) ^ u64::from_ne_bytes(*fb)) | (u64::from_ne_bytes(*la) ^ u64::from_ne_bytes(*lb))) == 0;
        }
        return eq_bounded::<0, 8>(a, b);
    }
    if a.len() <= 32 {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<16>(), b.first_chunk::<16>(), a.last_chunk::<16>(), b.last_chunk::<16>()) else { return false };
        return ((u128::from_ne_bytes(*fa) ^ u128::from_ne_bytes(*fb)) | (u128::from_ne_bytes(*la) ^ u128::from_ne_bytes(*lb))) == 0;
    }
    if a.len() > 64 {
        let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<64>(), b.first_chunk::<64>(), a.last_chunk::<64>(), b.last_chunk::<64>()) else { return false };
        let mut d = [0u8; 32];
        for i in 0..32 {
            d[i] = (fa[i] ^ fb[i]) | (fa[i + 32] ^ fb[i + 32]) | (la[i] ^ lb[i]) | (la[i + 32] ^ lb[i + 32]);
        }
        let &[lo, hi] = d.as_chunks::<16>().0 else { return false };
        return (u128::from_ne_bytes(lo) | u128::from_ne_bytes(hi)) == 0;
    }
    eq_bounded::<32, 64>(a, b)
}
type DecArena = Lru4SectionArena<BlockSlot, DecAuxEntry, CACHE_SETS, CACHE_SLOTS>;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct TailMeta {
    vpos: u16,
    vstart: u16,
    max_val_bound: u16,
    hdr_len: u8,
    flags: u8,
}
#[derive(Clone, Debug)]
#[repr(C, align(64))]
struct DecCache {
    mru: MruHdr,
    last_replace_gen: u64,
    last_replace_key: u64,
    tail: TailMeta,
    seed: u32,
    _pad: u32,
    mru_wire: [u8; WIRE_INLINE_MAX],
    tail_vals: Option<Box<[TailValEntry]>>,
    arena: DecArena,
    recent_exact: [u16; CACHE_RECENT_LEN],
}
impl DecCache {
    fn new(hash_seed: u64) -> Self {
        let seed = if hash_seed != 0 { (hash_seed ^ (hash_seed >> 32)) as u32 | 1 } else { next_seed32() };
        let (mru, last_replace_gen, last_replace_key, tail, _pad) = (MruHdr::EMPTY, u64::MAX, 0, TailMeta::default(), 0);
        Self { mru, last_replace_gen, last_replace_key, tail, seed, _pad, mru_wire: [0; WIRE_INLINE_MAX], tail_vals: None, arena: Lru4SectionArena::new(), recent_exact: [0; CACHE_RECENT_LEN] }
    }
    fn set_mru(&mut self, slot_idx: usize) {
        let slot = &self.arena.slots[slot_idx];
        let (wl, hl, loc) = (slot.wire_len as usize, slot.loc.hdr_len as usize, slot.loc);
        let vstart = if (loc.flags & BF_TAIL_REG) != 0 && hl > 0 { self.arena.aux[loc.aux_off as usize + hl - 1].hdr.value.off as u16 } else { 0 };
        let inline_wire_len = if wl.wrapping_sub(1) < WIRE_INLINE_MAX { slot.wire_len } else { u16::MAX };
        self.mru = MruHdr { stamp: slot.stamp, dyn_gen: slot.dyn_gen, dyn_gen_mask: slot.dyn_gen_mask(), list_size: slot.list_size, inline_wire_len, slot_idx: slot_idx as u8, has_ins: u8::from(slot.ins_mask != 0) };
        self.tail = TailMeta { vpos: if wl <= WIRE_INLINE_MAX { slot.tail_vpos } else { 0 }, vstart, max_val_bound: slot.fast_req.max_val_bound, hdr_len: loc.hdr_len, flags: loc.flags };
        let copy_len = wl.min(WIRE_INLINE_MAX);
        if copy_len > 0 {
            let off = (loc.buf_off as usize) + (loc.wire_off as usize);
            self.mru_wire[..copy_len].copy_from_slice(&self.arena.buf[off..off + copy_len]);
        }
    }
    fn clear_slots(&mut self, reset_meta: bool) {
        self.arena.clear_all(reset_meta);
        (self.mru, self.tail) = (MruHdr::EMPTY, TailMeta::default());
        if reset_meta {
            (self.last_replace_gen, self.last_replace_key, self.tail_vals) = (u64::MAX, 0, None);
            self.recent_exact.fill(0);
        }
    }
}
fn decode_int_streaming(buf: &[u8], prefix_bits: u8) -> Result<Option<(usize, usize)>, H2Error> {
    decode_int(buf, prefix_bits).map(Some).or_else(|e| matches!(e, H2Error::CompressionError).then_some(None).ok_or(e))
}
type SplitHpackStr<'a> = (&'a [u8], bool, usize, usize);
fn inspect_str_len(buf: &[u8], pos: usize, rem: usize) -> Result<Option<SplitHpackStr<'_>>, H2Error> {
    let (Some(&b0), Some((len, n))) = (buf.get(pos), buf.get(pos..).map(|s| decode_int_streaming(s, 7)).transpose()?.flatten()) else { return Ok(None) };
    let huff = (b0 & 0x80) != 0;
    ensure!(len <= if huff { rem.saturating_mul(30).saturating_add(7) / 8 } else { rem }, H2Error::HeaderListTooLarge);
    let rem_next = rem.checked_sub(if huff { len.saturating_mul(8).saturating_sub(7) / 30 } else { len }).ok_or(H2Error::HeaderListTooLarge)?;
    let start = pos + n;
    let end = start.checked_add(len).ok_or(H2Error::HeaderListTooLarge)?;
    Ok((end <= buf.len()).then(|| (&buf[start..end], huff, end, rem_next)))
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HpackStreamState {
    seen_header: bool,
    size_updates: u8,
    list_size: usize,
    pub(crate) total_wire_bytes: usize,
    tail: Vec<u8>,
    tail_pos: usize,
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
    const fn clamp_table_cap(size: usize) -> u32 {
        if size >= NO_REQ_TABLE_SIZE_UPDATE as usize {
            NO_REQ_TABLE_SIZE_UPDATE - 1
        } else {
            size as u32
        }
    }
    /// Creates a new HPACK decoder with the given `SETTINGS_HEADER_TABLE_SIZE`.
    pub const fn new(protocol_max_table_size: usize) -> Self {
        let cap = Self::clamp_table_cap(protocol_max_table_size);
        Self { dynamic: DynamicTable::new(cap as usize), protocol_max_table_size: cap, required_table_size_update: NO_REQ_TABLE_SIZE_UPDATE, dyn_gen: 0, hash_seed: 0, cache: None }
    }
    /// Creates a new HPACK decoder with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`].
    pub const fn with_seed(protocol_max_table_size: usize, seed: u64) -> Self {
        let cap = Self::clamp_table_cap(protocol_max_table_size);
        Self { dynamic: DynamicTable::new(cap as usize), protocol_max_table_size: cap, required_table_size_update: NO_REQ_TABLE_SIZE_UPDATE, dyn_gen: 0, hash_seed: seed | 1, cache: None }
    }
    #[inline(always)]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.hash_seed
    }
    pub(crate) fn reset_for_upgrade(&mut self, protocol_max_table_size: usize) {
        let cap = Self::clamp_table_cap(protocol_max_table_size);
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
    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        let cap = Self::clamp_table_cap(max_size);
        self.protocol_max_table_size = cap;
        if (cap as usize) < self.dynamic.max_size() {
            self.dynamic.set_max_size(cap as usize);
            (self.dyn_gen, self.required_table_size_update) = (self.dyn_gen.wrapping_add(1), self.required_table_size_update.min(cap));
            if let Some(c) = self.cache.as_deref_mut() {
                c.clear_slots(false);
            }
        } else if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE {
            self.required_table_size_update = self.required_table_size_update.min(cap);
        }
    }
    pub(crate) fn raise_initial_max_table_size(&mut self, max_size: usize) {
        let cap = Self::clamp_table_cap(max_size);
        self.protocol_max_table_size = self.protocol_max_table_size.max(cap);
        if (cap as usize) > self.dynamic.max_size() {
            self.dynamic.set_max_size(cap as usize);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
        }
    }
    fn replay_block_inserts(dynamic: &mut DynamicTable, cache: &DecCache, slot: &BlockSlot) -> bool {
        let (max_sz, mut mask, loc) = (dynamic.max_size(), slot.ins_mask, slot.loc);
        let (aux, dec, mut acc, mut surv, mut evicted) =
            (&cache.arena.aux[loc.aux_off as usize..loc.aux_off as usize + loc.hdr_len as usize], &cache.arena.buf[loc.buf_off as usize..loc.buf_off as usize + loc.dec_len as usize], 0usize, 0u64, false);
        while mask != 0 {
            let i = 63 - (mask.leading_zeros() as usize);
            let esz = (mask &= !(1u64 << i), (aux[i].hdr.name.len + aux[i].hdr.value.len) as usize + HPACK_ENTRY_OVERHEAD).1;
            if acc + esz > max_sz {
                evicted = true;
                break;
            }
            (acc, surv) = (acc + esz, surv | (1u64 << i));
        }
        if evicted {
            dynamic.arena.clear();
        }
        while surv != 0 {
            let i = surv.trailing_zeros() as usize;
            let (h, meta) = (surv &= surv - 1, (aux[i].hdr, aux[i].meta)).1;
            dynamic.arena.insert_packed(&dec[h.name.off as usize..(h.name.off + h.name.len + h.value.len) as usize], h.name.len as usize, meta, true);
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
        } else if pos + rl > FIELD_BLOCK_INLINE_BUF {
            Ok(None)
        } else {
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
    #[cold]
    #[inline(never)]
    fn decode_static_populate(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (len, mut raw) = (block.len(), [0u8; 8]);
        raw[..len].copy_from_slice(block);
        raw[7] = len as u8;
        let key = u64::from_le_bytes(raw);
        if scratch.static_key == key {
            return Ok(());
        }
        if let Some(parts) = scratch.prepare_inline() {
            let mut ok = true;
            for i in 0..len {
                let idx0 = block[i].wrapping_sub(0x81);
                (ok, parts.headers[i]) = (ok & (idx0 < 61), static_span_header(STATIC_META_U32[(idx0.wrapping_add(1) & 63) as usize]));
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
        if let Ok(c) = <&[u8; 6]>::try_from(block)
            && (((scratch.static_key ^ (6u64 << 56)) ^ ((u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64) | ((u16::from_le_bytes([c[4], c[5]]) as u64) << 32))) | (!self.required_table_size_update as u64)) == 0
            && max_header_list_size >= STATIC_FAST_CAP * 60
        {
            return Ok(());
        }
        if self.try_mru_decode(block, max_header_list_size, scratch) {
            return Ok(());
        }
        self.decode_into_slow(block, scratch, max_header_list_size)
    }
    #[inline(never)]
    fn decode_into_slow(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        if let Some(cache) = self.cache.as_deref_mut() {
            let (len, tv, tm) = (block.len(), cache.tail.vpos as usize, cache.tail);
            if tv != 0
                && len > tv
                && len <= WIRE_INLINE_MAX
                && (tm.flags & BF_TAIL_REG) != 0
                && (((cache.mru.dyn_gen ^ self.dyn_gen) & cache.mru.dyn_gen_mask) | (!self.required_table_size_update as u64)) == 0
                && eq_wire_128(&cache.mru_wire[..tv], &block[..tv])
                && let (lb, raw_len) = (block[tv], (block[tv] & 0x7F) as usize)
                && raw_len < 127
                && tv + 1 + raw_len == len
            {
                let same_prefix = (scratch.block_stamp & !3) == cache.mru.stamp && (scratch.fast_req_valid || (tm.flags & BF_REQ_VALID) == 0);
                if same_prefix
                    && (lb & 0x80) != 0
                    && raw_len.wrapping_sub(1) < TAIL_RAW_MAX
                    && let Some(tv_table) = cache.tail_vals.as_deref()
                    && let raw_v = &block[tv + 1..]
                    && let Some(dec) = TailValEntry::lookup::<TAIL_CACHE_SLOTS>(tv_table, ((fast_tail_hash(raw_v, cache.seed as u64) >> 32) as usize) & (TAIL_CACHE_SLOTS - 1), lb as u16, raw_v)
                {
                    let (vstart, hl, vlen, new_bpos) = (tm.vstart as usize, tm.hdr_len as usize, dec.len(), tm.vstart as usize + dec.len());
                    if new_bpos <= FIELD_BLOCK_INLINE_BUF
                        && new_bpos + hl * HPACK_ENTRY_OVERHEAD <= max_list
                        && let Some(parts) = scratch.block.try_inline_parts_mut()
                    {
                        copy_short_inline(&mut parts.buf[vstart..new_bpos], dec);
                        Self::commit_mru_tail(parts, &mut scratch.block_stamp, &mut scratch.fast_req.max_val_bound, (new_bpos, vlen, hl, cache.mru.stamp, tm.max_val_bound));
                        return Ok(());
                    }
                    scratch.clear_cold();
                } else if Self::decode_mru_tail_miss(cache, &block[tv..], same_prefix, max_list, scratch).map_err(|e| Self::clear_err(scratch, e))? {
                    return Ok(());
                }
            }
        } else if block.len().wrapping_sub(1) < STATIC_FAST_CAP && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && max_header_list_size >= STATIC_FAST_CAP * 60 {
            return self.decode_static_populate(block, max_header_list_size, scratch);
        }
        self.decode_loop_outlined(block, max_header_list_size, scratch)
    }
    #[inline(always)]
    pub(crate) fn decode_for_conn(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        if self.try_mru_decode(block, max_header_list_size, scratch) {
            return Ok(());
        }
        self.decode_into_slow(block, scratch, max_header_list_size)
    }
    #[cold]
    #[inline(never)]
    fn commit_lit_entry(
        &mut self, (index, mode): (usize, u8), raw_name: Option<(&[u8], bool)>, (raw_val, v_huff): (&[u8], bool), list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch,
    ) -> Result<(), H2Error> {
        let (hpos, rem_budget) = (scratch.len(), max_list.checked_sub(list_size.saturating_add(HPACK_ENTRY_OVERHEAD)).ok_or(H2Error::HeaderListTooLarge)?);
        let (name_span, name_prov, rk, is_prio) = if let Some((rn, n_huff)) = raw_name {
            let (span, nf, used_huff) = Self::decode_raw_str_into(scratch, rn, n_huff, rem_budget)?;
            let nb = span.as_slice(scratch.block.buffer());
            let (np, rk, is_p) = classify_lit_name(nb, if (nf & HUFF_FLAG_CLEAN_NAME) != 0 { span.len != 0 } else { !used_huff && is_valid_strict_header_name(nb) });
            (span, np, rk, is_p)
        } else {
            let (padded, off, nlen, name_prov, rk, is_prio) = if index <= STATIC_LEN {
                let (o, nl, _, pf, raw_rk) = static_entry_meta(index);
                (&STATIC_PACKED_BUF[..], o, nl, pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), if raw_rk.wrapping_sub(1) < 2 { RK_OTHER } else { raw_rk }, false)
            } else {
                let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
                (padded, off, nlen, meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0)
            };
            ensure!(nlen <= rem_budget, H2Error::HeaderListTooLarge);
            (scratch.block.append_bytes_padded(padded, off, nlen), name_prov, rk, is_prio)
        };
        let (val_span, vf, used_vhuff) = Self::decode_raw_str_into(scratch, raw_val, v_huff, rem_budget - name_span.len as usize)?;
        *list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
        let ((v_ok, p_ok), never_indexed) = (classify_lit_value(rk, val_span.as_slice(scratch.block.buffer()), vf, used_vhuff), (mode & 1) != 0);
        scratch.block.push_span_header_provenance(SpanHeader { name: name_span, value: val_span }, (name_prov & PROV_VALID_NAME) != 0, v_ok, (name_prov & PROV_NON_FORBIDDEN) != 0, p_ok, never_indexed);
        scratch.never_indexed_mask |= u64::from(never_indexed && hpos < BLOCK_HDR_MAX) << (hpos & 63);
        if is_prio {
            scratch.record_priority_span(val_span);
        }
        if mode == 2 {
            let buf = scratch.block.buffer();
            self.dynamic.arena.insert(name_span.as_slice(buf), val_span.as_slice(buf), pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio), true);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
        }
        Ok(())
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
    #[cold]
    #[inline(never)]
    fn decode_raw_str_into(scratch: &mut HeaderBlockScratch, raw: &[u8], is_huff: bool, max_kv: usize) -> Result<(Span, u8, bool), H2Error> {
        if !is_huff {
            ensure!(raw.len() <= max_kv, H2Error::HeaderListTooLarge);
            return Ok((scratch.block.append_bytes(raw), 0, false));
        }
        if raw.is_empty() {
            return Ok((scratch.block.append_bytes(&[]), HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, true));
        }
        if let Some(parts) = scratch.block.inline_parts_mut() {
            let (start, cap) = (*parts.buf_len, max_kv.min(FIELD_BLOCK_INLINE_BUF - *parts.buf_len));
            match huffman_decode_into_slice_checked(raw, &mut parts.buf[start..start + cap]) {
                Ok((n, fl)) => return (*parts.buf_len = start + n, Ok((Span { off: start as u32, len: n as u32 }, fl, true))).1,
                Err(HuffmanError::OutputTooLarge) if cap < FIELD_BLOCK_INLINE_BUF - start => return Err(H2Error::HeaderListTooLarge),
                Err(HuffmanError::OutputTooLarge) => {}
                Err(_) => return Err(H2Error::InvalidHuffman),
            }
        }
        let mut tmp = Vec::with_capacity((raw.len().saturating_mul(8) / 5).min(max_kv));
        huffman_decode(raw, &mut tmp, max_kv).map_err(|e| if matches!(e, HuffmanError::OutputTooLarge) { H2Error::HeaderListTooLarge } else { H2Error::InvalidHuffman })?;
        Ok((scratch.block.append_bytes(&tmp), 0, false))
    }
    #[cold]
    #[inline(never)]
    fn commit_indexed_entry(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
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
    #[cold]
    #[inline(never)]
    fn inspect_hpack_item_len(
        &mut self, (slice, pos): (&[u8], usize), seen_header: &mut bool, size_updates: &mut u8, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch,
    ) -> Result<Option<usize>, H2Error> {
        let Some(&b) = slice.get(pos) else { return Ok(None) };
        if (b & 0xE0) == 0x20 {
            ensure!(!*seen_header && *size_updates < 2, H2Error::InvalidDynamicTableSizeUpdate);
            let Some((new_max, n)) = decode_int_streaming(&slice[pos..], 5)? else { return Ok(None) };
            *size_updates = size_updates.saturating_add(1);
            return self.apply_size_update(new_max).map(|()| Some(pos + n));
        }
        if (b & 0x80) != 0 {
            ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
            let Some((index, n)) = decode_int_streaming(&slice[pos..], 7)? else { return Ok(None) };
            ensure!(core::mem::replace(seen_header, true) || self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, H2Error::InvalidDynamicTableSizeUpdate);
            return self.commit_indexed_entry(index, list_size, max_list, scratch).map(|()| Some(pos + n));
        }
        let (pb, mode) = if (b & 0xC0) == 0x40 { (6, 2u8) } else { (4, b >> 4) };
        let Some((index, ni)) = decode_int_streaming(&slice[pos..], pb)? else { return Ok(None) };
        let (mut cur, rem_budget) = (pos + ni, max_list.checked_sub(list_size.saturating_add(HPACK_ENTRY_OVERHEAD)).ok_or(H2Error::HeaderListTooLarge)?);
        let (raw_name, rem_after_name) = if index == 0 {
            let Some((rn, nh, next, r)) = inspect_str_len(slice, cur, rem_budget)? else { return Ok(None) };
            cur = next;
            (Some((rn, nh)), r)
        } else {
            (None, rem_budget)
        };
        let Some((raw_val, v_huff, end, _)) = inspect_str_len(slice, cur, rem_after_name)? else { return Ok(None) };
        ensure!(core::mem::replace(seen_header, true) || self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, H2Error::InvalidDynamicTableSizeUpdate);
        self.commit_lit_entry((index, mode), raw_name, (raw_val, v_huff), list_size, max_list, scratch).map(|()| Some(end))
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn decode_stream_fragment(&mut self, state: &mut HpackStreamState, frag: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        (scratch.block_stamp, scratch.static_key, scratch.fast_req_valid, scratch.slow_dirty) = (0, 0, false, true);
        let HpackStreamState { seen_header, size_updates, list_size, tail, tail_pos, .. } = state;
        let buffered = *tail_pos < tail.len();
        if buffered {
            tail.extend_from_slice(frag);
        }
        let (slice, mut pos) = if buffered { (tail.as_slice(), *tail_pos) } else { (frag, 0usize) };
        let res: Result<(), H2Error> = (|| {
            while let Some(next_pos) = self.inspect_hpack_item_len((slice, pos), seen_header, size_updates, list_size, max_list, scratch)? {
                pos = next_pos;
            }
            Ok(())
        })();
        if buffered {
            if res.is_err() || pos >= tail.len() {
                tail.clear();
                *tail_pos = 0;
            } else {
                *tail_pos = pos;
                if *tail_pos >= 4096 && *tail_pos * 2 >= tail.len() {
                    let rem = tail.len() - *tail_pos;
                    tail.copy_within(*tail_pos.., 0);
                    tail.truncate(rem);
                    *tail_pos = 0;
                }
            }
        } else if res.is_ok() && pos < frag.len() {
            tail.extend_from_slice(&frag[pos..]);
            *tail_pos = 0;
        }
        res.map_err(|e| Self::clear_err(scratch, e))
    }
    #[cold]
    #[inline(never)]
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
    #[cold]
    #[inline(never)]
    fn copy_slot_inline(cache: &DecCache, slot: &BlockSlot, copy_len: usize, hl: usize, set_full: bool, scratch: &mut HeaderBlockScratch) -> bool {
        let loc = slot.loc;
        let (bo, bl, ao) = (loc.buf_off as usize, loc.buf_len as usize, loc.aux_off as usize);
        if copy_len > FIELD_BLOCK_INLINE_BUF
            || hl > FIELD_BLOCK_INLINE_HDRS
            || copy_len.saturating_add(FIELD_BLOCK_INLINE_PAD) > bl
            || bo.saturating_add(bl) > cache.arena.buf.len()
            || ao.saturating_add(hl) > cache.arena.aux.len()
        {
            return false;
        }
        let Some(p) = scratch.prepare_inline() else { return false };
        copy_padded_32(p.buf, &cache.arena.buf[bo..bo + bl], copy_len);
        for (d, s) in p.headers[..hl].iter_mut().zip(&cache.arena.aux[ao..ao + hl]) {
            *d = s.hdr;
        }
        *p.prov_packed = slot.prov;
        if set_full {
            (*p.buf_len, *p.hdr_len, scratch.block_stamp) = (copy_len, hl, slot.stamp);
        }
        (scratch.static_key, scratch.never_indexed_mask, scratch.priority_val, scratch.priority_multi, scratch.fast_req, scratch.fast_req_valid, scratch.fast_hdr_len) =
            (0, slot.never_indexed_mask, slot.priority_val, (loc.flags & BF_PRIO_MULTI) != 0, slot.fast_req, (loc.flags & BF_REQ_VALID) != 0, hl as u8);
        true
    }
    #[cold]
    #[inline(never)]
    fn finish_slot_hit(&mut self, slot_idx: usize, scratch: &mut HeaderBlockScratch, need_copy: bool, need_replay: bool) -> bool {
        let Self { dynamic, cache, dyn_gen, .. } = self;
        let Some(dc) = cache.as_deref_mut() else { return false };
        let slot = &dc.arena.slots[slot_idx];
        let stamp = slot.stamp;
        if need_copy && !Self::copy_slot_inline(dc, slot, slot.loc.dec_len as usize, slot.loc.hdr_len as usize, true, scratch) {
            return false;
        }
        if need_replay {
            let evicted = Self::replay_block_inserts(dynamic, dc, &dc.arena.slots[slot_idx]);
            *dyn_gen = dyn_gen.wrapping_add(1);
            if evicted {
                (dc.last_replace_gen, dc.last_replace_key) = (*dyn_gen, stamp);
            }
        }
        true
    }
    #[inline(always)]
    fn commit_mru_tail(parts: marbhttp_header_secure::binary_http::FieldBlockInlineParts<'_>, block_stamp: &mut u64, max_vb_dst: &mut u16, (new_bpos, vlen, hl, stamp, max_vb): (usize, usize, usize, u64, u16)) {
        if let Some(h) = parts.headers.get_mut(hl - 1) {
            h.value.len = vlen as u32;
        }
        (*parts.buf_len, *parts.hdr_len, *block_stamp, *max_vb_dst) = (new_bpos, hl, stamp | 1, max_vb.max(vlen as u16));
    }
    #[cold]
    #[inline(never)]
    fn decode_mru_tail_miss(cache: &mut DecCache, tail_slice: &[u8], same_prefix: bool, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let (lb, raw_v, tm) = (tail_slice[0], &tail_slice[1..], cache.tail);
        let (v_huff, vstart, hl, stamp, max_vb) = ((lb & 0x80) != 0, tm.vstart as usize, tm.hdr_len as usize, cache.mru.stamp, tm.max_val_bound);
        if stamp == 0 || hl == 0 {
            return Ok(false);
        }
        if !same_prefix {
            let slot = &cache.arena.slots[(cache.mru.slot_idx as usize) & (CACHE_SLOTS - 1)];
            if slot.stamp != stamp || !Self::copy_slot_inline(cache, slot, vstart, hl, false, scratch) {
                return Ok(false);
            }
        }
        let HeaderBlockScratch { block, block_stamp, fast_req, .. } = scratch;
        if let Some(parts) = block.try_inline_parts_mut()
            && (!same_prefix || *parts.hdr_len == hl)
            && let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)?
        {
            let new_bpos = vstart + vlen;
            if new_bpos + hl * HPACK_ENTRY_OVERHEAD <= max_list && ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(&parts.buf[vstart..new_bpos]))) {
                if v_huff && raw_v.len().wrapping_sub(1) < TAIL_RAW_MAX && vlen <= TAIL_DEC_MAX {
                    let tail_idx = ((fast_tail_hash(raw_v, cache.seed as u64) >> 32) as usize) & (TAIL_CACHE_SLOTS - 1);
                    TailValEntry::insert::<TAIL_CACHE_SLOTS>(&mut cache.tail_vals, tail_idx, lb as u16, raw_v, &parts.buf[vstart..new_bpos]);
                }
                Self::commit_mru_tail(parts, block_stamp, &mut fast_req.max_val_bound, (new_bpos, vlen, hl, stamp, max_vb));
                return Ok(true);
            }
        }
        scratch.clear_cold();
        Ok(false)
    }
    #[cold]
    #[inline(never)]
    fn decode_loop_outlined(&mut self, block: &[u8], max_header_list_size: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let (len, max_list, dyn_gen, mut pre_wsig, mut hit) = (block.len(), max_header_list_size.min(u32::MAX as usize), self.dyn_gen, None, None);
        if let Some(cache) = self.cache.as_deref_mut()
            && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE
            && len.wrapping_sub(1) < BLOCK_WIRE_MAX
        {
            let seed = if self.hash_seed != 0 { self.hash_seed } else { (cache.seed as u64) | 1 };
            let wsig = wire_sig(block, 0, seed);
            pre_wsig = (self.hash_seed != 0).then_some(wsig);
            if let Some(idx) = cache.arena.probe_set_promote(wsig, |_, slot, buf, _| {
                (slot.wire_len as usize) == len
                    && slot.wire_sig == wsig
                    && ((slot.dyn_gen ^ dyn_gen) & slot.dyn_gen_mask()) == 0
                    && max_list >= (slot.list_size as usize)
                    && eq_bytes_swar(&buf[slot.loc.buf_off as usize + slot.loc.wire_off as usize..slot.loc.buf_off as usize + slot.loc.wire_off as usize + len], block)
            }) {
                let slot = &cache.arena.slots[idx];
                let (stamp, need_replay) = (slot.stamp, slot.ins_mask != 0 && ((cache.last_replace_gen ^ dyn_gen) | (cache.last_replace_key ^ slot.stamp)) != 0);
                cache.set_mru(idx);
                hit = Some((idx, scratch.block_stamp != stamp, need_replay));
            }
        }
        if let Some((idx, need_copy, need_replay)) = hit {
            if (!need_copy && !need_replay) || self.finish_slot_hit(idx, scratch, need_copy, need_replay) {
                return Ok(());
            }
            scratch.clear_cold();
        }
        self.decode_loop_miss(block, max_list, len.wrapping_sub(1) < BLOCK_WIRE_MAX && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, pre_wsig, scratch)
    }
    #[inline(always)]
    fn try_mru_decode(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> bool {
        let Some(cache) = self.cache.as_deref() else { return false };
        let (len, m) = (block.len(), &cache.mru);
        if (((m.inline_wire_len as usize ^ len) as u64) | ((m.dyn_gen ^ self.dyn_gen) & m.dyn_gen_mask)) == 0
            && max_list >= (m.list_size as usize)
            && let Some(w) = cache.mru_wire.get(..len)
            && (len <= 16 || w.last_chunk::<4>() == block.last_chunk::<4>())
            && eq_wire_128(w, block)
        {
            let (stamp_diff, need_replay) = (scratch.block_stamp != m.stamp, m.has_ins != 0 && ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ m.stamp)) != 0);
            if stamp_diff || need_replay {
                return self.finish_slot_hit((m.slot_idx as usize) & (CACHE_SLOTS - 1), scratch, stamp_diff, need_replay);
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
            *hash_seed = next_intmap_seed() | 1;
        }
        let (hpos, bpos, seed) = (ihdrs.len(), ibuf.len(), *hash_seed);
        let wsig = pre_wsig.unwrap_or_else(|| wire_sig(block, 0, seed));
        let set = DecArena::set_of(wsig);
        let dc = crate::get_or_alloc_boxed(cache, || DecCache::new(seed));
        let victim = dc.arena.victim_idx(set);
        if dc.arena.slots[victim].wire_len != 0 {
            let sig_slice = if hpos > 1 && prev_pos > 0 { &block[..prev_pos] } else { block };
            let admit_sig = if !reads_dyn && sig_slice.len() == block.len() { Some(wsig) } else { None }.unwrap_or_else(|| wire_sig(sig_slice, if reads_dyn { dyn_gen } else { 0 }, seed));
            if !super::check_or_insert_recent(&mut dc.recent_exact, admit_sig) {
                return 0;
            }
        }
        let (stamp, tail_vpos) = (((dc.seed as u64) << 32) | (((BLOCK_STAMP.fetch_add(8, Ordering::Relaxed) & !3) | 4) as u64), if ins_mask == 0 && hpos >= 2 { last_vpos } else { 0 });
        let tail_reg = tail_vpos > 0
            && hpos >= 5
            && ((hdr_meta[hpos - 1] >> 4) & 7) == RK_REG
            && (hdr_meta[hpos - 1] & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN | PROV_VALID_PCHAR | DYN_META_IS_PRIORITY)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
        let (flags, wire_off, need) = (
            (u8::from(req_valid) * BF_REQ_VALID) | (u8::from(tail_reg) * BF_TAIL_REG) | (u8::from(prio_multi) * BF_PRIO_MULTI) | (u8::from(reads_dyn) * BF_READS_DYN),
            bpos + FIELD_BLOCK_INLINE_PAD,
            bpos + FIELD_BLOCK_INLINE_PAD + block.len(),
        );
        if !dc.arena.ensure_space(victim, need, hpos, DEC_POOL_MAX, DEC_AUX_MAX) {
            (dc.mru, dc.tail) = (MruHdr::EMPTY, TailMeta::default());
            return 0;
        }
        let (buf_off, aux_off) = (dc.arena.buf.len(), dc.arena.aux.len());
        dc.arena.buf.reserve(need);
        dc.arena.buf.extend_from_slice(ibuf);
        dc.arena.buf.resize(buf_off + wire_off, 0);
        dc.arena.buf.extend_from_slice(block);
        dc.arena.aux.reserve(hpos);
        dc.arena.aux.extend((0..hpos).map(|i| DecAuxEntry { hdr: ihdrs[i], meta: hdr_meta[i] }));
        let loc = SlotLoc { dec_len: bpos as u16, wire_off: wire_off as u16, buf_len: need as u16, aux_off: aux_off as u16, buf_off: buf_off as u32, hdr_len: hpos as u8, flags };
        let list_size = (bpos + hpos * HPACK_ENTRY_OVERHEAD) as u32;
        dc.arena.slots[victim] = BlockSlot { stamp, dyn_gen, ins_mask, wire_sig: wsig, list_size, wire_len: block.len() as u16, tail_vpos, loc, never_indexed_mask: ni_mask, prov, priority_val: prio_val, fast_req };
        dc.arena.set_tag(victim, wsig);
        dc.arena.promote_victim(set);
        dc.set_mru(victim);
        stamp
    }
    #[inline(never)]
    fn decode_loop_miss(&mut self, block: &[u8], max_list: usize, can_cache: bool, pre_wsig: Option<u64>, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let has_sz = self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE || block.first().is_some_and(|&b| (b & 0xE0) == 0x20);
        let pos = if has_sz { self.decode_leading_size_updates(block).map_err(|e| Self::clear_err(scratch, e))? } else { 0 };
        let (mut pos, mut bpos, mut hpos, mut prov, mut acc, mut req, mut hdr_meta, mut prev_pos, mut last_vpos) =
            (pos, 0usize, 0usize, 0u64, FastReqAcc::new(), EMPTY_FAST_REQ, [0u8; FIELD_BLOCK_INLINE_HDRS], 0usize, 0u16);
        let max_fast_hdrs = [FIELD_BLOCK_INLINE_HDRS, 16].into_iter().find(|&n| FIELD_BLOCK_INLINE_BUF + n * HPACK_ENTRY_OVERHEAD <= max_list).unwrap_or(0);
        let mut list_size = 0usize;
        if max_fast_hdrs > 0 && scratch.slow_dirty {
            scratch.clear();
        }
        if let Some(parts) = (max_fast_hdrs > 0).then(|| scratch.block.inline_parts_mut()).flatten() {
            let (ibuf, ihdrs, mut reads_dyn, mut ins_mask, mut ni_mask, mut prio_val, mut prio_multi) = (parts.buf, parts.headers, false, 0u64, 0u64, SPAN_NONE, false);
            let Self { dynamic, cache, dyn_gen, hash_seed, .. } = self;
            let res: Result<(), H2Error> = (|| {
                while pos < block.len() && hpos < max_fast_hdrs {
                    prev_pos = pos;
                    let (next_pos, nlen, total, meta, mode) = if (block[pos] & 0x80) != 0 && block[pos] != 0x80 {
                        last_vpos = 0;
                        let (idx, step) = decode_int_fast::<7>(block, pos)?;
                        let (total, nlen, meta) = if idx <= STATIC_LEN {
                            let (o, nl, tot, pf, rk) = static_entry_meta(idx);
                            if bpos + tot > FIELD_BLOCK_INLINE_BUF {
                                break;
                            }
                            ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
                            (tot, nl, (pf & 0x0F) | ((rk & 7) << 4))
                        } else {
                            reads_dyn = true;
                            let (padded, off, tot, nl, meta) = dynamic.get_entry_padded(idx - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
                            if bpos + tot > FIELD_BLOCK_INLINE_BUF {
                                break;
                            }
                            copy_short_padded(ibuf, bpos, padded, off, tot);
                            (tot, nl, meta)
                        };
                        (pos + step, nlen, total, meta, 0u8)
                    } else {
                        let Some((next_pos, nlen, total, meta, mode, r_dyn, vpos)) = Self::decode_lit_inline(dynamic, block, pos, ibuf, bpos)? else { break };
                        (reads_dyn, last_vpos, hdr_meta[hpos]) = (reads_dyn | r_dyn, if mode != 2 { vpos } else { 0 }, meta);
                        (next_pos, nlen, total, meta, mode)
                    };
                    let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                    ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                    if hpos < 16 {
                        prov |= pack_prov(meta) << hpos;
                    }
                    let (val_ok, pchar, vb) = ((meta & 7) == 7, (meta & PROV_VALID_PCHAR) != 0, &ibuf[bpos + nlen..bpos + total]);
                    acc.push_field::<true>(&mut req, hpos, (meta >> 4) & 7, nlen as u32, val_span, (val_ok, pchar, pchar && vb.first() == Some(&b'/') && vb.get(1) != Some(&b'/'), false));
                    ni_mask |= ((mode & 1) as u64) << hpos;
                    if (meta & DYN_META_IS_PRIORITY) != 0 {
                        (prio_val, prio_multi) = if prio_val.off == u32::MAX { (val_span, prio_multi) } else { (prio_val, true) };
                    }
                    if mode == 2 {
                        dynamic.arena.insert_packed(&ibuf[bpos..bpos + total], nlen, meta, true);
                        (ins_mask, *dyn_gen) = (ins_mask | (1u64 << hpos), dyn_gen.wrapping_add(1));
                    }
                    (bpos, pos, hpos) = (bpos + total, next_pos, hpos + 1);
                }
                Ok(())
            })();
            if let Err(e) = res {
                return Err(Self::clear_err(scratch, e));
            }
            (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (bpos, hpos, prov);
            (scratch.block_stamp, scratch.static_key, scratch.never_indexed_mask, scratch.priority_val, scratch.priority_multi) = (0, 0, ni_mask, prio_val, prio_multi);
            if pos == block.len() {
                let freq_ok = acc.finish(&mut req, &ibuf[..bpos], hpos);
                (scratch.fast_req, scratch.fast_req_valid, scratch.fast_hdr_len) = (if freq_ok { req } else { EMPTY_FAST_REQ }, freq_ok, hpos as u8);
                if can_cache && !(reads_dyn && ins_mask != 0) {
                    let meta = (*dyn_gen, prov, prio_val, prio_multi, scratch.fast_req);
                    scratch.block_stamp =
                        Self::cache_block_slot((cache, hash_seed), pre_wsig, (block, &ibuf[..bpos], &ihdrs[..hpos], &hdr_meta[..hpos]), meta, (reads_dyn, freq_ok, ni_mask, ins_mask, prev_pos, last_vpos));
                }
                return Ok(());
            }
            list_size = bpos + hpos * HPACK_ENTRY_OVERHEAD;
        } else {
            scratch.clear();
        }
        (scratch.block_stamp, scratch.fast_req_valid, scratch.slow_dirty) = (0, false, true);
        while pos < block.len() {
            pos = self.inspect_hpack_item_len((block, pos), &mut true, &mut 2, &mut list_size, max_list, scratch).and_then(|o| o.ok_or(H2Error::CompressionError)).map_err(|e| Self::clear_err(scratch, e))?;
        }
        Ok(())
    }
}
