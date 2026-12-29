//! RFC 7541 HPACK decoder with HPACK-bomb defense, prefix/tail block caching, and inline-first scratch decoding.

use super::{
    admit_or_init_sig, decode_int, decode_int_fast, eq_block_inline, next_seed64, split_hpack_str_at, static_entry_meta, static_span_header,
    table::{compute_fast_req, DynamicTable, FastReqCache, HeaderBlockScratch, EMPTY_FAST_REQ},
    BLOCK_HDR_MAX, CACHE_RECENT_LEN, CACHE_SETS, CACHE_SLOTS, CACHE_WAYS, DEFAULT_HEADER_TABLE_SIZE, DYN_META_IS_PRIORITY, HPACK_ENTRY_OVERHEAD, NO_REQ_TABLE_SIZE_UPDATE, RK_AUTH, RK_CL, RK_METHOD, RK_OTHER, RK_PATH,
    RK_REG, RK_SCHEME, SPAN_NONE, STATIC_FAST_CAP, STATIC_LEN, STATIC_META_U32, STATIC_PACKED_BUF,
};
use crate::{error::H2Error, sched::next_seed32};
use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};
use marbhttp_header_secure::{
    _swar::hash_bytes_wy,
    binary_http::{
        copy_padded_32, copy_short_inline, copy_short_padded, eq_bytes_swar, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, pack_prov, read_u64_ne, Lru4,
        Lru4ArenaSlot, Lru4SectionArena, StringCodecError, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
    },
    host_valid,
    huffman::{huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    impl_default, Header as SpanHeader, Span,
};

const BLOCK_WIRE_MAX: usize = 4096;
const BLOCK_DEC_MAX: usize = 8192;
const DEC_POOL_MAX: usize = 256 * 1024;
const DEC_AUX_MAX: usize = CACHE_SLOTS * BLOCK_HDR_MAX;
const BF_REQ_VALID: u8 = 1;
const BF_TAIL_REG: u8 = 2;
type VariedWireMatch<'a> = (&'a [u8], bool, bool);

#[derive(Clone, Copy)]
struct FastMetaAcc {
    prov: u64,
    rk_packed: u64,
    max_nl: u16,
    hi_ok: bool,
    hi_cl: Option<usize>,
}

impl FastMetaAcc {
    #[inline(always)]
    const fn new() -> Self {
        Self { prov: 0, rk_packed: 0, max_nl: 0, hi_ok: true, hi_cl: None }
    }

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

static BLOCK_STAMP: AtomicU32 = AtomicU32::new(4);

#[inline(always)]
fn next_block_stamp(seed: u32) -> u64 {
    ((seed as u64) << 32) | (((BLOCK_STAMP.fetch_add(8, Ordering::Relaxed) & !3) | 4) as u64)
}

#[inline(always)]
fn wire_sig(block: &[u8], dyn_gen: u64, seed: u64) -> u64 {
    hash_bytes_wy::<false>(block, seed ^ dyn_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1
}

#[inline]
fn shape_sig(block: &[u8], hpos: usize, hdr_wire_off: &[u16; BLOCK_HDR_MAX], hdr_name_wlen: &[u16; BLOCK_HDR_MAX], dyn_gen: u64, seed: u64) -> u64 {
    let mut h = seed ^ ((hpos as u64) << 40) ^ dyn_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for i in 0..hpos {
        let off = hdr_wire_off[i] as usize;
        let nw = hdr_name_wlen[i] as usize;
        let end = if nw > 0 { (off + nw).min(block.len()) } else { (off + 1).min(block.len()) };
        if off < end {
            h = hash_bytes_wy::<false>(&block[off..end], h);
        }
    }
    h | 1
}

#[inline]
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
fn wire_exact_sig(block: &[u8], seed: u64) -> u64 {
    hash_bytes_wy::<false>(block, seed) | 1
}

#[inline(always)]
fn tail4_bucket(tail4: u32, seed: u64) -> usize {
    (((tail4 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed) >> 58) as usize
}

#[inline(always)]
fn pfx_bucket(pfx: &[u8], seed: u64) -> usize {
    (hash_bytes_wy::<false>(pfx, seed) >> 58) as usize
}

#[inline(always)]
fn copy_hdrs_fast(dst: &mut [SpanHeader; FIELD_BLOCK_INLINE_HDRS], src: &[DecAuxEntry], len: usize) {
    for (d, s) in dst[..len].iter_mut().zip(&src[..len]) {
        *d = s.hdr;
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

#[derive(Clone, Copy, Debug)]
struct DecHdrMeta {
    wire_off: u16,
    name_wlen: u16,
    meta: u8,
    _pad: u8,
}

impl DecHdrMeta {
    const EMPTY: Self = Self { wire_off: 0, name_wlen: 0, meta: 0, _pad: 0 };
}

const WIRE_INLINE_MAX: usize = 192;

#[cold]
#[inline(never)]
fn wire_tail4_short(b: &[u8]) -> u32 {
    b[b.len() - 1] as u32
}

#[inline(always)]
fn wire_tail4(b: &[u8]) -> u32 {
    if let Some(&c) = b.last_chunk::<4>() {
        u32::from_ne_bytes(c)
    } else {
        wire_tail4_short(b)
    }
}

#[derive(Clone, Copy, Debug)]
struct DecAuxEntry {
    hdr: SpanHeader,
    meta: DecHdrMeta,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct BlockSlot {
    stamp: u64,
    dyn_gen: u64,
    dyn_gen_mask: u64,
    ins_mask: u64,
    wire_sig: u64,
    list_size: u32,
    wire_tail4: u32,
    wire_len: u16,
    tail_vpos: u16,
    tail_vstart: u16,
    dec_len: u16,
    wire_off: u16,
    hdr_len: u8,
    meta_len: u8,
    flags: u8,
    _cl0_pad: [u8; 3],
    never_indexed_mask: u64,
    prov: u64,
    rk_packed: u64,
    priority_val: Span,
    fast_req: FastReqCache,
    buf_off: u32,
    buf_len: u16,
    aux_off: u16,
    max_name_len: u16,
}

const _: () = {
    assert!(core::mem::offset_of!(BlockSlot, wire_len) < 64);
    assert!(core::mem::offset_of!(BlockSlot, tail_vpos) < 64);
    assert!(core::mem::offset_of!(BlockSlot, wire_tail4) < 64);
};

impl BlockSlot {
    const EMPTY: Self = Self {
        stamp: 0,
        dyn_gen: 0,
        dyn_gen_mask: 0,
        ins_mask: 0,
        wire_sig: 0,
        list_size: 0,
        wire_tail4: 0,
        wire_len: 0,
        tail_vpos: 0,
        tail_vstart: 0,
        dec_len: 0,
        wire_off: 0,
        hdr_len: 0,
        meta_len: 0,
        flags: 0,
        _cl0_pad: [0; 3],
        never_indexed_mask: 0,
        prov: 0,
        rk_packed: 0,
        priority_val: SPAN_NONE,
        fast_req: EMPTY_FAST_REQ,
        buf_off: 0,
        buf_len: 0,
        aux_off: 0,
        max_name_len: 0,
    };

    #[inline(always)]
    fn is_inline_sized(&self) -> bool {
        (self.dec_len as usize) <= FIELD_BLOCK_INLINE_BUF && (self.hdr_len as usize) <= FIELD_BLOCK_INLINE_HDRS
    }
}

impl Lru4ArenaSlot for BlockSlot {
    const EMPTY: Self = Self::EMPTY;

    #[inline(always)]
    fn is_live(&self) -> bool {
        self.wire_len != 0
    }

    #[inline(always)]
    fn invalidate(&mut self) {
        self.wire_len = 0;
    }

    #[inline(always)]
    fn buf_span(&self) -> (usize, usize) {
        (self.buf_off as usize, self.buf_len as usize)
    }

    #[inline(always)]
    fn aux_span(&self) -> (usize, usize) {
        (self.aux_off as usize, self.hdr_len as usize)
    }

    #[inline(always)]
    fn set_buf_off(&mut self, new_off: usize) {
        self.buf_off = new_off as u32;
    }

    #[inline(always)]
    fn set_aux_off(&mut self, new_off: usize) {
        self.aux_off = new_off as u16;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct MruHdr {
    stamp: u64,
    dyn_gen: u64,
    dyn_gen_mask: u64,
    ins_mask: u64,
    list_size: u32,
    wire_len: u16,
    tail_vpos: u16,
    slot_idx: u8,
    _pad: [u8; 7],
}

impl MruHdr {
    const EMPTY: Self = Self { stamp: 0, dyn_gen: 0, dyn_gen_mask: 0, ins_mask: 0, list_size: 0, wire_len: 0, tail_vpos: 0, slot_idx: 0, _pad: [0; 7] };
}

#[derive(Clone, Debug)]
#[repr(C)]
struct DecCache {
    mru: MruHdr,
    last_replace_gen: u64,
    last_replace_key: u64,
    mru_wire: [u8; WIRE_INLINE_MAX],
    seed: u32,
    arena: Lru4SectionArena<BlockSlot, DecAuxEntry, CACHE_SETS, CACHE_SLOTS>,
    tags: [u16; CACHE_SLOTS],
    tail4_idx: [u8; CACHE_SLOTS],
    pfx16_idx: [u8; CACHE_SLOTS],
    pfx8_idx: [u8; CACHE_SLOTS],
    recent_exact: [u16; CACHE_RECENT_LEN],
    recent_shape: [u16; CACHE_RECENT_LEN],
}

impl DecCache {
    #[cold]
    #[inline(never)]
    fn alloc_boxed(seed: u32) -> Box<Self> {
        Box::new(Self {
            mru: MruHdr::EMPTY,
            last_replace_gen: u64::MAX,
            last_replace_key: 0,
            mru_wire: [0; WIRE_INLINE_MAX],
            seed,
            arena: Lru4SectionArena::new(),
            tags: [0; CACHE_SLOTS],
            tail4_idx: [0; CACHE_SLOTS],
            pfx16_idx: [0; CACHE_SLOTS],
            pfx8_idx: [0; CACHE_SLOTS],
            recent_exact: [0; CACHE_RECENT_LEN],
            recent_shape: [0; CACHE_RECENT_LEN],
        })
    }

    #[inline(always)]
    fn set_mru(&mut self, slot_idx: usize) {
        let slot = &self.arena.slots[slot_idx];
        self.mru = MruHdr {
            stamp: slot.stamp,
            dyn_gen: slot.dyn_gen,
            dyn_gen_mask: slot.dyn_gen_mask,
            ins_mask: slot.ins_mask,
            list_size: slot.list_size,
            wire_len: slot.wire_len,
            tail_vpos: slot.tail_vpos,
            slot_idx: slot_idx as u8,
            _pad: [0; 7],
        };
        let wl = slot.wire_len as usize;
        if wl <= WIRE_INLINE_MAX {
            let off = (slot.buf_off as usize) + (slot.wire_off as usize);
            self.mru_wire[..wl].copy_from_slice(&self.arena.buf[off..off + wl]);
        }
    }

    #[inline(always)]
    fn slot_buf(&self, slot: &BlockSlot) -> &[u8] {
        let off = slot.buf_off as usize;
        &self.arena.buf[off..off + slot.buf_len as usize]
    }

    #[inline(always)]
    fn slot_dec(&self, slot: &BlockSlot) -> &[u8] {
        let off = slot.buf_off as usize;
        &self.arena.buf[off..off + slot.dec_len as usize]
    }

    #[inline(always)]
    fn slot_wire<'a>(&'a self, slot: &'a BlockSlot) -> &'a [u8] {
        let off = (slot.buf_off as usize) + (slot.wire_off as usize);
        &self.arena.buf[off..off + slot.wire_len as usize]
    }

    #[inline(always)]
    fn slot_aux(&self, slot: &BlockSlot, len: usize) -> &[DecAuxEntry] {
        let off = slot.aux_off as usize;
        &self.arena.aux[off..off + len]
    }

    #[inline]
    fn clear_slots(&mut self, reset_meta: bool) {
        for s in self.arena.slots.iter_mut() {
            s.invalidate();
        }
        self.tags.fill(0);
        self.tail4_idx.fill(0);
        self.pfx16_idx.fill(0);
        self.pfx8_idx.fill(0);
        self.arena.buf.clear();
        self.arena.aux.clear();
        self.mru = MruHdr::EMPTY;
        if reset_meta {
            self.arena.orders = [Lru4::INIT; CACHE_SETS];
            (self.last_replace_gen, self.last_replace_key) = (u64::MAX, 0);
            self.recent_exact.fill(0);
            self.recent_shape.fill(0);
        }
    }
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
    protocol_max_table_size: usize,
    required_table_size_update: usize,
    dyn_gen: u64,
    last_dec_sig: u64,
    hash_seed: u64,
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
        Self { dynamic: DynamicTable::new(protocol_max_table_size), protocol_max_table_size, required_table_size_update: NO_REQ_TABLE_SIZE_UPDATE, dyn_gen: 0, last_dec_sig: 0, hash_seed: 0, cache: None }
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
        if !self.dynamic.is_empty() {
            self.dynamic.arena.clear();
        }
        if self.dynamic.max_size() != protocol_max_table_size {
            self.dynamic.set_max_size(protocol_max_table_size);
        }
        self.protocol_max_table_size = protocol_max_table_size;
        self.required_table_size_update = NO_REQ_TABLE_SIZE_UPDATE;
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        self.last_dec_sig = 0;
        if let Some(c) = self.cache.as_deref_mut() {
            c.clear_slots(true);
        }
    }

    /// Updates the protocol-negotiated `SETTINGS_HEADER_TABLE_SIZE` upper bound, enforcing RFC 7541 §4.2's mandatory size update when reduced.
    #[inline]
    pub fn set_protocol_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_table_size = max_size;
        if max_size < self.dynamic.max_size() {
            self.dynamic.set_max_size(max_size);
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
        slot.insert(DecCache::alloc_boxed(seed))
    }

    #[inline]
    fn replay_block_inserts(dynamic: &mut DynamicTable, cache: &DecCache, slot: &BlockSlot) -> bool {
        let (max_sz, mut mask) = (dynamic.max_size(), slot.ins_mask);
        if max_sz == 0 {
            dynamic.arena.clear();
            return true;
        }
        let hl = slot.hdr_len as usize;
        let aux = cache.slot_aux(slot, hl);
        let dec = cache.slot_dec(slot);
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
            let (h, meta) = (aux[i].hdr, aux[i].meta.meta);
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

    #[inline(always)]
    fn finish_lit_value(
        block: &[u8], (pos, vpos): (usize, usize), (nlen, name_prov, rk, is_prio, mode, r_dyn): (usize, u8, u8, bool, u8, bool), ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize,
    ) -> Result<Option<LitMiss>, H2Error> {
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        let vstart = bpos + nlen;
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, ibuf, vstart)? else { return Ok(None) };
        let (v_ok, p_ok) = classify_lit_value(rk, &ibuf[vstart..vstart + vlen], vf, v_huff);
        let nwlen = u16::try_from(vpos.saturating_sub(pos)).unwrap_or(0);
        Ok(Some((next_pos, nlen, nlen + vlen, pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio), mode, r_dyn, nwlen)))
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
        Self::finish_lit_value(block, (pos, vpos), (nlen, name_prov, rk, is_prio, mode, r_dyn), ibuf, bpos)
    }

    #[inline(always)]
    fn decode_lit_inline(dynamic: &DynamicTable, block: &[u8], pos: usize, ibuf: &mut [u8; FIELD_BLOCK_INLINE_BUF + FIELD_BLOCK_INLINE_PAD], bpos: usize) -> Result<Option<LitMiss>, H2Error> {
        let Some((index, vpos, mode)) = decode_lit_prefix(block, pos)? else { return Ok(None) };
        if index.wrapping_sub(1) < STATIC_LEN {
            let (o, nlen, _, pf, raw_rk) = static_entry_meta(index);
            if bpos + nlen > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            ibuf[bpos..bpos + 32].copy_from_slice(&STATIC_PACKED_BUF[o..o + 32]);
            let (name_prov, rk) = (pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), if raw_rk.wrapping_sub(1) < 2 { RK_OTHER } else { raw_rk });
            return Self::finish_lit_value(block, (pos, vpos), (nlen, name_prov, rk, false, mode, false), ibuf, bpos);
        }
        Self::decode_lit_other_inline(dynamic, block, (pos, vpos), index, mode, ibuf, bpos)
    }

    #[inline(always)]
    fn decode_indexed_nonzero(&self, index: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(usize, u8, u8), H2Error> {
        let (padded, off, total, nlen, meta, rk) = if index <= STATIC_LEN {
            let (off, nlen, total, pf, rk) = static_entry_meta(index);
            (&STATIC_PACKED_BUF[..], off, total, nlen, pf, rk)
        } else {
            let (padded, off, total, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
            (padded, off, total, nlen, meta, (meta >> 4) & 7)
        };
        *list_size = list_size.saturating_add(total + HPACK_ENTRY_OVERHEAD);
        ensure!(*list_size <= max_list, H2Error::HeaderListTooLarge);
        scratch.block.push_packed_pair_padded(padded, off, total, nlen, meta & 0x0F);
        if (meta & DYN_META_IS_PRIORITY) != 0
            && let Some(h) = scratch.block.headers().last()
        {
            record_priority_span(&mut scratch.priority_val, h.value);
        }
        Ok((nlen, meta & 0x0F, rk))
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    #[inline(always)]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let (max_list, len) = (max_header_list_size.min(u32::MAX as usize), block.len());
        if len.wrapping_sub(1) < STATIC_FAST_CAP && (scratch.static_len != 0 || self.cache.is_none()) && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && max_list >= STATIC_FAST_CAP * 60 {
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
            self.dynamic.set_max_size(new_max);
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
    fn insert_dyn_cold(dynamic: &mut DynamicTable, dyn_gen: &mut u64, buf: &[u8], name_span: Span, val_span: Span, packed: u32) {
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
            dynamic.arena.insert_packed(&buf[s..s + (name_span.len + val_span.len) as usize], name_span.len as usize, meta, true);
        } else {
            dynamic.insert_with_meta(nb, vb, meta);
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
    fn copy_block_slot(cache: &DecCache, slot: &BlockSlot, scratch: &mut HeaderBlockScratch) {
        let (dl, hl) = (slot.dec_len as usize, slot.hdr_len as usize);
        let sbuf = cache.slot_buf(slot);
        let saux = cache.slot_aux(slot, hl);
        if slot.is_inline_sized() {
            let Some(parts) = scratch.prepare_inline() else { return };
            copy_padded_32(parts.buf, sbuf, dl);
            copy_hdrs_fast(parts.headers, saux, hl);
            (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (dl, hl, slot.prov);
            (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len, scratch.fast_req, scratch.fast_req_valid) =
                (slot.stamp, 0, slot.priority_val, slot.never_indexed_mask, slot.max_name_len, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0);
            (scratch.lazy_flags, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl) = (0, 0, 0, u8::MAX);
        } else {
            scratch.clear();
            scratch.block.prepare_heap_with_reserved(dl, hl, 0);
            let (hbuf, hhdrs) = scratch.h2c_heap_parts_mut();
            hbuf.extend_from_slice(&sbuf[..dl]);
            for a in saux {
                hhdrs.push(a.hdr);
            }
            (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len, scratch.fast_req, scratch.fast_req_valid, scratch.slow_dirty) =
                (slot.stamp, 0, slot.priority_val, slot.never_indexed_mask, slot.max_name_len, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0, true);
        }
    }

    #[cold]
    #[inline(never)]
    fn replay_block_slot(&mut self, slot_idx: usize, rkey: u64) {
        let Self { dynamic, cache, dyn_gen, .. } = self;
        let Some(dc) = cache.as_deref_mut() else { return };
        let evicted = Self::replay_block_inserts(dynamic, dc, &dc.arena.slots[slot_idx]);
        *dyn_gen = dyn_gen.wrapping_add(1);
        if evicted {
            (dc.last_replace_gen, dc.last_replace_key) = (*dyn_gen, rkey);
        }
    }

    #[inline(always)]
    fn try_decode_tail_fast(cache: &DecCache, slot: &BlockSlot, block: &[u8], tv: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        if (slot.flags & BF_TAIL_REG) != 0 && (scratch.block_stamp & !3) == slot.stamp && ((slot.flags & BF_REQ_VALID) == 0 || scratch.fast_req_valid) {
            let lb = block[tv];
            let raw_len = (lb & 0x7F) as usize;
            if raw_len < 127 && tv + 1 + raw_len == block.len() {
                let (raw_v, v_huff) = (&block[tv + 1..], (lb & 0x80) != 0);
                let hl = slot.hdr_len as usize;
                let k = hl - 1;
                let vstart = slot.tail_vstart as usize;
                if let Some(parts) = scratch.block.try_inline_parts_mut() {
                    let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)? else {
                        scratch.clear_cold();
                        return Ok(false);
                    };
                    let new_bpos = vstart + vlen;
                    if new_bpos + hl * HPACK_ENTRY_OVERHEAD <= max_list && ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(&parts.buf[vstart..new_bpos]))) {
                        parts.headers[k].value.len = vlen as u32;
                        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (new_bpos, hl, slot.prov);
                        scratch.block_stamp = slot.stamp | 1;
                        scratch.fast_req.dec_len = new_bpos as u16;
                        return Ok(true);
                    }
                    scratch.clear_cold();
                }
            }
        }
        Self::try_decode_varied_at(cache, slot, block, (slot.hdr_len - 1) as usize, tv, max_list, scratch)
    }

    #[inline(always)]
    fn classify_varied_meta(slot: &BlockSlot, saux: &[DecAuxEntry], k: usize, vb: &[u8], new_bpos: usize, vf: u8, v_huff: bool) -> (u8, u64, bool) {
        let tmeta = saux[k].meta.meta;
        let rk = (tmeta >> 4) & 7;
        let (v_ok, p_ok) = if rk == RK_REG { ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(vb)), false) } else { classify_lit_value(rk, vb, vf, v_huff) };
        let meta = (tmeta & !(2 | 8)) | (u8::from(v_ok) << 1) | (u8::from(p_ok) << 3);
        let prov = if k < 16 { (slot.prov & !(0x0001_0001_0001_0001u64 << k)) | (pack_prov(meta) << k) } else { slot.prov };
        let fast_ok = (slot.flags & BF_REQ_VALID) != 0
            && new_bpos <= u16::MAX as usize
            && match rk {
                RK_REG => k >= 4 && v_ok && (tmeta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN)) == (PROV_VALID_NAME | PROV_NON_FORBIDDEN),
                RK_PATH => p_ok && vb.first() == Some(&b'/') && vb.get(1) != Some(&b'/'),
                RK_AUTH => p_ok,
                _ => false,
            };
        (meta, prov, fast_ok)
    }

    #[inline(always)]
    fn finish_varied_meta(
        slot: &BlockSlot, (vstart, suf_dec_start, new_bpos, is_tail, same_prefix, use_inline): (usize, usize, usize, bool, bool, bool), (meta, prov, fast_ok): (u8, u64, bool), val_span: Span, delta: i32,
        scratch: &mut HeaderBlockScratch,
    ) {
        let rk = (meta >> 4) & 7;
        let mut prio_val = slot.priority_val;
        if (meta & DYN_META_IS_PRIORITY) != 0 {
            if prio_val.off == u32::MAX || prio_val.off == (vstart as u32) {
                prio_val = val_span;
            }
        } else if !is_tail && prio_val.off != u32::MAX && prio_val.off >= suf_dec_start as u32 {
            prio_val.off = (prio_val.off as i32 + delta) as u32;
        }
        (scratch.block_stamp, scratch.static_len, scratch.priority_val, scratch.never_indexed_mask, scratch.max_name_len) =
            (if is_tail && use_inline { slot.stamp | 1 } else { 0 }, 0, prio_val, slot.never_indexed_mask, slot.max_name_len);
        if fast_ok {
            if !same_prefix || !scratch.fast_req_valid {
                let mut fr = slot.fast_req;
                if delta != 0 && !is_tail {
                    for s in [&mut fr.method, &mut fr.scheme, &mut fr.authority, &mut fr.path] {
                        if s.off >= suf_dec_start as u32 {
                            s.off = (s.off as i32 + delta) as u32;
                        }
                    }
                }
                (scratch.fast_req, scratch.fast_req_valid, scratch.lazy_flags) = (fr, true, 0);
            }
            if rk == RK_PATH {
                scratch.fast_req.path = val_span;
            } else if rk == RK_AUTH {
                scratch.fast_req.authority = val_span;
            }
            scratch.fast_req.dec_len = new_bpos as u16;
        } else if (slot.hdr_len as usize) <= 16 {
            (scratch.fast_req_valid, scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl, scratch.lazy_flags) = (false, slot.rk_packed, prov, u8::MAX, 3);
        } else {
            scratch.reset_fast_meta();
        }
    }

    #[inline(always)]
    fn verify_varied_wire<'a>(cache: &DecCache, slot: &BlockSlot, saux: &[DecAuxEntry], block: &'a [u8], k: usize, vpos: usize) -> Result<Option<VariedWireMatch<'a>>, H2Error> {
        let (hl, slen, blen) = (slot.hdr_len as usize, slot.wire_len as usize, block.len());
        let (raw_v, next_pos, v_huff) = split_hpack_str_at(block, vpos)?;
        let is_tail = k + 1 == hl;
        if is_tail {
            if next_pos != blen {
                return Ok(None);
            }
        } else {
            let slot_suf_off = saux[k + 1].meta.wire_off as usize;
            let suf_wlen = slen - slot_suf_off;
            if blen != next_pos + suf_wlen || (suf_wlen > 0 && !eq_bytes_swar(&cache.slot_wire(slot)[slot_suf_off..slen], &block[next_pos..])) {
                return Ok(None);
            }
        }
        Ok(Some((raw_v, v_huff, is_tail)))
    }

    #[inline(always)]
    fn shift_varied_spans(hdrs: &mut [SpanHeader], k: usize, vstart: usize, vlen: usize, old_vlen: usize, is_tail: bool) -> (Span, i32) {
        let val_span = Span { off: vstart as u32, len: vlen as u32 };
        hdrs[k].value = val_span;
        let delta = (vlen as i32) - (old_vlen as i32);
        if !is_tail && delta != 0 {
            for h in &mut hdrs[k + 1..] {
                h.name.off = (h.name.off as i32 + delta) as u32;
                h.value.off = (h.value.off as i32 + delta) as u32;
            }
        }
        (val_span, delta)
    }

    #[cold]
    #[inline(never)]
    fn try_decode_varied_heap_verified(
        cache: &DecCache, slot: &BlockSlot, (k, raw_v, v_huff, is_tail): (usize, &[u8], bool, bool), pre_decoded: Option<(&[u8], u8)>, max_list: usize, scratch: &mut HeaderBlockScratch,
    ) -> Result<bool, H2Error> {
        let hl = slot.hdr_len as usize;
        let saux = cache.slot_aux(slot, hl);
        let sbuf = cache.slot_buf(slot);
        let old_h = saux[k].hdr;
        let (vstart, old_vlen) = (old_h.value.off as usize, old_h.value.len as usize);
        let suf_dec_start = vstart + old_vlen;
        let suf_dec_len = (slot.dec_len as usize) - suf_dec_start;
        let fixed_dec = vstart + suf_dec_len;
        let list_base = fixed_dec + hl * HPACK_ENTRY_OVERHEAD;
        if list_base > max_list || fixed_dec > BLOCK_DEC_MAX {
            return Ok(false);
        }
        let max_vlen = (max_list - list_base).min(BLOCK_DEC_MAX - fixed_dec);
        let est_vlen = if let Some((pv, _)) = pre_decoded {
            if pv.len() > max_vlen {
                return Ok(false);
            }
            pv.len()
        } else if v_huff {
            raw_v.len().saturating_mul(2).min(max_vlen)
        } else {
            if raw_v.len() > max_vlen {
                return Ok(false);
            }
            raw_v.len()
        };
        scratch.clear();
        scratch.block.prepare_heap_with_reserved(fixed_dec + est_vlen, hl, 0);
        let (hbuf, hhdrs) = scratch.h2c_heap_parts_mut();
        hbuf.extend_from_slice(&sbuf[..vstart]);
        let (vlen, vf) = if let Some((pv, f)) = pre_decoded {
            hbuf.extend_from_slice(pv);
            (pv.len(), f)
        } else if v_huff && !raw_v.is_empty() {
            let start = hbuf.len();
            let room = raw_v.len().saturating_mul(2).min(max_vlen);
            hbuf.resize(start + room, 0);
            match huffman_decode_into_slice_checked(raw_v, &mut hbuf[start..start + room]) {
                Ok((vl, f)) => {
                    hbuf.truncate(start + vl);
                    (vl, f)
                }
                Err(HuffmanError::OutputTooLarge) => {
                    scratch.clear();
                    return Ok(false);
                }
                Err(_) => {
                    scratch.clear();
                    return Err(H2Error::InvalidHuffman);
                }
            }
        } else {
            hbuf.extend_from_slice(raw_v);
            (raw_v.len(), if v_huff { HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR } else { 0 })
        };
        let new_suf_start = vstart + vlen;
        let new_bpos = new_suf_start + suf_dec_len;
        if !is_tail && suf_dec_len > 0 {
            hbuf.extend_from_slice(&sbuf[suf_dec_start..slot.dec_len as usize]);
        }
        for a in saux {
            hhdrs.push(a.hdr);
        }
        let (val_span, delta) = Self::shift_varied_spans(&mut hhdrs[..hl], k, vstart, vlen, old_vlen, is_tail);
        let classified = Self::classify_varied_meta(slot, saux, k, &hbuf[vstart..new_suf_start], new_bpos, vf, v_huff);
        scratch.slow_dirty = true;
        Self::finish_varied_meta(slot, (vstart, suf_dec_start, new_bpos, is_tail, false, false), classified, val_span, delta, scratch);
        Ok(true)
    }

    #[cold]
    #[inline(never)]
    fn try_decode_varied_heap(cache: &DecCache, slot: &BlockSlot, block: &[u8], k: usize, vpos: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let hl = slot.hdr_len as usize;
        if hl == 0 || hl > BLOCK_HDR_MAX || (slot.meta_len as usize) < hl {
            return Ok(false);
        }
        let saux = cache.slot_aux(slot, hl);
        let Some((raw_v, v_huff, is_tail)) = Self::verify_varied_wire(cache, slot, saux, block, k, vpos)? else {
            return Ok(false);
        };
        Self::try_decode_varied_heap_verified(cache, slot, (k, raw_v, v_huff, is_tail), None, max_list, scratch)
    }

    #[inline(never)]
    fn try_decode_varied_at(cache: &DecCache, slot: &BlockSlot, block: &[u8], k: usize, vpos: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        if !slot.is_inline_sized() {
            return Self::try_decode_varied_heap(cache, slot, block, k, vpos, max_list, scratch);
        }
        let hl = slot.hdr_len as usize;
        let saux = cache.slot_aux(slot, hl);
        let sbuf = cache.slot_buf(slot);
        let Some((raw_v, v_huff, is_tail)) = Self::verify_varied_wire(cache, slot, saux, block, k, vpos)? else {
            return Ok(false);
        };
        let old_h = saux[k].hdr;
        let (vstart, old_vlen) = (old_h.value.off as usize, old_h.value.len as usize);
        if vstart > FIELD_BLOCK_INLINE_BUF {
            return Ok(false);
        }
        let suf_dec_start = vstart + old_vlen;
        let suf_dec_len = (slot.dec_len as usize) - suf_dec_start;
        let same_prefix = is_tail && slot.stamp != 0 && (scratch.block_stamp & !3) == slot.stamp && !scratch.slow_dirty && scratch.block.len() <= FIELD_BLOCK_INLINE_HDRS;
        let Some(parts) = scratch.prepare_inline() else { return Ok(false) };
        if !same_prefix {
            copy_padded_32(parts.buf, sbuf, vstart);
            copy_hdrs_fast(parts.headers, saux, hl);
        }
        let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)? else {
            return Self::try_decode_varied_heap_verified(cache, slot, (k, raw_v, v_huff, is_tail), None, max_list, scratch);
        };
        let new_suf_start = vstart + vlen;
        let new_bpos = new_suf_start + suf_dec_len;
        if new_bpos > FIELD_BLOCK_INLINE_BUF {
            return Self::spill_varied_decoded_to_heap(cache, slot, (k, raw_v, v_huff, is_tail), (vstart, new_suf_start, vf), max_list, scratch);
        }
        if new_bpos + hl * HPACK_ENTRY_OVERHEAD > max_list {
            scratch.clear_cold();
            return Ok(false);
        }
        if !is_tail && suf_dec_len > 0 {
            copy_short_inline(&mut parts.buf[new_suf_start..new_bpos], &sbuf[suf_dec_start..slot.dec_len as usize]);
        }
        let (val_span, delta) = Self::shift_varied_spans(&mut parts.headers[..hl], k, vstart, vlen, old_vlen, is_tail);
        let classified = Self::classify_varied_meta(slot, saux, k, &parts.buf[vstart..new_suf_start], new_bpos, vf, v_huff);
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (new_bpos, hl, classified.1);
        Self::finish_varied_meta(slot, (vstart, suf_dec_start, new_bpos, is_tail, same_prefix, true), classified, val_span, delta, scratch);
        Ok(true)
    }

    #[cold]
    #[inline(never)]
    fn spill_varied_decoded_to_heap(
        cache: &DecCache, slot: &BlockSlot, (k, raw_v, v_huff, is_tail): (usize, &[u8], bool, bool), (vstart, new_suf_start, vf): (usize, usize, u8), max_list: usize, scratch: &mut HeaderBlockScratch,
    ) -> Result<bool, H2Error> {
        let vlen = new_suf_start - vstart;
        let mut stack = [0u8; FIELD_BLOCK_INLINE_BUF];
        if let Some(parts) = scratch.h2c_try_inline_parts_mut() {
            stack[..vlen].copy_from_slice(&parts.buf[vstart..new_suf_start]);
            return Self::try_decode_varied_heap_verified(cache, slot, (k, raw_v, v_huff, is_tail), Some((&stack[..vlen], vf)), max_list, scratch);
        }
        Self::try_decode_varied_heap_verified(cache, slot, (k, raw_v, v_huff, is_tail), None, max_list, scratch)
    }

    #[inline(never)]
    fn try_decode_prefix_mid_suffix(cache: &DecCache, slot: &BlockSlot, block: &[u8], diff_pos: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let hl = slot.hdr_len as usize;
        if (slot.meta_len as usize) < hl {
            return Ok(false);
        }
        let saux = cache.slot_aux(slot, hl);
        let blen = block.len();
        let mut k = 0usize;
        while k + 1 < hl && (saux[k + 1].meta.wire_off as usize) <= diff_pos {
            k += 1;
        }
        let m = saux[k].meta;
        let nwlen = m.name_wlen as usize;
        let vpos = (m.wire_off as usize) + nwlen;
        if nwlen == 0 || diff_pos < vpos || vpos >= blen {
            return Ok(false);
        }
        Self::try_decode_varied_at(cache, slot, block, k, vpos, max_list, scratch)
    }

    #[inline(always)]
    fn finish_slot_hit(&mut self, slot_idx: usize, scratch: &mut HeaderBlockScratch) {
        let Some(cache) = self.cache.as_deref_mut() else { return };
        let slot = &cache.arena.slots[slot_idx];
        let (stamp, need_replay) = (slot.stamp, slot.ins_mask != 0 && ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ slot.stamp)) != 0);
        if scratch.block_stamp != stamp {
            Self::copy_block_slot(cache, slot, scratch);
        }
        cache.set_mru(slot_idx);
        if need_replay {
            self.replay_block_slot(slot_idx, stamp);
        }
    }

    #[inline(always)]
    fn try_varied_candidate(cache: &DecCache, slot_idx: usize, is_mru: bool, block: &[u8], (b0, btail4, dyn_gen, max_list): (u8, u32, u64, usize), scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let slot = &cache.arena.slots[slot_idx];
        let (len, slen) = (block.len(), slot.wire_len as usize);
        if slen == 0 || slot.ins_mask != 0 || slot.hdr_len < 2 || slot.meta_len < slot.hdr_len || ((slot.dyn_gen ^ dyn_gen) & slot.dyn_gen_mask) != 0 {
            return Ok(false);
        }
        let wire = cache.slot_wire(slot);
        if wire[0] != b0 && slot.wire_tail4 != btail4 {
            return Ok(false);
        }
        let diff_pos = first_diff_pos(wire, block);
        let tv = slot.tail_vpos as usize;
        if tv > 0 && len > tv && diff_pos >= tv {
            if is_mru && len <= WIRE_INLINE_MAX && tv <= WIRE_INLINE_MAX {
                return Ok(false);
            }
            Self::try_decode_tail_fast(cache, slot, block, tv, max_list, scratch)
        } else {
            Self::try_decode_prefix_mid_suffix(cache, slot, block, diff_pos, max_list, scratch)
        }
    }

    #[inline(never)]
    fn decode_loop_other_slots(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(cache) = self.cache.as_deref_mut() {
            let seed = if self.hash_seed != 0 { self.hash_seed } else { (cache.seed as u64) | 1 };
            let wsig = wire_exact_sig(block, seed);
            let set = Lru4SectionArena::<BlockSlot, DecAuxEntry, CACHE_SETS, CACHE_SLOTS>::set_of(wsig);
            let tag = (wsig as u16) | 1;
            let base = set * CACHE_WAYS;
            let wt = &cache.tags[base..base + CACHE_WAYS];
            if wt[0] == tag || wt[1] == tag || wt[2] == tag || wt[3] == tag {
                for ord in 0..CACHE_WAYS {
                    let idx = cache.arena.slot_idx(set, ord);
                    if cache.tags[idx] != tag {
                        continue;
                    }
                    let slot = &cache.arena.slots[idx];
                    if (slot.wire_len as usize) == len
                        && slot.wire_sig == wsig
                        && ((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask) == 0
                        && max_list >= (slot.list_size as usize)
                        && eq_bytes_swar(cache.slot_wire(slot), block)
                    {
                        cache.arena.promote(set, ord);
                        self.finish_slot_hit(idx, scratch);
                        return Ok(());
                    }
                }
            }
            if self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20 {
                let (b0, btail4) = (block[0], wire_tail4(block));
                let mru_idx = (cache.mru.slot_idx as usize) & (CACHE_SLOTS - 1);
                let mut cands = [u8::MAX; 4];
                let mut nc = 0usize;
                cands[nc] = mru_idx as u8;
                nc += 1;
                let t4 = cache.tail4_idx[tail4_bucket(btail4, seed)];
                if t4 != 0 && !cands[..nc].contains(&(t4 - 1)) {
                    cands[nc] = t4 - 1;
                    nc += 1;
                }
                if len >= 16 {
                    let p16 = cache.pfx16_idx[pfx_bucket(&block[..16], seed)];
                    if p16 != 0 && !cands[..nc].contains(&(p16 - 1)) {
                        cands[nc] = p16 - 1;
                        nc += 1;
                    }
                }
                if len >= 8 {
                    let p8 = cache.pfx8_idx[pfx_bucket(&block[..8], seed)];
                    if p8 != 0 && !cands[..nc].contains(&(p8 - 1)) {
                        cands[nc] = p8 - 1;
                        nc += 1;
                    }
                }
                for &ci in &cands[..nc] {
                    let idx = ci as usize;
                    match Self::try_varied_candidate(cache, idx, idx == mru_idx, block, (b0, btail4, self.dyn_gen, max_list), scratch) {
                        Ok(true) => {
                            cache.set_mru(idx);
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

    #[cold]
    #[inline(never)]
    fn decode_loop_large_exact(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> bool {
        let len = block.len();
        let Some(cache) = self.cache.as_deref() else { return false };
        let mru_idx = (cache.mru.slot_idx as usize) & (CACHE_SLOTS - 1);
        let slot = &cache.arena.slots[mru_idx];
        if ((slot.dyn_gen ^ self.dyn_gen) & slot.dyn_gen_mask) != 0 || (slot.wire_len as usize) != len || slot.wire_tail4 != wire_tail4(block) || max_list < (slot.list_size as usize) {
            return false;
        }
        if !eq_bytes_swar(cache.slot_wire(slot), block) {
            return false;
        }
        self.finish_slot_hit(mru_idx, scratch);
        true
    }

    #[inline(always)]
    fn eq_wire_inline(wire_inline: &[u8; WIRE_INLINE_MAX], block: &[u8], len: usize) -> bool {
        eq_block_inline(&wire_inline[..len], &block[..len])
    }

    #[inline(always)]
    fn decode_loop(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(cache) = self.cache.as_deref() {
            if len.wrapping_sub(1) < WIRE_INLINE_MAX {
                let m = &cache.mru;
                if ((m.dyn_gen ^ self.dyn_gen) & m.dyn_gen_mask) == 0 {
                    if (m.wire_len as usize) == len && max_list >= (m.list_size as usize) && Self::eq_wire_inline(&cache.mru_wire, block, len) {
                        let mru_idx = (m.slot_idx as usize) & (CACHE_SLOTS - 1);
                        if scratch.block_stamp != m.stamp {
                            Self::copy_block_slot(cache, &cache.arena.slots[mru_idx], scratch);
                        }
                        if m.ins_mask != 0 && ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ m.stamp)) != 0 {
                            let stamp = m.stamp;
                            self.replay_block_slot(mru_idx, stamp);
                        }
                        return Ok(());
                    }
                    let tv = m.tail_vpos as usize;
                    if tv > 0 && len > tv && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && Self::eq_wire_inline(&cache.mru_wire, block, tv) {
                        let mru_idx = (m.slot_idx as usize) & (CACHE_SLOTS - 1);
                        match Self::try_decode_tail_fast(cache, &cache.arena.slots[mru_idx], block, tv, max_list, scratch) {
                            Ok(true) => return Ok(()),
                            Ok(false) => {}
                            Err(e) => return Err(Self::clear_err(scratch, e)),
                        }
                    }
                }
                return self.decode_loop_other_slots(block, max_list, scratch);
            } else if len.wrapping_sub(1) < BLOCK_WIRE_MAX {
                if self.decode_loop_large_exact(block, max_list, scratch) {
                    return Ok(());
                }
                return self.decode_loop_other_slots(block, max_list, scratch);
            }
        }
        self.decode_loop_miss(block, max_list, len.wrapping_sub(1) < BLOCK_WIRE_MAX && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, scratch)
    }

    #[cold]
    #[inline(never)]
    fn cache_block_slot(
        cache: &mut Option<Box<DecCache>>, hash_seed: u64, (block, ibuf, ihdrs): (&[u8], &[u8], &[SpanHeader]), (dyn_gen, prov, rk_packed, prio_val, fast_req): (u64, u64, u64, Span, FastReqCache),
        (reads_dyn, req_valid, max_nl, ni_mask, ins_mask): (bool, bool, u16, u64, u64), hdr_meta_in: Option<(&[u16; BLOCK_HDR_MAX], &[u16; BLOCK_HDR_MAX], &[u8; BLOCK_HDR_MAX])>,
    ) -> u64 {
        let dc = Self::get_or_alloc_cache(cache, hash_seed);
        let seed = if hash_seed != 0 { hash_seed } else { (dc.seed as u64) | 1 };
        let (stamp, bpos, hpos) = (next_block_stamp(dc.seed), ibuf.len(), ihdrs.len());
        let (tail_vpos, tail_reg) = if let Some((hdr_wire_off, hdr_name_wlen, hdr_meta)) = hdr_meta_in {
            let tv = if ins_mask == 0 && (2..=BLOCK_HDR_MAX).contains(&hpos) && bpos <= BLOCK_DEC_MAX && hdr_name_wlen[hpos - 1] > 0 { hdr_wire_off[hpos - 1].saturating_add(hdr_name_wlen[hpos - 1]) } else { 0 };
            let tr = tv > 0
                && (5..=FIELD_BLOCK_INLINE_HDRS).contains(&hpos)
                && bpos <= FIELD_BLOCK_INLINE_BUF
                && ((hdr_meta[hpos - 1] >> 4) & 7) == RK_REG
                && (hdr_meta[hpos - 1] & (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN | PROV_VALID_PCHAR | DYN_META_IS_PRIORITY)) == (PROV_VALID_NAME | PROV_VALID_VALUE | PROV_NON_FORBIDDEN);
            (tv, tr)
        } else {
            (0, false)
        };
        let flags = (u8::from(req_valid) * BF_REQ_VALID) | (u8::from(tail_reg) * BF_TAIL_REG);
        let pad_len = if bpos <= FIELD_BLOCK_INLINE_BUF { FIELD_BLOCK_INLINE_PAD } else { 0 };
        let wire_off = bpos + pad_len;
        let need = wire_off + block.len();
        let wsig = wire_exact_sig(block, seed);
        let set = Lru4SectionArena::<BlockSlot, DecAuxEntry, CACHE_SETS, CACHE_SLOTS>::set_of(wsig);
        let victim = dc.arena.victim_idx(set);
        let will_compact = dc.arena.buf.len().saturating_add(need) > DEC_POOL_MAX || dc.arena.aux.len().saturating_add(hpos) > DEC_AUX_MAX;
        let ok = dc.arena.ensure_space(victim, need, hpos, DEC_POOL_MAX, DEC_AUX_MAX);
        if will_compact {
            for (i, s) in dc.arena.slots.iter().enumerate() {
                if !s.is_live() {
                    dc.tags[i] = 0;
                }
            }
        }
        if !ok {
            dc.mru = MruHdr::EMPTY;
            return 0;
        }
        let buf_off = dc.arena.buf.len();
        dc.arena.buf.extend_from_slice(ibuf);
        if pad_len > 0 {
            dc.arena.buf.resize(buf_off + wire_off, 0);
        }
        dc.arena.buf.extend_from_slice(block);
        let aux_off = dc.arena.aux.len();
        let meta_len = if let Some((hdr_wire_off, hdr_name_wlen, hdr_meta)) = hdr_meta_in {
            for i in 0..hpos {
                dc.arena.aux.push(DecAuxEntry { hdr: ihdrs[i], meta: DecHdrMeta { wire_off: hdr_wire_off[i], name_wlen: hdr_name_wlen[i], meta: hdr_meta[i], _pad: 0 } });
            }
            hpos as u8
        } else {
            for &h in ihdrs {
                dc.arena.aux.push(DecAuxEntry { hdr: h, meta: DecHdrMeta::EMPTY });
            }
            0
        };
        let tail4 = wire_tail4(block);
        let tail_vstart = if tail_reg { ihdrs[hpos - 1].value.off as u16 } else { 0 };
        let s = &mut dc.arena.slots[victim];
        s.stamp = stamp;
        s.dyn_gen = dyn_gen;
        s.dyn_gen_mask = if reads_dyn { u64::MAX } else { 0 };
        s.ins_mask = ins_mask;
        s.wire_sig = wsig;
        s.list_size = (bpos + hpos * HPACK_ENTRY_OVERHEAD) as u32;
        s.wire_tail4 = tail4;
        s.wire_len = block.len() as u16;
        s.tail_vpos = tail_vpos;
        s.tail_vstart = tail_vstart;
        s.dec_len = bpos as u16;
        s.wire_off = wire_off as u16;
        s.hdr_len = hpos as u8;
        s.meta_len = meta_len;
        s.flags = flags;
        s.never_indexed_mask = ni_mask;
        s.prov = prov;
        s.rk_packed = rk_packed;
        s.priority_val = prio_val;
        s.fast_req = fast_req;
        s.buf_off = buf_off as u32;
        s.buf_len = need as u16;
        s.aux_off = aux_off as u16;
        s.max_name_len = max_nl;
        dc.tags[victim] = (wsig as u16) | 1;
        dc.arena.promote_victim(set);
        dc.set_mru(victim);
        if ins_mask == 0 && meta_len >= hpos as u8 && hpos >= 2 {
            let v1 = (victim + 1) as u8;
            dc.tail4_idx[tail4_bucket(tail4, seed)] = v1;
            if (tail_vpos as usize) >= 16 && block.len() >= 16 {
                dc.pfx16_idx[pfx_bucket(&block[..16], seed)] = v1;
            }
            if (tail_vpos as usize) >= 8 && block.len() >= 8 {
                dc.pfx8_idx[pfx_bucket(&block[..8], seed)] = v1;
            }
        }
        stamp
    }

    #[inline(never)]
    fn decode_loop_miss(&mut self, block: &[u8], max_list: usize, can_cache: bool, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let pos = if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) {
            self.decode_leading_size_updates(block).map_err(|e| Self::clear_err(scratch, e))?
        } else {
            0
        };
        let (mut pos, mut bpos, mut hpos, mut fm) = (pos, 0usize, 0usize, FastMetaAcc::new());
        let (mut hdr_wire_off, mut hdr_name_wlen, mut hdr_meta, mut prev_pos) = ([0u16; BLOCK_HDR_MAX], [0u16; BLOCK_HDR_MAX], [0u8; BLOCK_HDR_MAX], 0usize);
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
                let (ibuf, ihdrs, mut reads_dyn, mut ins_mask, mut ni_mask, mut prio_val) = (parts.buf, parts.headers, false, 0u64, 0u64, SPAN_NONE);
                let Self { dynamic, cache, dyn_gen, last_dec_sig, hash_seed, .. } = self;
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
                                hdr_wire_off[hpos] = pos as u16;
                                hdr_name_wlen[hpos] = 0;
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
                        hdr_wire_off[hpos] = pos as u16;
                        hdr_name_wlen[hpos] = if mode != 2 { nwlen } else { 0 };
                        hdr_meta[hpos] = meta;
                        let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                        ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                        fm.record(hpos, meta, (meta >> 4) & 7, nlen);
                        ni_mask |= ((mode & 1) as u64) << hpos;
                        if (meta & DYN_META_IS_PRIORITY) != 0 {
                            record_priority_span(&mut prio_val, val_span);
                        }
                        let name_off = bpos;
                        bpos += total;
                        pos = next_pos;
                        if mode == 2 {
                            ins_mask |= 1u64 << hpos;
                            dynamic.arena.insert_packed(&ibuf[name_off..bpos], nlen, meta, true);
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
                    if can_cache && hpos <= BLOCK_HDR_MAX && bpos <= BLOCK_DEC_MAX && !(reads_dyn && ins_mask != 0) {
                        let sig_slice = if hpos > 1 && prev_pos > 0 { &block[..prev_pos] } else { block };
                        let ssig_fn = |dkey, seed| if hpos > 1 && ins_mask == 0 { shape_sig(block, hpos, &hdr_wire_off, &hdr_name_wlen, dkey, seed) } else { 0 };
                        if Self::try_admit_cache(cache, hash_seed, last_dec_sig, *dyn_gen, reads_dyn, sig_slice, ssig_fn) {
                            let freq = compute_fast_req(&ihdrs[..hpos], &ibuf[..bpos], fm.prov, fm.rk_packed, fm.hi_ok, fm.hi_cl);
                            (scratch.fast_req, scratch.fast_req_valid, scratch.lazy_flags) = (freq.unwrap_or(EMPTY_FAST_REQ), freq.is_some(), 0);
                            scratch.block_stamp = Self::cache_block_slot(
                                cache,
                                *hash_seed,
                                (block, &ibuf[..bpos], &ihdrs[..hpos]),
                                (*dyn_gen, fm.prov, fm.rk_packed, prio_val, scratch.fast_req),
                                (reads_dyn, freq.is_some(), fm.max_nl, ni_mask, ins_mask),
                                Some((&hdr_wire_off, &hdr_name_wlen, &hdr_meta)),
                            );
                        }
                    }
                    return Ok(());
                }
                return self.decode_loop_slow(
                    block,
                    (pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list),
                    (can_cache, reads_dyn, ins_mask),
                    (fm, prev_pos),
                    (&mut hdr_wire_off, &mut hdr_name_wlen, &mut hdr_meta),
                    scratch,
                );
            }
        }
        scratch.clear();
        self.decode_loop_slow(block, (pos, 0, max_list), (can_cache, false, 0), (fm, 0), (&mut hdr_wire_off, &mut hdr_name_wlen, &mut hdr_meta), scratch)
    }

    #[inline(never)]
    fn decode_loop_slow(
        &mut self, block: &[u8], bounds: (usize, usize, usize), flags: (bool, bool, u64), acc: (FastMetaAcc, usize), meta: (&mut [u16; BLOCK_HDR_MAX], &mut [u16; BLOCK_HDR_MAX], &mut [u8; BLOCK_HDR_MAX]),
        scratch: &mut HeaderBlockScratch,
    ) -> Result<(), H2Error> {
        self.decode_loop_slow_inner(block, bounds, flags, acc, meta, scratch).map_err(|e| Self::clear_err(scratch, e))
    }

    #[inline]
    fn decode_loop_slow_inner(
        &mut self, block: &[u8], (mut pos, mut list_size, max_list): (usize, usize, usize), (can_cache, mut reads_dyn, mut ins_mask): (bool, bool, u64), (mut fm, mut prev_pos): (FastMetaAcc, usize),
        (hdr_wire_off, hdr_name_wlen, hdr_meta): (&mut [u16; BLOCK_HDR_MAX], &mut [u16; BLOCK_HDR_MAX], &mut [u8; BLOCK_HDR_MAX]), scratch: &mut HeaderBlockScratch,
    ) -> Result<(), H2Error> {
        (scratch.block_stamp, scratch.slow_dirty) = (0, true);
        scratch.reset_fast_meta();
        let mut hpos = scratch.len();
        while pos < block.len() {
            let hdr_start = pos;
            prev_pos = hdr_start;
            let b = block[pos];
            if (b & 0x80) != 0 {
                ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
                let (index, n) = decode_int_fast::<7>(block, pos)?;
                pos += n;
                if index > STATIC_LEN {
                    reads_dyn = true;
                }
                let (nlen, flags, rk) = self.decode_indexed_nonzero(index, &mut list_size, max_list, scratch)?;
                if hpos < BLOCK_HDR_MAX {
                    hdr_wire_off[hpos] = hdr_start as u16;
                    hdr_name_wlen[hpos] = 0;
                    hdr_meta[hpos] = 0;
                    fm.record(hpos, flags, rk, nlen);
                }
                hpos += 1;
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
                let n_huff = block.get(pos).is_some_and(|&x| (x & 0x80) != 0);
                let (span, n, nf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv).map_err(map_str_err)?;
                pos += n;
                let nb = span.as_slice(scratch.block.buffer());
                let clean_n = if (nf & HUFF_FLAG_CLEAN_NAME) != 0 { span.len != 0 } else { !n_huff && is_valid_strict_header_name(nb) };
                let (np, rk, is_p) = classify_lit_name(nb, clean_n);
                (span, np, clean_n, rk, is_p)
            } else {
                reads_dyn = true;
                let (padded, off, _, nlen, meta) = self.dynamic.get_entry_padded(index - STATIC_LEN - 1).ok_or(H2Error::InvalidTableIndex)?;
                ensure!(nlen <= max_kv, H2Error::HeaderListTooLarge);
                (scratch.block.append_bytes_padded(padded, off, nlen), meta & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, (meta >> 4) & 7, (meta & DYN_META_IS_PRIORITY) != 0)
            };
            let vpos = pos;
            let v_huff = block.get(vpos).is_some_and(|&x| (x & 0x80) != 0);
            let (val_span, n, vf) = scratch.block.decode_string_with_flags::<7, 0x80>(&block[pos..], max_kv - name_span.len as usize).map_err(map_str_err)?;
            pos += n;
            list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
            let (v_ok, p_ok) = if hpos < BLOCK_HDR_MAX { classify_lit_value(rk, val_span.as_slice(scratch.block.buffer()), vf, v_huff) } else { ((vf & HUFF_FLAG_CLEAN_VALUE) != 0, (vf & HUFF_FLAG_CLEAN_PCHAR) != 0) };
            scratch.block.push_span_header_provenance(SpanHeader { name: name_span, value: val_span }, (name_prov & PROV_VALID_NAME) != 0, v_ok, (name_prov & PROV_NON_FORBIDDEN) != 0, p_ok, (mode & 1) != 0);
            if hpos < BLOCK_HDR_MAX {
                let meta = pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio);
                hdr_wire_off[hpos] = hdr_start as u16;
                hdr_name_wlen[hpos] = if mode != 2 { u16::try_from(vpos.saturating_sub(hdr_start)).unwrap_or(0) } else { 0 };
                hdr_meta[hpos] = meta;
                fm.record(hpos, meta, rk, name_span.len as usize);
            }
            if is_prio {
                record_priority_span(&mut scratch.priority_val, val_span);
            }
            if mode == 2 {
                if hpos < BLOCK_HDR_MAX {
                    ins_mask |= 1u64 << hpos;
                }
                Self::insert_dyn_cold(
                    &mut self.dynamic,
                    &mut self.dyn_gen,
                    scratch.block.buffer(),
                    name_span,
                    val_span,
                    (name_prov as u32) | ((vf as u32) << 8) | (u32::from(name_known) << 16) | (u32::from(is_prio) << 17) | ((rk as u32) << 20),
                );
            }
            hpos += 1;
        }
        let (hl, dl) = (scratch.len(), scratch.buffer().len());
        scratch.reset_fast_meta();
        if hl <= BLOCK_HDR_MAX && dl <= u16::MAX as usize {
            scratch.max_name_len = fm.max_nl;
            (scratch.lazy_rk_packed, scratch.lazy_prov, scratch.lazy_hi_cl, scratch.lazy_flags) = (fm.rk_packed, fm.prov, fm.hi_cl.map_or(u8::MAX, |c| c as u8), 1 | (u8::from(fm.hi_ok) << 1));
        }
        if can_cache && !(reads_dyn && ins_mask != 0) && block.len() <= BLOCK_WIRE_MAX && hl.wrapping_sub(1) < BLOCK_HDR_MAX && dl <= BLOCK_DEC_MAX {
            let mut ni_mask = 0u64;
            for i in 0..hl {
                if scratch.is_never_indexed(i) {
                    ni_mask |= 1u64 << i;
                }
            }
            let sig_slice = if hl > 1 && prev_pos > 0 { &block[..prev_pos] } else { block };
            let ssig_fn = |dkey, seed| if hl > 1 && ins_mask == 0 { shape_sig(block, hl, hdr_wire_off, hdr_name_wlen, dkey, seed) } else { 0 };
            if Self::try_admit_cache(&mut self.cache, &mut self.hash_seed, &mut self.last_dec_sig, self.dyn_gen, reads_dyn, sig_slice, ssig_fn) {
                let freq = compute_fast_req(scratch.headers(), scratch.buffer(), fm.prov, fm.rk_packed, fm.hi_ok, fm.hi_cl);
                (scratch.fast_req, scratch.fast_req_valid, scratch.lazy_flags, scratch.never_indexed_mask) = (freq.unwrap_or(EMPTY_FAST_REQ), freq.is_some(), 0, ni_mask);
                scratch.block_stamp = Self::cache_block_slot(
                    &mut self.cache,
                    self.hash_seed,
                    (block, scratch.buffer(), scratch.headers()),
                    (self.dyn_gen, fm.prov, fm.rk_packed, scratch.priority_val, scratch.fast_req),
                    (reads_dyn, freq.is_some(), fm.max_nl, ni_mask, ins_mask),
                    Some((hdr_wire_off, hdr_name_wlen, hdr_meta)),
                );
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn try_admit_cache(cache: &mut Option<Box<DecCache>>, hash_seed: &mut u64, last_dec_sig: &mut u64, dyn_gen: u64, reads_dyn: bool, sig_slice: &[u8], ssig_fn: impl FnOnce(u64, u64) -> u64) -> bool {
        if *hash_seed == 0 {
            *hash_seed = next_seed64();
        }
        let (dkey, seed) = (if reads_dyn { dyn_gen } else { 0 }, *hash_seed);
        admit_or_init_sig(cache, last_dec_sig, wire_sig(sig_slice, dkey, seed), ssig_fn(dkey, seed), |c| Self::alloc_cache(c, seed), |dc| (&mut dc.recent_exact, &mut dc.recent_shape))
    }
}
