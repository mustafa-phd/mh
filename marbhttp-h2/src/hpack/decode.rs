//! RFC 7541 HPACK decoder with HPACK-bomb defense, prefix/tail block caching, and inline-first scratch decoding.

use super::{
    decode_int, decode_int_fast, eq_le128, next_seed64, split_hpack_str_at, static_entry_meta, static_span_header,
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
        copy_padded_32, copy_short_inline, copy_short_padded, eq_bytes_swar, is_forbidden_header_name, is_valid_strict_header_name, is_valid_strict_header_value, is_valid_strict_pchar, pack_prov, read_u64_ne,
        FastReqAcc, FastReqCache, Lru4SectionArena, StringCodecError, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS, FIELD_BLOCK_INLINE_PAD, PROV_NON_FORBIDDEN, PROV_VALID_NAME, PROV_VALID_PCHAR, PROV_VALID_VALUE,
    },
    host_valid,
    huffman::{huffman_decode_into_slice_checked, HuffmanError, HUFF_FLAG_CLEAN_NAME, HUFF_FLAG_CLEAN_PCHAR, HUFF_FLAG_CLEAN_VALUE},
    impl_default, Header as SpanHeader, Span,
};

const BLOCK_WIRE_MAX: usize = 4096;
const BLOCK_DEC_MAX: usize = 8192;
const DEC_POOL_MAX: usize = 16 * 1024;
const DEC_AUX_MAX: usize = DEC_CACHE_SLOTS * 8;
const BF_REQ_VALID: u8 = 1;
const BF_TAIL_REG: u8 = 2;
const BF_PRIO_MULTI: u8 = 4;
type VariedWireMatch<'a> = (&'a [u8], bool, bool);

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

#[derive(Clone, Copy)]
struct DecodedLitEntry {
    next_pos: usize,
    vpos: usize,
    reads_dyn: bool,
    mode: u8,
    meta: u8,
    rk: u8,
    nlen: usize,
    val_span: Span,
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
fn shape_sig(block: &[u8], hpos: usize, hdr_wire_off: &[u16], hdr_name_wlen: &[u16], dyn_gen: u64, seed: u64) -> u64 {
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
    ((((tail4 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed) >> 58) as usize) & (DEC_CACHE_SLOTS - 1)
}

#[inline(always)]
fn pfx_bucket(pfx: &[u8], seed: u64) -> usize {
    ((hash_bytes_wy::<false>(pfx, seed) >> 58) as usize) & (DEC_CACHE_SLOTS - 1)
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
fn record_priority_span(prio_val: &mut Span, prio_multi: &mut bool, val_span: Span) {
    if prio_val.off == u32::MAX && val_span.len <= u16::MAX as u32 {
        *prio_val = val_span;
    } else {
        *prio_multi = true;
    }
}

#[inline]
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

const WIRE_INLINE_MAX: usize = 128;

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

#[repr(C, align(64))]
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
    priority_val: Span,
    fast_req: FastReqCache,
    buf_off: u32,
    buf_len: u16,
    aux_off: u16,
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
        priority_val: SPAN_NONE,
        fast_req: EMPTY_FAST_REQ,
        buf_off: 0,
        buf_len: 0,
        aux_off: 0,
    };

    #[inline(always)]
    fn is_inline_sized(&self) -> bool {
        (self.dec_len as usize) <= FIELD_BLOCK_INLINE_BUF && (self.hdr_len as usize) <= FIELD_BLOCK_INLINE_HDRS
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
    _pad: u8,
}

impl MruHdr {
    const EMPTY: Self =
        Self { stamp: 0, dyn_gen: 0, dyn_gen_mask: 0, ins_replay_mask: 0, list_size: 0, inline_wire_len: u16::MAX, tail_vpos: 0, tail_vstart: 0, max_val_bound: 0, slot_idx: 0, hdr_len: 0, flags: 0, _pad: 0 };
}

#[derive(Clone, Debug)]
#[repr(C, align(64))]
struct DecCache {
    mru: MruHdr,
    last_replace_gen: u64,
    last_replace_key: u64,
    mru_wire: [u8; WIRE_INLINE_MAX],
    varied_slots: u64,
    seed: u32,
    arena: Lru4SectionArena<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>,
    tail4_idx: [u8; DEC_CACHE_SLOTS],
    pfx16_idx: [u8; DEC_CACHE_SLOTS],
    pfx8_idx: [u8; DEC_CACHE_SLOTS],
    recent_exact: [u16; CACHE_RECENT_LEN],
    recent_shape: [u16; CACHE_RECENT_LEN],
}

impl DecCache {
    fn new(hash_seed: u64) -> Self {
        let seed = if hash_seed != 0 { (hash_seed ^ (hash_seed >> 32)) as u32 | 1 } else { next_seed32() };
        Self {
            mru: MruHdr::EMPTY,
            last_replace_gen: u64::MAX,
            last_replace_key: 0,
            mru_wire: [0; WIRE_INLINE_MAX],
            varied_slots: 0,
            seed,
            arena: Lru4SectionArena::new(),
            tail4_idx: [0; DEC_CACHE_SLOTS],
            pfx16_idx: [0; DEC_CACHE_SLOTS],
            pfx8_idx: [0; DEC_CACHE_SLOTS],
            recent_exact: [0; CACHE_RECENT_LEN],
            recent_shape: [0; CACHE_RECENT_LEN],
        }
    }

    #[inline]
    fn set_mru(&mut self, slot_idx: usize) {
        let slot = &self.arena.slots[slot_idx];
        let wl = slot.wire_len as usize;
        self.mru = MruHdr {
            stamp: slot.stamp,
            dyn_gen: slot.dyn_gen,
            dyn_gen_mask: slot.dyn_gen_mask,
            ins_replay_mask: 0u64.wrapping_sub(u64::from(slot.ins_mask != 0)),
            list_size: slot.list_size,
            inline_wire_len: if wl.wrapping_sub(1) < WIRE_INLINE_MAX { slot.wire_len } else { u16::MAX },
            tail_vpos: if wl <= WIRE_INLINE_MAX { slot.tail_vpos } else { 0 },
            tail_vstart: slot.tail_vstart,
            max_val_bound: slot.fast_req.max_val_bound,
            slot_idx: slot_idx as u8,
            hdr_len: slot.hdr_len,
            flags: slot.flags,
            _pad: 0,
        };
        let copy_len = wl.min(WIRE_INLINE_MAX);
        if copy_len > 0 {
            let off = (slot.buf_off as usize) + (slot.wire_off as usize);
            self.mru_wire[..copy_len].copy_from_slice(&self.arena.buf[off..off + copy_len]);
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
        self.arena.clear_all(reset_meta);
        self.varied_slots = 0;
        self.tail4_idx.fill(0);
        self.pfx16_idx.fill(0);
        self.pfx8_idx.fill(0);
        self.mru = MruHdr::EMPTY;
        if reset_meta {
            (self.last_replace_gen, self.last_replace_key) = (u64::MAX, 0);
            self.recent_exact.fill(0);
            self.recent_shape.fill(0);
        }
    }
}

#[inline]
fn decode_int_streaming(buf: &[u8], prefix_bits: u8) -> Result<Option<(usize, usize)>, H2Error> {
    let Some(&first) = buf.first() else { return Ok(None) };
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let low = first & mask;
    if low < mask {
        return Ok(Some((low as usize, 1)));
    }
    let (mut val, mut shift, mut pos) = (mask as u64, 0u32, 1usize);
    loop {
        let Some(&b) = buf.get(pos) else { return Ok(None) };
        pos += 1;
        let add = ((b & 0x7F) as u64).checked_shl(shift).ok_or(H2Error::IntegerOverflow)?;
        if ((b & 0x7F) as u64) != (add >> shift) {
            return Err(H2Error::IntegerOverflow);
        }
        val = val.checked_add(add).ok_or(H2Error::IntegerOverflow)?;
        if (b & 0x80) == 0 {
            return Ok(Some((usize::try_from(val).map_err(|_| H2Error::IntegerOverflow)?, pos)));
        }
        shift += 7;
        ensure!(shift < 64, H2Error::IntegerOverflow);
    }
}

enum InspectItem {
    Complete(usize),
    NeedAtLeast(usize),
    NeedMorePrefix,
}

fn inspect_hpack_item_len(buf: &[u8], max_list: usize, list_size: usize) -> Result<InspectItem, H2Error> {
    let Some(&b) = buf.first() else { return Ok(InspectItem::NeedMorePrefix) };
    if (b & 0x80) != 0 {
        return Ok(decode_int_streaming(buf, 7)?.map_or(InspectItem::NeedMorePrefix, |(_, n)| InspectItem::Complete(n)));
    }
    if (b & 0xE0) == 0x20 {
        return Ok(decode_int_streaming(buf, 5)?.map_or(InspectItem::NeedMorePrefix, |(_, n)| InspectItem::Complete(n)));
    }
    let pb = if (b & 0xC0) == 0x40 { 6 } else { 4 };
    let Some((idx, mut pos)) = decode_int_streaming(buf, pb)? else { return Ok(InspectItem::NeedMorePrefix) };
    let rem = max_list.checked_sub(list_size.saturating_add(HPACK_ENTRY_OVERHEAD)).ok_or(H2Error::HeaderListTooLarge)?;
    let mut rem_val = rem;
    if idx == 0 {
        let Some(&nb0) = buf.get(pos) else { return Ok(InspectItem::NeedMorePrefix) };
        let Some((nlen, nn)) = decode_int_streaming(&buf[pos..], 7)? else { return Ok(InspectItem::NeedMorePrefix) };
        let n_huff = (nb0 & 0x80) != 0;
        let max_n = if n_huff { rem.saturating_mul(30).saturating_add(7) / 8 } else { rem };
        ensure!(nlen <= max_n, H2Error::HeaderListTooLarge);
        let min_n_dec = if n_huff { nlen.saturating_mul(8).saturating_sub(7) / 30 } else { nlen };
        rem_val = rem.checked_sub(min_n_dec).ok_or(H2Error::HeaderListTooLarge)?;
        pos = pos.checked_add(nn).and_then(|p| p.checked_add(nlen)).ok_or(H2Error::HeaderListTooLarge)?;
        if pos > buf.len() {
            return Ok(InspectItem::NeedAtLeast(pos));
        }
    }
    let Some(&vb0) = buf.get(pos) else { return Ok(InspectItem::NeedMorePrefix) };
    let Some((vlen, vn)) = decode_int_streaming(&buf[pos..], 7)? else { return Ok(InspectItem::NeedMorePrefix) };
    let max_v = if (vb0 & 0x80) != 0 { rem_val.saturating_mul(30).saturating_add(7) / 8 } else { rem_val };
    ensure!(vlen <= max_v, H2Error::HeaderListTooLarge);
    pos = pos.checked_add(vn).and_then(|p| p.checked_add(vlen)).ok_or(H2Error::HeaderListTooLarge)?;
    if pos > buf.len() {
        return Ok(InspectItem::NeedAtLeast(pos));
    }
    Ok(InspectItem::Complete(pos))
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HpackStreamState {
    seen_header: bool,
    size_updates: u8,
    list_size: usize,
    pub(crate) total_wire_bytes: usize,
    tail_need: usize,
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
        self.protocol_max_table_size = cap;
        self.required_table_size_update = NO_REQ_TABLE_SIZE_UPDATE;
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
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

    #[inline]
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

    #[inline]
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
            scratch.record_priority_span(h.value);
        }
        Ok((nlen, meta & 0x0F, rk))
    }

    #[cold]
    #[inline(never)]
    fn pack_static_key_short(block: &[u8]) -> u64 {
        let len = block.len();
        let mut raw = [0u8; 8];
        raw[..len].copy_from_slice(block);
        raw[7] = len as u8;
        u64::from_le_bytes(raw)
    }

    #[inline(always)]
    fn pack_static_key(block: &[u8]) -> u64 {
        if let Some(&c) = block.first_chunk::<6>() {
            (6u64 << 56) | (u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64) | ((u16::from_le_bytes([c[4], c[5]]) as u64) << 32)
        } else {
            Self::pack_static_key_short(block)
        }
    }

    #[cold]
    #[inline(never)]
    fn decode_static_populate(block: &[u8], key: u64, scratch: &mut HeaderBlockScratch) -> bool {
        let len = block.len();
        let Some(parts) = scratch.prepare_inline() else { return false };
        let mut ok = true;
        for i in 0..len {
            let b = block[i];
            let idx0 = b.wrapping_sub(0x81);
            ok &= idx0 < 61;
            parts.headers[i] = static_span_header(STATIC_META_U32[(idx0.wrapping_add(1) & 63) as usize]);
        }
        if ok {
            (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (0, len, 0);
            (scratch.block_stamp, scratch.static_key, scratch.priority_off, scratch.priority_len, scratch.priority_multi, scratch.never_indexed_mask) = (0, key, u32::MAX, 0, false, 0);
            scratch.reset_fast_meta();
            return true;
        }
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed, scratch.block_stamp, scratch.static_key) = (0, 0, 0, 0, 0);
        scratch.reset_fast_meta();
        false
    }

    #[cold]
    #[inline(never)]
    fn decode_static_miss_cold(&mut self, block: &[u8], key: u64, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        if Self::decode_static_populate(block, key, scratch) {
            return Ok(());
        }
        self.decode_loop_outlined(block, max_list, scratch)
    }

    /// Decodes an HPACK header block into `scratch` without per-header heap allocations.
    #[inline(always)]
    pub fn decode_into(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(cache) = self.cache.as_deref() {
            let m = &cache.mru;
            if (m.inline_wire_len as usize) == len
                && let Some(w) = cache.mru_wire.get(..len)
                && ((m.dyn_gen ^ self.dyn_gen) & m.dyn_gen_mask) == 0
                && max_header_list_size >= (m.list_size as usize)
                && eq_le128(w, block)
            {
                let need_copy = scratch.block_stamp ^ m.stamp;
                let need_replay = ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ m.stamp)) & m.ins_replay_mask;
                if (need_copy | need_replay) != 0 {
                    return self.finish_mru_cold(scratch, need_copy != 0, need_replay != 0);
                }
                return Ok(());
            }
            return self.decode_loop_outlined(block, max_header_list_size.min(u32::MAX as usize), scratch);
        }
        if len.wrapping_sub(1) < STATIC_FAST_CAP && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && max_header_list_size >= STATIC_FAST_CAP * 60 {
            let key = Self::pack_static_key(block);
            if scratch.static_key == key {
                return Ok(());
            }
            return self.decode_static_miss_cold(block, key, max_header_list_size.min(u32::MAX as usize), scratch);
        }
        self.decode_loop_outlined(block, max_header_list_size.min(u32::MAX as usize), scratch)
    }

    #[inline(always)]
    pub(crate) fn decode_for_conn(&mut self, block: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        self.decode_loop_inline(block, max_header_list_size.min(u32::MAX as usize), scratch)
    }

    #[inline]
    fn decode_lit_entry(&mut self, block: &[u8], start_pos: usize, list_size: &mut usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<DecodedLitEntry, H2Error> {
        let Some((index, mut pos, mode)) = decode_lit_prefix(block, start_pos)? else { return Err(H2Error::InvalidDynamicTableSizeUpdate) };
        let hpos = scratch.len();
        let rem_budget = max_list.saturating_sub(*list_size);
        ensure!(rem_budget >= HPACK_ENTRY_OVERHEAD, H2Error::HeaderListTooLarge);
        let max_kv = rem_budget - HPACK_ENTRY_OVERHEAD;
        let mut reads_dyn = false;
        let (name_span, name_prov, name_known, rk, is_prio) = if index != 0 && index <= STATIC_LEN {
            let (o, nl, _, pf, raw_rk) = static_entry_meta(index);
            ensure!(nl <= max_kv, H2Error::HeaderListTooLarge);
            (scratch.block.append_bytes_padded(&STATIC_PACKED_BUF[..], o, nl), pf & (PROV_VALID_NAME | PROV_NON_FORBIDDEN), true, if raw_rk == RK_METHOD || raw_rk == RK_SCHEME { RK_OTHER } else { raw_rk }, false)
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
        *list_size += (name_span.len + val_span.len) as usize + HPACK_ENTRY_OVERHEAD;
        let (v_ok, p_ok) = if hpos < BLOCK_HDR_MAX { classify_lit_value(rk, val_span.as_slice(scratch.block.buffer()), vf, v_huff) } else { ((vf & HUFF_FLAG_CLEAN_VALUE) != 0, (vf & HUFF_FLAG_CLEAN_PCHAR) != 0) };
        let never_indexed = (mode & 1) != 0;
        scratch.block.push_span_header_provenance(SpanHeader { name: name_span, value: val_span }, (name_prov & PROV_VALID_NAME) != 0, v_ok, (name_prov & PROV_NON_FORBIDDEN) != 0, p_ok, never_indexed);
        if never_indexed && hpos < BLOCK_HDR_MAX {
            scratch.never_indexed_mask |= 1u64 << hpos;
        }
        if is_prio {
            scratch.record_priority_span(val_span);
        }
        if mode == 2 {
            Self::insert_dyn_cold(
                &mut self.dynamic,
                &mut self.dyn_gen,
                scratch.block.buffer(),
                name_span,
                val_span,
                (name_prov as u32) | ((vf as u32) << 8) | (u32::from(name_known) << 16) | (u32::from(is_prio) << 17) | ((rk as u32) << 20),
            );
        }
        let meta = pack_lit_meta(name_prov, rk, v_ok, p_ok, is_prio);
        Ok(DecodedLitEntry { next_pos: pos, vpos, reads_dyn, mode, meta, rk, nlen: name_span.len as usize, val_span })
    }

    fn decode_stream_item(&mut self, state: &mut HpackStreamState, item: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let b = item[0];
        if (b & 0xE0) == 0x20 {
            ensure!(!state.seen_header, H2Error::InvalidDynamicTableSizeUpdate);
            state.size_updates = state.size_updates.saturating_add(1);
            ensure!(state.size_updates <= 2, H2Error::InvalidDynamicTableSizeUpdate);
            let (new_max, _) = decode_int(item, 5)?;
            ensure!(new_max <= self.protocol_max_table_size as usize, H2Error::InvalidDynamicTableSizeUpdate);
            self.dynamic.set_max_size(new_max);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE && new_max <= self.required_table_size_update as usize {
                self.required_table_size_update = NO_REQ_TABLE_SIZE_UPDATE;
            }
            return Ok(());
        }
        if !state.seen_header {
            ensure!(self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE, H2Error::InvalidDynamicTableSizeUpdate);
            state.seen_header = true;
        }
        if (b & 0x80) != 0 {
            ensure!((b & 0x7F) != 0, H2Error::InvalidTableIndex);
            let (index, _) = decode_int_fast::<7>(item, 0)?;
            let _ = self.decode_indexed_nonzero(index, &mut state.list_size, max_list, scratch)?;
            return Ok(());
        }
        let _ = self.decode_lit_entry(item, 0, &mut state.list_size, max_list, scratch)?;
        Ok(())
    }

    pub(crate) fn decode_stream_fragment(&mut self, state: &mut HpackStreamState, frag: &[u8], scratch: &mut HeaderBlockScratch, max_header_list_size: usize) -> Result<(), H2Error> {
        let max_list = max_header_list_size.min(u32::MAX as usize);
        (scratch.block_stamp, scratch.slow_dirty) = (0, true);
        scratch.reset_fast_meta();
        if frag.is_empty() {
            return Ok(());
        }
        let mut rest = frag;
        if state.tail_pos < state.tail.len() {
            loop {
                let avail = state.tail.len() - state.tail_pos;
                if state.tail_need > avail {
                    let missing = state.tail_need - avail;
                    if rest.len() < missing {
                        state.tail.extend_from_slice(rest);
                        return Ok(());
                    }
                    state.tail.extend_from_slice(&rest[..missing]);
                    rest = &rest[missing..];
                    state.tail_need = 0;
                }
                match inspect_hpack_item_len(&state.tail[state.tail_pos..], max_list, state.list_size).map_err(|e| Self::clear_err(scratch, e))? {
                    InspectItem::Complete(item_len) => {
                        let mut tmp = Vec::new();
                        core::mem::swap(&mut tmp, &mut state.tail);
                        let start = state.tail_pos;
                        state.tail_need = 0;
                        let res = self.decode_stream_item(state, &tmp[start..start + item_len], max_list, scratch);
                        let next_pos = start + item_len;
                        if next_pos >= tmp.len() {
                            tmp.clear();
                            state.tail_pos = 0;
                        } else {
                            state.tail_pos = next_pos;
                        }
                        state.tail = tmp;
                        res.map_err(|e| Self::clear_err(scratch, e))?;
                        if state.tail_pos >= state.tail.len() {
                            break;
                        }
                    }
                    InspectItem::NeedAtLeast(need) => {
                        state.tail_need = need;
                    }
                    InspectItem::NeedMorePrefix => {
                        if rest.is_empty() {
                            return Ok(());
                        }
                        let take = rest.len().min(16);
                        state.tail.extend_from_slice(&rest[..take]);
                        rest = &rest[take..];
                    }
                }
            }
        }
        let mut pos = 0usize;
        while pos < rest.len() {
            match inspect_hpack_item_len(&rest[pos..], max_list, state.list_size).map_err(|e| Self::clear_err(scratch, e))? {
                InspectItem::Complete(item_len) => {
                    self.decode_stream_item(state, &rest[pos..pos + item_len], max_list, scratch).map_err(|e| Self::clear_err(scratch, e))?;
                    pos += item_len;
                }
                InspectItem::NeedAtLeast(need) => {
                    state.tail.extend_from_slice(&rest[pos..]);
                    state.tail_need = need;
                    break;
                }
                InspectItem::NeedMorePrefix => {
                    state.tail.extend_from_slice(&rest[pos..]);
                    state.tail_need = 0;
                    break;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn finish_stream(&mut self, state: &mut HpackStreamState, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        if state.tail_pos < state.tail.len() {
            return Err(Self::clear_err(scratch, H2Error::CompressionError));
        }
        if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE {
            return Err(Self::clear_err(scratch, H2Error::InvalidDynamicTableSizeUpdate));
        }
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
            ensure!(new_max <= self.protocol_max_table_size as usize, H2Error::InvalidDynamicTableSizeUpdate);
            self.dynamic.set_max_size(new_max);
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE && new_max <= self.required_table_size_update as usize {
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
        let (sbuf, saux) = (cache.slot_buf(slot), cache.slot_aux(slot, hl));
        if slot.is_inline_sized() {
            let Some(parts) = scratch.prepare_inline() else { return };
            copy_padded_32(parts.buf, sbuf, dl);
            copy_hdrs_fast(parts.headers, saux, hl);
            (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (dl, hl, slot.prov);
        } else {
            scratch.clear();
            scratch.block.prepare_heap_with_reserved(dl, hl, 0);
            let (hbuf, hhdrs) = scratch.h2c_heap_parts_mut();
            hbuf.extend_from_slice(&sbuf[..dl]);
            hhdrs.extend(saux.iter().map(|a| a.hdr));
            scratch.slow_dirty = true;
        }
        (scratch.block_stamp, scratch.static_key, scratch.never_indexed_mask, scratch.fast_req, scratch.fast_req_valid) = (slot.stamp, 0, slot.never_indexed_mask, slot.fast_req, (slot.flags & BF_REQ_VALID) != 0);
        scratch.set_priority_span(slot.priority_val, (slot.flags & BF_PRIO_MULTI) != 0);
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

    #[inline]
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

    #[inline]
    fn finish_varied_meta(
        slot: &BlockSlot, (vstart, suf_dec_start, new_bpos, is_tail, same_prefix, use_inline): (usize, usize, usize, bool, bool, bool), (meta, prov, fast_ok): (u8, u64, bool), val_span: Span, delta: i32,
        scratch: &mut HeaderBlockScratch,
    ) {
        let rk = (meta >> 4) & 7;
        let mut prio_val = slot.priority_val;
        let mut prio_multi = (slot.flags & BF_PRIO_MULTI) != 0;
        if (meta & DYN_META_IS_PRIORITY) != 0 {
            if prio_val.off == u32::MAX || prio_val.off == (vstart as u32) {
                prio_val = val_span;
            } else {
                prio_multi = true;
            }
        } else if !is_tail && prio_val.off != u32::MAX && prio_val.off >= suf_dec_start as u32 {
            prio_val.off = (prio_val.off as i32 + delta) as u32;
        }
        let _ = (new_bpos, prov);
        (scratch.block_stamp, scratch.static_key, scratch.never_indexed_mask) = (if is_tail && use_inline { slot.stamp | 1 } else { 0 }, 0, slot.never_indexed_mask);
        scratch.set_priority_span(prio_val, prio_multi);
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
                (scratch.fast_req, scratch.fast_req_valid) = (fr, true);
            }
            if rk == RK_PATH {
                scratch.fast_req.path = val_span;
            } else if rk == RK_AUTH {
                scratch.fast_req.authority = val_span;
            }
            scratch.fast_req.max_val_bound = slot.fast_req.max_val_bound.max(val_span.len.min(u16::MAX as u32) as u16);
        } else {
            scratch.reset_fast_meta();
        }
    }

    #[inline]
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

    #[inline]
    fn shift_spans_by(hdrs: &mut [SpanHeader], delta: i32) {
        if delta != 0 {
            for h in hdrs {
                h.name.off = (h.name.off as i32 + delta) as u32;
                h.value.off = (h.value.off as i32 + delta) as u32;
            }
        }
    }

    #[inline]
    fn shift_varied_spans(hdrs: &mut [SpanHeader], k: usize, vstart: usize, vlen: usize, old_vlen: usize, is_tail: bool) -> (Span, i32) {
        let val_span = Span { off: vstart as u32, len: vlen as u32 };
        hdrs[k].value = val_span;
        let delta = (vlen as i32) - (old_vlen as i32);
        if !is_tail {
            Self::shift_spans_by(&mut hdrs[k + 1..], delta);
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
            scratch.clear_cold();
            return Ok(false);
        }
        let max_vlen = (max_list - list_base).min(BLOCK_DEC_MAX - fixed_dec);
        let est_vlen = if let Some((pv, _)) = pre_decoded {
            if pv.len() > max_vlen {
                scratch.clear_cold();
                return Ok(false);
            }
            pv.len()
        } else if v_huff {
            raw_v.len().saturating_mul(2).min(max_vlen)
        } else {
            if raw_v.len() > max_vlen {
                scratch.clear_cold();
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
        scratch.block_stamp = 0;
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
    fn try_decode_varied_pair(cache: &DecCache, slot: &BlockSlot, block: &[u8], (k1, vpos1): (usize, usize), max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        if !slot.is_inline_sized() {
            return Ok(false);
        }
        let (hl, slen, blen) = (slot.hdr_len as usize, slot.wire_len as usize, block.len());
        if k1 + 1 >= hl {
            return Ok(false);
        }
        let saux = cache.slot_aux(slot, hl);
        let swire = cache.slot_wire(slot);
        let (raw_v1, next_pos1, v_huff1) = split_hpack_str_at(block, vpos1)?;
        let slot_suf_off1 = saux[k1 + 1].meta.wire_off as usize;
        if next_pos1 >= blen || slot_suf_off1 >= slen {
            return Ok(false);
        }
        let mid_diff = first_diff_pos(&swire[slot_suf_off1..slen], &block[next_pos1..]);
        let slot_diff2 = slot_suf_off1 + mid_diff;
        let mut k2 = k1 + 1;
        while k2 + 1 < hl && (saux[k2 + 1].meta.wire_off as usize) <= slot_diff2 {
            k2 += 1;
        }
        let m2 = saux[k2].meta;
        let nwlen2 = m2.name_wlen as usize;
        let slot_vpos2 = (m2.wire_off as usize) + nwlen2;
        if nwlen2 == 0 || slot_diff2 < slot_vpos2 {
            return Ok(false);
        }
        let vpos2 = next_pos1 + (slot_vpos2 - slot_suf_off1);
        if vpos2 >= blen {
            return Ok(false);
        }
        let (raw_v2, next_pos2, v_huff2) = split_hpack_str_at(block, vpos2)?;
        let is_tail2 = k2 + 1 == hl;
        if is_tail2 {
            if next_pos2 != blen {
                return Ok(false);
            }
        } else {
            let slot_suf_off2 = saux[k2 + 1].meta.wire_off as usize;
            let suf_wlen2 = slen - slot_suf_off2;
            if blen != next_pos2 + suf_wlen2 || (suf_wlen2 > 0 && !eq_bytes_swar(&swire[slot_suf_off2..slen], &block[next_pos2..])) {
                return Ok(false);
            }
        }
        let sbuf = cache.slot_buf(slot);
        let (old_h1, old_h2) = (saux[k1].hdr, saux[k2].hdr);
        let (vstart1, old_vlen1) = (old_h1.value.off as usize, old_h1.value.len as usize);
        let (vstart2, old_vlen2) = (old_h2.value.off as usize, old_h2.value.len as usize);
        let (suf1_start, suf2_start) = (vstart1 + old_vlen1, vstart2 + old_vlen2);
        let mid_dec_len = vstart2 - suf1_start;
        let suf2_dec_len = (slot.dec_len as usize) - suf2_start;
        scratch.block_stamp = 0;
        let Some(parts) = scratch.prepare_inline() else { return Ok(false) };
        struct VariedPairOut {
            c1_ok: bool,
            c2_ok: bool,
            c1_meta: u8,
            c2_meta: u8,
            val_span1: Span,
            val_span2: Span,
            delta1: i32,
            delta12: i32,
        }
        let res = (|| -> Result<Option<VariedPairOut>, H2Error> {
            copy_padded_32(parts.buf, sbuf, vstart1);
            copy_hdrs_fast(parts.headers, saux, hl);
            let Some((vlen1, vf1)) = Self::decode_str_inline(raw_v1, v_huff1, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart1)? else {
                return Ok(None);
            };
            let mid_dst = vstart1 + vlen1;
            let new_vstart2 = mid_dst + mid_dec_len;
            if new_vstart2 > FIELD_BLOCK_INLINE_BUF {
                return Ok(None);
            }
            if mid_dec_len > 0 {
                copy_short_inline(&mut parts.buf[mid_dst..new_vstart2], &sbuf[suf1_start..vstart2]);
            }
            let Some((vlen2, vf2)) = Self::decode_str_inline(raw_v2, v_huff2, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, new_vstart2)? else {
                return Ok(None);
            };
            let new_suf2_start = new_vstart2 + vlen2;
            let new_bpos = new_suf2_start + suf2_dec_len;
            if new_bpos > FIELD_BLOCK_INLINE_BUF || new_bpos + hl * HPACK_ENTRY_OVERHEAD > max_list {
                return Ok(None);
            }
            if !is_tail2 && suf2_dec_len > 0 {
                copy_short_inline(&mut parts.buf[new_suf2_start..new_bpos], &sbuf[suf2_start..slot.dec_len as usize]);
            }
            let delta1 = (vlen1 as i32) - (old_vlen1 as i32);
            let delta12 = delta1 + ((vlen2 as i32) - (old_vlen2 as i32));
            let val_span1 = Span { off: vstart1 as u32, len: vlen1 as u32 };
            let val_span2 = Span { off: new_vstart2 as u32, len: vlen2 as u32 };
            parts.headers[k1].value = val_span1;
            if delta1 != 0 {
                Self::shift_spans_by(&mut parts.headers[k1 + 1..k2], delta1);
                parts.headers[k2].name.off = (parts.headers[k2].name.off as i32 + delta1) as u32;
            }
            parts.headers[k2].value = val_span2;
            if !is_tail2 {
                Self::shift_spans_by(&mut parts.headers[k2 + 1..hl], delta12);
            }
            let c1 = Self::classify_varied_meta(slot, saux, k1, &parts.buf[vstart1..mid_dst], new_bpos, vf1, v_huff1);
            let c2 = Self::classify_varied_meta(slot, saux, k2, &parts.buf[new_vstart2..new_suf2_start], new_bpos, vf2, v_huff2);
            let mut prov = c1.1;
            if k2 < 16 {
                prov = (prov & !(0x0001_0001_0001_0001u64 << k2)) | (pack_prov(c2.0) << k2);
            }
            (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (new_bpos, hl, prov);
            Ok(Some(VariedPairOut { c1_ok: c1.2, c2_ok: c2.2, c1_meta: c1.0, c2_meta: c2.0, val_span1, val_span2, delta1, delta12 }))
        })();
        let VariedPairOut { c1_ok, c2_ok, c1_meta, c2_meta, val_span1, val_span2, delta1, delta12 } = match res {
            Ok(Some(v)) => v,
            Ok(None) => {
                scratch.clear_cold();
                return Ok(false);
            }
            Err(e) => {
                scratch.clear_cold();
                return Err(e);
            }
        };
        let mut prio_val = slot.priority_val;
        let mut prio_multi = (slot.flags & BF_PRIO_MULTI) != 0;
        let (p1, p2) = ((c1_meta & DYN_META_IS_PRIORITY) != 0, (c2_meta & DYN_META_IS_PRIORITY) != 0);
        if p1 && p2 {
            prio_multi = true;
        }
        if p1 && (prio_val.off == u32::MAX || prio_val.off == vstart1 as u32) {
            prio_val = val_span1;
        } else if p2 && (prio_val.off == u32::MAX || prio_val.off == vstart2 as u32) {
            prio_val = val_span2;
        } else if prio_val.off != u32::MAX {
            if p1 || p2 {
                prio_multi = true;
            }
            if prio_val.off >= suf2_start as u32 {
                prio_val.off = (prio_val.off as i32 + delta12) as u32;
            } else if prio_val.off >= suf1_start as u32 {
                prio_val.off = (prio_val.off as i32 + delta1) as u32;
            }
        }
        (scratch.block_stamp, scratch.static_key, scratch.never_indexed_mask) = (0, 0, slot.never_indexed_mask);
        scratch.set_priority_span(prio_val, prio_multi);
        if c1_ok && c2_ok {
            let mut fr = slot.fast_req;
            for s in [&mut fr.method, &mut fr.scheme, &mut fr.authority, &mut fr.path] {
                if s.off >= suf2_start as u32 {
                    s.off = (s.off as i32 + delta12) as u32;
                } else if s.off >= suf1_start as u32 {
                    s.off = (s.off as i32 + delta1) as u32;
                }
            }
            for (rk, vs) in [((c1_meta >> 4) & 7, val_span1), ((c2_meta >> 4) & 7, val_span2)] {
                if rk == RK_PATH {
                    fr.path = vs;
                } else if rk == RK_AUTH {
                    fr.authority = vs;
                }
            }
            fr.max_val_bound = fr.max_val_bound.max(val_span1.len.max(val_span2.len).min(u16::MAX as u32) as u16);
            (scratch.fast_req, scratch.fast_req_valid) = (fr, true);
        } else {
            scratch.reset_fast_meta();
        }
        Ok(true)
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
        if Self::try_decode_varied_at(cache, slot, block, k, vpos, max_list, scratch)? {
            return Ok(true);
        }
        Self::try_decode_varied_pair(cache, slot, block, (k, vpos), max_list, scratch)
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

    #[inline]
    fn try_varied_candidate(cache: &DecCache, slot_idx: usize, is_mru: bool, block: &[u8], (b0, btail4, dyn_gen, max_list): (u8, u32, u64, usize), scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let slot = &cache.arena.slots[slot_idx];
        let (len, slen) = (block.len(), slot.wire_len as usize);
        if slen == 0 || slot.ins_mask != 0 || slot.hdr_len < 2 || slot.meta_len < slot.hdr_len || ((slot.dyn_gen ^ dyn_gen) & slot.dyn_gen_mask) != 0 {
            return Ok(false);
        }
        let wire = cache.slot_wire(slot);
        let tv = slot.tail_vpos as usize;
        let can_tail = tv > 0 && len > tv && wire[0] == b0 && wire[tv - 1] == block[tv - 1] && !(is_mru && slen <= WIRE_INLINE_MAX && len <= WIRE_INLINE_MAX && tv <= WIRE_INLINE_MAX);
        let can_mid = slot.wire_tail4 == btail4 || (len >= 8 && slen >= 8 && wire[..8] == block[..8]);
        if !can_tail && !can_mid {
            return Ok(false);
        }
        let diff_pos = first_diff_pos(wire, block);
        if can_tail && diff_pos >= tv {
            Self::try_decode_varied_at(cache, slot, block, (slot.hdr_len - 1) as usize, tv, max_list, scratch)
        } else if can_mid {
            Self::try_decode_prefix_mid_suffix(cache, slot, block, diff_pos, max_list, scratch)
        } else {
            Ok(false)
        }
    }

    #[inline(never)]
    fn decode_loop_other_slots(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        let mut pre_wsig = None;
        if let Some(cache) = self.cache.as_deref_mut() {
            let seed = if self.hash_seed != 0 { self.hash_seed } else { (cache.seed as u64) | 1 };
            let wsig = wire_exact_sig(block, seed);
            if self.hash_seed != 0 {
                pre_wsig = Some(wsig);
            }
            let set = Lru4SectionArena::<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>::set_of(wsig);
            let tag = Lru4SectionArena::<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>::tag_of(wsig);
            if cache.arena.has_tag_in_set(set, tag) {
                for ord in 0..CACHE_WAYS {
                    let idx = cache.arena.slot_idx(set, ord);
                    if cache.arena.tags[idx] != tag {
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
            if cache.varied_slots != 0 && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20 {
                let (b0, btail4) = (block[0], wire_tail4(block));
                let mru_idx = (cache.mru.slot_idx as usize) & (DEC_CACHE_SLOTS - 1);
                let vmask = cache.varied_slots;
                let (mut cands, mut nc) = ([u8::MAX; 4], 0usize);
                if (vmask & (1u64 << mru_idx)) != 0 {
                    cands[0] = mru_idx as u8;
                    nc = 1;
                }
                let mut push_cand = |idx1: u8| {
                    if idx1 != 0 {
                        let ci = idx1 - 1;
                        if (vmask & (1u64 << ci)) != 0 && !cands[..nc].contains(&ci) {
                            cands[nc] = ci;
                            nc += 1;
                        }
                    }
                };
                push_cand(cache.tail4_idx[tail4_bucket(btail4, seed)]);
                if len >= 16 {
                    push_cand(cache.pfx16_idx[pfx_bucket(&block[..16], seed)]);
                }
                if len >= 8 {
                    push_cand(cache.pfx8_idx[pfx_bucket(&block[..8], seed)]);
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
        self.decode_loop_miss(block, max_list, self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, pre_wsig, scratch)
    }

    #[cold]
    #[inline(never)]
    fn decode_loop_large_exact(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> bool {
        let len = block.len();
        let Some(cache) = self.cache.as_deref() else { return false };
        let mru_idx = (cache.mru.slot_idx as usize) & (DEC_CACHE_SLOTS - 1);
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
        eq_le128(&wire_inline[..len], &block[..len])
    }

    #[cold]
    #[inline(never)]
    fn finish_mru_cold(&mut self, scratch: &mut HeaderBlockScratch, need_copy: bool, need_replay: bool) -> Result<(), H2Error> {
        let Some(cache) = self.cache.as_deref() else { return Ok(()) };
        let (mru_idx, stamp) = ((cache.mru.slot_idx as usize) & (DEC_CACHE_SLOTS - 1), cache.mru.stamp);
        if need_copy {
            Self::copy_block_slot(cache, &cache.arena.slots[mru_idx], scratch);
        }
        if need_replay {
            self.replay_block_slot(mru_idx, stamp);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn try_decode_mru_tail_fallback(cache: &DecCache, m: &MruHdr, block: &[u8], tv: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        let mru_idx = (m.slot_idx as usize) & (DEC_CACHE_SLOTS - 1);
        let slot = &cache.arena.slots[mru_idx];
        Self::try_decode_varied_at(cache, slot, block, (slot.hdr_len - 1) as usize, tv, max_list, scratch)
    }

    #[inline(always)]
    fn try_decode_mru_tail_fast(cache: &DecCache, m: &MruHdr, block: &[u8], tv: usize, max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<bool, H2Error> {
        if (m.flags & BF_TAIL_REG) != 0 && (scratch.block_stamp & !3) == m.stamp && ((m.flags & BF_REQ_VALID) == 0 || scratch.fast_req_valid) {
            let lb = block[tv];
            let raw_len = (lb & 0x7F) as usize;
            if raw_len < 127 && tv + 1 + raw_len == block.len() {
                let (raw_v, v_huff) = (&block[tv + 1..], (lb & 0x80) != 0);
                let hl = m.hdr_len as usize;
                let k = hl - 1;
                let vstart = m.tail_vstart as usize;
                if let Some(parts) = scratch.block.try_inline_parts_mut() {
                    let Some((vlen, vf)) = Self::decode_str_inline(raw_v, v_huff, HUFF_FLAG_CLEAN_VALUE | HUFF_FLAG_CLEAN_PCHAR, parts.buf, vstart)? else {
                        scratch.clear_cold();
                        return Ok(false);
                    };
                    let new_bpos = vstart + vlen;
                    if new_bpos + hl * HPACK_ENTRY_OVERHEAD <= max_list && ((vf & HUFF_FLAG_CLEAN_VALUE) != 0 || (!v_huff && is_valid_strict_header_value(&parts.buf[vstart..new_bpos]))) {
                        parts.headers[k].value.len = vlen as u32;
                        (*parts.buf_len, *parts.hdr_len) = (new_bpos, hl);
                        if k < 16 {
                            *parts.prov_packed |= 1u64 << (16 + k);
                        }
                        scratch.block_stamp = m.stamp | 1;
                        scratch.fast_req.max_val_bound = m.max_val_bound.max(vlen.min(u16::MAX as usize) as u16);
                        return Ok(true);
                    }
                    scratch.clear_cold();
                }
            }
        }
        Self::try_decode_mru_tail_fallback(cache, m, block, tv, max_list, scratch)
    }

    #[inline(never)]
    fn decode_loop_outlined(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(cache) = self.cache.as_deref() {
            if len.wrapping_sub(1) < WIRE_INLINE_MAX {
                let m = &cache.mru;
                let tv = m.tail_vpos as usize;
                if tv > 0 && len > tv && ((m.dyn_gen ^ self.dyn_gen) & m.dyn_gen_mask) == 0 && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && Self::eq_wire_inline(&cache.mru_wire, block, tv) {
                    match Self::try_decode_mru_tail_fast(cache, m, block, tv, max_list, scratch) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {}
                        Err(e) => return Err(Self::clear_err(scratch, e)),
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
        self.decode_loop_miss(block, max_list, len.wrapping_sub(1) < BLOCK_WIRE_MAX && self.required_table_size_update == NO_REQ_TABLE_SIZE_UPDATE && (block[0] & 0xE0) != 0x20, None, scratch)
    }

    #[inline(always)]
    fn decode_loop_inline(&mut self, block: &[u8], max_list: usize, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let len = block.len();
        if let Some(cache) = self.cache.as_deref() {
            let m = &cache.mru;
            if (m.inline_wire_len as usize) == len
                && let Some(w) = cache.mru_wire.get(..len)
                && ((m.dyn_gen ^ self.dyn_gen) & m.dyn_gen_mask) == 0
                && max_list >= (m.list_size as usize)
                && eq_le128(w, block)
            {
                let need_copy = scratch.block_stamp ^ m.stamp;
                let need_replay = ((cache.last_replace_gen ^ self.dyn_gen) | (cache.last_replace_key ^ m.stamp)) & m.ins_replay_mask;
                if (need_copy | need_replay) != 0 {
                    return self.finish_mru_cold(scratch, need_copy != 0, need_replay != 0);
                }
                return Ok(());
            }
        }
        self.decode_loop_outlined(block, max_list, scratch)
    }

    #[cold]
    #[inline(never)]
    fn cache_block_slot(
        cache: &mut Option<Box<DecCache>>, hash_seed: u64, pre_wsig: Option<u64>, (block, ibuf, ihdrs): (&[u8], &[u8], &[SpanHeader]),
        (dyn_gen, prov, prio_val, prio_multi, fast_req): (u64, u64, Span, bool, FastReqCache), (reads_dyn, req_valid, ni_mask, ins_mask): (bool, bool, u64, u64), hdr_meta_in: Option<(&[u16], &[u16], &[u8])>,
    ) -> u64 {
        let dc = crate::get_or_alloc_boxed(cache, || DecCache::new(hash_seed));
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
        let flags = (u8::from(req_valid) * BF_REQ_VALID) | (u8::from(tail_reg) * BF_TAIL_REG) | (u8::from(prio_multi) * BF_PRIO_MULTI);
        let pad_len = if bpos <= FIELD_BLOCK_INLINE_BUF { FIELD_BLOCK_INLINE_PAD } else { 0 };
        let wire_off = bpos + pad_len;
        let need = wire_off + block.len();
        let wsig = pre_wsig.unwrap_or_else(|| wire_exact_sig(block, seed));
        let set = Lru4SectionArena::<BlockSlot, DecAuxEntry, DEC_CACHE_SETS, DEC_CACHE_SLOTS>::set_of(wsig);
        let victim = dc.arena.victim_idx(set);
        let ok = dc.arena.ensure_space(victim, need, hpos, DEC_POOL_MAX, DEC_AUX_MAX);
        if !ok {
            dc.mru = MruHdr::EMPTY;
            dc.varied_slots = 0;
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
        s.priority_val = prio_val;
        s.fast_req = fast_req;
        s.buf_off = buf_off as u32;
        s.buf_len = need as u16;
        s.aux_off = aux_off as u16;
        dc.arena.set_tag(victim, wsig);
        dc.arena.promote_victim(set);
        dc.set_mru(victim);
        if ins_mask == 0 && meta_len >= hpos as u8 && hpos >= 2 {
            dc.varied_slots |= 1u64 << victim;
            let v1 = (victim + 1) as u8;
            dc.tail4_idx[tail4_bucket(tail4, seed)] = v1;
            if (tail_vpos as usize) >= 16 && block.len() >= 16 {
                dc.pfx16_idx[pfx_bucket(&block[..16], seed)] = v1;
            }
            if (tail_vpos as usize) >= 8 && block.len() >= 8 {
                dc.pfx8_idx[pfx_bucket(&block[..8], seed)] = v1;
            }
        } else {
            dc.varied_slots &= !(1u64 << victim);
        }
        stamp
    }

    #[inline(never)]
    fn decode_loop_miss(&mut self, block: &[u8], max_list: usize, can_cache: bool, pre_wsig: Option<u64>, scratch: &mut HeaderBlockScratch) -> Result<(), H2Error> {
        let pos = if self.required_table_size_update != NO_REQ_TABLE_SIZE_UPDATE || block.first().is_some_and(|&b| (b & 0xE0) == 0x20) {
            self.decode_leading_size_updates(block).map_err(|e| Self::clear_err(scratch, e))?
        } else {
            0
        };
        let (mut pos, mut bpos, mut hpos, mut fm) = (pos, 0usize, 0usize, FastMetaAcc::new());
        let (mut hdr_wire_off, mut hdr_name_wlen, mut hdr_meta, mut prev_pos) = ([0u16; FIELD_BLOCK_INLINE_HDRS], [0u16; FIELD_BLOCK_INLINE_HDRS], [0u8; FIELD_BLOCK_INLINE_HDRS], 0usize);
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
                                        record_priority_span(&mut prio_val, &mut prio_multi, Span { off: (bpos + e.name_len as usize) as u32, len: e.val_len });
                                    }
                                    (total, e.name_len as usize, e.meta & 0x0F, (e.meta >> 4) & 7)
                                };
                                let val_span = Span { off: (bpos + nlen) as u32, len: (total - nlen) as u32 };
                                ihdrs[hpos] = SpanHeader { name: Span { off: bpos as u32, len: nlen as u32 }, value: val_span };
                                fm.record(hpos, flags, rk, nlen, val_span, &ibuf[bpos + nlen..bpos + total]);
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
                        fm.record(hpos, meta, (meta >> 4) & 7, nlen, val_span, &ibuf[bpos + nlen..bpos + total]);
                        ni_mask |= ((mode & 1) as u64) << hpos;
                        if (meta & DYN_META_IS_PRIORITY) != 0 {
                            record_priority_span(&mut prio_val, &mut prio_multi, val_span);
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
                (scratch.block_stamp, scratch.static_key, scratch.never_indexed_mask) = (0, 0, ni_mask);
                (scratch.priority_off, scratch.priority_len, scratch.priority_multi) = (prio_val.off, prio_val.len as u16, prio_multi);
                if pos == block.len() {
                    let prov = fm.prov;
                    let (freq, freq_ok) = fm.finish(&ibuf[..bpos], hpos);
                    (scratch.fast_req, scratch.fast_req_valid) = (freq, freq_ok);
                    if can_cache && hpos <= BLOCK_HDR_MAX && bpos <= BLOCK_DEC_MAX && !(reads_dyn && ins_mask != 0) {
                        scratch.block_stamp = Self::maybe_cache_decoded(
                            (cache, hash_seed),
                            pre_wsig,
                            (block, &ibuf[..bpos], &ihdrs[..hpos]),
                            (*dyn_gen, prov, prio_val, prio_multi, scratch.fast_req),
                            (reads_dyn, freq_ok, ni_mask, ins_mask, prev_pos),
                            (&hdr_wire_off[..hpos], &hdr_name_wlen[..hpos], &hdr_meta[..hpos]),
                        );
                    }
                    return Ok(());
                }
                return self.decode_loop_slow(
                    block,
                    (pos, bpos + hpos * HPACK_ENTRY_OVERHEAD, max_list),
                    (can_cache, reads_dyn, ins_mask, pre_wsig),
                    (fm, prev_pos),
                    (&hdr_wire_off[..hpos], &hdr_name_wlen[..hpos], &hdr_meta[..hpos]),
                    scratch,
                );
            }
        }
        scratch.clear();
        self.decode_loop_slow(block, (pos, 0, max_list), (can_cache, false, 0, pre_wsig), (fm, 0), (&[], &[], &[]), scratch)
    }

    #[inline(never)]
    fn decode_loop_slow(
        &mut self, block: &[u8], bounds: (usize, usize, usize), flags: (bool, bool, u64, Option<u64>), acc: (FastMetaAcc, usize), meta_prefix: (&[u16], &[u16], &[u8]), scratch: &mut HeaderBlockScratch,
    ) -> Result<(), H2Error> {
        let (mut hdr_wire_off, mut hdr_name_wlen, mut hdr_meta) = ([0u16; BLOCK_HDR_MAX], [0u16; BLOCK_HDR_MAX], [0u8; BLOCK_HDR_MAX]);
        let plen = meta_prefix.0.len().min(BLOCK_HDR_MAX);
        hdr_wire_off[..plen].copy_from_slice(&meta_prefix.0[..plen]);
        hdr_name_wlen[..plen].copy_from_slice(&meta_prefix.1[..plen]);
        hdr_meta[..plen].copy_from_slice(&meta_prefix.2[..plen]);
        self.decode_loop_slow_inner(block, bounds, flags, acc, (&mut hdr_wire_off, &mut hdr_name_wlen, &mut hdr_meta), scratch).map_err(|e| Self::clear_err(scratch, e))
    }

    #[inline]
    fn decode_loop_slow_inner(
        &mut self, block: &[u8], (mut pos, mut list_size, max_list): (usize, usize, usize), (can_cache, mut reads_dyn, mut ins_mask, pre_wsig): (bool, bool, u64, Option<u64>),
        (mut fm, mut prev_pos): (FastMetaAcc, usize), (hdr_wire_off, hdr_name_wlen, hdr_meta): (&mut [u16; BLOCK_HDR_MAX], &mut [u16; BLOCK_HDR_MAX], &mut [u8; BLOCK_HDR_MAX]), scratch: &mut HeaderBlockScratch,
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
                let val_span = scratch.headers()[hpos].value;
                fm.record(hpos, flags, rk, nlen, val_span, val_span.as_slice(scratch.buffer()));
                if hpos < BLOCK_HDR_MAX {
                    hdr_wire_off[hpos] = hdr_start as u16;
                    hdr_name_wlen[hpos] = 0;
                    hdr_meta[hpos] = 0;
                }
                hpos += 1;
                continue;
            }
            let lit = self.decode_lit_entry(block, pos, &mut list_size, max_list, scratch)?;
            pos = lit.next_pos;
            reads_dyn |= lit.reads_dyn;
            fm.record(hpos, lit.meta, lit.rk, lit.nlen, lit.val_span, lit.val_span.as_slice(scratch.buffer()));
            if hpos < BLOCK_HDR_MAX {
                hdr_wire_off[hpos] = hdr_start as u16;
                hdr_name_wlen[hpos] = if lit.mode != 2 { u16::try_from(lit.vpos.saturating_sub(hdr_start)).unwrap_or(0) } else { 0 };
                hdr_meta[hpos] = lit.meta;
                if lit.mode == 2 {
                    ins_mask |= 1u64 << hpos;
                }
            }
            hpos += 1;
        }
        let (hl, dl) = (scratch.len(), scratch.buffer().len());
        let prov = fm.prov;
        let (freq, freq_ok) = fm.finish(scratch.buffer(), hl);
        (scratch.fast_req, scratch.fast_req_valid) = (freq, freq_ok);
        if can_cache && !(reads_dyn && ins_mask != 0) && block.len() <= BLOCK_WIRE_MAX && hl.wrapping_sub(1) < BLOCK_HDR_MAX && dl <= BLOCK_DEC_MAX {
            let mut ni_mask = 0u64;
            for i in 0..hl {
                if scratch.is_never_indexed(i) {
                    ni_mask |= 1u64 << i;
                }
            }
            let stamp = Self::maybe_cache_decoded(
                (&mut self.cache, &mut self.hash_seed),
                pre_wsig,
                (block, scratch.buffer(), scratch.headers()),
                (self.dyn_gen, prov, scratch.priority_span(), scratch.priority_multi, scratch.fast_req),
                (reads_dyn, freq_ok, ni_mask, ins_mask, prev_pos),
                (&hdr_wire_off[..hl], &hdr_name_wlen[..hl], &hdr_meta[..hl]),
            );
            if stamp != 0 {
                scratch.never_indexed_mask = ni_mask;
                scratch.block_stamp = stamp;
            }
        }
        Ok(())
    }

    #[inline]
    fn maybe_cache_decoded(
        (cache, hash_seed): (&mut Option<Box<DecCache>>, &mut u64), pre_wsig: Option<u64>, (block, ibuf, ihdrs): (&[u8], &[u8], &[SpanHeader]),
        (dyn_gen, prov, prio_val, prio_multi, fast_req): (u64, u64, Span, bool, FastReqCache), (reads_dyn, freq_ok, ni_mask, ins_mask, prev_pos): (bool, bool, u64, u64, usize), hdr_meta: (&[u16], &[u16], &[u8]),
    ) -> u64 {
        let hpos = ihdrs.len();
        let sig_slice = if hpos > 1 && prev_pos > 0 { &block[..prev_pos] } else { block };
        let exact_pre = if !reads_dyn && sig_slice.len() == block.len() { pre_wsig } else { None };
        let ssig_fn = |dkey, seed| if hpos > 1 && ins_mask == 0 { shape_sig(block, hpos, hdr_meta.0, hdr_meta.1, dkey, seed) } else { 0 };
        if Self::try_admit_cache(cache, hash_seed, (dyn_gen, reads_dyn), sig_slice, exact_pre, ssig_fn) {
            Self::cache_block_slot(cache, *hash_seed, pre_wsig, (block, ibuf, ihdrs), (dyn_gen, prov, prio_val, prio_multi, fast_req), (reads_dyn, freq_ok, ni_mask, ins_mask), Some(hdr_meta))
        } else {
            0
        }
    }

    #[inline]
    fn try_admit_cache(cache: &mut Option<Box<DecCache>>, hash_seed: &mut u64, (dyn_gen, reads_dyn): (u64, bool), sig_slice: &[u8], exact_pre: Option<u64>, ssig_fn: impl FnOnce(u64, u64) -> u64) -> bool {
        if *hash_seed == 0 {
            *hash_seed = next_seed64();
        }
        let (dkey, seed) = (if reads_dyn { dyn_gen } else { 0 }, *hash_seed);
        let sig = exact_pre.unwrap_or_else(|| wire_sig(sig_slice, dkey, seed));
        let dc = crate::get_or_alloc_boxed(cache, || DecCache::new(seed));
        let ssig = ssig_fn(dkey, seed);
        let exact_hit = super::check_or_insert_recent(&mut dc.recent_exact, sig);
        let shape_hit = ssig != 0 && super::check_or_insert_recent(&mut dc.recent_shape, ssig);
        exact_hit || shape_hit
    }
}
