//! Transactional RFC 9204 QPACK encoder with RAII rollback, sensitive-header enforcement, and zero-copy single-pass staging.

use crate::{
    error::H3Error,
    frame::{H3FrameHeader, H3FrameType},
    qpack::{
        drain_decoder_stream, encode_encoder_instruction, encode_encoder_instruction_into, encode_prefixed_int_into, encode_required_insert_count, static_lookup, IndexingMode, QpackDecoderInstruction, QpackDynamicTable,
        QpackEncoderInstruction, QPACK_ENTRY_OVERHEAD, STATIC_SENSITIVE_MASK,
    },
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use marbhttp_header_secure::{
    binary_http::{copy_short_inline, encode_string_prefixed, eq_bytes_swar, fast_hash_pair, fast_hash_slice, is_sensitive_header, IntMap},
    huffman as shared_huff, ByteSink, SliceSink,
};
const DEFAULT_MAX_TRACKED_SECTIONS: usize = 256;
const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4;
const INLINE_SECTION_REFS: usize = 8;
const WARM_MAX_HEADERS: usize = 64;
const LIT_CACHE_SLOTS: usize = 64;
const LIT_CACHE_NAME_MAX: usize = 20;
const LIT_CACHE_VAL_MAX: usize = 40;
const LIT_CACHE_WIRE_MAX: usize = 64;
const LIT_NAME_SLOTS: usize = 32;
const LIT_NAME_MAX: usize = 24;
const LIT_NAME_WIRE_MAX: usize = 28;
const LIT_SAFE_REG_BIT: u32 = 1u32 << 31;
const LIT_SAFE_TRL_BIT: u32 = 1u32 << 30;
const ENC_SEC_SLOTS: usize = 2;
const ENC_SEC_HDR_MAX: usize = 12;
const ENC_SEC_WIRE_MAX: usize = 256;
const SEC_KV_USABLE: usize = 512;
const SEC_KV_BYTES: usize = SEC_KV_USABLE;
const STAGE_BUF_LEN: usize = 512;
const STAGE_FLUSH_LIM: usize = 448;
const PREFIX_RESERVE: usize = 24;
#[inline(always)]
fn effective_indexing_mode(name: &[u8], req: IndexingMode) -> IndexingMode {
    if is_sensitive_header(name) {
        IndexingMode::NeverIndexed
    } else {
        req
    }
}
#[inline(always)]
const fn mode_key(mode: IndexingMode, use_huff: bool) -> u8 {
    (match mode {
        IndexingMode::Indexed => 0,
        IndexingMode::WithoutIndexing => 1,
        IndexingMode::NeverIndexed => 2,
    }) | (if use_huff { 4 } else { 0 })
}
#[inline(always)]
fn emit_indexed_6bit(val: u64, prefix: u8, out: &mut dyn ByteSink) -> Result<(), H3Error> {
    if val < 63 {
        out.try_push(prefix | (val as u8))?;
        Ok(())
    } else {
        encode_prefixed_int_into(val, 6, prefix, out)
    }
}
#[inline(always)]
fn emit_ric_and_zero_delta(ric: u64, max_cap: usize, out: &mut dyn ByteSink) -> Result<(), H3Error> {
    let enc_ric = encode_required_insert_count(ric, max_cap);
    if enc_ric < 255 {
        out.try_push(enc_ric as u8)?;
    } else {
        encode_prefixed_int_into(enc_ric, 8, 0x00, out)?;
    }
    out.try_push(0x00)?;
    Ok(())
}
#[derive(Clone, Debug)]
struct SectionRef {
    ric: u64,
    inline_refs: [u64; INLINE_SECTION_REFS],
    inline_len: u8,
    extra_refs: Vec<u64>,
}
#[derive(Clone, Debug, Default)]
struct StreamRefState {
    first: Option<SectionRef>,
    more: VecDeque<SectionRef>,
    max_ric: u64,
}
struct PendingSectionRefs {
    stream_id: u64,
    ric: u64,
    sec: SectionRef,
}
type WarmCacheInfo = (u64, u64, [u8; 40], usize, [u8; ENC_SEC_HDR_MAX], u8);
type WarmEncRes = Result<(usize, Option<PendingSectionRefs>, Option<WarmCacheInfo>), H3Error>;
#[derive(Clone, Copy)]
enum HeaderSlice<'a> {
    Pairs(&'a [(&'a [u8], &'a [u8])]),
    Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]),
}
impl<'a> HeaderSlice<'a> {
    #[inline(always)]
    const fn len(self) -> usize {
        match self {
            Self::Pairs(h) => h.len(),
            Self::Modes(h) => h.len(),
        }
    }
    #[inline(always)]
    fn get(self, i: usize) -> (&'a [u8], &'a [u8], IndexingMode) {
        match self {
            Self::Pairs(h) => {
                let (n, v) = h[i];
                (n, v, IndexingMode::Indexed)
            }
            Self::Modes(h) => h[i],
        }
    }
}
struct DynSink<'a, S: ByteSink + ?Sized>(&'a mut S);
impl<S: ByteSink + ?Sized> ByteSink for DynSink<'_, S> {
    #[inline(always)]
    fn len(&self) -> usize {
        self.0.len()
    }
    #[inline(always)]
    fn try_push(&mut self, b: u8) -> Result<(), marbhttp_header_secure::SinkOverflow> {
        self.0.try_push(b)
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, s: &[u8]) -> Result<(), marbhttp_header_secure::SinkOverflow> {
        self.0.try_extend_from_slice(s)
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        self.0.truncate(len)
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.0.reserve(additional)
    }
}
struct StageBuf {
    stack: [u8; 256],
    pos: usize,
    spilled: Vec<u8>,
}
impl StageBuf {
    #[inline(always)]
    fn new(reserve: usize) -> Self {
        Self { stack: [0u8; 256], pos: reserve, spilled: Vec::new() }
    }
    #[cold]
    #[inline(never)]
    fn spill(&mut self, extra: usize) {
        self.spilled.reserve(self.pos + extra);
        self.spilled.extend_from_slice(&self.stack[..self.pos]);
    }
    #[inline(always)]
    fn payload_from(&self, start: usize) -> &[u8] {
        if self.spilled.is_empty() {
            &self.stack[start..self.pos]
        } else {
            &self.spilled[start..]
        }
    }
}
impl ByteSink for StageBuf {
    #[inline(always)]
    fn len(&self) -> usize {
        if self.spilled.is_empty() {
            self.pos
        } else {
            self.spilled.len()
        }
    }
    #[inline(always)]
    fn try_push(&mut self, b: u8) -> Result<(), marbhttp_header_secure::SinkOverflow> {
        if self.spilled.is_empty() && self.pos < self.stack.len() {
            self.stack[self.pos] = b;
            self.pos += 1;
        } else {
            if self.spilled.is_empty() {
                self.spill(64);
            }
            self.spilled.push(b);
        }
        Ok(())
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, s: &[u8]) -> Result<(), marbhttp_header_secure::SinkOverflow> {
        if self.spilled.is_empty() && self.pos + s.len() <= self.stack.len() {
            self.stack[self.pos..self.pos + s.len()].copy_from_slice(s);
            self.pos += s.len();
        } else {
            if self.spilled.is_empty() {
                self.spill(s.len());
            }
            self.spilled.extend_from_slice(s);
        }
        Ok(())
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        if self.spilled.is_empty() {
            self.pos = self.pos.min(len);
        } else {
            self.spilled.truncate(len);
        }
    }
}
#[derive(Clone, Copy)]
enum DynMut<'a> {
    None,
    Dup(u64),
    Insert(&'a [u8], &'a [u8], u64, u64),
}
impl SectionRef {
    #[inline(always)]
    fn new(ric: u64) -> Self {
        Self { ric, inline_refs: [0; INLINE_SECTION_REFS], inline_len: 0, extra_refs: Vec::new() }
    }
    #[inline(always)]
    fn push(&mut self, abs: u64) {
        let l = self.inline_len as usize;
        if l < INLINE_SECTION_REFS {
            self.inline_refs[l] = abs;
            self.inline_len = (l + 1) as u8;
        } else {
            self.extra_refs.push(abs);
        }
    }
    #[inline(always)]
    fn add_all_refs(&self, d: &mut QpackDynamicTable) {
        for &a in &self.inline_refs[..self.inline_len as usize] {
            d.add_ref(a);
        }
        for &a in &self.extra_refs {
            d.add_ref(a);
        }
    }
    #[inline(always)]
    fn release_all(self, d: &mut QpackDynamicTable) {
        for &a in &self.inline_refs[..self.inline_len as usize] {
            d.release_ref(a);
        }
        for a in self.extra_refs {
            d.release_ref(a);
        }
    }
}
impl StreamRefState {
    #[inline(always)]
    fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.more.len()
    }
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
    #[inline(always)]
    fn push_back(&mut self, sec: SectionRef) {
        if self.first.is_none() {
            self.first = Some(sec);
        } else {
            self.more.push_back(sec);
        }
    }
    #[inline(always)]
    fn pop_front(&mut self) -> Option<SectionRef> {
        let sec = self.first.take()?;
        if !self.more.is_empty() {
            self.first = self.more.pop_front();
        }
        Some(sec)
    }
    #[inline(always)]
    fn recompute_max_ric(&self) -> u64 {
        self.more.iter().fold(self.first.as_ref().map_or(0, |s| s.ric), |m, s| m.max(s.ric))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboundStep {
    Continue(u8),
    AbortFastPath,
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct OutboundMeta {
    pub(crate) valid: bool,
    pub(crate) is_trailers: bool,
    pub(crate) is_client_req: bool,
    pub(crate) has_auth_or_host: bool,
    pub(crate) has_cl: bool,
    pub(crate) has_priority: bool,
    pub(crate) method_code: u8,
    pub(crate) status: u16,
    pub(crate) max_name: u16,
    pub(crate) max_val: u16,
    pub(crate) path_len: u16,
    pub(crate) cl: u64,
    pub(crate) total_size: u64,
}
impl OutboundMeta {
    pub(crate) const NONE: Self =
        Self { valid: false, is_trailers: false, is_client_req: false, has_auth_or_host: false, has_cl: false, has_priority: false, method_code: 0, status: 0, max_name: 0, max_val: 0, path_len: 0, cl: 0, total_size: 0 };
}
pub(crate) trait OutboundValidator<'a> {
    type Output;
    fn check_cached(&self, meta: OutboundMeta) -> Result<Option<Self::Output>, H3Error>;
    fn step(&mut self, name: &'a [u8], val: &'a [u8], safe_reg: bool, safe_trl: bool) -> Result<OutboundStep, H3Error>;
    fn finish(&self) -> Result<Option<(OutboundMeta, Self::Output)>, H3Error>;
}
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct LitSlot {
    meta: u32,
    name: [u8; LIT_CACHE_NAME_MAX],
    val: [u8; LIT_CACHE_VAL_MAX],
    wire: [u8; LIT_CACHE_WIRE_MAX],
}
#[derive(Clone, Copy, Debug)]
struct LitNameSlot {
    tag: u16,
    wire_len: u8,
    name_len: u8,
    name: [u8; LIT_NAME_MAX],
    wire: [u8; LIT_NAME_WIRE_MAX],
}
#[repr(C)]
#[derive(Clone, Debug)]
struct SecKv {
    meta: [(u16, u8, u8); ENC_SEC_HDR_MAX],
    bytes: [u8; SEC_KV_BYTES],
}
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct EncSecSlot {
    sig: u64,
    wire_len: u16,
    hdr_len: u8,
    hdr_pfx_len: u8,
    use_huff: bool,
    valid: bool,
    out_meta: OutboundMeta,
    kv: SecKv,
    wire: [u8; ENC_SEC_WIRE_MAX + 3],
}
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct DynSecSlot {
    ric: u64,
    drain_ok: bool,
    valid: bool,
    hdr_len: u8,
    wire_len: u8,
    refs_len: u8,
    ref_rels: [u8; ENC_SEC_HDR_MAX],
    wire: [u8; 42],
    kv: SecKv,
    pfx_sig: u128,
    pfx_ric: u64,
    pfx_min_ref: u64,
    pfx_drain_ok: bool,
    pfx_valid: bool,
    pfx_hdr_len: u8,
    pfx_wire_len: u8,
    pfx_refs_len: u8,
    pfx_refs: [u64; ENC_SEC_HDR_MAX],
    pfx_wire: [u8; 40],
    pfx_kv: SecKv,
}
#[derive(Clone, Debug)]
struct EncodeLitCache {
    sec_order: [u8; ENC_SEC_SLOTS],
    last_miss_sig: u64,
    lit_admit: [u32; LIT_CACHE_SLOTS],
    sections: [EncSecSlot; ENC_SEC_SLOTS],
    slots: [LitSlot; LIT_CACHE_SLOTS],
    name_slots: [LitNameSlot; LIT_NAME_SLOTS],
    stage: [u8; STAGE_BUF_LEN],
    pfx_valid: bool,
    pfx_use_huff: bool,
    pfx_hdr_len: u8,
    pfx_wire_len: u16,
    pfx_kv: SecKv,
    pfx_wire: [u8; ENC_SEC_WIRE_MAX],
}
impl SecKv {
    const EMPTY: Self = Self { meta: [(0, 0, 0); ENC_SEC_HDR_MAX], bytes: [0; SEC_KV_BYTES] };
}
impl EncodeLitCache {
    const EMPTY_SLOT: LitSlot = LitSlot { meta: 0x0000_f000, name: [0; LIT_CACHE_NAME_MAX], val: [0; LIT_CACHE_VAL_MAX], wire: [0; LIT_CACHE_WIRE_MAX] };
    const EMPTY_NAME: LitNameSlot = LitNameSlot { tag: 0, wire_len: 0, name_len: 0, name: [0; LIT_NAME_MAX], wire: [0; LIT_NAME_WIRE_MAX] };
    const EMPTY_SEC: EncSecSlot = EncSecSlot { sig: 0, wire_len: 0, hdr_len: 0, hdr_pfx_len: 0, use_huff: false, valid: false, out_meta: OutboundMeta::NONE, kv: SecKv::EMPTY, wire: [0; ENC_SEC_WIRE_MAX + 3] };
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self {
            sec_order: [0, 1],
            last_miss_sig: 0,
            lit_admit: [0; LIT_CACHE_SLOTS],
            sections: [Self::EMPTY_SEC; ENC_SEC_SLOTS],
            slots: [Self::EMPTY_SLOT; LIT_CACHE_SLOTS],
            name_slots: [Self::EMPTY_NAME; LIT_NAME_SLOTS],
            stage: [0u8; STAGE_BUF_LEN],
            pfx_valid: false,
            pfx_use_huff: false,
            pfx_hdr_len: 0,
            pfx_wire_len: 0,
            pfx_kv: SecKv::EMPTY,
            pfx_wire: [0; ENC_SEC_WIRE_MAX],
        }
    }
}
impl DynSecSlot {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self {
            ric: 0,
            drain_ok: false,
            valid: false,
            hdr_len: 0,
            wire_len: 0,
            refs_len: 0,
            ref_rels: [0; ENC_SEC_HDR_MAX],
            wire: [0; 42],
            kv: SecKv::EMPTY,
            pfx_sig: 0,
            pfx_ric: 0,
            pfx_min_ref: u64::MAX,
            pfx_drain_ok: false,
            pfx_valid: false,
            pfx_hdr_len: 0,
            pfx_wire_len: 0,
            pfx_refs_len: 0,
            pfx_refs: [0; ENC_SEC_HDR_MAX],
            pfx_wire: [0; 40],
            pfx_kv: SecKv::EMPTY,
        }
    }
}
#[inline(always)]
fn store_kv(kv: &mut SecKv, headers: &[(&[u8], &[u8])]) -> bool {
    let mut off = 0usize;
    for (m, &(n, v)) in kv.meta.iter_mut().zip(headers) {
        if n.len().wrapping_sub(1) >= LIT_CACHE_NAME_MAX || v.len().wrapping_sub(1) >= LIT_CACHE_VAL_MAX || off + n.len() + v.len() > SEC_KV_USABLE {
            return false;
        }
        *m = (off as u16, n.len() as u8, v.len() as u8);
        kv.bytes[off..off + n.len()].copy_from_slice(n);
        off += n.len();
        kv.bytes[off..off + v.len()].copy_from_slice(v);
        off += v.len();
    }
    true
}
#[inline(always)]
fn eq_kv(a: &[u8], b: &[u8]) -> bool {
    eq_bytes_swar(a, b)
}
#[inline(always)]
fn kv_matches(kv: &SecKv, headers: &[(&[u8], &[u8])]) -> bool {
    for (&(off, nl, vl), &(name, value)) in kv.meta.iter().zip(headers) {
        let (o, nlu, vlu) = (off as usize, nl as usize, vl as usize);
        if name.len() != nlu || value.len() != vlu {
            return false;
        }
        let Some(pair) = kv.bytes.get(o..o + nlu + vlu) else {
            return false;
        };
        let (sn, sv) = pair.split_at(nlu);
        if !eq_kv(sn, name) || !eq_kv(sv, value) {
            return false;
        }
    }
    true
}
#[inline(always)]
fn lit_slot_idx(tag_len: u32, name: &[u8], value: &[u8]) -> usize {
    ((tag_len ^ ((name[0] as u32) << 12) ^ ((name[name.len() >> 1] as u32) << 16) ^ ((name[name.len() - 1] as u32) << 20) ^ ((value[0] as u32) << 24) ^ ((value[value.len() >> 1] as u32) << 5)).wrapping_mul(0x9e37_79b1)
        >> 26) as usize
}
#[inline(always)]
fn lit_name_idx(name: &[u8]) -> usize {
    let nl = name.len();
    (((nl as u32) ^ ((name[0] as u32) << 8) ^ ((name[nl >> 1] as u32) << 16) ^ ((name[nl - 1] as u32) << 24)).wrapping_mul(0x9e37_79b1) >> 27) as usize
}
#[inline(always)]
fn lit_name_tag(nl: usize, never: bool, use_huff: bool) -> u16 {
    (nl as u16) | (u16::from(never) << 8) | (u16::from(use_huff) << 9) | 0x8000
}
trait LitNameSink {
    fn write_cached(&mut self, wire: &[u8]) -> Result<bool, H3Error>;
    fn encode_fresh(&mut self, name: &[u8], pfx: u8, use_huff: bool, slot: &mut LitNameSlot, tag: u16) -> Result<bool, H3Error>;
    fn encode_long(&mut self, name: &[u8], pfx: u8, use_huff: bool) -> Result<bool, H3Error>;
}
struct BufLitSink<'a> {
    buf: &'a mut [u8; STAGE_BUF_LEN],
    pos: &'a mut usize,
    out: &'a mut dyn ByteSink,
}
impl LitNameSink for BufLitSink<'_> {
    #[inline(always)]
    fn write_cached(&mut self, wire: &[u8]) -> Result<bool, H3Error> {
        let (wl, mut flushed) = (wire.len(), false);
        if *self.pos + wl > STAGE_FLUSH_LIM {
            self.out.try_extend_from_slice(&self.buf[..*self.pos])?;
            *self.pos = 0;
            flushed = true;
        }
        copy_short_inline(&mut self.buf[*self.pos..*self.pos + wl], wire);
        *self.pos += wl;
        Ok(flushed)
    }
    #[inline(always)]
    fn encode_fresh(&mut self, name: &[u8], pfx: u8, use_huff: bool, slot: &mut LitNameSlot, tag: u16) -> Result<bool, H3Error> {
        let mut flushed = false;
        if *self.pos + LIT_NAME_WIRE_MAX > STAGE_FLUSH_LIM {
            self.out.try_extend_from_slice(&self.buf[..*self.pos])?;
            *self.pos = 0;
            flushed = true;
        }
        let start = *self.pos;
        let f2 = push_str_buf(self.buf, self.pos, self.out, name, (3, 0x08, pfx), use_huff)?;
        if !f2 && *self.pos - start <= LIT_NAME_WIRE_MAX {
            let wl = *self.pos - start;
            (slot.tag, slot.wire_len, slot.name_len) = (tag, wl as u8, name.len() as u8);
            slot.name[..name.len()].copy_from_slice(name);
            slot.wire[..wl].copy_from_slice(&self.buf[start..*self.pos]);
        }
        Ok(flushed || f2)
    }
    #[inline(always)]
    fn encode_long(&mut self, name: &[u8], pfx: u8, use_huff: bool) -> Result<bool, H3Error> {
        push_str_buf(self.buf, self.pos, self.out, name, (3, 0x08, pfx), use_huff)
    }
}
impl LitNameSink for StageBuf {
    #[inline(always)]
    fn write_cached(&mut self, wire: &[u8]) -> Result<bool, H3Error> {
        let _ = self.try_extend_from_slice(wire);
        Ok(false)
    }
    #[inline(always)]
    fn encode_fresh(&mut self, name: &[u8], pfx: u8, use_huff: bool, slot: &mut LitNameSlot, tag: u16) -> Result<bool, H3Error> {
        let start = self.len();
        let _ = encode_string_prefixed(name, 3, 0x08, pfx, use_huff, self);
        let wl = self.len() - start;
        if wl <= LIT_NAME_WIRE_MAX {
            (slot.tag, slot.wire_len, slot.name_len) = (tag, wl as u8, name.len() as u8);
            slot.name[..name.len()].copy_from_slice(name);
            slot.wire[..wl].copy_from_slice(&self.payload_from(start)[..wl]);
        }
        Ok(false)
    }
    #[inline(always)]
    fn encode_long(&mut self, name: &[u8], pfx: u8, use_huff: bool) -> Result<bool, H3Error> {
        let _ = encode_string_prefixed(name, 3, 0x08, pfx, use_huff, self);
        Ok(false)
    }
}
#[inline(always)]
fn push_lit_name<S: LitNameSink>(name_slots: &mut [LitNameSlot; LIT_NAME_SLOTS], sink: &mut S, name: &[u8], never: bool, use_huff: bool) -> Result<bool, H3Error> {
    let (nl, pfx) = (name.len(), if never { 0x30 } else { 0x20 });
    if nl.wrapping_sub(1) < LIT_NAME_MAX {
        let (idx, tag) = (lit_name_idx(name), lit_name_tag(nl, never, use_huff));
        let s = &mut name_slots[idx];
        if s.tag == tag && eq_bytes_swar(&s.name[..nl], name) {
            return sink.write_cached(&s.wire[..s.wire_len as usize]);
        }
        return sink.encode_fresh(name, pfx, use_huff, s, tag);
    }
    sink.encode_long(name, pfx, use_huff)
}
enum LitProbe<'a> {
    Hit(&'a LitSlot),
    Miss(Option<(u32, usize)>),
}
#[inline(always)]
fn probe_lit_slot<'a>(slots: &'a [LitSlot; LIT_CACHE_SLOTS], name: &[u8], value: &[u8], raw_mode: IndexingMode, use_huff: bool) -> LitProbe<'a> {
    let (nl, vl) = (name.len(), value.len());
    if nl.wrapping_sub(1) < LIT_CACHE_NAME_MAX && vl.wrapping_sub(1) < LIT_CACHE_VAL_MAX {
        let tag_len = (nl as u32) | ((vl as u32) << 6);
        let (idx, tag) = (lit_slot_idx(tag_len, name, value), tag_len | ((mode_key(raw_mode, use_huff) as u32) << 12));
        let s = &slots[idx];
        if (s.meta & 0x7fff) == tag && eq_bytes_swar(&s.name[..nl], name) && eq_bytes_swar(&s.val[..vl], value) {
            return LitProbe::Hit(s);
        }
        return LitProbe::Miss(Some((tag, idx)));
    }
    LitProbe::Miss(None)
}
#[inline(always)]
fn stage_lit_hit(buf: &mut [u8; STAGE_BUF_LEN], pos: &mut usize, slot: &LitSlot, out: &mut dyn ByteSink) -> Result<bool, H3Error> {
    let (wl, mut flushed) = (((slot.meta >> 16) & 0xff) as usize, false);
    if *pos > STAGE_FLUSH_LIM {
        out.try_extend_from_slice(&buf[..*pos]).map_err(H3Error::from)?;
        *pos = 0;
        flushed = true;
    }
    copy_short_inline(&mut buf[*pos..*pos + wl], &slot.wire[..wl]);
    *pos += wl;
    Ok(flushed)
}
#[inline(always)]
fn push_short_idx_buf(buf: &mut [u8; STAGE_BUF_LEN], pos: &mut usize, idx: usize, pfx: u8, max1: usize) {
    if idx < max1 {
        buf[*pos] = pfx | (idx as u8);
        *pos += 1;
    } else {
        (buf[*pos], buf[*pos + 1], *pos) = (pfx | (max1 as u8), (idx - max1) as u8, *pos + 2);
    }
}
#[inline(always)]
fn push_str_buf(buf: &mut [u8; STAGE_BUF_LEN], pos: &mut usize, out: &mut dyn ByteSink, input: &[u8], (prefix_bits, h_bit, pfx): (u8, u8, u8), use_huff: bool) -> Result<bool, H3Error> {
    let (mask, lim) = ((1usize << prefix_bits) - 1, STAGE_FLUSH_LIM);
    if input.len() < mask + 128 && 2 + input.len() <= lim {
        let (hdr_len, mut flushed) = (1 + usize::from(input.len() >= mask), false);
        if *pos + hdr_len + input.len() > lim {
            out.try_extend_from_slice(&buf[..*pos])?;
            *pos = 0;
            flushed = true;
        }
        let p = *pos;
        if use_huff
            && input.len() > 1
            && let Some(hlen) = shared_huff::huffman_encode_into_slice(input, &mut buf[p + hdr_len..p + hdr_len - 1 + input.len()])
        {
            if hlen < mask {
                if hdr_len == 2 {
                    buf.copy_within(p + 2..p + 2 + hlen, p + 1);
                }
                (buf[p], *pos) = (pfx | h_bit | (hlen as u8), p + 1 + hlen);
            } else {
                (buf[p], buf[p + 1], *pos) = (pfx | h_bit | (mask as u8), (hlen - mask) as u8, p + 2 + hlen);
            }
            return Ok(flushed);
        }
        if hdr_len == 1 {
            buf[p] = pfx | (input.len() as u8);
        } else {
            (buf[p], buf[p + 1]) = (pfx | (mask as u8), (input.len() - mask) as u8);
        }
        buf[p + hdr_len..p + hdr_len + input.len()].copy_from_slice(input);
        *pos = p + hdr_len + input.len();
        return Ok(flushed);
    }
    if *pos > 0 {
        out.try_extend_from_slice(&buf[..*pos])?;
        *pos = 0;
    }
    encode_string_prefixed(input, prefix_bits, h_bit, pfx, use_huff, out).map_err(H3Error::from)?;
    Ok(true)
}
#[inline(always)]
fn push_str_fixed<const N: usize>(buf: &mut [u8; N], pos: &mut usize, input: &[u8], (mask, h_bit, pfx): (usize, u8, u8), use_huff: bool) -> bool {
    let len = input.len();
    if len >= mask + 128 || *pos + 2 + len > N {
        return false;
    }
    let hdr_len = 1 + usize::from(len >= mask);
    let p = *pos;
    if use_huff
        && len > 1
        && let Some(hl) = shared_huff::huffman_encode_into_slice(input, &mut buf[p + hdr_len..p + hdr_len - 1 + len])
    {
        if hl < mask {
            if hdr_len == 2 {
                buf.copy_within(p + 2..p + 2 + hl, p + 1);
            }
            (buf[p], *pos) = (pfx | h_bit | (hl as u8), p + 1 + hl);
        } else {
            (buf[p], buf[p + 1], *pos) = (pfx | h_bit | (mask as u8), (hl - mask) as u8, p + 2 + hl);
        }
        return true;
    }
    if hdr_len == 1 {
        buf[p] = pfx | (len as u8);
    } else {
        (buf[p], buf[p + 1]) = (pfx | (mask as u8), (len - mask) as u8);
    }
    buf[p + hdr_len..p + hdr_len + len].copy_from_slice(input);
    *pos = p + hdr_len + len;
    true
}
#[inline(always)]
fn write_headers_prefix(len: usize, buf: &mut [u8; 3]) -> usize {
    if len <= 63 {
        (buf[0], buf[1]) = (0x01, len as u8);
        2
    } else {
        let b = ((len as u16) | 0x4000).to_be_bytes();
        (buf[0], buf[1], buf[2]) = (0x01, b[0], b[1]);
        3
    }
}
#[inline(always)]
fn prepend_headers_prefix(buf: &mut [u8], payload_start: usize, len: usize) -> usize {
    if len <= 63 {
        (buf[payload_start - 2], buf[payload_start - 1]) = (0x01, len as u8);
        payload_start - 2
    } else {
        let b = ((len as u16) | 0x4000).to_be_bytes();
        (buf[payload_start - 3], buf[payload_start - 2], buf[payload_start - 1]) = (0x01, b[0], b[1]);
        payload_start - 3
    }
}
#[inline]
fn write_framed_via_stack(hdr_buf: Option<&mut Vec<u8>>, push_meta: Option<(u64, usize)>, out: &mut dyn ByteSink, mut encode: impl FnMut(&mut dyn ByteSink) -> Result<usize, H3Error>) -> Result<usize, H3Error> {
    if let Some((push_id, max_payload)) = push_meta {
        if let Some(hb) = hdr_buf {
            hb.clear();
            encode(hb)?;
            bail_if!(crate::varint::varint_len(push_id).ok_or(H3Error::VarIntOverflow)?.saturating_add(hb.len()) > max_payload, H3Error::FrameTooLarge);
            return crate::frame::encode_h3_frame(&crate::frame::H3Frame::PushPromise { push_id, encoded_field_section: hb }, out);
        }
        let mut stage = StageBuf::new(0);
        encode(&mut stage)?;
        let payload = stage.payload_from(0);
        bail_if!(crate::varint::varint_len(push_id).ok_or(H3Error::VarIntOverflow)?.saturating_add(payload.len()) > max_payload, H3Error::FrameTooLarge);
        return crate::frame::encode_h3_frame(&crate::frame::H3Frame::PushPromise { push_id, encoded_field_section: payload }, out);
    }
    let mut stage = StageBuf::new(3);
    let n = encode(&mut stage)?;
    if stage.spilled.is_empty() && n <= 16_383 {
        let start = prepend_headers_prefix(&mut stage.stack, 3, n);
        out.try_extend_from_slice(&stage.stack[start..stage.pos]).map_err(H3Error::from)?;
        return Ok(stage.pos - start);
    }
    crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: stage.payload_from(3) }, out)
}
type EncodePlanArg<'a> = (Option<&'a mut Vec<u8>>, Option<(&'a [u64], u64, u64)>);
#[derive(Clone, Debug)]
struct EncoderRefState {
    stream_refs: IntMap<StreamRefState>,
    ric_buckets: BTreeMap<u64, u64>,
    min_blocked_ric: u64,
}
impl EncoderRefState {
    #[cold]
    #[inline(never)]
    fn with_seed(seed: u64) -> Self {
        Self { stream_refs: IntMap::with_seed(seed), ric_buckets: BTreeMap::new(), min_blocked_ric: u64::MAX }
    }
}
#[doc = "RFC 9204 QPACK encoder with static/dynamic tables, O(1) KRC/blocked-stream gating, reference tracking, and Huffman compression."]
#[derive(Clone, Debug)]
pub struct QpackEncoder {
    dynamic: QpackDynamicTable,
    peer_max_table_capacity: usize,
    use_huffman: bool,
    static_enc_seen: bool,
    announced_capacity: usize,
    known_received_count: u64,
    max_blocked_streams: u64,
    max_tracked_sections: usize,
    total_unacked_sections: usize,
    blocked_streams_count: u64,
    last_dyn_miss_sig: u64,
    inline_sid: u64,
    inline_ric: u64,
    inline_refs: [u64; INLINE_SECTION_REFS],
    inline_refs_len: u8,
    refs: Option<Box<EncoderRefState>>,
    lit_cache: Option<Box<EncodeLitCache>>,
    dyn_sec: Option<Box<DynSecSlot>>,
    dyn_admit: Option<Box<[u32; 16]>>,
}

impl QpackEncoder {
    #[doc = "Returns a reference to the encoder's [`QpackDynamicTable`]."]
    #[inline]
    pub const fn dynamic_table(&self) -> &QpackDynamicTable {
        &self.dynamic
    }
    #[doc = "Returns the peer decoder's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` used for RFC 9204 §4.5.1.1 RIC encoding."]
    #[inline]
    pub const fn peer_max_table_capacity(&self) -> usize {
        self.peer_max_table_capacity
    }
    #[doc = "Returns the peer's Known Received Count (RFC 9204 §2.1.4)."]
    #[inline]
    pub const fn known_received_count(&self) -> u64 {
        self.known_received_count
    }
    #[doc = "Returns the configured peer `SETTINGS_QPACK_BLOCKED_STREAMS` limit."]
    #[inline]
    pub const fn max_blocked_streams(&self) -> u64 {
        self.max_blocked_streams
    }
    #[doc = "Returns the configured maximum total unacknowledged sections tracked across streams."]
    #[inline]
    pub const fn max_tracked_sections(&self) -> usize {
        self.max_tracked_sections
    }
    #[doc = "Returns the total number of unacknowledged field sections currently tracked across all streams."]
    #[inline]
    pub const fn unacked_section_count(&self) -> usize {
        self.total_unacked_sections
    }
    #[doc = "Returns `true` if any unacknowledged field sections are currently tracked."]
    #[inline]
    pub const fn has_tracked_sections(&self) -> bool {
        self.total_unacked_sections > 0
    }
    #[doc = "Returns the number of tracked streams currently referencing entries above `known_received_count` in O(1)."]
    #[inline]
    pub const fn potentially_blocked_stream_count(&self) -> u64 {
        self.blocked_streams_count
    }
    #[doc = "Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`."]
    #[inline]
    pub fn encode_field_section(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
        let _ = self.encode_field_section_into(headers, field_section_out, encoder_stream_out);
    }
    #[doc = "Encodes `headers` for `stream_id` with dynamic-table reference tracking."]
    #[inline]
    pub fn encode_field_section_for_stream(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
        let _ = self.encode_field_section_for_stream_into(stream_id, headers, field_section_out, encoder_stream_out);
    }
    #[doc = "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)."]
    #[inline]
    pub fn encode_field_section_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
        let _ = self.encode_field_section_with_modes_into(headers, field_section_out, encoder_stream_out);
    }
    #[doc = "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking."]
    #[inline]
    pub fn encode_field_section_for_stream_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
        let _ = self.encode_field_section_for_stream_with_modes_into(stream_id, headers, field_section_out, encoder_stream_out);
    }
    #[doc = "Creates a new [`QpackEncoder`] with `max_table_capacity` (`0` for static+literal only) and optional Huffman."]
    #[inline]
    pub fn new(max_table_capacity: usize, use_huffman: bool) -> Self {
        Self::with_seed(max_table_capacity, use_huffman, crate::default_hash_seed())
    }
    #[doc = "Creates a new [`QpackEncoder`] with an explicit hash `seed` for collision-resistant dynamic table indexing."]
    #[inline]
    pub fn with_seed(max_table_capacity: usize, use_huffman: bool, seed: u64) -> Self {
        Self {
            dynamic: QpackDynamicTable::with_seed(max_table_capacity, seed),
            peer_max_table_capacity: max_table_capacity,
            use_huffman,
            static_enc_seen: false,
            announced_capacity: 0,
            known_received_count: 0,
            max_blocked_streams: u64::MAX,
            max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS,
            total_unacked_sections: 0,
            blocked_streams_count: 0,
            last_dyn_miss_sig: 0,
            inline_sid: u64::MAX,
            inline_ric: 0,
            inline_refs: [0; INLINE_SECTION_REFS],
            inline_refs_len: 0,
            refs: None,
            lit_cache: None,
            dyn_sec: None,
            dyn_admit: None,
        }
    }
    #[inline(always)]
    fn check_dyn_admit(&mut self, pair_hash: u64) -> bool {
        let (slot, sig) = (((pair_hash >> 4) as usize) & 15, ((pair_hash as u32) ^ ((pair_hash >> 32) as u32)) | 1);
        let tbl = self.dyn_admit.get_or_insert_with(|| Box::new([0u32; 16]));
        if tbl[slot] == sig {
            true
        } else {
            tbl[slot] = sig;
            false
        }
    }
    #[cold]
    #[inline(never)]
    fn alloc_refs(&mut self) -> &mut EncoderRefState {
        let seed = self.dynamic.hash_seed();
        self.refs.insert(Box::new(EncoderRefState::with_seed(seed)))
    }
    #[inline(always)]
    fn refs_mut(&mut self) -> &mut EncoderRefState {
        match self.refs {
            Some(ref mut r) => r,
            None => self.alloc_refs(),
        }
    }
    #[inline(always)]
    fn stream_ref_info(&self, sid: u64) -> (usize, u64) {
        if self.inline_sid == sid && sid != u64::MAX {
            (1, self.inline_ric)
        } else if self.total_unacked_sections == 0 {
            (0, 0)
        } else {
            self.refs.as_deref().and_then(|r| r.stream_refs.get(sid)).map_or((0, 0), |st| (st.len(), st.max_ric))
        }
    }
    #[inline]
    pub(crate) const fn needs_capacity_announcement(&self) -> bool {
        self.announced_capacity != self.dynamic.capacity()
    }
    #[inline(always)]
    pub(crate) const fn is_static_only(&self) -> bool {
        ((self.dynamic.capacity() as u64) | (self.announced_capacity as u64) | self.dynamic.insert_count()) == 0
    }
    #[inline(always)]
    fn invalidate_dyn_sec(&mut self) {
        if let Some(ds) = self.dyn_sec.as_deref_mut() {
            ds.valid = false;
            ds.pfx_valid = false;
        }
    }
    #[inline]
    fn ensure_capacity_announced(&mut self, out: &mut Vec<u8>) {
        if self.announced_capacity != self.dynamic.capacity() {
            encode_encoder_instruction(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, out);
            self.announced_capacity = self.dynamic.capacity();
            self.invalidate_dyn_sec();
        }
    }
    #[doc = "Configures the encoder's dynamic table maximum capacity (RFC 9204 §3.2.2 leaves capacity unchanged if shrinking would evict referenced entries)."]
    pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) {
        self.invalidate_dyn_sec();
        if (self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity) || self.dynamic.try_set_max_capacity(max_capacity) {
            self.peer_max_table_capacity = max_capacity;
            if let Some(out) = encoder_stream_out {
                self.ensure_capacity_announced(out);
            }
        }
    }
    #[doc = "Configures the peer decoder's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` for RFC 9204 §4.5.1.1 RIC encoding without raising the local usable table cap."]
    #[inline]
    pub fn set_peer_max_table_capacity(&mut self, peer_max_capacity: usize) {
        self.peer_max_table_capacity = peer_max_capacity;
        self.invalidate_dyn_sec();
    }
    #[doc = "Configures the peer's `SETTINGS_QPACK_BLOCKED_STREAMS` limit for RFC 9204 §2.1.2 KRC gating."]
    #[inline]
    pub fn set_max_blocked_streams(&mut self, max_blocked_streams: u64) {
        self.max_blocked_streams = max_blocked_streams;
        self.invalidate_dyn_sec();
    }
    #[doc = "Configures the maximum total unacknowledged field sections tracked in `stream_refs` before falling back to `RIC = 0`."]
    #[inline]
    pub fn set_max_tracked_sections(&mut self, max_tracked_sections: usize) {
        self.max_tracked_sections = max_tracked_sections;
    }
    #[doc = "Emits an RFC 9204 §4.3.4 `Duplicate` instruction for an existing dynamic table entry at `abs_idx` into any [`ByteSink`]."]
    pub fn duplicate<S: ByteSink + ?Sized>(&mut self, abs_idx: u64, encoder_stream_out: &mut S) -> Result<u64, H3Error> {
        let (name, value) = self.dynamic.get_absolute(abs_idx).ok_or(H3Error::QpackEncoderStreamError)?;
        let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        bail_if!(esz > self.dynamic.capacity() || self.dynamic.would_evict(esz, abs_idx), H3Error::QpackEncoderStreamError);
        let (rel_idx, mut tmp, announce) = (self.dynamic.insert_count().checked_sub(abs_idx + 1).ok_or(H3Error::QpackEncoderStreamError)?, [0u8; 32], self.announced_capacity != self.dynamic.capacity());
        let mut sink = SliceSink::new(&mut tmp);
        if announce {
            encode_encoder_instruction_into(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, &mut sink)?;
        };
        encode_encoder_instruction_into(&QpackEncoderInstruction::Duplicate(rel_idx), self.use_huffman, &mut sink)?;
        encoder_stream_out.try_extend_from_slice(sink.as_slice())?;
        if announce {
            self.announced_capacity = self.dynamic.capacity();
        };
        self.invalidate_dyn_sec();
        self.dynamic.insert_from_self(rel_idx, None)
    }
    #[inline]
    fn update_blocked_bucket_in(r: &mut EncoderRefState, krc: u64, blocked_streams_count: &mut u64, old_max: u64, new_max: u64) {
        if old_max > krc {
            *blocked_streams_count = blocked_streams_count.saturating_sub(1);
            if let Some(cnt) = r.ric_buckets.get_mut(&old_max) {
                if *cnt <= 1 {
                    r.ric_buckets.remove(&old_max);
                } else {
                    *cnt -= 1;
                }
            }
        }
        if new_max > krc {
            *blocked_streams_count += 1;
            *r.ric_buckets.entry(new_max).or_insert(0) += 1;
            if new_max < r.min_blocked_ric {
                r.min_blocked_ric = new_max;
            }
        }
        if *blocked_streams_count == 0 {
            r.min_blocked_ric = u64::MAX;
        }
    }
    #[cold]
    #[inline(never)]
    fn advance_krc_slow(&mut self, new_krc: u64) {
        let Some(r) = self.refs.as_deref_mut() else {
            return;
        };
        if new_krc < r.min_blocked_ric {
            return;
        }
        while let Some(e) = r.ric_buckets.first_entry() {
            if *e.key() > new_krc {
                break;
            }
            let cnt = e.remove();
            self.blocked_streams_count = self.blocked_streams_count.saturating_sub(cnt);
        }
        r.min_blocked_ric = r.ric_buckets.first_key_value().map_or(u64::MAX, |(&k, _)| k);
    }
    #[inline(always)]
    fn advance_krc(&mut self, new_krc: u64) {
        if new_krc <= self.known_received_count {
            return;
        }
        self.known_received_count = new_krc;
        if self.blocked_streams_count == 0 {
            return;
        }
        if self.inline_sid != u64::MAX {
            if self.inline_ric <= new_krc {
                self.blocked_streams_count = 0;
            }
            return;
        }
        self.advance_krc_slow(new_krc);
    }
    #[cold]
    #[inline(never)]
    fn record_section_refs_slow(&mut self, sid: u64, ric: u64, sec: SectionRef) {
        let krc = self.known_received_count;
        let _ = self.refs_mut();
        if let Some(r) = self.refs.as_deref_mut() {
            if self.inline_sid != u64::MAX {
                let (isid, iric, isec) = (self.inline_sid, self.inline_ric, SectionRef { ric: self.inline_ric, inline_refs: self.inline_refs, inline_len: self.inline_refs_len, extra_refs: Vec::new() });
                (self.inline_sid, self.inline_refs_len) = (u64::MAX, 0);
                let st = r.stream_refs.get_or_insert_with(isid, StreamRefState::default);
                st.push_back(isec);
                st.max_ric = iric;
                if iric > krc {
                    *r.ric_buckets.entry(iric).or_insert(0) += 1;
                    if iric < r.min_blocked_ric {
                        r.min_blocked_ric = iric;
                    }
                }
            }
            let (old_max, new_max) = {
                let st = r.stream_refs.get_or_insert_with(sid, StreamRefState::default);
                let om = st.max_ric;
                st.push_back(sec);
                st.max_ric = om.max(ric);
                (om, st.max_ric)
            };
            if new_max != old_max {
                Self::update_blocked_bucket_in(r, krc, &mut self.blocked_streams_count, old_max, new_max);
            }
        }
        self.total_unacked_sections += 1;
    }
    #[inline(always)]
    fn record_section_refs(&mut self, sid: u64, ric: u64, sec: SectionRef) {
        if self.total_unacked_sections == 0 && sid != u64::MAX && sec.extra_refs.is_empty() {
            (self.inline_sid, self.inline_ric, self.inline_refs, self.inline_refs_len, self.total_unacked_sections) = (sid, ric, sec.inline_refs, sec.inline_len, 1);
            if ric > self.known_received_count {
                self.blocked_streams_count = 1;
            }
            return;
        }
        self.record_section_refs_slow(sid, ric, sec);
    }
    #[inline(always)]
    fn record_dyn_sec_refs(&mut self, sid: u64, ric: u64, ref_rels: &[u8], refs_len: usize) {
        if self.total_unacked_sections == 0 && sid != u64::MAX && refs_len <= INLINE_SECTION_REFS {
            (self.inline_sid, self.inline_ric, self.inline_refs_len, self.total_unacked_sections) = (sid, ric, refs_len as u8, 1);
            for (slot, &rel) in self.inline_refs[..refs_len].iter_mut().zip(&ref_rels[..refs_len]) {
                let abs = ric - 1 - (rel as u64);
                *slot = abs;
                self.dynamic.add_ref(abs);
            }
            if ric > self.known_received_count {
                self.blocked_streams_count = 1;
            }
            return;
        }
        let mut sec = SectionRef::new(ric);
        for &rel in &ref_rels[..refs_len] {
            sec.push(ric - 1 - (rel as u64));
        }
        sec.add_all_refs(&mut self.dynamic);
        self.record_section_refs_slow(sid, ric, sec);
    }
    #[inline(always)]
    fn ack_inline_section(&mut self) {
        let (ric, n) = (self.inline_ric, self.inline_refs_len as usize);
        (self.inline_sid, self.inline_refs_len, self.total_unacked_sections, self.blocked_streams_count) = (u64::MAX, 0, 0, 0);
        for i in 0..n {
            self.dynamic.release_ref(self.inline_refs[i]);
        }
        if ric > self.known_received_count {
            self.known_received_count = ric;
        }
    }
    #[cold]
    #[inline(never)]
    fn apply_decoder_instruction_slow(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
        match inst {
            QpackDecoderInstruction::SectionAck(stream_id) => {
                if self.inline_sid == stream_id && stream_id != u64::MAX {
                    self.ack_inline_section();
                    return Ok(());
                }
                let (krc, r) = (self.known_received_count, self.refs.as_deref_mut().ok_or(H3Error::QpackDecoderStreamError)?);
                let (sec, old_max, new_max, remove_stream) = {
                    let st = r.stream_refs.get_mut(stream_id).ok_or(H3Error::QpackDecoderStreamError)?;
                    let sec = st.pop_front().ok_or(H3Error::QpackDecoderStreamError)?;
                    let (om, nm) = (st.max_ric, st.recompute_max_ric());
                    st.max_ric = nm;
                    (sec, om, nm, st.is_empty())
                };
                if remove_stream {
                    r.stream_refs.remove(stream_id);
                }
                self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
                if old_max != new_max {
                    Self::update_blocked_bucket_in(r, krc, &mut self.blocked_streams_count, old_max, new_max);
                }
                let ric = sec.ric;
                sec.release_all(&mut self.dynamic);
                self.advance_krc(ric);
            }
            QpackDecoderInstruction::StreamCancellation(stream_id) => {
                if self.inline_sid == stream_id && stream_id != u64::MAX {
                    let n = self.inline_refs_len as usize;
                    (self.inline_sid, self.inline_refs_len, self.total_unacked_sections, self.blocked_streams_count) = (u64::MAX, 0, 0, 0);
                    for i in 0..n {
                        self.dynamic.release_ref(self.inline_refs[i]);
                    }
                    return Ok(());
                }
                let krc = self.known_received_count;
                if let Some(r) = self.refs.as_deref_mut()
                    && let Some(st) = r.stream_refs.remove(stream_id)
                {
                    self.total_unacked_sections = self.total_unacked_sections.saturating_sub(st.len());
                    if st.max_ric > 0 {
                        Self::update_blocked_bucket_in(r, krc, &mut self.blocked_streams_count, st.max_ric, 0);
                    }
                    for sec in st.first.into_iter().chain(st.more) {
                        sec.release_all(&mut self.dynamic);
                    }
                }
            }
            QpackDecoderInstruction::InsertCountIncrement(inc) => {
                bail_if!(inc == 0, H3Error::QpackDecoderStreamError);
                let next = self.known_received_count.checked_add(inc).ok_or(H3Error::QpackDecoderStreamError)?;
                bail_if!(next > self.dynamic.insert_count(), H3Error::QpackDecoderStreamError);
                self.advance_krc(next);
            }
        }
        Ok(())
    }
    #[doc = "Applies a single RFC 9204 §4.4 [`QpackDecoderInstruction`] from the peer's decoder stream in O(1) amortized time."]
    #[inline]
    pub fn apply_decoder_instruction(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
        if let QpackDecoderInstruction::SectionAck(stream_id) = inst
            && self.inline_sid == stream_id
            && stream_id != u64::MAX
        {
            self.ack_inline_section();
            return Ok(());
        }
        self.apply_decoder_instruction_slow(inst)
    }
    #[cold]
    #[inline(never)]
    fn feed_decoder_stream_slow(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        drain_decoder_stream(buf, |inst| self.apply_decoder_instruction(inst))
    }
    #[doc = "Decodes and applies all complete RFC 9204 §4.4 decoder stream instructions in `buf`, returning bytes consumed."]
    #[inline]
    pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        if let &[b] = buf
            && (0x80..0xff).contains(&b)
            && self.inline_sid == ((b & 0x7f) as u64)
        {
            self.ack_inline_section();
            return Ok(1);
        }
        self.feed_decoder_stream_slow(buf)
    }
    #[inline(always)]
    fn commit_pending(&mut self, pending: Option<PendingSectionRefs>) {
        if let Some(p) = pending {
            p.sec.add_all_refs(&mut self.dynamic);
            self.record_section_refs(p.stream_id, p.ric, p.sec);
        }
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_sec(&mut self, (ric, min_abs): (u64, u64), headers: &[(&[u8], &[u8])], wire: &[u8], (ref_rels, refs_len): ([u8; ENC_SEC_HDR_MAX], u8)) {
        if headers.is_empty() || wire.len() < 2 || wire.len() > 40 || headers.len() > ENC_SEC_HDR_MAX || self.needs_capacity_announcement() || self.dynamic.is_empty() {
            return;
        }
        let drain_ok = self.dynamic.len() < 4 || (self.dynamic.size() as u64) * 4 < (self.dynamic.capacity() as u64) * 3 || min_abs >= self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2);
        let ds = self.dyn_sec.get_or_insert_with(|| Box::new(DynSecSlot::new()));
        if !store_kv(&mut ds.kv, headers) {
            return;
        }
        (ds.ric, ds.drain_ok, ds.valid, ds.hdr_len, ds.wire_len, ds.refs_len, ds.ref_rels) = (ric, drain_ok, true, headers.len() as u8, wire.len() as u8, refs_len, ref_rels);
        (ds.wire[0], ds.wire[1]) = (0x01, wire.len() as u8);
        ds.wire[2..2 + wire.len()].copy_from_slice(wire);
    }
    #[inline(never)]
    fn encode_dyn_pairs_miss(
        &mut self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut dyn ByteSink, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        if !self.dynamic.is_empty() && headers.len() <= WARM_MAX_HEADERS && !self.needs_capacity_announcement() && !(stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections) {
            let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
            if st_len < MAX_TRACKED_SECTIONS_PER_STREAM {
                let max_abs = self.max_ref_abs(st_max_ric);
                let drain_before = if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) {
                    self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2)
                } else {
                    0
                };
                let mut skip_mixed_warm = false;
                if headers.len() >= 2
                    && headers.len() <= ENC_SEC_HDR_MAX + 1
                    && let Some(ds) = self.dyn_sec.as_deref()
                    && ds.pfx_valid
                    && ds.pfx_sig == self.dynamic.sig()
                    && (ds.pfx_hdr_len as usize) == headers.len() - 1
                    && (!has_enc_stream || ds.pfx_drain_ok)
                    && (ds.pfx_ric == 0 || ds.pfx_ric <= max_abs)
                    && kv_matches(&ds.pfx_kv, &headers[..headers.len() - 1])
                {
                    let (pwl, ric, min_ref, rlen, refs, pwire) = (ds.pfx_wire_len as usize, ds.pfx_ric, ds.pfx_min_ref, ds.pfx_refs_len as usize, ds.pfx_refs, ds.pfx_wire);
                    match self.emit_dyn_pfx_tail(framed, stream_id, (&pwire[..pwl], &refs[..rlen]), headers[headers.len() - 1], (ric, min_ref, max_abs, drain_before, has_enc_stream), field_section_out) {
                        Some(Ok(res)) => return res,
                        Some(Err(())) => skip_mixed_warm = true,
                        None => {}
                    }
                }
                let mut plans = [0u64; WARM_MAX_HEADERS];
                let (matched, ric, min_ref) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], max_abs, drain_before, STATIC_SENSITIVE_MASK);
                if matched == headers.len()
                    && let Some(res) = self.emit_warm_planned_inner(framed, stream_id, headers, &plans[..headers.len()], ric, field_section_out)
                {
                    return res.map(|(w, pending, cache_info)| {
                        if let Some((ric, min_abs, wire, wl, ref_rels, refs_len)) = cache_info {
                            let sig = Self::enc_sec_sig64(headers, self.use_huffman);
                            let admit = sig == self.last_dyn_miss_sig;
                            self.last_dyn_miss_sig = sig;
                            if admit {
                                self.store_dyn_sec((ric, min_abs), headers, &wire[..wl], (ref_rels, refs_len));
                            }
                        }
                        self.commit_pending(pending);
                        w
                    });
                }
                if !skip_mixed_warm
                    && matched > 0
                    && let Some(res) = self.emit_mixed_warm_inner(framed, stream_id, headers, &plans[..headers.len()], (ric, min_ref, max_abs, has_enc_stream), field_section_out)
                {
                    if headers.len() >= 2 && headers.len() <= ENC_SEC_HDR_MAX + 1 && plans[..headers.len() - 1].iter().all(|&p| p != 0) {
                        self.store_dyn_pfx(&headers[..headers.len() - 1], &plans[..headers.len() - 1], drain_before);
                    }
                    return res;
                }
                return self.encode_inner((stream_id, framed, None), HeaderSlice::Pairs(headers), field_section_out, enc_out, hdr_buf, if matched > 0 { Some((&plans[..headers.len()], ric, min_ref)) } else { None });
            }
        }
        self.encode_inner((stream_id, framed, None), HeaderSlice::Pairs(headers), field_section_out, enc_out, hdr_buf, None)
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_pfx(&mut self, prefix_hdrs: &[(&[u8], &[u8])], plans: &[u64], drain_before: u64) {
        const STATIC_BIT: u64 = 1u64 << 60;
        const VAL_MASK: u64 = (1u64 << 59) - 1;
        let (base, mut wire, mut wpos, mut ric, mut min_ref, mut refs, mut rlen) = (self.dynamic.insert_count(), [0u8; 40], 0usize, 0u64, u64::MAX, [0u64; ENC_SEC_HDR_MAX], 0usize);
        for &p in plans {
            let val = p & VAL_MASK;
            let (v, pfx) = if (p & STATIC_BIT) != 0 {
                (val, 0xc0u8)
            } else {
                ric = ric.max(val + 1);
                min_ref = min_ref.min(val);
                if rlen >= ENC_SEC_HDR_MAX {
                    return;
                }
                refs[rlen] = val;
                rlen += 1;
                (base - val - 1, 0x80u8)
            };
            if v < 63 && wpos < 40 {
                wire[wpos] = pfx | (v as u8);
                wpos += 1;
            } else if v < 191 && wpos + 2 <= 40 {
                (wire[wpos], wire[wpos + 1], wpos) = (pfx | 63, (v - 63) as u8, wpos + 2);
            } else {
                return;
            }
        }
        let drain_ok = drain_before == 0 || min_ref >= drain_before;
        let ds = self.dyn_sec.get_or_insert_with(|| Box::new(DynSecSlot::new()));
        if !store_kv(&mut ds.pfx_kv, prefix_hdrs) {
            return;
        }
        (ds.pfx_sig, ds.pfx_ric, ds.pfx_min_ref, ds.pfx_drain_ok, ds.pfx_valid, ds.pfx_hdr_len, ds.pfx_wire_len, ds.pfx_refs_len, ds.pfx_refs, ds.pfx_wire) =
            (self.dynamic.sig(), ric, min_ref, drain_ok, true, prefix_hdrs.len() as u8, wpos as u8, rlen as u8, refs, wire);
    }
    #[inline(never)]
    fn emit_dyn_pfx_tail(
        &mut self, framed: bool, stream_id: Option<u64>, (pwire, prefs): (&[u8], &[u64]), (name, value): (&[u8], &[u8]), (mut ric, min_ref, max_abs, drain_before, can_insert): (u64, u64, u64, u64, bool),
        field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<Result<usize, H3Error>, ()>> {
        const BUF_N: usize = 160;
        const BODY_START: usize = 8;
        let (base, use_huff, cap, cur_size, mut buf) = (self.dynamic.insert_count(), self.use_huffman, self.dynamic.capacity(), self.dynamic.size(), [0u8; BUF_N]);
        if BODY_START + pwire.len() + 2 > BUF_N {
            return None;
        }
        copy_short_inline(&mut buf[BODY_START..BODY_START + pwire.len()], pwire);
        let mut pos = BODY_START + pwire.len();
        let (mut inl_refs, mut inl_len, mut extra_refs) = ([0u64; INLINE_SECTION_REFS], 0usize, Vec::new());
        if stream_id.is_some() {
            for &a in prefs {
                if inl_len < INLINE_SECTION_REFS {
                    inl_refs[inl_len] = a;
                    inl_len += 1;
                } else {
                    extra_refs.push(a);
                }
            }
        }
        let (mode, pair_hash, mut matched_tail) = (effective_indexing_mode(name, IndexingMode::Indexed), fast_hash_pair(name, value), false);
        if mode == IndexingMode::Indexed {
            if let Some(abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, max_abs).filter(|&a| a >= drain_before) {
                let rel = base - abs - 1;
                ric = ric.max(abs + 1);
                if stream_id.is_some() {
                    if inl_len < INLINE_SECTION_REFS {
                        inl_refs[inl_len] = abs;
                        inl_len += 1;
                    } else {
                        extra_refs.push(abs);
                    }
                }
                if rel < 63 {
                    buf[pos] = 0x80 | (rel as u8);
                    pos += 1;
                } else if rel < 191 {
                    (buf[pos], buf[pos + 1], pos) = (0xbf, (rel - 63) as u8, pos + 2);
                } else {
                    return None;
                }
                matched_tail = true;
            } else if can_insert {
                let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                if cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) || self.check_dyn_admit(pair_hash) {
                    let (mut ts, mut td) = (cur_size, self.dynamic.dropped_count());
                    if self.dynamic.sim_evict(esz, &mut ts, &mut td, min_ref) {
                        return Some(Err(()));
                    }
                }
            }
        }
        if !matched_tail {
            let never = mode == IndexingMode::NeverIndexed;
            if let Some((s, _)) = static_lookup(name, value) {
                if pos + 2 > BUF_N {
                    return None;
                }
                let pfx = if never { 0x70u8 } else { 0x50u8 };
                if s < 15 {
                    buf[pos] = pfx | (s as u8);
                    pos += 1;
                } else if s < 143 {
                    (buf[pos], buf[pos + 1], pos) = (pfx | 15, (s - 15) as u8, pos + 2);
                } else {
                    return None;
                }
            } else if let Some(na) = self.dynamic.find_name_fast(name, max_abs) {
                let rel = base - na - 1;
                if pos + 2 > BUF_N {
                    return None;
                }
                ric = ric.max(na + 1);
                if stream_id.is_some() {
                    if inl_len < INLINE_SECTION_REFS {
                        inl_refs[inl_len] = na;
                        inl_len += 1;
                    } else {
                        extra_refs.push(na);
                    }
                }
                let pfx = if never { 0x60u8 } else { 0x40u8 };
                if rel < 15 {
                    buf[pos] = pfx | (rel as u8);
                    pos += 1;
                } else if rel < 143 {
                    (buf[pos], buf[pos + 1], pos) = (pfx | 15, (rel - 15) as u8, pos + 2);
                } else {
                    return None;
                }
            } else if !push_str_fixed(&mut buf, &mut pos, name, (7, 0x08, if never { 0x30 } else { 0x20 }), use_huff) {
                return None;
            }
            if !push_str_fixed(&mut buf, &mut pos, value, (127, 0x80, 0x00), use_huff) {
                return None;
            }
        }
        self.finish_fixed_dyn_buf(framed, stream_id, (&mut buf, BODY_START, pos), (base, ric, inl_refs, inl_len, extra_refs), field_section_out).map(Ok)
    }
    #[inline(always)]
    fn finish_fixed_dyn_buf<const N: usize>(
        &mut self, framed: bool, stream_id: Option<u64>, (buf, body_start, pos): (&mut [u8; N], usize, usize), (base, ric, inl_refs, inl_len, extra_refs): (u64, u64, [u64; INLINE_SECTION_REFS], usize, Vec<u64>),
        field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<usize, H3Error>> {
        let (enc_ric, delta) = if ric == 0 { (0u64, 0u64) } else { (encode_required_insert_count(ric, self.peer_max_table_capacity), base - ric) };
        if enc_ric >= 255 || delta >= 127 {
            return None;
        }
        let pstart = body_start - 2;
        (buf[pstart], buf[pstart + 1]) = (enc_ric as u8, delta as u8);
        let ws = if framed { prepend_headers_prefix(buf, pstart, pos - pstart) } else { pstart };
        let written = match field_section_out.try_extend_from_slice(&buf[ws..pos]).map_err(H3Error::from) {
            Ok(()) => pos - ws,
            Err(e) => return Some(Err(e)),
        };
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            if self.total_unacked_sections == 0 && sid != u64::MAX && extra_refs.is_empty() {
                (self.inline_sid, self.inline_ric, self.inline_refs, self.inline_refs_len, self.total_unacked_sections) = (sid, ric, inl_refs, inl_len as u8, 1);
                for &a in &inl_refs[..inl_len] {
                    self.dynamic.add_ref(a);
                }
                if ric > self.known_received_count {
                    self.blocked_streams_count = 1;
                }
            } else {
                let sec = SectionRef { ric, inline_refs: inl_refs, inline_len: inl_len as u8, extra_refs };
                sec.add_all_refs(&mut self.dynamic);
                self.record_section_refs_slow(sid, ric, sec);
            }
        }
        Some(Ok(written))
    }
    #[inline(always)]
    fn encode_dyn_pairs<S: ByteSink + ?Sized>(
        &mut self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut S, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        if let Some(ds) = self.dyn_sec.as_deref()
            && ds.valid
            && (ds.hdr_len as usize) == headers.len()
            && (!has_enc_stream || ds.drain_ok)
        {
            let can_use = match stream_id {
                None => ds.ric == 0 || ds.ric <= self.max_ref_abs(0),
                Some(sid) => {
                    self.total_unacked_sections < self.max_tracked_sections && {
                        let (st_len, st_max_ric) = self.stream_ref_info(sid);
                        st_len < MAX_TRACKED_SECTIONS_PER_STREAM && (ds.ric == 0 || ds.ric <= self.max_ref_abs(st_max_ric))
                    }
                }
            };
            if can_use && kv_matches(&ds.kv, headers) {
                let (start, total) = if framed { (0usize, (ds.wire_len as usize) + 2) } else { (2usize, ds.wire_len as usize) };
                let (ric, refs_len, ref_rels) = (ds.ric, ds.refs_len as usize, ds.ref_rels);
                let res = field_section_out.try_extend_from_slice(&ds.wire[start..start + total]).map(|()| total).map_err(H3Error::from);
                if res.is_ok()
                    && let Some(sid) = stream_id
                    && ric > 0
                {
                    self.record_dyn_sec_refs(sid, ric, &ref_rels, refs_len);
                }
                return res;
            }
        }
        self.encode_dyn_pairs_miss(framed, stream_id, headers, &mut DynSink(field_section_out), enc_out, hdr_buf)
    }
    #[inline(always)]
    fn encode_pairs_dispatch<S: ByteSink + ?Sized>(
        &mut self, (framed, sid, push_meta): (bool, Option<u64>, Option<(u64, usize)>), headers: &[(&[u8], &[u8])], out: &mut S, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        if self.is_static_only() {
            if framed {
                write_framed_via_stack(hdr_buf, push_meta, &mut DynSink(out), |sink| self.encode_static_only_pairs(headers, sink))
            } else {
                self.encode_static_only_pairs(headers, out)
            }
        } else if push_meta.is_none() {
            self.encode_dyn_pairs(framed, sid, headers, out, enc_out, hdr_buf)
        } else {
            self.encode_inner((sid, framed, push_meta), HeaderSlice::Pairs(headers), &mut DynSink(out), enc_out, hdr_buf, None)
        }
    }
    #[inline(always)]
    fn encode_modes_dispatch<S: ByteSink + ?Sized>(
        &mut self, framed: bool, sid: Option<u64>, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S, enc_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        if self.is_static_only() {
            if framed {
                write_framed_via_stack(hdr_buf, None, &mut DynSink(out), |sink| self.encode_static_only(HeaderSlice::Modes(headers), sink))
            } else {
                self.encode_static_only(HeaderSlice::Modes(headers), &mut DynSink(out))
            }
        } else {
            self.encode_inner((sid, framed, None), HeaderSlice::Modes(headers), &mut DynSink(out), enc_out, hdr_buf, None)
        }
    }
    #[doc = "Encodes `headers` into any [`ByteSink`], returning bytes written, and optionally appends dynamic-table insertions to `encoder_stream_out`."]
    #[inline]
    pub fn encode_field_section_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((false, None, None), headers, field_section_out, encoder_stream_out, None)
    }
    #[doc = "Encodes `headers` for `stream_id` into any [`ByteSink`] with dynamic-table reference tracking, returning bytes written."]
    #[inline]
    pub fn encode_field_section_for_stream_into<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((false, Some(stream_id), None), headers, field_section_out, encoder_stream_out, None)
    }
    #[doc = "Encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`], returning bytes written."]
    #[inline]
    pub fn encode_field_section_with_modes_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_modes_dispatch(false, None, headers, field_section_out, encoder_stream_out, None)
    }
    #[doc = "Encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`], returning bytes written."]
    #[inline]
    pub fn encode_field_section_for_stream_with_modes_into<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        self.encode_modes_dispatch(false, Some(stream_id), headers, field_section_out, encoder_stream_out, None)
    }
    #[inline]
    pub(crate) fn encode_framed_headers<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((true, Some(stream_id), None), headers, out, encoder_stream_out, Some(hdr_buf))
    }
    #[inline]
    pub(crate) fn encode_framed_push_promise<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, push_meta: (u64, usize), headers: &[(&[u8], &[u8])], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((true, Some(stream_id), Some(push_meta)), headers, out, encoder_stream_out, Some(hdr_buf))
    }
    #[inline]
    pub(crate) fn encode_framed_headers_with_modes<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        self.encode_modes_dispatch(true, Some(stream_id), headers, out, encoder_stream_out, Some(hdr_buf))
    }
    #[inline(always)]
    fn max_ref_abs(&self, existing_max_ric: u64) -> u64 {
        if self.max_blocked_streams == u64::MAX || (self.max_blocked_streams > 0 && (existing_max_ric > self.known_received_count || self.blocked_streams_count < self.max_blocked_streams)) {
            u64::MAX
        } else {
            self.known_received_count
        }
    }
    #[inline(always)]
    fn emit_warm_planned_with<const BUF_N: usize, const CACHE: bool>(
        &self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], ric: u64, field_section_out: &mut dyn ByteSink,
    ) -> Option<WarmEncRes> {
        const STATIC_BIT: u64 = 1u64 << 60;
        const VAL_MASK: u64 = (1u64 << 59) - 1;
        let (enc_ric, mut fast_written, mut cache_info) = (encode_required_insert_count(ric, self.peer_max_table_capacity), None, None);
        if enc_ric < 255 {
            let (mut buf, start, mut ok, mut min_abs, mut ref_rels, mut refs_len) = (
                [0u8; BUF_N],
                if framed {
                    if CACHE {
                        2usize
                    } else {
                        3usize
                    }
                } else {
                    0usize
                },
                true,
                u64::MAX,
                [0u8; ENC_SEC_HDR_MAX],
                0u8,
            );
            let mut pos = start + 2;
            (buf[start], buf[start + 1]) = (enc_ric as u8, 0);
            for &p in plans {
                let val = p & VAL_MASK;
                let (v, pfx) = if (p & STATIC_BIT) != 0 {
                    (val, 0xc0u8)
                } else {
                    let rel = ric - val - 1;
                    if CACHE {
                        min_abs = min_abs.min(val);
                        if (refs_len as usize) < ENC_SEC_HDR_MAX && rel < 191 {
                            ref_rels[refs_len as usize] = rel as u8;
                            refs_len += 1;
                        }
                    }
                    (rel, 0x80u8)
                };
                if v < 63 {
                    buf[pos] = pfx | (v as u8);
                    pos += 1;
                } else if v < 191 {
                    (buf[pos], buf[pos + 1], pos) = (pfx | 63, (v - 63) as u8, pos + 2);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                let flen = pos - start;
                if CACHE && headers.len() <= ENC_SEC_HDR_MAX && flen <= 40 {
                    let mut cbuf = [0u8; 40];
                    cbuf[..flen].copy_from_slice(&buf[start..pos]);
                    cache_info = Some((ric, min_abs, cbuf, flen, ref_rels, refs_len));
                }
                let ws = if framed {
                    if CACHE || flen <= 63 {
                        (buf[start - 2], buf[start - 1]) = (0x01, flen as u8);
                        start - 2
                    } else {
                        let b = ((flen as u16) | 0x4000).to_be_bytes();
                        (buf[0], buf[1], buf[2]) = (0x01, b[0], b[1]);
                        0
                    }
                } else {
                    0
                };
                fast_written = Some(field_section_out.try_extend_from_slice(&buf[ws..pos]).map(|()| pos - ws).map_err(H3Error::from));
            }
        }
        if framed && fast_written.is_none() {
            return None;
        }
        let written = match fast_written.unwrap_or_else(|| {
            crate::write_atomic(field_section_out, |out| {
                out.reserve(plans.len() * 2 + 4);
                emit_ric_and_zero_delta(ric, self.peer_max_table_capacity, out)?;
                for &p in plans {
                    let val = p & VAL_MASK;
                    if (p & STATIC_BIT) != 0 {
                        emit_indexed_6bit(val, 0xc0, out)?;
                    } else {
                        emit_indexed_6bit(ric - val - 1, 0x80, out)?;
                    }
                }
                Ok(())
            })
        }) {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };
        Some(Ok((
            written,
            stream_id.filter(|_| ric > 0).map(|sid| {
                let mut sec = SectionRef::new(ric);
                for &p in plans {
                    if (p & STATIC_BIT) == 0 {
                        sec.push(p & VAL_MASK);
                    }
                }
                PendingSectionRefs { stream_id: sid, ric, sec }
            }),
            cache_info,
        )))
    }
    #[cold]
    #[inline(never)]
    fn emit_warm_planned_wide(&self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], ric: u64, field_section_out: &mut dyn ByteSink) -> Option<WarmEncRes> {
        self.emit_warm_planned_with::<136, false>(framed, stream_id, headers, plans, ric, field_section_out)
    }
    #[inline(never)]
    fn emit_warm_planned_inner(&self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], ric: u64, field_section_out: &mut dyn ByteSink) -> Option<WarmEncRes> {
        if headers.len() > 16 {
            return self.emit_warm_planned_wide(framed, stream_id, headers, plans, ric, field_section_out);
        }
        self.emit_warm_planned_with::<40, true>(framed, stream_id, headers, plans, ric, field_section_out)
    }
    #[inline(never)]
    fn emit_mixed_warm_inner(
        &mut self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], (mut ric, min_ref, max_abs, can_insert): (u64, u64, u64, bool), field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<usize, H3Error>> {
        const STATIC_BIT: u64 = 1u64 << 60;
        const VAL_MASK: u64 = (1u64 << 59) - 1;
        const BUF_N: usize = 160;
        const BODY_START: usize = 8;
        let (base, use_huff, cap, cur_size, mut buf, mut pos) = (self.dynamic.insert_count(), self.use_huffman, self.dynamic.capacity(), self.dynamic.size(), [0u8; BUF_N], BODY_START);
        let (mut inl_refs, mut inl_len, mut extra_refs) = ([0u64; INLINE_SECTION_REFS], 0usize, Vec::new());
        for (i, &p) in plans.iter().enumerate() {
            if p != 0 {
                if pos + 2 > BUF_N {
                    return None;
                }
                let val = p & VAL_MASK;
                let (v, pfx) = if (p & STATIC_BIT) != 0 {
                    (val, 0xc0u8)
                } else {
                    if stream_id.is_some() {
                        if inl_len < INLINE_SECTION_REFS {
                            inl_refs[inl_len] = val;
                            inl_len += 1;
                        } else {
                            extra_refs.push(val);
                        }
                    }
                    (base - val - 1, 0x80u8)
                };
                if v < 63 {
                    buf[pos] = pfx | (v as u8);
                    pos += 1;
                } else if v < 191 {
                    (buf[pos], buf[pos + 1], pos) = (pfx | 63, (v - 63) as u8, pos + 2);
                } else {
                    return None;
                }
                continue;
            }
            let (name, value) = headers[i];
            let (mode, static_hit) = (effective_indexing_mode(name, IndexingMode::Indexed), static_lookup(name, value));
            if mode == IndexingMode::Indexed && can_insert {
                let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                if cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) || self.check_dyn_admit(fast_hash_pair(name, value)) {
                    let (mut ts, mut td) = (cur_size, self.dynamic.dropped_count());
                    if self.dynamic.sim_evict(esz, &mut ts, &mut td, min_ref) {
                        return None;
                    }
                }
            }
            let never = mode == IndexingMode::NeverIndexed;
            if let Some((s, _)) = static_hit {
                if pos + 2 > BUF_N {
                    return None;
                }
                let pfx = if never { 0x70u8 } else { 0x50u8 };
                if s < 15 {
                    buf[pos] = pfx | (s as u8);
                    pos += 1;
                } else if s < 143 {
                    (buf[pos], buf[pos + 1], pos) = (pfx | 15, (s - 15) as u8, pos + 2);
                } else {
                    return None;
                }
            } else if let Some(na) = self.dynamic.find_name_fast(name, max_abs) {
                let rel = base - na - 1;
                if pos + 2 > BUF_N {
                    return None;
                }
                ric = ric.max(na + 1);
                if stream_id.is_some() {
                    if inl_len < INLINE_SECTION_REFS {
                        inl_refs[inl_len] = na;
                        inl_len += 1;
                    } else {
                        extra_refs.push(na);
                    }
                }
                let pfx = if never { 0x60u8 } else { 0x40u8 };
                if rel < 15 {
                    buf[pos] = pfx | (rel as u8);
                    pos += 1;
                } else if rel < 143 {
                    (buf[pos], buf[pos + 1], pos) = (pfx | 15, (rel - 15) as u8, pos + 2);
                } else {
                    return None;
                }
            } else {
                let (nl, pfx) = (name.len(), if never { 0x30u8 } else { 0x20u8 });
                if nl.wrapping_sub(1) < LIT_NAME_MAX {
                    let cache = match self.lit_cache {
                        Some(ref mut c) => c,
                        None => self.alloc_lit_cache(),
                    };
                    let (nidx, ntag) = (lit_name_idx(name), lit_name_tag(nl, never, use_huff));
                    let ns = &mut cache.name_slots[nidx];
                    if ns.tag == ntag && eq_bytes_swar(&ns.name[..nl], name) {
                        let wl = ns.wire_len as usize;
                        if pos + wl > BUF_N {
                            return None;
                        }
                        copy_short_inline(&mut buf[pos..pos + wl], &ns.wire[..wl]);
                        pos += wl;
                    } else {
                        let start = pos;
                        if !push_str_fixed(&mut buf, &mut pos, name, (7, 0x08, pfx), use_huff) {
                            return None;
                        }
                        let wl = pos - start;
                        if wl <= LIT_NAME_WIRE_MAX {
                            (ns.tag, ns.wire_len, ns.name_len) = (ntag, wl as u8, nl as u8);
                            ns.name[..nl].copy_from_slice(name);
                            ns.wire[..wl].copy_from_slice(&buf[start..pos]);
                        }
                    }
                } else if !push_str_fixed(&mut buf, &mut pos, name, (7, 0x08, pfx), use_huff) {
                    return None;
                }
            }
            if !push_str_fixed(&mut buf, &mut pos, value, (127, 0x80, 0x00), use_huff) {
                return None;
            }
        }
        self.finish_fixed_dyn_buf(framed, stream_id, (&mut buf, BODY_START, pos), (base, ric, inl_refs, inl_len, extra_refs), field_section_out)
    }
    #[cold]
    #[inline(never)]
    fn alloc_lit_cache(&mut self) -> &mut EncodeLitCache {
        self.lit_cache.insert(Box::new(EncodeLitCache::new()))
    }
    #[inline]
    fn encode_static_uncached(buf: &mut [u8; STAGE_BUF_LEN], mut pos: usize, out: &mut dyn ByteSink, (name, value, raw_mode): (&[u8], &[u8], IndexingMode), use_huff: bool) -> Result<usize, H3Error> {
        let mode = effective_indexing_mode(name, raw_mode);
        let never = mode == IndexingMode::NeverIndexed;
        match static_lookup(name, value) {
            Some((s_idx, true)) if mode == IndexingMode::Indexed => {
                if pos + 2 > STAGE_FLUSH_LIM {
                    out.try_extend_from_slice(&buf[..pos])?;
                    pos = 0;
                }
                push_short_idx_buf(buf, &mut pos, s_idx, 0xc0, 63);
            }
            Some((s_idx, _)) => {
                if pos + 2 > STAGE_FLUSH_LIM {
                    out.try_extend_from_slice(&buf[..pos])?;
                    pos = 0;
                }
                push_short_idx_buf(buf, &mut pos, s_idx, if never { 0x70 } else { 0x50 }, 15);
                push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?;
            }
            None => {
                push_str_buf(buf, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?;
                push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?;
            }
        }
        Ok(pos)
    }
    #[inline(never)]
    fn encode_static_miss(
        buf: &mut [u8; STAGE_BUF_LEN], mut pos: usize, (slots, lit_admit, name_slots): (&mut [LitSlot; LIT_CACHE_SLOTS], &mut [u32; LIT_CACHE_SLOTS], &mut [LitNameSlot; LIT_NAME_SLOTS]), out: &mut dyn ByteSink,
        (name, value, raw_mode): (&[u8], &[u8], IndexingMode), use_huff: bool, cache_key: Option<(u32, usize, u32)>,
    ) -> Result<usize, H3Error> {
        let mode = effective_indexing_mode(name, raw_mode);
        let never = mode == IndexingMode::NeverIndexed;
        if cache_key.is_some() && pos + 96 > STAGE_FLUSH_LIM {
            out.try_extend_from_slice(&buf[..pos])?;
            pos = 0;
        }
        let start = pos;
        let flushed = match static_lookup(name, value) {
            Some((s_idx, true)) if mode == IndexingMode::Indexed => {
                if cache_key.is_none() && pos + 2 > STAGE_FLUSH_LIM {
                    out.try_extend_from_slice(&buf[..pos])?;
                    pos = 0;
                }
                push_short_idx_buf(buf, &mut pos, s_idx, 0xc0, 63);
                false
            }
            Some((s_idx, _)) => {
                if cache_key.is_none() && pos + 2 > STAGE_FLUSH_LIM {
                    out.try_extend_from_slice(&buf[..pos])?;
                    pos = 0;
                }
                push_short_idx_buf(buf, &mut pos, s_idx, if never { 0x70 } else { 0x50 }, 15);
                push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?
            }
            None => {
                let f1 = push_lit_name(name_slots, &mut BufLitSink { buf, pos: &mut pos, out }, name, never, use_huff)?;
                push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)? || f1
            }
        };
        if let Some((tag, idx, extra_flags)) = cache_key
            && !flushed
            && pos - start <= LIT_CACHE_WIRE_MAX
        {
            let (nl, vl, wl) = (name.len(), value.len(), pos - start);
            let admit_sig = tag ^ ((name[nl - 1] as u32) << 16) ^ ((value[vl - 1] as u32) << 24) | 1;
            if lit_admit[idx] != admit_sig {
                lit_admit[idx] = admit_sig;
            } else {
                let slot = &mut slots[idx];
                slot.meta = tag | ((wl as u32) << 16) | extra_flags;
                slot.name[..nl].copy_from_slice(name);
                slot.val[..vl].copy_from_slice(value);
                slot.wire[..wl].copy_from_slice(&buf[start..pos]);
            }
        }
        Ok(pos)
    }
    #[cold]
    #[inline(never)]
    fn rollback_err(out: &mut dyn ByteSink, start_len: usize, e: H3Error) -> Result<usize, H3Error> {
        out.truncate(start_len);
        Err(e)
    }
    #[inline(always)]
    fn enc_sec_sig64(headers: &[(&[u8], &[u8])], use_huff: bool) -> u64 {
        let len = headers.len();
        if len == 0 {
            return 1;
        }
        let (h0, hm, hl) = (headers[0], headers[len >> 1], headers[len - 1]);
        let h3 = headers[3.min(len - 1)];
        let raw = (len as u64) ^ (u64::from(use_huff) << 63) ^ fast_hash_slice(h0.1).rotate_left(7) ^ fast_hash_slice(h3.1).rotate_left(23) ^ fast_hash_slice(hm.1).rotate_left(37) ^ fast_hash_slice(hl.1).rotate_left(51);
        raw.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1
    }
    #[inline(always)]
    fn enc_sec_matches(sec: &EncSecSlot, sig: u64, headers: &[(&[u8], &[u8])], use_huff: bool) -> bool {
        sec.valid && sec.sig == sig && (sec.hdr_len as usize) == headers.len() && sec.use_huff == use_huff && kv_matches(&sec.kv, headers)
    }
    #[cold]
    #[inline(never)]
    fn store_enc_sec(sec: &mut EncSecSlot, sig: u64, headers: &[(&[u8], &[u8])], use_huff: bool, wire: &[u8], out_meta: OutboundMeta) {
        if wire.len() < 2 || wire.len() > ENC_SEC_WIRE_MAX || !store_kv(&mut sec.kv, headers) {
            return;
        }
        let mut hdr = [0u8; 3];
        let hs = write_headers_prefix(wire.len(), &mut hdr);
        (sec.sig, sec.hdr_len, sec.hdr_pfx_len, sec.use_huff, sec.valid, sec.wire_len, sec.out_meta) = (sig, headers.len() as u8, hs as u8, use_huff, true, wire.len() as u16, out_meta);
        sec.wire[..hs].copy_from_slice(&hdr[..hs]);
        sec.wire[hs..hs + wire.len()].copy_from_slice(wire);
    }
    #[inline(always)]
    fn maybe_admit_enc_sec(cache: &mut EncodeLitCache, sig: u64, headers: &[(&[u8], &[u8])], use_huff: bool, (off, wl): (usize, usize), out_meta: OutboundMeta) {
        if sig == cache.last_miss_sig {
            let victim = cache.sec_order[ENC_SEC_SLOTS - 1] as usize;
            cache.sec_order.rotate_right(1);
            Self::store_enc_sec(&mut cache.sections[victim], sig, headers, use_huff, &cache.stage[off..off + wl], out_meta);
        } else {
            cache.last_miss_sig = sig;
        }
    }
    #[inline(never)]
    fn encode_static_only_pairs_miss(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
        if headers.len() >= 2
            && headers.len() <= ENC_SEC_HDR_MAX + 1
            && let Some(cache) = self.lit_cache.as_deref_mut()
            && cache.pfx_valid
            && cache.pfx_use_huff == use_huff
            && (cache.pfx_hdr_len as usize) == headers.len() - 1
            && kv_matches(&cache.pfx_kv, &headers[..headers.len() - 1])
        {
            let (pwl, start_len) = (cache.pfx_wire_len as usize, field_section_out.len());
            cache.stage[..pwl].copy_from_slice(&cache.pfx_wire[..pwl]);
            let (name, value) = headers[headers.len() - 1];
            let pos = match probe_lit_slot(&cache.slots, name, value, IndexingMode::Indexed, use_huff) {
                LitProbe::Hit(s) => {
                    let mut p = pwl;
                    if let Err(e) = stage_lit_hit(&mut cache.stage, &mut p, s, field_section_out) {
                        return Self::rollback_err(field_section_out, start_len, e);
                    }
                    p
                }
                LitProbe::Miss(k) => match Self::encode_static_miss(
                    &mut cache.stage,
                    pwl,
                    (&mut cache.slots, &mut cache.lit_admit, &mut cache.name_slots),
                    field_section_out,
                    (name, value, IndexingMode::Indexed),
                    use_huff,
                    k.map(|(t, i)| (t, i, 0)),
                ) {
                    Ok(p) => p,
                    Err(e) => return Self::rollback_err(field_section_out, start_len, e),
                },
            };
            if pos > 0
                && let Err(e) = field_section_out.try_extend_from_slice(&cache.stage[..pos])
            {
                return Self::rollback_err(field_section_out, start_len, H3Error::from(e));
            }
            return Ok(field_section_out.len() - start_len);
        }
        let sig = if cacheable { Self::enc_sec_sig64(headers, use_huff) } else { 0 };
        if cacheable && let Some(cache) = self.lit_cache.as_deref_mut() {
            for k in 1..ENC_SEC_SLOTS {
                let idx = cache.sec_order[k] as usize;
                if Self::enc_sec_matches(&cache.sections[idx], sig, headers, use_huff) {
                    cache.sec_order[..=k].rotate_right(1);
                    let sec = &cache.sections[idx];
                    let (hs, wl) = (sec.hdr_pfx_len as usize, sec.wire_len as usize);
                    field_section_out.try_extend_from_slice(&sec.wire[hs..hs + wl]).map_err(H3Error::from)?;
                    return Ok(wl);
                }
            }
        }
        let start = field_section_out.len();
        let written = self.encode_static_only(HeaderSlice::Pairs(headers), field_section_out)?;
        if cacheable
            && written <= ENC_SEC_WIRE_MAX
            && field_section_out.len() == start + written
            && let Some(cache) = self.lit_cache.as_deref_mut()
            && written <= cache.stage.len()
        {
            Self::maybe_admit_enc_sec(cache, sig, headers, use_huff, (0, written), OutboundMeta::NONE);
        }
        Ok(written)
    }
    #[inline(always)]
    fn encode_static_only_pairs<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S) -> Result<usize, H3Error> {
        if !headers.is_empty()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            let sec = &cache.sections[(cache.sec_order[0] & 1) as usize];
            if sec.valid && (sec.hdr_len as usize) == headers.len() && sec.use_huff == self.use_huffman && kv_matches(&sec.kv, headers) {
                let (hs, wl) = (sec.hdr_pfx_len as usize, sec.wire_len as usize);
                field_section_out.try_extend_from_slice(&sec.wire[hs..hs + wl]).map_err(H3Error::from)?;
                return Ok(wl);
            }
        }
        self.encode_static_only_pairs_miss(headers, &mut DynSink(field_section_out))
    }
    #[inline(never)]
    fn encode_static_only(&mut self, headers: HeaderSlice<'_>, field_section_out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let (use_huff, start_len) = (self.use_huffman, field_section_out.len());
        if self.lit_cache.is_none() && !self.static_enc_seen {
            self.static_enc_seen = true;
            let (mut buf, mut pos) = ([0u8; STAGE_BUF_LEN], 2usize);
            for i in 0..headers.len() {
                match Self::encode_static_uncached(&mut buf, pos, field_section_out, headers.get(i), use_huff) {
                    Ok(p) => pos = p,
                    Err(e) => return Self::rollback_err(field_section_out, start_len, e),
                }
            }
            if pos > 0
                && let Err(e) = field_section_out.try_extend_from_slice(&buf[..pos])
            {
                return Self::rollback_err(field_section_out, start_len, H3Error::from(e));
            }
            return Ok(field_section_out.len() - start_len);
        }
        let cache = match self.lit_cache {
            Some(ref mut c) => c,
            None => self.alloc_lit_cache(),
        };
        let (buf, slots, lit_admit, name_slots, mut pos, mut prev_pos) = (&mut cache.stage, &mut cache.slots, &mut cache.lit_admit, &mut cache.name_slots, 2usize, 0usize);
        (buf[0], buf[1]) = (0, 0);
        for i in 0..headers.len() {
            prev_pos = pos;
            let (name, value, raw_mode) = headers.get(i);
            let cache_key = match probe_lit_slot(slots, name, value, raw_mode, use_huff) {
                LitProbe::Hit(s) => {
                    if let Err(e) = stage_lit_hit(buf, &mut pos, s, field_section_out) {
                        return Self::rollback_err(field_section_out, start_len, e);
                    }
                    continue;
                }
                LitProbe::Miss(k) => k.map(|(t, idx)| (t, idx, 0u32)),
            };
            match Self::encode_static_miss(buf, pos, (slots, lit_admit, name_slots), field_section_out, (name, value, raw_mode), use_huff, cache_key) {
                Ok(p) => pos = p,
                Err(e) => return Self::rollback_err(field_section_out, start_len, e),
            }
        }
        if pos > 0
            && let Err(e) = field_section_out.try_extend_from_slice(&buf[..pos])
        {
            return Self::rollback_err(field_section_out, start_len, H3Error::from(e));
        }
        let written = field_section_out.len() - start_len;
        if let HeaderSlice::Pairs(hdrs) = headers
            && hdrs.len() >= 2
            && hdrs.len() <= ENC_SEC_HDR_MAX + 1
            && written == pos
            && (2..=ENC_SEC_WIRE_MAX).contains(&prev_pos)
            && store_kv(&mut cache.pfx_kv, &hdrs[..hdrs.len() - 1])
        {
            (cache.pfx_valid, cache.pfx_use_huff, cache.pfx_hdr_len, cache.pfx_wire_len) = (true, use_huff, (hdrs.len() - 1) as u8, prev_pos as u16);
            cache.pfx_wire[..prev_pos].copy_from_slice(&cache.stage[..prev_pos]);
        }
        Ok(written)
    }
    #[inline]
    pub(crate) fn encode_framed_static_fused<'a, S: ByteSink + ?Sized, V: OutboundValidator<'a>>(
        &mut self, headers: &[(&'a [u8], &'a [u8])], hdr_buf: &mut Vec<u8>, out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>, validator: &mut V,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        let use_huff = self.use_huffman;
        if self.lit_cache.is_none() && !self.static_enc_seen {
            self.static_enc_seen = true;
            let (mut buf, mut pos, mut spilled) = ([0u8; STAGE_BUF_LEN], 5usize, false);
            hdr_buf.clear();
            for &(name, value) in headers {
                let OutboundStep::Continue(_) = validator.step(name, value, false, false)? else {
                    return Ok(None);
                };
                let prev = hdr_buf.len();
                pos = Self::encode_static_uncached(&mut buf, pos, hdr_buf, (name, value, IndexingMode::Indexed), use_huff)?;
                if !spilled && hdr_buf.len() != prev {
                    hdr_buf.drain(..3);
                    spilled = true;
                }
            }
            let Some((_, res)) = validator.finish()? else {
                return Ok(None);
            };
            let written = if !spilled {
                let fstart = prepend_headers_prefix(&mut buf, 3, pos - 3);
                out.try_extend_from_slice(&buf[fstart..pos]).map_err(H3Error::from)?;
                pos - fstart
            } else {
                if pos > 0 {
                    hdr_buf.extend_from_slice(&buf[..pos]);
                }
                crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out)?
            };
            if self.needs_capacity_announcement()
                && self.dynamic.capacity() == 0
                && let Some(enc_out) = encoder_stream_out
            {
                self.ensure_capacity_announced(enc_out);
            }
            return Ok(Some((written, res)));
        }
        if !headers.is_empty()
            && let Some(cache) = self.lit_cache.as_deref_mut()
        {
            for ord in 0..ENC_SEC_SLOTS {
                let idx = (cache.sec_order[ord] & 1) as usize;
                let sec = &cache.sections[idx];
                if sec.valid && sec.out_meta.valid && (sec.hdr_len as usize) == headers.len() && sec.use_huff == use_huff && kv_matches(&sec.kv, headers) {
                    if let Some(res) = validator.check_cached(sec.out_meta)? {
                        let total = (sec.hdr_pfx_len as usize) + (sec.wire_len as usize);
                        out.try_extend_from_slice(&sec.wire[..total]).map_err(H3Error::from)?;
                        if ord > 0 {
                            cache.sec_order.swap(0, ord);
                        }
                        if self.needs_capacity_announcement()
                            && self.dynamic.capacity() == 0
                            && let Some(enc_out) = encoder_stream_out
                        {
                            self.ensure_capacity_announced(enc_out);
                        }
                        return Ok(Some((total, res)));
                    }
                    break;
                }
            }
        }
        let cache = match self.lit_cache {
            Some(ref mut c) => c,
            None => self.alloc_lit_cache(),
        };
        let (buf, slots, lit_admit, name_slots) = (&mut cache.stage, &mut cache.slots, &mut cache.lit_admit, &mut cache.name_slots);
        hdr_buf.clear();
        let (mut pos, mut spilled) = (5usize, false);
        (buf[3], buf[4]) = (0, 0);
        for &(name, value) in headers {
            let cache_key = match probe_lit_slot(slots, name, value, IndexingMode::Indexed, use_huff) {
                LitProbe::Hit(s) => {
                    let OutboundStep::Continue(_) = validator.step(name, value, (s.meta & LIT_SAFE_REG_BIT) != 0, (s.meta & LIT_SAFE_TRL_BIT) != 0)? else {
                        return Ok(None);
                    };
                    if stage_lit_hit(buf, &mut pos, s, hdr_buf)? && !spilled {
                        hdr_buf.drain(..3);
                        spilled = true;
                    }
                    continue;
                }
                LitProbe::Miss(k) => k,
            };
            let OutboundStep::Continue(safe_bits) = validator.step(name, value, false, false)? else {
                return Ok(None);
            };
            let extra_flags = (if (safe_bits & 1) != 0 { LIT_SAFE_REG_BIT } else { 0 }) | (if (safe_bits & 2) != 0 { LIT_SAFE_TRL_BIT } else { 0 });
            let prev = hdr_buf.len();
            pos = Self::encode_static_miss(buf, pos, (slots, lit_admit, name_slots), hdr_buf, (name, value, IndexingMode::Indexed), use_huff, cache_key.map(|(t, i)| (t, i, extra_flags)))?;
            if !spilled && hdr_buf.len() != prev {
                hdr_buf.drain(..3);
                spilled = true;
            }
        }
        let Some((out_meta, res)) = validator.finish()? else {
            return Ok(None);
        };
        let written = if !spilled {
            let wl = pos - 3;
            let fstart = prepend_headers_prefix(buf, 3, wl);
            out.try_extend_from_slice(&buf[fstart..pos]).map_err(H3Error::from)?;
            if out_meta.valid && (1..=ENC_SEC_HDR_MAX).contains(&headers.len()) && wl <= ENC_SEC_WIRE_MAX {
                Self::maybe_admit_enc_sec(cache, Self::enc_sec_sig64(headers, use_huff), headers, use_huff, (3, wl), out_meta);
            }
            pos - fstart
        } else {
            if pos > 0 {
                hdr_buf.extend_from_slice(&buf[..pos]);
            }
            crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: hdr_buf }, out)?
        };
        if self.needs_capacity_announcement()
            && self.dynamic.capacity() == 0
            && let Some(enc_out) = encoder_stream_out
        {
            self.ensure_capacity_announced(enc_out);
        }
        Ok(Some((written, res)))
    }
    #[inline]
    pub(crate) fn encode_framed_dyn_fused<'a, S: ByteSink + ?Sized, V: OutboundValidator<'a>>(
        &mut self, (stream_id, push_meta): (u64, Option<(u64, usize)>), headers: &'a [(&'a [u8], &'a [u8])], out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>, validator: &mut V,
        post_check: impl FnOnce(&V::Output) -> Result<(), H3Error>,
    ) -> Result<Option<(usize, V::Output)>, H3Error>
    where
        V::Output: Default,
    {
        self.encode_inner_core((Some(stream_id), true, push_meta), HeaderSlice::Pairs(headers), &mut DynSink(out), encoder_stream_out, (None, None), Some((validator, post_check)))
    }
    #[inline(never)]
    fn encode_inner<'a>(
        &mut self, meta: (Option<u64>, bool, Option<(u64, usize)>), headers: HeaderSlice<'a>, field_section_out: &mut dyn ByteSink, encoder_stream_out: Option<&mut Vec<u8>>, hdr_buf: Option<&mut Vec<u8>>,
        preplanned: Option<(&[u64], u64, u64)>,
    ) -> Result<usize, H3Error> {
        struct NoVal;
        impl<'a> OutboundValidator<'a> for NoVal {
            type Output = ();
            #[inline(always)]
            fn check_cached(&self, _: OutboundMeta) -> Result<Option<()>, H3Error> {
                Ok(None)
            }
            #[inline(always)]
            fn step(&mut self, _: &'a [u8], _: &'a [u8], _: bool, _: bool) -> Result<OutboundStep, H3Error> {
                Ok(OutboundStep::Continue(0))
            }
            #[inline(always)]
            fn finish(&self) -> Result<Option<(OutboundMeta, ())>, H3Error> {
                Ok(Some((OutboundMeta::NONE, ())))
            }
        }
        let Some((w, ())) = self.encode_inner_core::<NoVal>(meta, headers, field_section_out, encoder_stream_out, (hdr_buf, preplanned), None::<(&mut NoVal, fn(&()) -> Result<(), H3Error>)>)? else {
            return Ok(0);
        };
        Ok(w)
    }
    #[inline]
    fn encode_inner_core<'a, 'b, V: OutboundValidator<'a>>(
        &mut self, (stream_id, framed, push_meta): (Option<u64>, bool, Option<(u64, usize)>), headers: HeaderSlice<'a>, field_section_out: &mut dyn ByteSink, encoder_stream_out: Option<&mut Vec<u8>>,
        (hdr_buf, preplanned): EncodePlanArg<'b>, mut fused: Option<(&mut V, impl FnOnce(&V::Output) -> Result<(), H3Error>)>,
    ) -> Result<Option<(usize, V::Output)>, H3Error>
    where
        V::Output: Default,
    {
        let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
        let tracking_full = stream_id.is_some() && (self.total_unacked_sections >= self.max_tracked_sections || st_len >= MAX_TRACKED_SECTIONS_PER_STREAM);
        let (can_insert, need_cap, max_ref_abs) = (!tracking_full && encoder_stream_out.is_some() && self.dynamic.capacity() > 0, self.needs_capacity_announcement(), self.max_ref_abs(st_max_ric));
        let static_only_path = tracking_full || (!can_insert && (self.dynamic.insert_count() == 0 || max_ref_abs <= self.dynamic.dropped_count()));
        if static_only_path && fused.is_none() {
            let w = if framed { write_framed_via_stack(hdr_buf, push_meta, field_section_out, |sink| self.encode_static_only(headers, sink))? } else { self.encode_static_only(headers, field_section_out)? };
            if need_cap && let Some(enc_out) = encoder_stream_out {
                self.ensure_capacity_announced(enc_out);
            }
            return Ok(Some((w, V::Output::default())));
        }
        let (eff_can_insert, eff_max_ref_abs, base, use_huff) = (can_insert && !static_only_path, if static_only_path { 0 } else { max_ref_abs }, self.dynamic.insert_count(), self.use_huffman);
        const STATIC_BIT: u64 = 1u64 << 60;
        const VAL_MASK: u64 = (1u64 << 59) - 1;
        let (mut sim_size, mut sim_dropped, mut sim_ic) = (self.dynamic.size(), self.dynamic.dropped_count(), base);
        let (mut body, mut enc_stage, mut stack_muts, mut stack_muts_len, mut heap_muts) = (StageBuf::new(PREFIX_RESERVE), StageBuf::new(0), [DynMut::None; 16], 0usize, Vec::<DynMut<'a>>::new());
        let mut push_mut = |m: DynMut<'a>| {
            if stack_muts_len < 16 {
                stack_muts[stack_muts_len] = m;
                stack_muts_len += 1;
            } else {
                heap_muts.push(m);
            }
        };
        let mut sec_refs: Option<SectionRef> = None;
        let mut push_ref = |abs: u64| {
            if stream_id.is_some() {
                sec_refs.get_or_insert_with(|| SectionRef::new(0)).push(abs);
            }
        };
        let (pp_slice, mut ric, mut min_ref) = preplanned.unwrap_or((&[], 0u64, u64::MAX));
        for i in 0..headers.len() {
            if let Some(&p) = pp_slice.get(i)
                && p != 0
            {
                let val = p & VAL_MASK;
                if (p & STATIC_BIT) != 0 {
                    let _ = emit_indexed_6bit(val, 0xc0, &mut body);
                } else {
                    let _ = emit_indexed_6bit(base - val - 1, 0x80, &mut body);
                    push_ref(val);
                }
                continue;
            }
            let (name, value, raw_mode) = headers.get(i);
            if let Some((v, _)) = fused.as_mut() {
                let OutboundStep::Continue(_) = v.step(name, value, false, false)? else {
                    return Ok(None);
                };
            }
            let (mode, static_hit) = (effective_indexing_mode(name, raw_mode), static_lookup(name, value));
            if mode == IndexingMode::Indexed {
                if let Some((s, true)) = static_hit {
                    let _ = emit_indexed_6bit(s as u64, 0xc0, &mut body);
                    continue;
                }
                let pair_hash = fast_hash_pair(name, value);
                if let Some(mut abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, eff_max_ref_abs).filter(|&a| a >= sim_dropped) {
                    if eff_can_insert && self.dynamic.is_draining(abs) && sim_ic < eff_max_ref_abs {
                        let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                        if esz * 2 <= self.dynamic.capacity() && self.dynamic.sim_evict(esz, &mut sim_size, &mut sim_dropped, min_ref.min(abs)) {
                            let (na, rel_idx) = (sim_ic, sim_ic - abs - 1);
                            sim_ic += 1;
                            let _ = encode_encoder_instruction_into(&QpackEncoderInstruction::Duplicate(rel_idx), use_huff, &mut enc_stage);
                            push_mut(DynMut::Dup(rel_idx));
                            abs = na;
                        }
                    }
                    (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                    push_ref(abs);
                    if abs < base {
                        let _ = emit_indexed_6bit(base - abs - 1, 0x80, &mut body);
                    } else {
                        let _ = encode_prefixed_int_into(abs - base, 4, 0x10, &mut body);
                    }
                    continue;
                }
                if eff_can_insert {
                    let (entry_size, mut try_size, mut try_drop) = (name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD), sim_size, sim_dropped);
                    if self.dynamic.sim_evict(entry_size, &mut try_size, &mut try_drop, min_ref) {
                        let (name_hash, need_admit) = (fast_hash_slice(name), !pp_slice.is_empty() && (try_drop > sim_dropped || try_size.saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3)));
                        let dyn_name = self.dynamic.find_name_fast_hashed(name_hash, name, u64::MAX);
                        if !need_admit || self.check_dyn_admit(pair_hash) {
                            let dyn_rel = if static_hit.is_none() { dyn_name.filter(|&na| na >= try_drop).and_then(|na| sim_ic.checked_sub(na + 1)) } else { None };
                            (sim_size, sim_dropped) = (try_size, try_drop);
                            let abs = sim_ic;
                            sim_ic += 1;
                            if let Some((s, _)) = static_hit {
                                let _ = encode_prefixed_int_into(s as u64, 6, 0xc0, &mut enc_stage);
                                let _ = encode_string_prefixed(value, 7, 0x80, 0x00, use_huff, &mut enc_stage);
                            } else if let Some(rel) = dyn_rel {
                                let _ = encode_prefixed_int_into(rel, 6, 0x80, &mut enc_stage);
                                let _ = encode_string_prefixed(value, 7, 0x80, 0x00, use_huff, &mut enc_stage);
                            } else {
                                let _ = encode_string_prefixed(name, 5, 0x20, 0x40, use_huff, &mut enc_stage);
                                let _ = encode_string_prefixed(value, 7, 0x80, 0x00, use_huff, &mut enc_stage);
                            }
                            push_mut(DynMut::Insert(name, value, pair_hash, name_hash));
                            if abs < eff_max_ref_abs {
                                (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                                push_ref(abs);
                                let _ = encode_prefixed_int_into(abs - base, 4, 0x10, &mut body);
                                continue;
                            }
                        }
                    }
                }
            }
            let never = mode == IndexingMode::NeverIndexed;
            if let Some((s, _)) = static_hit {
                let _ = encode_prefixed_int_into(s as u64, 4, if never { 0x70 } else { 0x50 }, &mut body);
            } else if let Some(abs) = self.dynamic.find_name_fast(name, eff_max_ref_abs).filter(|&a| a >= sim_dropped) {
                (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                push_ref(abs);
                let _ = encode_prefixed_int_into(base - abs - 1, 4, if never { 0x60 } else { 0x40 }, &mut body);
            } else {
                let cache = match self.lit_cache {
                    Some(ref mut c) => c,
                    None => self.alloc_lit_cache(),
                };
                let _ = push_lit_name(&mut cache.name_slots, &mut body, name, never, use_huff);
            }
            let _ = encode_string_prefixed(value, 7, 0x80, 0x00, use_huff, &mut body);
        }
        let val_out = if let Some((v, post_check)) = fused {
            let Some((_, out_val)) = v.finish()? else {
                return Ok(None);
            };
            post_check(&out_val)?;
            out_val
        } else {
            V::Output::default()
        };
        let mut pfx_buf = [0u8; 20];
        let pfx_len = {
            let mut ps = SliceSink::new(&mut pfx_buf);
            if ric == 0 {
                let _ = ps.try_extend_from_slice(&[0, 0]);
            } else {
                let enc_ric = encode_required_insert_count(ric, self.peer_max_table_capacity);
                let _ = encode_prefixed_int_into(enc_ric, 8, 0x00, &mut ps);
                if base >= ric {
                    let _ = encode_prefixed_int_into(base - ric, 7, 0x00, &mut ps);
                } else {
                    let _ = encode_prefixed_int_into(ric - base - 1, 7, 0x80, &mut ps);
                }
            }
            ps.len()
        };
        let (pfx, fs_len) = (&pfx_buf[..pfx_len], pfx_len + body.payload_from(PREFIX_RESERVE).len());
        let written = if let Some((push_id, max_payload)) = push_meta {
            let payload_len = crate::varint::varint_len(push_id).ok_or(H3Error::VarIntOverflow)?.saturating_add(fs_len);
            bail_if!(payload_len > max_payload, H3Error::FrameTooLarge);
            let payload = body.payload_from(PREFIX_RESERVE);
            crate::write_atomic(field_section_out, |o| {
                H3FrameHeader { frame_type: H3FrameType::PushPromise, length: payload_len as u64 }.encode(o)?;
                crate::varint::encode_varint_vec(push_id, o)?;
                o.try_extend_from_slice(pfx)?;
                o.try_extend_from_slice(payload)?;
                Ok::<(), H3Error>(())
            })?
        } else if framed {
            if body.spilled.is_empty() && fs_len <= 16_383 && pfx_len + 3 <= PREFIX_RESERVE {
                let pstart = PREFIX_RESERVE - pfx_len;
                body.stack[pstart..PREFIX_RESERVE].copy_from_slice(pfx);
                let fstart = prepend_headers_prefix(&mut body.stack, pstart, fs_len);
                field_section_out.try_extend_from_slice(&body.stack[fstart..body.pos]).map_err(H3Error::from)?;
                body.pos - fstart
            } else {
                let payload = body.payload_from(PREFIX_RESERVE);
                crate::write_atomic(field_section_out, |o| {
                    H3FrameHeader { frame_type: H3FrameType::Headers, length: fs_len as u64 }.encode(o)?;
                    o.try_extend_from_slice(pfx)?;
                    o.try_extend_from_slice(payload)?;
                    Ok::<(), H3Error>(())
                })?
            }
        } else if body.spilled.is_empty() && pfx_len <= PREFIX_RESERVE {
            let pstart = PREFIX_RESERVE - pfx_len;
            body.stack[pstart..PREFIX_RESERVE].copy_from_slice(pfx);
            field_section_out.try_extend_from_slice(&body.stack[pstart..body.pos]).map_err(H3Error::from)?;
            body.pos - pstart
        } else {
            let payload = body.payload_from(PREFIX_RESERVE);
            crate::write_atomic(field_section_out, |o| {
                o.try_extend_from_slice(pfx)?;
                o.try_extend_from_slice(payload)?;
                Ok::<(), H3Error>(())
            })?
        };
        let emit_cap = need_cap && (stack_muts_len > 0 || self.dynamic.capacity() < self.announced_capacity);
        if let Some(enc_out) = encoder_stream_out
            && (emit_cap || stack_muts_len > 0)
        {
            if emit_cap {
                self.ensure_capacity_announced(enc_out);
            }
            if stack_muts_len > 0 {
                self.invalidate_dyn_sec();
                enc_out.extend_from_slice(enc_stage.payload_from(0));
                for m in stack_muts[..stack_muts_len].iter().copied().chain(heap_muts) {
                    match m {
                        DynMut::None => {}
                        DynMut::Dup(rel) => {
                            let _ = self.dynamic.insert_from_self(rel, None);
                        }
                        DynMut::Insert(n, v, ph, nh) => {
                            let _ = self.dynamic.insert_unvalidated_hashed_pair(n, v, ph, nh);
                        }
                    }
                }
            }
        }
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            let mut sec = sec_refs.unwrap_or_else(|| SectionRef::new(ric));
            sec.ric = ric;
            self.commit_pending(Some(PendingSectionRefs { stream_id: sid, ric, sec }));
        }
        Ok(Some((written, val_out)))
    }
}
