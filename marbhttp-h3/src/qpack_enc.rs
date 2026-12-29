//! Transactional RFC 9204 QPACK encoder with RAII rollback, sensitive-header enforcement, and zero-copy single-pass staging.

use crate::{
    error::H3Error,
    frame::{H3FrameHeader, H3FrameType},
    qpack::{
        boxed_array, drain_decoder_stream, encode_encoder_instruction_into, encode_prefixed_int_into, encode_required_insert_count, eq_bytes_eqlen, eq_diff_eqlen, seeded_hash_pair, static_lookup, IndexingMode,
        Lru4ArenaSlot, Lru4SectionArena, QpackDecoderInstruction, QpackDynamicTable, QpackEncoderInstruction, QPACK_ENTRY_OVERHEAD, STATIC_SENSITIVE_MASK,
    },
};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use marbhttp_header_secure::{
    _swar::{has_ascii_upper, hash_bytes_wy},
    binary_http::{as_dyn_sink, copy_short_inline, encode_string_prefixed, is_sensitive_header, IntMap},
    huffman as shared_huff, ByteSink, HeaderMap, SliceSink,
};
const DEFAULT_MAX_TRACKED_SECTIONS: usize = 256;
const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4;
const INLINE_SECTION_REFS: usize = 8;
const WARM_MAX_HEADERS: usize = 64;
const LIT_CACHE_SLOTS: usize = 16;
const LIT_CACHE_NAME_MAX: usize = 24;
const LIT_CACHE_VAL_MAX: usize = 48;
const LIT_CACHE_WIRE_MAX: usize = 64;
const LONG_LIT_SLOTS: usize = 4;
const LONG_LIT_NAME_MAX: usize = 24;
const LONG_LIT_VAL_MAX: usize = 192;
const LONG_LIT_WIRE_MAX: usize = 224;
const LIT_NAME_SLOTS: usize = 8;
const LIT_NAME_MAX: usize = 24;
const LIT_NAME_WIRE_MAX: usize = 28;
const LIT_SAFE_REG_BIT: u32 = 1u32 << 31;
const LIT_SAFE_TRL_BIT: u32 = 1u32 << 30;
const ENC_SEC_SETS: usize = 8;
const ENC_SEC_WAYS: usize = 4;
const ENC_SEC_SLOTS: usize = ENC_SEC_SETS * ENC_SEC_WAYS;
const DYN_ENC_SEC_SETS: usize = 8;
const DYN_ENC_SEC_WAYS: usize = 4;
const DYN_ENC_SEC_SLOTS: usize = DYN_ENC_SEC_SETS * DYN_ENC_SEC_WAYS;
const DYN_ENC_WIRE_MAX: usize = 256;
const DYN_ENC_POOL_MAX: usize = 32_768;
const DYN_ENC_META_MAX: usize = 1024;
const DYN_ENC_REFS_MAX: usize = 16;
const SEC_KV_HDR_MAX: usize = 12;
pub(crate) const ENC_SEC_HDR_MAX: usize = 32;
const ENC_SEC_WIRE_MAX: usize = 2048;
const ENC_SEC_KV_MAX: usize = 4096;
const ENC_SEC_POOL_MAX: usize = 6_144;
const ENC_SEC_META_MAX: usize = 1024;
const ENC_TPL_WIRE_MAX: usize = 256;
const SEC_KV_USABLE: usize = 512;
const SEC_KV_BYTES: usize = SEC_KV_USABLE;
const STAGE_BUF_LEN: usize = 512;
const STAGE_FLUSH_LIM: usize = 448;
const PREFIX_RESERVE: usize = 24;
const VAL_WIRE_SETS: usize = 16;
const VAL_WIRE_WAYS: usize = 4;
const VAL_WIRE_MAX: usize = 40;
const VAL_WIRE_ENC_MAX: usize = 42;
const PLAN_STATIC_BIT: u64 = 1u64 << 60;
const PLAN_VAL_MASK: u64 = (1u64 << 59) - 1;
#[inline(always)]
fn copy_lower_ascii_swar(dst: &mut [u8], src: &[u8]) {
    const H8: u64 = 0x8080_8080_8080_8080;
    let (dst_chunks, dst_rem) = dst[..src.len()].as_chunks_mut::<8>();
    let (src_chunks, src_rem) = src.as_chunks::<8>();
    for (dc, &sc) in dst_chunks.iter_mut().zip(src_chunks) {
        let w = u64::from_ne_bytes(sc);
        let lo = w & 0x7f7f_7f7f_7f7f_7f7f;
        let upper = lo.wrapping_add(0x3f3f_3f3f_3f3f_3f3f) & !lo.wrapping_add(0x2525_2525_2525_2525) & !w & H8;
        *dc = (w | (upper >> 2)).to_ne_bytes();
    }
    for (d, &b) in dst_rem.iter_mut().zip(src_rem) {
        *d = b.to_ascii_lowercase();
    }
}
#[inline(always)]
fn with_lowered_header_name<R>(name: &[u8], heap: &mut Vec<u8>, f: impl FnOnce(&[u8]) -> R) -> R {
    const STACK_MAX: usize = 64;
    if name.len() <= STACK_MAX {
        let mut stack = [0u8; STACK_MAX];
        copy_lower_ascii_swar(&mut stack[..name.len()], name);
        f(&stack[..name.len()])
    } else {
        heap.resize(name.len(), 0);
        copy_lower_ascii_swar(heap, name);
        f(heap)
    }
}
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
type WarmCacheInfo = (u64, u64, usize, [u8; DYN_ENC_REFS_MAX], u8);
type WarmEncRes = Result<(usize, Option<PendingSectionRefs>, Option<WarmCacheInfo>), H3Error>;
type StaticStepFn<'a, 'b> = &'b mut dyn FnMut(&'a [u8], &'a [u8]) -> Result<bool, H3Error>;

#[derive(Clone, Copy)]
enum HeaderSlice<'a> {
    Pairs(&'a [(&'a [u8], &'a [u8])]),
    PairsSens(&'a [(&'a [u8], &'a [u8])], u32),
    Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]),
}
impl<'a> HeaderSlice<'a> {
    #[inline(always)]
    const fn len(self) -> usize {
        match self {
            Self::Pairs(h) | Self::PairsSens(h, _) => h.len(),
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
            Self::PairsSens(h, sens_mask) => {
                let (n, v) = h[i];
                let mode = if i < 32 && ((sens_mask >> i) & 1) != 0 { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
                (n, v, mode)
            }
            Self::Modes(h) => h[i],
        }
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
    #[inline(always)]
    fn push_byte(&mut self, b: u8) {
        if self.spilled.is_empty() && self.pos < self.stack.len() {
            self.stack[self.pos] = b;
            self.pos += 1;
        } else {
            let _ = self.try_push(b);
        }
    }
    #[inline(always)]
    fn push_prefixed_int(&mut self, val: u64, prefix_bits: u8, prefix: u8) {
        let max1 = (1u64 << prefix_bits) - 1;
        if val < max1 {
            self.push_byte(prefix | (val as u8));
        } else {
            let _ = encode_prefixed_int_into(val, prefix_bits, prefix, self);
        }
    }
    #[inline(always)]
    fn push_str_prefixed(&mut self, s: &[u8], (pb, h, p): (u8, u8, u8), use_huff: bool) {
        let mask = (1usize << pb) - 1;
        if self.spilled.is_empty() && push_str_slice(&mut self.stack, &mut self.pos, s, (mask, h, p), use_huff) {
            return;
        }
        let _ = encode_string_prefixed(s, pb, h, p, use_huff, self);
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
    #[inline(never)]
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
    #[inline(never)]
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
struct LitCacheSlot<const N: usize, const V: usize, const W: usize> {
    meta: u32,
    name: [u8; N],
    val: [u8; V],
    wire: [u8; W],
}
impl<const N: usize, const V: usize, const W: usize> LitCacheSlot<N, V, W> {
    const EMPTY: Self = Self { meta: 0x0000_f000, name: [0; N], val: [0; V], wire: [0; W] };
    #[inline(always)]
    fn hit(&self, tag: u32, name: &[u8], value: &[u8]) -> Option<(u32, &[u8])> {
        if (self.meta & 0xffff) == tag && eq_bytes_eqlen(&self.name[..name.len()], name) && eq_bytes_eqlen(&self.val[..value.len()], value) {
            return Some((self.meta, &self.wire[..((self.meta >> 16) & 0xff) as usize]));
        }
        None
    }
    #[inline(always)]
    fn store(&mut self, meta: u32, name: &[u8], value: &[u8], wire: &[u8]) {
        self.meta = meta;
        self.name[..name.len()].copy_from_slice(name);
        self.val[..value.len()].copy_from_slice(value);
        self.wire[..wire.len()].copy_from_slice(wire);
    }
}
type LitSlot = LitCacheSlot<LIT_CACHE_NAME_MAX, LIT_CACHE_VAL_MAX, LIT_CACHE_WIRE_MAX>;
type LongLitSlot = LitCacheSlot<LONG_LIT_NAME_MAX, LONG_LIT_VAL_MAX, LONG_LIT_WIRE_MAX>;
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
    meta: [(u16, u8, u8); SEC_KV_HDR_MAX],
    bytes: [u8; SEC_KV_BYTES],
}
#[derive(Clone, Copy, Debug)]
struct EncSecSlot {
    sig: u64,
    sens_mask: u32,
    kv_off: u32,
    wire_off: u32,
    meta_off: u16,
    wire_len: u16,
    hdr_len: u8,
    hdr_pfx_len: u8,
    use_huff: bool,
    valid: bool,
    out_meta: OutboundMeta,
}
impl EncSecSlot {
    const EMPTY: Self = Self { sig: 0, sens_mask: 0, kv_off: 0, wire_off: 0, meta_off: 0, wire_len: 0, hdr_len: 0, hdr_pfx_len: 0, use_huff: false, valid: false, out_meta: OutboundMeta::NONE };
}
#[inline(always)]
fn pooled_kv_matches(buf: &[u8], kv_meta: &[u32], (kv_off, wire_off, meta_off): (usize, usize, usize), headers: &[(&[u8], &[u8])]) -> bool {
    let Some(kv_buf) = buf.get(kv_off..wire_off) else {
        return false;
    };
    let Some(metas) = kv_meta.get(meta_off..meta_off + headers.len()) else {
        return false;
    };
    for (&m, &hdr) in metas.iter().zip(headers).rev() {
        let (o, nlu, vlu) = ((m >> 20) as usize, ((m >> 12) & 0xff) as usize, (m & 0xfff) as usize);
        if ((hdr.0.len() ^ nlu) | (hdr.1.len() ^ vlu)) != 0 {
            return false;
        }
        let Some(pair) = kv_buf.get(o..o + nlu + vlu) else {
            return false;
        };
        let (sn, sv) = pair.split_at(nlu);
        if (eq_diff_eqlen::<false>(sn, hdr.0) | eq_diff_eqlen::<true>(sv, hdr.1)) != 0 {
            return false;
        }
    }
    true
}
impl Lru4ArenaSlot for EncSecSlot {
    const EMPTY: Self = Self::EMPTY;
    #[inline(always)]
    fn is_live(&self) -> bool {
        self.valid
    }
    #[inline(always)]
    fn invalidate(&mut self) {
        self.valid = false;
    }
    #[inline(always)]
    fn buf_span(&self) -> (usize, usize) {
        let total_bytes = (self.wire_off as usize).saturating_sub(self.kv_off as usize) + (self.hdr_pfx_len as usize) + (self.wire_len as usize);
        (self.kv_off as usize, total_bytes)
    }
    #[inline(always)]
    fn aux_span(&self) -> (usize, usize) {
        (self.meta_off as usize, self.hdr_len as usize)
    }
    #[inline(always)]
    fn set_buf_off(&mut self, new_off: usize) {
        let kv_len = self.wire_off.saturating_sub(self.kv_off);
        self.kv_off = new_off as u32;
        self.wire_off = (new_off as u32) + kv_len;
    }
    #[inline(always)]
    fn set_aux_off(&mut self, new_off: usize) {
        self.meta_off = new_off as u16;
    }
}
#[derive(Clone, Debug)]
struct EncSecCache {
    last_slot: u8,
    arena: Lru4SectionArena<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>,
}
impl EncSecCache {
    #[cold]
    #[inline(never)]
    fn empty() -> Self {
        Self { last_slot: 0, arena: Lru4SectionArena::new() }
    }
    #[inline(always)]
    const fn set_of(sig: u64) -> usize {
        Lru4SectionArena::<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>::set_of(sig)
    }
    #[inline(always)]
    fn kv_matches(&self, slot: &EncSecSlot, headers: &[(&[u8], &[u8])]) -> bool {
        pooled_kv_matches(&self.arena.buf, &self.arena.aux, (slot.kv_off as usize, slot.wire_off as usize, slot.meta_off as usize), headers)
    }
    #[inline(never)]
    fn lookup_mru_raw(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool) -> Option<&[u8]> {
        let sec = &self.arena.slots[(self.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
        if sec.valid && sec.sens_mask == sens_mask && (sec.hdr_len as usize) == headers.len() && sec.use_huff == use_huff && self.kv_matches(sec, headers) {
            Some(self.wire_raw(sec))
        } else {
            None
        }
    }
    #[inline(always)]
    fn wire_framed(&self, slot: &EncSecSlot) -> &[u8] {
        let (o, total) = (slot.wire_off as usize, (slot.hdr_pfx_len as usize) + (slot.wire_len as usize));
        &self.arena.buf[o..o + total]
    }
    #[inline(always)]
    fn wire_raw(&self, slot: &EncSecSlot) -> &[u8] {
        let (o, wl) = ((slot.wire_off as usize) + (slot.hdr_pfx_len as usize), slot.wire_len as usize);
        &self.arena.buf[o..o + wl]
    }
    #[cold]
    #[inline(never)]
    fn store(&mut self, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, wire: &[u8], out_meta: OutboundMeta) {
        if headers.is_empty() || headers.len() > ENC_SEC_HDR_MAX || wire.len() < 2 || wire.len() > ENC_SEC_WIRE_MAX {
            return;
        }
        let mut kv_len = 0usize;
        for &(n, v) in headers {
            if n.len() > 255 || v.len() > 4095 {
                return;
            }
            kv_len = kv_len.saturating_add(n.len()).saturating_add(v.len());
            if kv_len > ENC_SEC_KV_MAX {
                return;
            }
        }
        let mut hdr = [0u8; 3];
        let hs = write_headers_prefix(wire.len(), &mut hdr);
        let need_bytes = kv_len + hs + wire.len();
        let set = Self::set_of(sig);
        let victim = self.arena.victim_idx(set);
        if !self.arena.ensure_space(victim, need_bytes, headers.len(), ENC_SEC_POOL_MAX, ENC_SEC_META_MAX) {
            return;
        }
        let (meta_off, kv_off) = (self.arena.aux.len() as u16, self.arena.buf.len() as u32);
        let mut rel = 0usize;
        for &(n, v) in headers {
            self.arena.aux.push(((rel as u32) << 20) | ((n.len() as u32) << 12) | (v.len() as u32));
            self.arena.buf.extend_from_slice(n);
            self.arena.buf.extend_from_slice(v);
            rel += n.len() + v.len();
        }
        let wire_off = self.arena.buf.len() as u32;
        self.arena.buf.extend_from_slice(&hdr[..hs]);
        self.arena.buf.extend_from_slice(wire);
        self.arena.slots[victim] = EncSecSlot { sig, sens_mask, kv_off, wire_off, meta_off, wire_len: wire.len() as u16, hdr_len: headers.len() as u8, hdr_pfx_len: hs as u8, use_huff, valid: true, out_meta };
        self.arena.promote_victim(set);
        self.last_slot = victim as u8;
    }
}
#[derive(Clone, Debug)]
struct EncTemplate {
    valid: bool,
    use_huff: bool,
    pfx_hdr_len: u8,
    sfx_hdr_len: u8,
    pfx_wire_len: u16,
    sfx_wire_len: u16,
    var_name_len: u8,
    var_name_wire_len: u8,
    var_name: [u8; LIT_NAME_MAX],
    var_name_wire: [u8; LIT_NAME_WIRE_MAX],
    last_var_hash: u64,
    kv: SecKv,
    wire: [u8; ENC_TPL_WIRE_MAX],
}
impl EncTemplate {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self {
            valid: false,
            use_huff: false,
            pfx_hdr_len: 0,
            sfx_hdr_len: 0,
            pfx_wire_len: 0,
            sfx_wire_len: 0,
            var_name_len: 0,
            var_name_wire_len: 0,
            var_name: [0; LIT_NAME_MAX],
            var_name_wire: [0; LIT_NAME_WIRE_MAX],
            last_var_hash: 0,
            kv: SecKv::EMPTY,
            wire: [0; ENC_TPL_WIRE_MAX],
        })
    }
}
#[derive(Clone, Copy, Debug)]
struct ValWireSlot {
    val_len: u8,
    wire_len: u8,
    flags: u8,
    val: [u8; VAL_WIRE_MAX],
    wire: [u8; VAL_WIRE_ENC_MAX],
}
impl ValWireSlot {
    const EMPTY: Self = Self { val_len: 0, wire_len: 0, flags: 0, val: [0; VAL_WIRE_MAX], wire: [0; VAL_WIRE_ENC_MAX] };
}
type ValWireTable = Box<[ValWireSlot; VAL_WIRE_SETS * VAL_WIRE_WAYS]>;
struct ValWireCache;
impl ValWireCache {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> ValWireTable {
        boxed_array(ValWireSlot::EMPTY)
    }
    #[inline(always)]
    fn set_idx_hashed(val_hash: u64, use_huff: bool) -> usize {
        ((val_hash ^ (u64::from(use_huff) << 63)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 60) as usize
    }
    #[cold]
    #[inline(never)]
    fn push_val_miss(cache: &mut Option<ValWireTable>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let start = *pos;
        if !push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff) {
            return false;
        }
        let (vl, wl) = (value.len(), *pos - start);
        if wl <= VAL_WIRE_ENC_MAX {
            let sbase = Self::set_idx_hashed(val_hash, use_huff) * VAL_WIRE_WAYS;
            let set = &mut cache.get_or_insert_with(Self::alloc_boxed)[sbase..sbase + VAL_WIRE_WAYS];
            let victim = set.iter().position(|s| s.wire_len == 0).or_else(|| set.iter().position(|s| (s.flags & 2) == 0)).unwrap_or_else(|| {
                set.iter_mut().for_each(|s| s.flags &= !2);
                0
            });
            let s = &mut set[victim];
            (s.val_len, s.wire_len, s.flags) = (vl as u8, wl as u8, u8::from(use_huff));
            s.val[..vl].copy_from_slice(value);
            s.wire[..wl].copy_from_slice(&buf[start..*pos]);
        }
        true
    }
    #[inline]
    fn push_val_hashed(cache: &mut Option<ValWireTable>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let vl = value.len();
        if vl.wrapping_sub(1) < VAL_WIRE_MAX {
            if let Some(c) = cache.as_deref_mut() {
                let hbit = u8::from(use_huff);
                let sbase = Self::set_idx_hashed(val_hash, use_huff) * VAL_WIRE_WAYS;
                let set = &mut c[sbase..sbase + VAL_WIRE_WAYS];
                for s in set.iter_mut() {
                    if s.wire_len != 0 && (s.val_len as usize) == vl && (s.flags & 1) == hbit && eq_bytes_eqlen(&s.val[..vl], value) {
                        if (s.flags & 2) == 0 {
                            s.flags |= 2;
                        }
                        let wl = s.wire_len as usize;
                        if *pos + wl > buf.len() {
                            return false;
                        }
                        copy_short_inline(&mut buf[*pos..*pos + wl], &s.wire[..wl]);
                        *pos += wl;
                        return true;
                    }
                }
            }
            return Self::push_val_miss(cache, val_hash, buf, pos, value, use_huff);
        }
        push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff)
    }
}
#[derive(Clone, Copy, Debug)]
struct DynSecEntry {
    sig: u64,
    ric: u64,
    kv_off: u32,
    wire_off: u32,
    meta_off: u16,
    wire_len: u16,
    hdr_len: u8,
    hdr_pfx_len: u8,
    refs_len: u8,
    drain_ok: bool,
    valid: bool,
    out_meta: OutboundMeta,
    ref_rels: [u8; DYN_ENC_REFS_MAX],
    ref_abs: [u64; INLINE_SECTION_REFS],
}
impl DynSecEntry {
    const EMPTY: Self = Self {
        sig: 0,
        ric: 0,
        kv_off: 0,
        wire_off: 0,
        meta_off: 0,
        wire_len: 0,
        hdr_len: 0,
        hdr_pfx_len: 0,
        refs_len: 0,
        drain_ok: false,
        valid: false,
        out_meta: OutboundMeta::NONE,
        ref_rels: [0; DYN_ENC_REFS_MAX],
        ref_abs: [0; INLINE_SECTION_REFS],
    };
}
#[derive(Clone, Debug)]
struct DynSecTemplate {
    sig: u128,
    ric: u64,
    min_ref: u64,
    var_name_hash: u64,
    var_name_abs: u64,
    drain_ok: bool,
    valid: bool,
    pfx_hdr_len: u8,
    sfx_hdr_len: u8,
    pfx_wire_len: u8,
    sfx_wire_len: u8,
    refs_len: u8,
    var_name_len: u8,
    var_name_wire_len: u8,
    var_use_huff: bool,
    var_name: [u8; LIT_NAME_MAX],
    var_name_wire: [u8; LIT_NAME_WIRE_MAX],
    refs: [u64; SEC_KV_HDR_MAX],
    wire: [u8; 40],
    kv: SecKv,
}
impl DynSecTemplate {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self {
            sig: 0,
            ric: 0,
            min_ref: u64::MAX,
            var_name_hash: 0,
            var_name_abs: u64::MAX,
            drain_ok: false,
            valid: false,
            pfx_hdr_len: 0,
            sfx_hdr_len: 0,
            pfx_wire_len: 0,
            sfx_wire_len: 0,
            refs_len: 0,
            var_name_len: 0,
            var_name_wire_len: 0,
            var_use_huff: false,
            var_name: [0; LIT_NAME_MAX],
            var_name_wire: [0; LIT_NAME_WIRE_MAX],
            refs: [0; SEC_KV_HDR_MAX],
            wire: [0; 40],
            kv: SecKv::EMPTY,
        })
    }
}
impl Lru4ArenaSlot for DynSecEntry {
    const EMPTY: Self = Self::EMPTY;
    #[inline(always)]
    fn is_live(&self) -> bool {
        self.valid
    }
    #[inline(always)]
    fn invalidate(&mut self) {
        self.valid = false;
    }
    #[inline(always)]
    fn buf_span(&self) -> (usize, usize) {
        let total = (self.wire_off as usize).saturating_sub(self.kv_off as usize) + (self.hdr_pfx_len as usize) + (self.wire_len as usize);
        (self.kv_off as usize, total)
    }
    #[inline(always)]
    fn aux_span(&self) -> (usize, usize) {
        (self.meta_off as usize, self.hdr_len as usize)
    }
    #[inline(always)]
    fn set_buf_off(&mut self, new_off: usize) {
        let kv_len = self.wire_off.saturating_sub(self.kv_off);
        self.kv_off = new_off as u32;
        self.wire_off = (new_off as u32) + kv_len;
    }
    #[inline(always)]
    fn set_aux_off(&mut self, new_off: usize) {
        self.meta_off = new_off as u16;
    }
}
#[derive(Clone, Debug)]
struct DynSecCache {
    arena: Lru4SectionArena<DynSecEntry, u32, DYN_ENC_SEC_SETS, DYN_ENC_SEC_SLOTS>,
    last_slot: u8,
    last_was_tpl: bool,
    tpl: Option<Box<DynSecTemplate>>,
}
#[derive(Clone, Debug)]
struct EncodeLitCache {
    last_was_tpl: bool,
    tpl_staged: bool,
    lit_admit: [u32; LIT_CACHE_SLOTS],
    sections: EncSecCache,
    slots: Box<[LitSlot; LIT_CACHE_SLOTS]>,
    long_slots: Option<Box<[LongLitSlot; LONG_LIT_SLOTS]>>,
    name_slots: Option<Box<[LitNameSlot; LIT_NAME_SLOTS]>>,
    stage: [u8; STAGE_BUF_LEN],
    tpl: Option<Box<EncTemplate>>,
    seed: u64,
}
impl SecKv {
    const EMPTY: Self = Self { meta: [(0, 0, 0); SEC_KV_HDR_MAX], bytes: [0; SEC_KV_BYTES] };
}
impl EncodeLitCache {
    const EMPTY_NAME: LitNameSlot = LitNameSlot { tag: 0, wire_len: 0, name_len: 0, name: [0; LIT_NAME_MAX], wire: [0; LIT_NAME_WIRE_MAX] };
    #[cold]
    #[inline(never)]
    fn alloc_boxed(seed: u64) -> Box<Self> {
        Box::new(Self {
            seed,
            last_was_tpl: false,
            tpl_staged: false,
            lit_admit: [0; LIT_CACHE_SLOTS],
            sections: EncSecCache::empty(),
            slots: boxed_array(LitSlot::EMPTY),
            long_slots: None,
            name_slots: None,
            stage: [0u8; STAGE_BUF_LEN],
            tpl: None,
        })
    }
    #[inline(always)]
    fn name_slots_mut(&mut self) -> &mut [LitNameSlot; LIT_NAME_SLOTS] {
        self.name_slots.get_or_insert_with(|| boxed_array(Self::EMPTY_NAME))
    }
}
impl DynSecCache {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self { arena: Lru4SectionArena::new(), last_slot: 0, last_was_tpl: false, tpl: None })
    }
    #[inline(always)]
    const fn set_of(sig: u64) -> usize {
        Lru4SectionArena::<DynSecEntry, u32, DYN_ENC_SEC_SETS, DYN_ENC_SEC_SLOTS>::set_of(sig)
    }
    #[inline(always)]
    fn kv_matches(&self, ds: &DynSecEntry, headers: &[(&[u8], &[u8])]) -> bool {
        pooled_kv_matches(&self.arena.buf, &self.arena.aux, (ds.kv_off as usize, ds.wire_off as usize, ds.meta_off as usize), headers)
    }
    #[inline(always)]
    fn wire_slice(&self, ds: &DynSecEntry, framed: bool) -> &[u8] {
        let w0 = ds.wire_off as usize;
        if framed {
            &self.arena.buf[w0..w0 + (ds.hdr_pfx_len as usize) + (ds.wire_len as usize)]
        } else {
            let start = w0 + (ds.hdr_pfx_len as usize);
            &self.arena.buf[start..start + (ds.wire_len as usize)]
        }
    }
    #[cold]
    #[inline(never)]
    fn store(&mut self, sig: u64, headers: &[(&[u8], &[u8])], wire: &[u8], (ric, drain_ok, ref_rels, ref_abs, refs_len): (u64, bool, [u8; DYN_ENC_REFS_MAX], [u64; INLINE_SECTION_REFS], u8), out_meta: OutboundMeta) {
        if headers.is_empty() || headers.len() > ENC_SEC_HDR_MAX || wire.len() < 2 || wire.len() > DYN_ENC_WIRE_MAX {
            return;
        }
        let mut kv_len = 0usize;
        for &(n, v) in headers {
            if n.len() > 255 || v.len() > 4095 {
                return;
            }
            kv_len = kv_len.saturating_add(n.len()).saturating_add(v.len());
            if kv_len > ENC_SEC_KV_MAX {
                return;
            }
        }
        let mut hdr = [0u8; 3];
        let hs = write_headers_prefix(wire.len(), &mut hdr);
        let need_bytes = kv_len + hs + wire.len();
        let set = Self::set_of(sig);
        let mut victim_ord = None;
        for ord in 0..DYN_ENC_SEC_WAYS {
            let idx = self.arena.slot_idx(set, ord);
            let e = &self.arena.slots[idx];
            if e.valid && e.sig == sig && (e.hdr_len as usize) == headers.len() && self.kv_matches(e, headers) {
                victim_ord = Some((ord, idx));
                break;
            }
        }
        let (victim, existing_ord) = match victim_ord {
            Some((ord, idx)) => (idx, Some(ord)),
            None => (self.arena.victim_idx(set), None),
        };
        if !self.arena.ensure_space(victim, need_bytes, headers.len(), DYN_ENC_POOL_MAX, DYN_ENC_META_MAX) {
            return;
        }
        let (meta_off, kv_off) = (self.arena.aux.len() as u16, self.arena.buf.len() as u32);
        let mut rel = 0usize;
        for &(n, v) in headers {
            self.arena.aux.push(((rel as u32) << 20) | ((n.len() as u32) << 12) | (v.len() as u32));
            self.arena.buf.extend_from_slice(n);
            self.arena.buf.extend_from_slice(v);
            rel += n.len() + v.len();
        }
        let wire_off = self.arena.buf.len() as u32;
        self.arena.buf.extend_from_slice(&hdr[..hs]);
        self.arena.buf.extend_from_slice(wire);
        self.arena.slots[victim] =
            DynSecEntry { sig, ric, kv_off, wire_off, meta_off, wire_len: wire.len() as u16, hdr_len: headers.len() as u8, hdr_pfx_len: hs as u8, refs_len, drain_ok, valid: true, out_meta, ref_rels, ref_abs };
        if let Some(ord) = existing_ord {
            self.arena.promote(set, ord);
        } else {
            self.arena.promote_victim(set);
        }
        self.last_slot = victim as u8;
        self.last_was_tpl = false;
    }
}
#[inline(always)]
fn store_kv_split(kv: &mut SecKv, pfx: &[(&[u8], &[u8])], sfx: &[(&[u8], &[u8])]) -> bool {
    if pfx.len() + sfx.len() > SEC_KV_HDR_MAX {
        return false;
    }
    let mut off = 0usize;
    for (m, &(n, v)) in kv.meta.iter_mut().zip(pfx.iter().chain(sfx.iter())) {
        if n.len().wrapping_sub(1) >= LONG_LIT_NAME_MAX || v.len().wrapping_sub(1) >= LONG_LIT_VAL_MAX || off + n.len() + v.len() > SEC_KV_USABLE {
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
fn kv_diff_one(kv: &SecKv, meta: (u16, u8, u8), (name, value): (&[u8], &[u8])) -> u64 {
    let (o, nlu, vlu) = (meta.0 as usize, meta.1 as usize, meta.2 as usize);
    if name.len() != nlu || value.len() != vlu {
        return 1;
    }
    let Some(pair) = kv.bytes.get(o..o + nlu + vlu) else {
        return 1;
    };
    let (sn, sv) = pair.split_at(nlu);
    eq_diff_eqlen::<false>(sn, name) | eq_diff_eqlen::<true>(sv, value)
}
#[inline(always)]
fn kv_matches_at(kv: &SecKv, start_idx: usize, headers: &[(&[u8], &[u8])]) -> bool {
    let Some(metas) = kv.meta.get(start_idx..start_idx + headers.len()) else {
        return false;
    };
    let mut diff = 0u64;
    for (&meta, &hdr) in metas.iter().zip(headers) {
        diff |= kv_diff_one(kv, meta, hdr);
    }
    diff == 0
}
#[inline(always)]
fn kv_matches_split(kv: &SecKv, pfx: &[(&[u8], &[u8])], sfx: &[(&[u8], &[u8])]) -> bool {
    (pfx.is_empty() || kv_matches_at(kv, 0, pfx)) && (sfx.is_empty() || kv_matches_at(kv, pfx.len(), sfx))
}
#[inline(always)]
fn lit_slot_idx(seed: u64, tag_len: u32, name: &[u8], value: &[u8]) -> usize {
    (seeded_hash_pair(seed ^ (tag_len as u64), name, value) >> 60) as usize
}
#[inline(always)]
fn long_lit_idx(seed: u64, tag_len: u32, name: &[u8], value: &[u8]) -> usize {
    (seeded_hash_pair(seed ^ (tag_len as u64), name, value) >> 62) as usize
}
#[inline(always)]
fn lit_name_idx(seed: u64, name: &[u8]) -> usize {
    (hash_bytes_wy::<false>(name, seed) >> 61) as usize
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
        stage_lit_hit(self.buf, self.pos, wire, self.out)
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
struct FixedSliceNameSink<'a> {
    buf: &'a mut [u8],
    pos: &'a mut usize,
}
impl LitNameSink for FixedSliceNameSink<'_> {
    #[inline(always)]
    fn write_cached(&mut self, wire: &[u8]) -> Result<bool, H3Error> {
        let wl = wire.len();
        if *self.pos + wl > self.buf.len() {
            return Ok(false);
        }
        copy_short_inline(&mut self.buf[*self.pos..*self.pos + wl], wire);
        *self.pos += wl;
        Ok(true)
    }
    #[inline(always)]
    fn encode_fresh(&mut self, name: &[u8], pfx: u8, use_huff: bool, slot: &mut LitNameSlot, tag: u16) -> Result<bool, H3Error> {
        let start = *self.pos;
        if !push_str_slice(self.buf, self.pos, name, (7, 0x08, pfx), use_huff) {
            return Ok(false);
        }
        let wl = *self.pos - start;
        if wl <= LIT_NAME_WIRE_MAX {
            (slot.tag, slot.wire_len, slot.name_len) = (tag, wl as u8, name.len() as u8);
            slot.name[..name.len()].copy_from_slice(name);
            slot.wire[..wl].copy_from_slice(&self.buf[start..*self.pos]);
        }
        Ok(true)
    }
    #[inline(always)]
    fn encode_long(&mut self, name: &[u8], pfx: u8, use_huff: bool) -> Result<bool, H3Error> {
        Ok(push_str_slice(self.buf, self.pos, name, (7, 0x08, pfx), use_huff))
    }
}
#[inline]
fn push_lit_name<S: LitNameSink>(seed: u64, name_slots: &mut [LitNameSlot; LIT_NAME_SLOTS], sink: &mut S, name: &[u8], never: bool, use_huff: bool) -> Result<bool, H3Error> {
    let (nl, pfx) = (name.len(), if never { 0x30 } else { 0x20 });
    if nl.wrapping_sub(1) < LIT_NAME_MAX {
        let (idx, tag) = (lit_name_idx(seed, name), lit_name_tag(nl, never, use_huff));
        let s = &mut name_slots[idx];
        if s.tag == tag && eq_bytes_eqlen(&s.name[..nl], name) {
            return sink.write_cached(&s.wire[..s.wire_len as usize]);
        }
        return sink.encode_fresh(name, pfx, use_huff, s, tag);
    }
    sink.encode_long(name, pfx, use_huff)
}
enum LitProbe<'a> {
    Hit(u32, &'a [u8]),
    Miss(Option<(u32, usize, bool)>),
}
#[inline(always)]
fn probe_lit_slot<'a>(seed: u64, slots: &'a [LitSlot; LIT_CACHE_SLOTS], long_slots: Option<&'a [LongLitSlot; LONG_LIT_SLOTS]>, name: &[u8], value: &[u8], raw_mode: IndexingMode, use_huff: bool) -> LitProbe<'a> {
    let (nl, vl) = (name.len(), value.len());
    if nl.wrapping_sub(1) < LIT_CACHE_NAME_MAX {
        if vl.wrapping_sub(1) < LIT_CACHE_VAL_MAX {
            let tag_len = (nl as u32) | ((vl as u32) << 5);
            let (idx, tag) = (lit_slot_idx(seed, tag_len, name, value), tag_len | ((mode_key(raw_mode, use_huff) as u32) << 13));
            if let Some((meta, wire)) = slots[idx].hit(tag, name, value) {
                return LitProbe::Hit(meta, wire);
            }
            return LitProbe::Miss(Some((tag, idx, false)));
        }
        if vl.wrapping_sub(1) < LONG_LIT_VAL_MAX {
            let tag_len = (nl as u32) | ((vl as u32) << 5);
            let (idx, tag) = (long_lit_idx(seed, tag_len, name, value), tag_len | ((mode_key(raw_mode, use_huff) as u32) << 13));
            if let Some((meta, wire)) = long_slots.and_then(|ls| ls[idx].hit(tag, name, value)) {
                return LitProbe::Hit(meta, wire);
            }
            return LitProbe::Miss(Some((tag, idx, true)));
        }
    }
    LitProbe::Miss(None)
}
#[inline(always)]
fn stage_lit_hit(buf: &mut [u8; STAGE_BUF_LEN], pos: &mut usize, wire: &[u8], out: &mut dyn ByteSink) -> Result<bool, H3Error> {
    let (wl, mut flushed) = (wire.len(), false);
    if *pos + wl > STAGE_FLUSH_LIM {
        out.try_extend_from_slice(&buf[..*pos]).map_err(H3Error::from)?;
        *pos = 0;
        flushed = true;
    }
    copy_short_inline(&mut buf[*pos..*pos + wl], wire);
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
#[inline]
fn push_short_prefixed(buf: &mut [u8], pos: &mut usize, val: u64, max1: u64, pfx: u8) -> bool {
    if val < max1 {
        if *pos < buf.len() {
            buf[*pos] = pfx | (val as u8);
            *pos += 1;
            return true;
        }
    } else if val < max1 + 128 && *pos + 2 <= buf.len() {
        (buf[*pos], buf[*pos + 1], *pos) = (pfx | (max1 as u8), (val - max1) as u8, *pos + 2);
        return true;
    }
    false
}
#[inline(never)]
fn push_str_buf(buf: &mut [u8; STAGE_BUF_LEN], pos: &mut usize, out: &mut dyn ByteSink, input: &[u8], (prefix_bits, h_bit, pfx): (u8, u8, u8), use_huff: bool) -> Result<bool, H3Error> {
    let (mask, lim) = ((1usize << prefix_bits) - 1, STAGE_FLUSH_LIM);
    if input.len() < mask + 128 && 2 + input.len() <= lim {
        let (hdr_len, mut flushed) = (1 + usize::from(input.len() >= mask), false);
        if *pos + hdr_len + input.len() > lim {
            out.try_extend_from_slice(&buf[..*pos])?;
            *pos = 0;
            flushed = true;
        }
        let _ = push_str_slice(&mut buf[..lim], pos, input, (mask, h_bit, pfx), use_huff);
        return Ok(flushed);
    }
    if *pos > 0 {
        out.try_extend_from_slice(&buf[..*pos])?;
        *pos = 0;
    }
    encode_string_prefixed(input, prefix_bits, h_bit, pfx, use_huff, out).map_err(H3Error::from)?;
    Ok(true)
}
#[inline(never)]
fn push_str_slice(buf: &mut [u8], pos: &mut usize, input: &[u8], (mask, h_bit, pfx): (usize, u8, u8), use_huff: bool) -> bool {
    let len = input.len();
    let hdr_len = 1 + usize::from(len >= mask);
    if len >= mask + 128 || *pos + hdr_len + len > buf.len() {
        return false;
    }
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
fn write_framed_via_stack(push_meta: Option<(u64, usize)>, out: &mut dyn ByteSink, mut encode: impl FnMut(&mut dyn ByteSink) -> Result<usize, H3Error>) -> Result<usize, H3Error> {
    if let Some((push_id, max_payload)) = push_meta {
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
type FusedValFn<'a, 'b> = &'b mut dyn FnMut(Option<(&'a [u8], &'a [u8])>) -> Result<bool, H3Error>;
#[derive(Clone, Debug)]
struct EncoderRefState {
    stream_refs: IntMap<StreamRefState>,
    ric_buckets: IntMap<u64>,
    min_blocked_ric: u64,
}
impl EncoderRefState {
    #[cold]
    #[inline(never)]
    fn with_seed(seed: u64) -> Self {
        Self { stream_refs: IntMap::with_seed(seed), ric_buckets: IntMap::with_seed(seed ^ 0x517c_c1b7_2722_0a95), min_blocked_ric: u64::MAX }
    }
}
#[derive(Clone, Debug)]
struct EncoderDynState {
    inline_sid: u64,
    inline_ric: u64,
    inline_refs: [u64; INLINE_SECTION_REFS],
    inline_refs_len: u8,
    inline_count: u8,
    inline_refs_committed: bool,
    refs: Option<Box<EncoderRefState>>,
    val_cache: Option<ValWireTable>,
    dyn_admit: Option<Box<([u32; 16], u8)>>,
}
impl EncoderDynState {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self { inline_sid: u64::MAX, inline_ric: 0, inline_refs: [0; INLINE_SECTION_REFS], inline_refs_len: 0, inline_count: 0, inline_refs_committed: false, refs: None, val_cache: None, dyn_admit: None })
    }
}
/// RFC 9204 QPACK encoder with static/dynamic tables, O(1) KRC/blocked-stream gating, reference tracking, and Huffman compression.
///
/// ```
/// use marbhttp_h3::{qpack::{QpackDecoder, QpackEncoder, QpackScratch}, SliceSink};
///
/// let mut enc = QpackEncoder::with_seed(0, true, 0x42);
/// let mut buf = [0u8; 64];
/// let mut sink = SliceSink::new(&mut buf);
/// let n = enc.encode_field_section_into(&[(b":method", b"GET"), (b":path", b"/")], &mut sink, None).unwrap();
/// let mut dec = QpackDecoder::with_seed(0, 0, 0x42);
/// let mut sc = QpackScratch::new();
/// assert_eq!(dec.decode_field_section(&buf[..n], &mut sc, 4096).unwrap(), 0);
/// assert_eq!(sc.len(), 2);
/// ```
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
    lit_cache: Option<Box<EncodeLitCache>>,
    dyn_sec: Option<Box<DynSecCache>>,
    dyn_state: Option<Box<EncoderDynState>>,
}

pub(crate) static EMPTY_STATIC_ENCODER: QpackEncoder = QpackEncoder::EMPTY_STATIC;

impl QpackEncoder {
    pub(crate) const EMPTY_STATIC: Self = Self {
        dynamic: QpackDynamicTable::with_seed(0, 0),
        peer_max_table_capacity: 0,
        use_huffman: true,
        static_enc_seen: false,
        announced_capacity: 0,
        known_received_count: 0,
        max_blocked_streams: 0,
        max_tracked_sections: 0,
        total_unacked_sections: 0,
        blocked_streams_count: 0,
        lit_cache: None,
        dyn_sec: None,
        dyn_state: None,
    };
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
            lit_cache: None,
            dyn_sec: None,
            dyn_state: None,
        }
    }
    #[inline(always)]
    fn dyn_state_mut(&mut self) -> &mut EncoderDynState {
        self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed)
    }
    #[inline(always)]
    fn check_dyn_admit(&mut self, pair_hash: u64) -> bool {
        let sig = ((pair_hash as u32) ^ ((pair_hash >> 32) as u32)) | 1;
        let (ring, pos) = &mut **self.dyn_state_mut().dyn_admit.get_or_insert_with(|| Box::new(([0u32; 16], 0)));
        if ring.contains(&sig) {
            true
        } else {
            ring[(*pos as usize) & 15] = sig;
            *pos = pos.wrapping_add(1);
            false
        }
    }
    #[cold]
    #[inline(never)]
    fn stream_ref_info_slow(&self, sid: u64) -> (usize, u64) {
        self.dyn_state.as_deref().and_then(|d| d.refs.as_deref()).and_then(|r| r.stream_refs.get(sid)).map_or((0, 0), |st| (st.len(), st.max_ric))
    }
    #[inline(always)]
    fn stream_ref_info(&self, sid: u64) -> (usize, u64) {
        if self.total_unacked_sections == 0 {
            (0, 0)
        } else if let Some(d) = self.dyn_state.as_deref()
            && d.inline_sid == sid
            && sid != u64::MAX
        {
            (d.inline_count as usize, d.inline_ric)
        } else {
            self.stream_ref_info_slow(sid)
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
            for e in ds.arena.slots.iter_mut() {
                e.valid = false;
            }
            ds.arena.buf.clear();
            ds.arena.aux.clear();
            if let Some(tpl) = ds.tpl.as_deref_mut() {
                tpl.valid = false;
            }
        }
    }
    #[inline]
    fn ensure_capacity_announced(&mut self, out: &mut dyn ByteSink) -> Result<(), H3Error> {
        if self.announced_capacity != self.dynamic.capacity() {
            encode_encoder_instruction_into(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, out)?;
            self.announced_capacity = self.dynamic.capacity();
            self.invalidate_dyn_sec();
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn flush_inline_refs_cold(&mut self) {
        if let Some(d) = self.dyn_state.as_deref_mut() {
            let n = d.inline_refs_len as usize;
            for &abs in &d.inline_refs[..n] {
                self.dynamic.add_ref(abs);
            }
            d.inline_refs_committed = true;
        }
    }
    #[inline(always)]
    fn flush_inline_refs(&mut self) {
        if self.dyn_state.as_deref().is_some_and(|d| d.inline_sid != u64::MAX && !d.inline_refs_committed) {
            self.flush_inline_refs_cold();
        }
    }
    #[doc = "Configures the encoder's dynamic table maximum capacity (RFC 9204 §3.2.2 leaves capacity unchanged if shrinking would evict referenced entries)."]
    pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) {
        self.flush_inline_refs();
        self.invalidate_dyn_sec();
        if (self.dynamic.max_capacity() == max_capacity && self.dynamic.capacity() == max_capacity) || self.dynamic.try_set_max_capacity(max_capacity) {
            self.peer_max_table_capacity = max_capacity;
            if let Some(out) = encoder_stream_out {
                let _ = self.ensure_capacity_announced(&mut as_dyn_sink(out));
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
    #[inline(always)]
    pub fn duplicate<S: ByteSink + ?Sized>(&mut self, abs_idx: u64, encoder_stream_out: &mut S) -> Result<u64, H3Error> {
        self.duplicate_dyn(abs_idx, &mut as_dyn_sink(encoder_stream_out))
    }
    #[inline(never)]
    fn duplicate_dyn(&mut self, abs_idx: u64, encoder_stream_out: &mut dyn ByteSink) -> Result<u64, H3Error> {
        self.flush_inline_refs();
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
            if let Some(cnt) = r.ric_buckets.get_mut(old_max) {
                if *cnt <= 1 {
                    r.ric_buckets.remove(old_max);
                } else {
                    *cnt -= 1;
                }
            }
        }
        if new_max > krc {
            *blocked_streams_count += 1;
            *r.ric_buckets.get_or_insert_with(new_max, || 0) += 1;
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
        let Some(r) = self.dyn_state.as_deref_mut().and_then(|d| d.refs.as_deref_mut()) else {
            return;
        };
        if new_krc < r.min_blocked_ric {
            return;
        }
        if new_krc.saturating_sub(r.min_blocked_ric) <= 64 {
            for ric in r.min_blocked_ric..=new_krc {
                if let Some(cnt) = r.ric_buckets.remove(ric) {
                    self.blocked_streams_count = self.blocked_streams_count.saturating_sub(cnt);
                }
            }
            r.min_blocked_ric = if self.blocked_streams_count == 0 { u64::MAX } else { new_krc.saturating_add(1) };
            return;
        }
        let (mut next_min, mut removed, mut stack_rem, mut stack_len, mut heap_rem) = (u64::MAX, 0u64, [0u64; 32], 0usize, Vec::new());
        r.ric_buckets.for_each_mut(|ric, cnt| {
            if ric <= new_krc {
                removed = removed.saturating_add(*cnt);
                if stack_len < stack_rem.len() {
                    stack_rem[stack_len] = ric;
                    stack_len += 1;
                } else {
                    heap_rem.push(ric);
                }
            } else if ric < next_min {
                next_min = ric;
            }
        });
        self.blocked_streams_count = self.blocked_streams_count.saturating_sub(removed);
        if self.blocked_streams_count == 0 {
            r.ric_buckets.clear();
            r.min_blocked_ric = u64::MAX;
        } else {
            for &ric in &stack_rem[..stack_len] {
                r.ric_buckets.remove(ric);
            }
            for ric in heap_rem {
                r.ric_buckets.remove(ric);
            }
            r.min_blocked_ric = next_min;
        }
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
        if let Some(d) = self.dyn_state.as_deref()
            && d.inline_sid != u64::MAX
        {
            if d.inline_ric <= new_krc {
                self.blocked_streams_count = 0;
            }
            return;
        }
        self.advance_krc_slow(new_krc);
    }
    #[cold]
    #[inline(never)]
    fn record_section_refs_slow(&mut self, sid: u64, ric: u64, sec: SectionRef) {
        let (krc, seed) = (self.known_received_count, self.dynamic.hash_seed());
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        let r = d.refs.get_or_insert_with(|| Box::new(EncoderRefState::with_seed(seed)));
        if d.inline_sid != u64::MAX {
            let (isid, iric, icnt, committed) = (d.inline_sid, d.inline_ric, d.inline_count.max(1), d.inline_refs_committed);
            let isec = SectionRef { ric: d.inline_ric, inline_refs: d.inline_refs, inline_len: d.inline_refs_len, extra_refs: Vec::new() };
            (d.inline_sid, d.inline_refs_len, d.inline_count, d.inline_refs_committed) = (u64::MAX, 0, 0, false);
            let st = r.stream_refs.get_or_insert_with(isid, StreamRefState::default);
            for _ in 0..icnt {
                st.push_back(isec.clone());
            }
            for _ in usize::from(committed)..icnt as usize {
                isec.add_all_refs(&mut self.dynamic);
            }
            st.max_ric = iric;
            if iric > krc {
                *r.ric_buckets.get_or_insert_with(iric, || 0) += 1;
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
        self.total_unacked_sections += 1;
    }
    #[inline(never)]
    fn try_record_inline(&mut self, sid: u64, ric: u64, refs: &[u64]) -> u8 {
        if sid == u64::MAX || refs.len() > INLINE_SECTION_REFS {
            return 0;
        }
        let krc = self.known_received_count;
        if self.total_unacked_sections == 0 {
            let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
            (d.inline_sid, d.inline_ric, d.inline_refs_len, d.inline_count, d.inline_refs_committed) = (sid, ric, refs.len() as u8, 1, false);
            d.inline_refs[..refs.len()].copy_from_slice(refs);
            self.total_unacked_sections = 1;
            if ric > krc {
                self.blocked_streams_count = 1;
            }
            return 1;
        }
        if let Some(d) = self.dyn_state.as_deref_mut()
            && d.inline_sid == sid
            && self.total_unacked_sections == d.inline_count as usize
            && (d.inline_count as usize) < MAX_TRACKED_SECTIONS_PER_STREAM
            && d.inline_ric == ric
            && (d.inline_refs_len as usize) == refs.len()
            && d.inline_refs[..refs.len()].iter().zip(refs).all(|(&a, &b)| a == b)
        {
            d.inline_count += 1;
            self.total_unacked_sections += 1;
            if ric > krc {
                self.blocked_streams_count = 1;
            }
            return 2;
        }
        0
    }
    #[inline(always)]
    fn record_section_refs(&mut self, sid: u64, ric: u64, sec: SectionRef) {
        if sec.extra_refs.is_empty() && self.try_record_inline(sid, ric, &sec.inline_refs[..sec.inline_len as usize]) != 0 {
            self.flush_inline_refs();
            return;
        }
        sec.add_all_refs(&mut self.dynamic);
        self.record_section_refs_slow(sid, ric, sec);
    }
    #[cold]
    #[inline(never)]
    fn record_dyn_sec_refs_slow(&mut self, sid: u64, ric: u64, ref_rels: &[u8], refs_len: usize) {
        let mut sec = SectionRef::new(ric);
        for &rel in &ref_rels[..refs_len] {
            sec.push(ric - 1 - (rel as u64));
        }
        sec.add_all_refs(&mut self.dynamic);
        self.record_section_refs_slow(sid, ric, sec);
    }
    #[inline(always)]
    fn record_dyn_sec_refs(&mut self, sid: u64, ric: u64, ref_abs: &[u64; INLINE_SECTION_REFS], ref_rels: &[u8], refs_len: usize) {
        if sid != u64::MAX && refs_len <= INLINE_SECTION_REFS && self.try_record_inline(sid, ric, &ref_abs[..refs_len]) != 0 {
            return;
        }
        self.record_dyn_sec_refs_slow(sid, ric, ref_rels, refs_len);
    }
    #[cold]
    #[inline(never)]
    fn release_inline_refs_cold(&mut self, n: usize) {
        let Some(d) = self.dyn_state.as_deref() else {
            return;
        };
        let refs = d.inline_refs;
        for &abs in &refs[..n] {
            self.dynamic.release_ref(abs);
        }
    }
    #[inline(always)]
    fn clear_inline_slot(&mut self) {
        if let Some(d) = self.dyn_state.as_deref_mut() {
            let (n, committed) = (d.inline_refs_len as usize, d.inline_refs_committed);
            (d.inline_sid, d.inline_refs_len, d.inline_count, d.inline_refs_committed) = (u64::MAX, 0, 0, false);
            (self.total_unacked_sections, self.blocked_streams_count) = (0, 0);
            if committed {
                self.release_inline_refs_cold(n);
            }
        }
    }
    #[inline(always)]
    fn ack_inline_section(&mut self) {
        let Some(d) = self.dyn_state.as_deref_mut() else {
            return;
        };
        let ric = d.inline_ric;
        if d.inline_count > 1 {
            d.inline_count -= 1;
            self.total_unacked_sections -= 1;
            self.blocked_streams_count = 0;
        } else {
            self.clear_inline_slot();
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
                if self.dyn_state.as_deref().is_some_and(|d| d.inline_sid == stream_id) && stream_id != u64::MAX {
                    self.ack_inline_section();
                    return Ok(());
                }
                let (krc, r) = (self.known_received_count, self.dyn_state.as_deref_mut().and_then(|d| d.refs.as_deref_mut()).ok_or(H3Error::QpackDecoderStreamError)?);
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
                if self.dyn_state.as_deref().is_some_and(|d| d.inline_sid == stream_id) && stream_id != u64::MAX {
                    self.clear_inline_slot();
                    return Ok(());
                }
                let krc = self.known_received_count;
                if let Some(r) = self.dyn_state.as_deref_mut().and_then(|d| d.refs.as_deref_mut())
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
            && self.dyn_state.as_deref().is_some_and(|d| d.inline_sid == stream_id)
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
            && self.dyn_state.as_deref().is_some_and(|d| d.inline_sid == ((b & 0x7f) as u64))
        {
            self.ack_inline_section();
            return Ok(1);
        }
        self.feed_decoder_stream_slow(buf)
    }
    #[inline(always)]
    fn commit_pending(&mut self, pending: Option<PendingSectionRefs>) {
        if let Some(p) = pending {
            self.record_section_refs(p.stream_id, p.ric, p.sec);
        }
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_sec(&mut self, (ric, min_abs): (u64, u64), headers: &[(&[u8], &[u8])], wire: &[u8], (ref_rels, refs_len): ([u8; DYN_ENC_REFS_MAX], u8), out_meta: OutboundMeta) {
        if headers.is_empty() || wire.len() < 2 || wire.len() > DYN_ENC_WIRE_MAX || headers.len() > ENC_SEC_HDR_MAX || self.needs_capacity_announcement() || self.dynamic.is_empty() {
            return;
        }
        let drain_ok = self.dynamic.len() < 4 || (self.dynamic.size() as u64) * 4 < (self.dynamic.capacity() as u64) * 3 || min_abs >= self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2);
        let sig = Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, 0, false);
        let mut ref_abs = [0u64; INLINE_SECTION_REFS];
        let n_abs = (refs_len as usize).min(INLINE_SECTION_REFS);
        for (slot, &rel) in ref_abs[..n_abs].iter_mut().zip(&ref_rels[..n_abs]) {
            *slot = ric - 1 - (rel as u64);
        }
        let cache = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        cache.store(sig, headers, wire, (ric, drain_ok, ref_rels, ref_abs, refs_len), out_meta);
    }
    #[inline(never)]
    fn try_encode_dyn_tpl_direct(&mut self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut dyn ByteSink, has_enc_stream: bool) -> Option<Result<Result<usize, H3Error>, ()>> {
        if self.dynamic.is_empty() || headers.len() < 2 || headers.len() > SEC_KV_HDR_MAX + 1 || self.needs_capacity_announcement() || (stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections) {
            return None;
        }
        let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
        if st_len >= MAX_TRACKED_SECTIONS_PER_STREAM {
            return None;
        }
        let max_abs = self.max_ref_abs(st_max_ric);
        let drain_before = if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) {
            self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2)
        } else {
            0
        };
        if !self.dyn_sec.as_deref().and_then(|ds| ds.tpl.as_deref()).is_some_and(|tpl| {
            tpl.valid
                && tpl.sig == self.dynamic.sig()
                && (tpl.pfx_hdr_len as usize) + 1 + (tpl.sfx_hdr_len as usize) == headers.len()
                && (!has_enc_stream || tpl.drain_ok)
                && (tpl.ric == 0 || tpl.ric <= max_abs)
                && kv_matches_split(&tpl.kv, &headers[..tpl.pfx_hdr_len as usize], &headers[tpl.pfx_hdr_len as usize + 1..])
        }) {
            return None;
        }
        let mut ds = self.dyn_sec.take()?;
        let res = if let Some(tpl) = ds.tpl.as_deref() {
            let pn = tpl.pfx_hdr_len as usize;
            self.emit_dyn_tpl_slot(framed, stream_id, tpl, headers[pn], (max_abs, drain_before, has_enc_stream), field_section_out)
        } else {
            None
        };
        ds.last_was_tpl = matches!(res, Some(Ok(Ok(_))));
        self.dyn_sec = Some(ds);
        res
    }
    #[inline(never)]
    fn encode_dyn_pairs_miss(
        &mut self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut dyn ByteSink, enc_out: Option<&mut dyn ByteSink>, (tpl_checked, mut skip_mixed_warm): (bool, bool),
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
                if !tpl_checked {
                    match self.try_encode_dyn_tpl_direct(framed, stream_id, headers, field_section_out, has_enc_stream) {
                        Some(Ok(r)) => return r,
                        Some(Err(())) => skip_mixed_warm = true,
                        None => {}
                    }
                }
                let sig = if (1..=ENC_SEC_HDR_MAX).contains(&headers.len()) { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, 0, false) } else { 0 };
                if sig != 0
                    && let Some(cache) = self.dyn_sec.as_deref_mut()
                {
                    let set = DynSecCache::set_of(sig);
                    for ord in 0..DYN_ENC_SEC_WAYS {
                        let idx = cache.arena.slot_idx(set, ord);
                        let ds = cache.arena.slots[idx];
                        if ds.valid && ds.sig == sig && (ds.hdr_len as usize) == headers.len() && (!has_enc_stream || ds.drain_ok) && (ds.ric == 0 || ds.ric <= max_abs) && cache.kv_matches(&ds, headers) {
                            let wire = cache.wire_slice(&ds, framed);
                            let total = wire.len();
                            let res = field_section_out.try_extend_from_slice(wire).map(|()| total).map_err(H3Error::from);
                            cache.arena.promote(set, ord);
                            cache.last_slot = idx as u8;
                            cache.last_was_tpl = false;
                            if res.is_ok()
                                && let Some(sid) = stream_id
                                && ds.ric > 0
                            {
                                self.record_dyn_sec_refs(sid, ds.ric, &ds.ref_abs, &ds.ref_rels, ds.refs_len as usize);
                            }
                            return res;
                        }
                    }
                }
                let mut plans = [0u64; WARM_MAX_HEADERS];
                let (matched, ric, min_ref) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], max_abs, drain_before, STATIC_SENSITIVE_MASK);
                if matched == headers.len() {
                    let mut cache_wire = [0u8; DYN_ENC_WIRE_MAX];
                    if let Some(res) = self.emit_warm_planned_inner((framed, stream_id, ric), headers, &plans[..headers.len()], &mut cache_wire, field_section_out) {
                        return res.map(|(w, pending, cache_info)| {
                            if let Some((ric, min_abs, wl, ref_rels, refs_len)) = cache_info {
                                self.store_dyn_sec((ric, min_abs), headers, &cache_wire[..wl], (ref_rels, refs_len), OutboundMeta::NONE);
                            }
                            self.commit_pending(pending);
                            w
                        });
                    }
                }
                if !skip_mixed_warm
                    && matched > 0
                    && let Some(res) = self.emit_mixed_warm_inner(framed, stream_id, headers, &plans[..headers.len()], (ric, min_ref, max_abs, has_enc_stream), field_section_out)
                {
                    if headers.len() >= 2
                        && headers.len() <= SEC_KV_HDR_MAX + 1
                        && matched == headers.len() - 1
                        && let Some(var_idx) = plans[..headers.len()].iter().position(|&p| p == 0)
                    {
                        self.store_dyn_tpl(headers, &plans[..headers.len()], var_idx, drain_before);
                    }
                    return res;
                }
                return self.encode_inner((stream_id, framed, None), HeaderSlice::Pairs(headers), field_section_out, enc_out, if matched > 0 { Some((&plans[..headers.len()], ric, min_ref)) } else { None });
            }
        }
        self.encode_inner((stream_id, framed, None), HeaderSlice::Pairs(headers), field_section_out, enc_out, None)
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_tpl(&mut self, headers: &[(&[u8], &[u8])], plans: &[u64], var_idx: usize, drain_before: u64) {
        let (base, mut wire, mut wpos, mut pwl, mut ric, mut min_ref, mut refs, mut rlen) = (self.dynamic.insert_count(), [0u8; 40], 0usize, 0usize, 0u64, u64::MAX, [0u64; SEC_KV_HDR_MAX], 0usize);
        for (i, &p) in plans.iter().enumerate() {
            if i == var_idx {
                pwl = wpos;
                continue;
            }
            let val = p & PLAN_VAL_MASK;
            let (v, pfx) = if (p & PLAN_STATIC_BIT) != 0 {
                (val, 0xc0u8)
            } else {
                ric = ric.max(val + 1);
                min_ref = min_ref.min(val);
                if rlen >= SEC_KV_HDR_MAX {
                    return;
                }
                refs[rlen] = val;
                rlen += 1;
                (base - val - 1, 0x80u8)
            };
            if !push_short_prefixed(&mut wire, &mut wpos, v, 63, pfx) {
                return;
            }
        }
        let swl = wpos - pwl;
        let drain_ok = drain_before == 0 || min_ref >= drain_before;
        let (vname, _) = headers[var_idx];
        let (mut vname_buf, mut vname_wire, mut vname_abs) = ([0u8; LIT_NAME_MAX], [0u8; LIT_NAME_WIRE_MAX], u64::MAX);
        let (vnl, vnwl) = if let Some(na) = self.dynamic.find_name_fast(vname, u64::MAX) {
            if vname.len().wrapping_sub(1) < LIT_NAME_MAX && !is_sensitive_header(vname) && static_lookup(vname, b"").is_none() {
                let mut npos = 0usize;
                if push_short_prefixed(&mut vname_wire, &mut npos, base - na - 1, 15, 0x40) {
                    vname_buf[..vname.len()].copy_from_slice(vname);
                    vname_abs = na;
                    (vname.len() as u8, npos as u8)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            }
        } else {
            Self::cache_var_name_wire(vname, self.use_huffman, &mut vname_buf, &mut vname_wire)
        };
        let seed = self.dynamic.hash_seed();
        let vname_hash = if vnwl != 0 { hash_bytes_wy::<false>(vname, seed).rotate_left(17) ^ seed.wrapping_mul(0x94d0_49bb_1331_11eb) } else { 0 };
        let (sig, use_huff) = (self.dynamic.sig(), self.use_huffman);
        let ds = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        let tpl = ds.tpl.get_or_insert_with(DynSecTemplate::alloc_boxed);
        if !store_kv_split(&mut tpl.kv, &headers[..var_idx], &headers[var_idx + 1..]) {
            return;
        }
        ds.last_was_tpl = true;
        (tpl.sig, tpl.ric, tpl.min_ref, tpl.var_name_hash, tpl.var_name_abs, tpl.drain_ok, tpl.valid) = (sig, ric, min_ref, vname_hash, vname_abs, drain_ok, true);
        (tpl.pfx_hdr_len, tpl.sfx_hdr_len, tpl.pfx_wire_len, tpl.sfx_wire_len, tpl.refs_len) = (var_idx as u8, (headers.len() - 1 - var_idx) as u8, pwl as u8, swl as u8, rlen as u8);
        (tpl.var_name_len, tpl.var_name_wire_len, tpl.var_use_huff, tpl.var_name, tpl.var_name_wire, tpl.refs, tpl.wire) = (vnl, vnwl, use_huff, vname_buf, vname_wire, refs, wire);
    }
    #[inline(never)]
    fn emit_dyn_literal_fixed(
        &mut self, buf: &mut [u8], pos: &mut usize, (name, value, mode): (&[u8], &[u8], IndexingMode), static_hit: Option<(usize, bool)>, (base, max_abs, track_refs): (u64, u64, bool),
        (ric, sec): (&mut u64, &mut SectionRef),
    ) -> bool {
        let (never, use_huff) = (mode == IndexingMode::NeverIndexed, self.use_huffman);
        if let Some((s, _)) = static_hit {
            if !push_short_prefixed(buf, pos, s as u64, 15, if never { 0x70 } else { 0x50 }) {
                return false;
            }
        } else if let Some(na) = self.dynamic.find_name_fast(name, max_abs) {
            let rel = base - na - 1;
            *ric = (*ric).max(na + 1);
            if track_refs {
                sec.push(na);
            }
            if !push_short_prefixed(buf, pos, rel, 15, if never { 0x60 } else { 0x40 }) {
                return false;
            }
        } else {
            let seed = self.dynamic.hash_seed();
            let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
            let mut sink = FixedSliceNameSink { buf, pos };
            if !push_lit_name(cache.seed, cache.name_slots_mut(), &mut sink, name, never, use_huff).unwrap_or(false) {
                return false;
            }
        }
        push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff)
    }
    #[cold]
    #[inline(never)]
    fn emit_dyn_tpl_literal_cold(&mut self, buf: &mut [u8], pos: &mut usize, (name, value, mode): (&[u8], &[u8], IndexingMode), (base, max_abs, track_refs): (u64, u64, bool), ric: &mut u64) -> Option<Option<u64>> {
        let mut sec = SectionRef::new(0);
        if !self.emit_dyn_literal_fixed(buf, pos, (name, value, mode), static_lookup(name, value), (base, max_abs, track_refs), (ric, &mut sec)) {
            return None;
        }
        Some((sec.inline_len > 0).then(|| sec.inline_refs[0]))
    }
    #[cold]
    #[inline(never)]
    fn finish_dyn_tpl_overflow_cold(
        &mut self, (framed, stream_id): (bool, Option<u64>), (buf, body_start, pos): (&mut [u8], usize, usize), (base, ric): (u64, u64), prefs: &[u64], extra_ref: Option<u64>, field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<Result<usize, H3Error>, ()>> {
        let mut sec = SectionRef::new(0);
        if stream_id.is_some() {
            for &a in prefs {
                sec.push(a);
            }
            if let Some(a) = extra_ref {
                sec.push(a);
            }
        }
        self.finish_fixed_dyn_buf(framed, stream_id, (buf, body_start, pos), (base, ric, &mut sec), field_section_out).map(Ok)
    }
    #[inline]
    fn emit_dyn_tpl_slot(
        &mut self, framed: bool, stream_id: Option<u64>, tpl: &DynSecTemplate, (name, value): (&[u8], &[u8]), (max_abs, drain_before, can_insert): (u64, u64, bool), field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<Result<usize, H3Error>, ()>> {
        const BUF_N: usize = 128;
        const BODY_START: usize = 8;
        let (pwl, swl, rlen) = (tpl.pfx_wire_len as usize, tpl.sfx_wire_len as usize, tpl.refs_len as usize);
        let (pwire, swire, prefs) = (&tpl.wire[..pwl], &tpl.wire[pwl..pwl + swl], &tpl.refs[..rlen]);
        let (mut ric, min_ref) = (tpl.ric, tpl.min_ref);
        let (base, cap, cur_size, mut buf) = (self.dynamic.insert_count(), self.dynamic.capacity(), self.dynamic.size(), [0u8; BUF_N]);
        if BODY_START + pwl + swl + 2 > BUF_N {
            return None;
        }
        copy_short_inline(&mut buf[BODY_START..BODY_START + pwl], pwire);
        let mut pos = BODY_START + pwl;
        let vn_hit = tpl.var_name_wire_len != 0 && tpl.var_use_huff == self.use_huffman && (tpl.var_name_len as usize) == name.len() && eq_bytes_eqlen(&tpl.var_name[..name.len()], name);
        let seed = self.dynamic.hash_seed();
        let (mode, pair_hash, mut matched_slot, mut extra_ref) = if vn_hit {
            (IndexingMode::Indexed, hash_bytes_wy::<false>(value, tpl.var_name_hash), false, None)
        } else {
            (effective_indexing_mode(name, IndexingMode::Indexed), seeded_hash_pair(seed, name, value), false, None)
        };
        if mode == IndexingMode::Indexed {
            if let Some(abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, max_abs).filter(|&a| a >= drain_before) {
                let rel = base - abs - 1;
                ric = ric.max(abs + 1);
                extra_ref = Some(abs);
                if !push_short_prefixed(&mut buf, &mut pos, rel, 63, 0x80) {
                    return None;
                }
                matched_slot = true;
            } else if can_insert && self.should_fallback_for_insert(name, value, cur_size, cap, min_ref, Some(pair_hash)) {
                return Some(Err(()));
            }
        }
        if !matched_slot {
            let vn_wire_ok = vn_hit && (tpl.var_name_abs == u64::MAX || tpl.var_name_abs < max_abs);
            if vn_wire_ok {
                let vnwl = tpl.var_name_wire_len as usize;
                if pos + vnwl > BUF_N {
                    return None;
                }
                if tpl.var_name_abs != u64::MAX {
                    ric = ric.max(tpl.var_name_abs + 1);
                    extra_ref = Some(tpl.var_name_abs);
                }
                copy_short_inline(&mut buf[pos..pos + vnwl], &tpl.var_name_wire[..vnwl]);
                pos += vnwl;
                let use_huff = self.use_huffman;
                if !ValWireCache::push_val_hashed(&mut self.dyn_state_mut().val_cache, pair_hash, &mut buf, &mut pos, value, use_huff) {
                    return None;
                }
            } else {
                extra_ref = self.emit_dyn_tpl_literal_cold(&mut buf, &mut pos, (name, value, mode), (base, max_abs, stream_id.is_some()), &mut ric)?;
            }
        }
        if !swire.is_empty() {
            if pos + swl > BUF_N {
                return None;
            }
            copy_short_inline(&mut buf[pos..pos + swl], swire);
            pos += swl;
        }
        let total_refs = rlen + usize::from(extra_ref.is_some());
        if total_refs <= INLINE_SECTION_REFS {
            let written = match self.write_fixed_dyn_wire(framed, (&mut buf, BODY_START, pos), (base, ric), field_section_out)? {
                Ok(w) => w,
                Err(e) => return Some(Ok(Err(e))),
            };
            if let Some(sid) = stream_id.filter(|_| ric > 0) {
                if let Some(a) = extra_ref {
                    let mut all_refs = [0u64; INLINE_SECTION_REFS];
                    all_refs[..rlen].copy_from_slice(prefs);
                    all_refs[rlen] = a;
                    self.record_inline_section_refs(sid, ric, &all_refs[..total_refs]);
                } else {
                    self.record_inline_section_refs(sid, ric, prefs);
                }
            }
            return Some(Ok(Ok(written)));
        }
        self.finish_dyn_tpl_overflow_cold((framed, stream_id), (&mut buf, BODY_START, pos), (base, ric), prefs, extra_ref, field_section_out)
    }
    #[inline(always)]
    fn record_inline_section_refs(&mut self, sid: u64, ric: u64, rslice: &[u64]) {
        if self.try_record_inline(sid, ric, rslice) != 0 {
            return;
        }
        for &a in rslice {
            self.dynamic.add_ref(a);
        }
        let mut sec = SectionRef::new(ric);
        for &a in rslice {
            sec.push(a);
        }
        self.record_section_refs_slow(sid, ric, sec);
    }
    #[inline(always)]
    fn write_fixed_dyn_wire(&self, framed: bool, (buf, body_start, pos): (&mut [u8], usize, usize), (base, ric): (u64, u64), out: &mut dyn ByteSink) -> Option<Result<usize, H3Error>> {
        let (enc_ric, delta) = if ric == 0 { (0u64, 0u64) } else { (encode_required_insert_count(ric, self.peer_max_table_capacity), base - ric) };
        if enc_ric >= 255 || delta >= 127 {
            return None;
        }
        let pstart = body_start - 2;
        (buf[pstart], buf[pstart + 1]) = (enc_ric as u8, delta as u8);
        let ws = if framed { prepend_headers_prefix(buf, pstart, pos - pstart) } else { pstart };
        Some(out.try_extend_from_slice(&buf[ws..pos]).map(|()| pos - ws).map_err(H3Error::from))
    }
    #[inline(never)]
    fn finish_fixed_dyn_buf(
        &mut self, framed: bool, stream_id: Option<u64>, (buf, body_start, pos): (&mut [u8], usize, usize), (base, ric, sec): (u64, u64, &mut SectionRef), field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<usize, H3Error>> {
        let written = match self.write_fixed_dyn_wire(framed, (buf, body_start, pos), (base, ric), field_section_out)? {
            Ok(w) => w,
            Err(e) => return Some(Err(e)),
        };
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            sec.ric = ric;
            let owned = core::mem::replace(sec, SectionRef::new(0));
            self.record_section_refs(sid, ric, owned);
        }
        Some(Ok(written))
    }
    #[cold]
    #[inline(never)]
    fn can_use_dyn_mru_slow(&self, stream_id: Option<u64>, ric: u64) -> bool {
        match stream_id {
            None => ric == 0 || ric <= self.max_ref_abs(0),
            Some(sid) => {
                self.total_unacked_sections < self.max_tracked_sections && {
                    let (st_len, st_max_ric) = self.stream_ref_info(sid);
                    st_len < MAX_TRACKED_SECTIONS_PER_STREAM && (ric == 0 || ric <= self.max_ref_abs(st_max_ric))
                }
            }
        }
    }
    #[inline(never)]
    fn record_dyn_mru_hit(&mut self, sid: u64, ric: u64, refs_len: usize, ref_abs: [u64; INLINE_SECTION_REFS], ref_rels: [u8; DYN_ENC_REFS_MAX]) {
        if sid != u64::MAX && refs_len <= INLINE_SECTION_REFS && self.total_unacked_sections == 0 {
            let krc = self.known_received_count;
            let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
            (d.inline_sid, d.inline_ric, d.inline_refs_len, d.inline_count, d.inline_refs_committed) = (sid, ric, refs_len as u8, 1, false);
            d.inline_refs = ref_abs;
            self.total_unacked_sections = 1;
            if ric > krc {
                self.blocked_streams_count = 1;
            }
        } else {
            self.record_dyn_sec_refs(sid, ric, &ref_abs, &ref_rels, refs_len);
        }
    }
    #[inline(always)]
    fn encode_dyn_pairs<S: ByteSink + ?Sized>(&mut self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], field_section_out: &mut S, enc_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        let (mut tpl_checked, mut skip_mixed_warm) = (false, false);
        if let Some(cache) = self.dyn_sec.as_deref() {
            if cache.last_was_tpl {
                tpl_checked = true;
                match self.try_encode_dyn_tpl_direct(framed, stream_id, headers, &mut as_dyn_sink(field_section_out), has_enc_stream) {
                    Some(Ok(r)) => return r,
                    Some(Err(())) => skip_mixed_warm = true,
                    None => {}
                }
            } else {
                let ds = &cache.arena.slots[(cache.last_slot as usize) & (DYN_ENC_SEC_SLOTS - 1)];
                if ds.valid && (ds.hdr_len as usize) == headers.len() && (!has_enc_stream || ds.drain_ok) {
                    let can_use = if self.total_unacked_sections == 0 && ds.ric <= self.known_received_count { stream_id.is_none() || self.max_tracked_sections > 0 } else { self.can_use_dyn_mru_slow(stream_id, ds.ric) };
                    if can_use && cache.kv_matches(ds, headers) {
                        let wire = cache.wire_slice(ds, framed);
                        let total = wire.len();
                        let res = field_section_out.try_extend_from_slice(wire).map(|()| total).map_err(H3Error::from);
                        if res.is_ok()
                            && let Some(sid) = stream_id
                            && ds.ric > 0
                        {
                            let (ric, refs_len, ref_abs, ref_rels) = (ds.ric, ds.refs_len as usize, ds.ref_abs, ds.ref_rels);
                            self.record_dyn_mru_hit(sid, ric, refs_len, ref_abs, ref_rels);
                        }
                        return res;
                    }
                }
            }
        }
        self.encode_dyn_pairs_miss(framed, stream_id, headers, &mut as_dyn_sink(field_section_out), enc_out, (tpl_checked, skip_mixed_warm))
    }
    #[inline(always)]
    fn encode_pairs_dispatch<S: ByteSink + ?Sized>(
        &mut self, (framed, sid, push_meta): (bool, Option<u64>, Option<(u64, usize)>), headers: &[(&[u8], &[u8])], out: &mut S, enc_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        if self.is_static_only() {
            if framed {
                write_framed_via_stack(push_meta, &mut as_dyn_sink(out), |sink| self.encode_static_only_pairs(headers, 0, sink))
            } else {
                self.encode_static_only_pairs(headers, 0, out)
            }
        } else if push_meta.is_none() {
            self.encode_dyn_pairs(framed, sid, headers, out, enc_out)
        } else {
            self.encode_inner((sid, framed, push_meta), HeaderSlice::Pairs(headers), &mut as_dyn_sink(out), enc_out, None)
        }
    }
    #[inline(never)]
    fn encode_modes_dispatch(&mut self, framed: bool, sid: Option<u64>, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut dyn ByteSink, enc_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        if self.is_static_only() {
            if headers.len() <= ENC_SEC_HDR_MAX && headers.iter().all(|&(_, _, m)| m != IndexingMode::WithoutIndexing) {
                let mut pairs = [(&[][..], &[][..]); ENC_SEC_HDR_MAX];
                let mut sens_mask = 0u32;
                for (i, &(k, v, m)) in headers.iter().enumerate() {
                    pairs[i] = (k, v);
                    if m == IndexingMode::NeverIndexed {
                        sens_mask |= 1u32 << i;
                    }
                }
                let slice = &pairs[..headers.len()];
                return if framed { write_framed_via_stack(None, out, |sink| self.encode_static_only_pairs(slice, sens_mask, sink)) } else { self.encode_static_only_pairs(slice, sens_mask, out) };
            }
            if framed {
                write_framed_via_stack(None, out, |sink| self.encode_static_only(HeaderSlice::Modes(headers), sink))
            } else {
                self.encode_static_only(HeaderSlice::Modes(headers), out)
            }
        } else {
            self.encode_inner((sid, framed, None), HeaderSlice::Modes(headers), out, enc_out, None)
        }
    }
    #[doc = "Encodes `headers` into any [`ByteSink`], returning bytes written, and optionally appends dynamic-table insertions to `encoder_stream_out`."]
    #[inline(always)]
    pub fn encode_field_section_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_pairs_dispatch((false, None, None), headers, field_section_out, enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Transactionally encodes `headers` into any [`ByteSink`] pair (`field_section_out` and optional `encoder_stream_out`), rolling back both sinks and encoder state on `SinkOverflow`."]
    #[inline(always)]
    pub fn encode_field_section_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut E>) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_pairs_dispatch((false, None, None), headers, field_section_out, enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Encodes `headers` for `stream_id` into any [`ByteSink`] with dynamic-table reference tracking, returning bytes written."]
    #[inline(always)]
    pub fn encode_field_section_for_stream_into<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_pairs_dispatch((false, Some(stream_id), None), headers, field_section_out, enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Transactionally encodes `headers` for `stream_id` into any [`ByteSink`] pair with dynamic-table reference tracking, rolling back both sinks and encoder state on `SinkOverflow`."]
    #[inline(always)]
    pub fn encode_field_section_for_stream_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut E>,
    ) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_pairs_dispatch((false, Some(stream_id), None), headers, field_section_out, enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`], returning bytes written."]
    #[inline(always)]
    pub fn encode_field_section_with_modes_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_modes_dispatch(false, None, headers, &mut as_dyn_sink(field_section_out), enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Transactionally encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`] pair, rolling back both sinks and encoder state on `SinkOverflow`."]
    #[inline(always)]
    pub fn encode_field_section_with_modes_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(
        &mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut E>,
    ) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_modes_dispatch(false, None, headers, &mut as_dyn_sink(field_section_out), enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`], returning bytes written."]
    #[inline(always)]
    pub fn encode_field_section_for_stream_with_modes_into<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_modes_dispatch(false, Some(stream_id), headers, &mut as_dyn_sink(field_section_out), enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Transactionally encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`] pair, rolling back both sinks and encoder state on `SinkOverflow`."]
    #[inline(always)]
    pub fn encode_field_section_for_stream_with_modes_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut E>,
    ) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_modes_dispatch(false, Some(stream_id), headers, &mut as_dyn_sink(field_section_out), enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Encodes all entries of a [`HeaderMap`] into `field_section_out`, lowercasing custom names and marking sensitive entries Never-Indexed."]
    #[inline]
    pub fn encode_header_map(&mut self, headers: &HeaderMap, field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
        let _ = self.encode_header_map_into_sinks(headers, field_section_out, encoder_stream_out);
    }
    #[doc = "Transactionally encodes all entries of a [`HeaderMap`] into any [`ByteSink`] pair, lowercasing custom names and marking sensitive entries Never-Indexed."]
    #[inline(always)]
    pub fn encode_header_map_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(&mut self, headers: &HeaderMap, field_section_out: &mut S, encoder_stream_out: Option<&mut E>) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_header_map_unified((None, false), &[], headers, (false, false), &mut as_dyn_sink(field_section_out), enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[inline(always)]
    pub(crate) fn encode_framed_headers(&mut self, stream_id: u64, headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((true, Some(stream_id), None), headers, out, encoder_stream_out)
    }
    #[inline(always)]
    pub(crate) fn encode_framed_push_promise(
        &mut self, stream_id: u64, push_meta: (u64, usize), headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((true, Some(stream_id), Some(push_meta)), headers, out, encoder_stream_out)
    }
    #[inline(always)]
    pub(crate) fn encode_framed_headers_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        self.encode_modes_dispatch(true, Some(stream_id), headers, out, encoder_stream_out)
    }
    #[inline(never)]
    fn encode_header_map_unified(
        &mut self, (stream_id, framed): (Option<u64>, bool), prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
        encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        if !skip_host && !skip_protocol && prefix.len().saturating_add(headers.len()) > ENC_SEC_HDR_MAX {
            return self.encode_header_map_heap_cold((stream_id, framed), prefix, headers, (skip_host, skip_protocol), field_section_out, encoder_stream_out);
        }
        const LOWER_STACK_MAX: usize = 256;
        let all_lower = headers._all_custom_names_lowercase();
        let mut stack_pairs = [(&[][..], &[][..]); ENC_SEC_HDR_MAX];
        let mut lower_buf = [0u8; LOWER_STACK_MAX];
        let mut lower_spans = [(0u16, 0u16); ENC_SEC_HDR_MAX];
        let (mut n, mut lower_len, mut sens_mask, mut overflow) = (prefix.len(), 0usize, 0u32, prefix.len() > ENC_SEC_HDR_MAX);
        if !overflow {
            stack_pairs[..n].copy_from_slice(prefix);
            for (name, value, known, sensitive) in headers._iter_outbound() {
                if crate::conn::should_skip_header_map_entry(skip_host, skip_protocol, name, known) {
                    continue;
                }
                if n >= ENC_SEC_HDR_MAX {
                    overflow = true;
                    break;
                }
                if known.is_none() && !all_lower && has_ascii_upper(name) {
                    if lower_len + name.len() > LOWER_STACK_MAX {
                        overflow = true;
                        break;
                    }
                    let start = lower_len;
                    copy_lower_ascii_swar(&mut lower_buf[start..start + name.len()], name);
                    lower_len += name.len();
                    lower_spans[n] = (start as u16, name.len() as u16);
                    stack_pairs[n] = (&[], value);
                } else {
                    stack_pairs[n] = (name, value);
                }
                if sensitive {
                    sens_mask |= 1u32 << n;
                }
                n += 1;
            }
        }
        if !overflow {
            if lower_len > 0 {
                for i in prefix.len()..n {
                    let (off, len) = lower_spans[i];
                    if len != 0 {
                        stack_pairs[i].0 = &lower_buf[off as usize..(off as usize) + (len as usize)];
                    }
                }
            }
            let slice = &stack_pairs[..n];
            if sens_mask == 0 {
                return self.encode_pairs_dispatch((framed, stream_id, None), slice, field_section_out, encoder_stream_out);
            }
            if self.is_static_only() {
                return if framed {
                    write_framed_via_stack(None, field_section_out, |sink| self.encode_static_only_pairs(slice, sens_mask, sink))
                } else {
                    self.encode_static_only_pairs(slice, sens_mask, field_section_out)
                };
            }
            return self.encode_inner((stream_id, framed, None), HeaderSlice::PairsSens(slice, sens_mask), field_section_out, encoder_stream_out, None);
        }
        self.encode_header_map_heap_cold((stream_id, framed), prefix, headers, (skip_host, skip_protocol), field_section_out, encoder_stream_out)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn encode_header_map_static_stream(
        &mut self, framed: bool, prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
    ) -> Result<usize, H3Error> {
        let all_lower = headers._all_custom_names_lowercase();
        let use_huff = self.use_huffman;
        let encode_body = |sink: &mut dyn ByteSink| -> Result<usize, H3Error> {
            let start = sink.len();
            let mut buf = [0u8; STAGE_BUF_LEN];
            let mut pos = 2usize;
            let mut lower_heap = Vec::new();
            for &(k, v) in prefix {
                pos = Self::encode_static_uncached(&mut buf, pos, sink, (k, v, IndexingMode::Indexed), use_huff)?;
            }
            for (name, value, known, sensitive) in headers._iter_outbound() {
                if crate::conn::should_skip_header_map_entry(skip_host, skip_protocol, name, known) {
                    continue;
                }
                let raw_mode = if sensitive { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
                pos = if known.is_none() && !all_lower && has_ascii_upper(name) {
                    with_lowered_header_name(name, &mut lower_heap, |n| Self::encode_static_uncached(&mut buf, pos, sink, (n, value, raw_mode), use_huff))?
                } else {
                    Self::encode_static_uncached(&mut buf, pos, sink, (name, value, raw_mode), use_huff)?
                };
            }
            if pos > 0 {
                sink.try_extend_from_slice(&buf[..pos])?;
            }
            Ok(sink.len() - start)
        };
        if framed {
            write_framed_via_stack(None, field_section_out, encode_body)
        } else {
            encode_body(field_section_out)
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn encode_header_map_heap_cold(
        &mut self, (stream_id, framed): (Option<u64>, bool), prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
        encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        if self.is_static_only() {
            return self.encode_header_map_static_stream(framed, prefix, headers, (skip_host, skip_protocol), field_section_out);
        }
        let all_lower = headers._all_custom_names_lowercase();
        let mut lower_arena = Vec::<u8>::new();
        if !all_lower {
            for (name, _, known, _) in headers._iter_outbound() {
                if !crate::conn::should_skip_header_map_entry(skip_host, skip_protocol, name, known) && known.is_none() && has_ascii_upper(name) {
                    let start = lower_arena.len();
                    lower_arena.resize(start + name.len(), 0);
                    copy_lower_ascii_swar(&mut lower_arena[start..], name);
                }
            }
        }
        let mut modes: Vec<(&[u8], &[u8], IndexingMode)> = Vec::with_capacity(prefix.len().saturating_add(headers.len()));
        for &(k, v) in prefix {
            modes.push((k, v, IndexingMode::Indexed));
        }
        let mut loff = 0usize;
        for (name, value, known, sensitive) in headers._iter_outbound() {
            if crate::conn::should_skip_header_map_entry(skip_host, skip_protocol, name, known) {
                continue;
            }
            let mode = if sensitive { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
            let n = if known.is_none() && !all_lower && has_ascii_upper(name) {
                let s = &lower_arena[loff..loff + name.len()];
                loff += name.len();
                s
            } else {
                name
            };
            modes.push((n, value, mode));
        }
        self.encode_modes_dispatch(framed, stream_id, &modes, field_section_out, encoder_stream_out)
    }
    #[inline(always)]
    fn max_ref_abs(&self, existing_max_ric: u64) -> u64 {
        if self.max_blocked_streams == u64::MAX || (self.max_blocked_streams > 0 && (existing_max_ric > self.known_received_count || self.blocked_streams_count < self.max_blocked_streams)) {
            u64::MAX
        } else {
            self.known_received_count
        }
    }
    #[inline(never)]
    fn emit_warm_planned_inner(
        &self, (framed, stream_id, ric): (bool, Option<u64>, u64), headers: &[(&[u8], &[u8])], plans: &[u64], cache_wire: &mut [u8; DYN_ENC_WIRE_MAX], field_section_out: &mut dyn ByteSink,
    ) -> Option<WarmEncRes> {
        let cache = headers.len() <= ENC_SEC_HDR_MAX;
        let (enc_ric, mut fast_written, mut cache_info) = (encode_required_insert_count(ric, self.peer_max_table_capacity), None, None);
        if enc_ric < 255 {
            let (mut buf, start, mut ok, mut min_abs, mut ref_rels, mut refs_len, mut refs_ok) = ([0u8; DYN_ENC_WIRE_MAX + 8], if framed { 3usize } else { 0usize }, true, u64::MAX, [0u8; DYN_ENC_REFS_MAX], 0u8, true);
            let mut pos = start + 2;
            (buf[start], buf[start + 1]) = (enc_ric as u8, 0);
            for &p in plans {
                let val = p & PLAN_VAL_MASK;
                let (v, pfx) = if (p & PLAN_STATIC_BIT) != 0 {
                    (val, 0xc0u8)
                } else {
                    let rel = ric - val - 1;
                    if cache {
                        min_abs = min_abs.min(val);
                        if (refs_len as usize) < DYN_ENC_REFS_MAX && rel < 191 {
                            ref_rels[refs_len as usize] = rel as u8;
                            refs_len += 1;
                        } else {
                            refs_ok = false;
                        }
                    }
                    (rel, 0x80u8)
                };
                if !push_short_prefixed(&mut buf, &mut pos, v, 63, pfx) {
                    ok = false;
                    break;
                }
            }
            if ok {
                let flen = pos - start;
                if cache && refs_ok && flen <= DYN_ENC_WIRE_MAX {
                    cache_wire[..flen].copy_from_slice(&buf[start..pos]);
                    cache_info = Some((ric, min_abs, flen, ref_rels, refs_len));
                }
                let ws = if framed { prepend_headers_prefix(&mut buf, start, flen) } else { 0 };
                fast_written = Some(field_section_out.try_extend_from_slice(&buf[ws..pos]).map(|()| pos - ws).map_err(H3Error::from));
            }
        }
        if framed && fast_written.is_none() {
            return None;
        }
        let written = match fast_written.unwrap_or_else(|| {
            let mut stage = StageBuf::new(0);
            stage.push_prefixed_int(enc_ric, 8, 0x00);
            stage.push_byte(0x00);
            for &p in plans {
                let val = p & PLAN_VAL_MASK;
                if (p & PLAN_STATIC_BIT) != 0 {
                    stage.push_prefixed_int(val, 6, 0xc0);
                } else {
                    stage.push_prefixed_int(ric - val - 1, 6, 0x80);
                }
            }
            let wire = stage.payload_from(0);
            field_section_out.try_extend_from_slice(wire).map(|()| wire.len()).map_err(H3Error::from)
        }) {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };
        Some(Ok((
            written,
            stream_id.filter(|_| ric > 0).map(|sid| {
                let mut sec = SectionRef::new(ric);
                for &p in plans {
                    if (p & PLAN_STATIC_BIT) == 0 {
                        sec.push(p & PLAN_VAL_MASK);
                    }
                }
                PendingSectionRefs { stream_id: sid, ric, sec }
            }),
            cache_info,
        )))
    }
    #[inline(never)]
    fn emit_mixed_warm_inner(
        &mut self, framed: bool, stream_id: Option<u64>, headers: &[(&[u8], &[u8])], plans: &[u64], (mut ric, min_ref, max_abs, can_insert): (u64, u64, u64, bool), field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<usize, H3Error>> {
        const BUF_N: usize = 160;
        const BODY_START: usize = 8;
        let (base, cap, cur_size, mut buf, mut pos, mut sec) = (self.dynamic.insert_count(), self.dynamic.capacity(), self.dynamic.size(), [0u8; BUF_N], BODY_START, SectionRef::new(0));
        for (i, &p) in plans.iter().enumerate() {
            if p != 0 {
                let val = p & PLAN_VAL_MASK;
                let (v, pfx) = if (p & PLAN_STATIC_BIT) != 0 {
                    (val, 0xc0u8)
                } else {
                    if stream_id.is_some() {
                        sec.push(val);
                    }
                    (base - val - 1, 0x80u8)
                };
                if !push_short_prefixed(&mut buf, &mut pos, v, 63, pfx) {
                    return None;
                }
                continue;
            }
            let (name, value) = headers[i];
            let (mode, static_hit) = (effective_indexing_mode(name, IndexingMode::Indexed), static_lookup(name, value));
            if mode == IndexingMode::Indexed && can_insert && self.should_fallback_for_insert(name, value, cur_size, cap, min_ref, None) {
                return None;
            }
            if !self.emit_dyn_literal_fixed(&mut buf, &mut pos, (name, value, mode), static_hit, (base, max_abs, stream_id.is_some()), (&mut ric, &mut sec)) {
                return None;
            }
        }
        self.finish_fixed_dyn_buf(framed, stream_id, (&mut buf, BODY_START, pos), (base, ric, &mut sec), field_section_out)
    }
    #[inline(always)]
    fn should_fallback_for_insert(&mut self, name: &[u8], value: &[u8], cur_size: usize, cap: usize, min_ref: u64, pair_hash: Option<u64>) -> bool {
        let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        if cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) || self.check_dyn_admit(pair_hash.unwrap_or_else(|| seeded_hash_pair(self.dynamic.hash_seed(), name, value))) {
            self.flush_inline_refs();
            let (mut ts, mut td) = (cur_size, self.dynamic.dropped_count());
            return self.dynamic.sim_evict(esz, &mut ts, &mut td, min_ref);
        }
        false
    }
    #[cold]
    #[inline(never)]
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
        cache: &mut EncodeLitCache, mut pos: usize, out: &mut dyn ByteSink, (name, value, raw_mode): (&[u8], &[u8], IndexingMode), use_huff: bool, cache_key: Option<(u32, usize, bool, u32)>,
    ) -> Result<usize, H3Error> {
        let seed = cache.seed;
        let mode = effective_indexing_mode(name, raw_mode);
        let never = mode == IndexingMode::NeverIndexed;
        let need_room = match cache_key {
            Some((_, _, true, _)) => LONG_LIT_WIRE_MAX + 8,
            Some((_, _, false, _)) => 96,
            None => 0,
        };
        if need_room > 0 && pos + need_room > STAGE_FLUSH_LIM {
            out.try_extend_from_slice(&cache.stage[..pos])?;
            pos = 0;
        }
        let start = pos;
        let flushed = match static_lookup(name, value) {
            Some((s_idx, true)) if mode == IndexingMode::Indexed => {
                if cache_key.is_none() && pos + 2 > STAGE_FLUSH_LIM {
                    out.try_extend_from_slice(&cache.stage[..pos])?;
                    pos = 0;
                }
                push_short_idx_buf(&mut cache.stage, &mut pos, s_idx, 0xc0, 63);
                false
            }
            Some((s_idx, _)) => {
                if cache_key.is_none() && pos + 2 > STAGE_FLUSH_LIM {
                    out.try_extend_from_slice(&cache.stage[..pos])?;
                    pos = 0;
                }
                push_short_idx_buf(&mut cache.stage, &mut pos, s_idx, if never { 0x70 } else { 0x50 }, 15);
                push_str_buf(&mut cache.stage, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?
            }
            None => {
                let name_slots = cache.name_slots.get_or_insert_with(|| boxed_array(EncodeLitCache::EMPTY_NAME));
                let f1 = push_lit_name(seed, name_slots, &mut BufLitSink { buf: &mut cache.stage, pos: &mut pos, out }, name, never, use_huff)?;
                push_str_buf(&mut cache.stage, &mut pos, out, value, (7, 0x80, 0x00), use_huff)? || f1
            }
        };
        if let Some((tag, idx, is_long, extra_flags)) = cache_key
            && !flushed
        {
            let (nl, vl, wl, meta) = (name.len(), value.len(), pos - start, tag | (((pos - start) as u32) << 16) | extra_flags);
            let wire = &cache.stage[start..pos];
            if is_long && wl <= LONG_LIT_WIRE_MAX {
                cache.long_slots.get_or_insert_with(|| boxed_array(LongLitSlot::EMPTY))[idx].store(meta, name, value, wire);
            } else if !is_long && wl <= LIT_CACHE_WIRE_MAX {
                let admit_sig = tag ^ (seed as u32) ^ ((name[nl - 1] as u32) << 16) ^ ((value[vl - 1] as u32) << 24) | 1;
                if cache.lit_admit[idx] != admit_sig {
                    cache.lit_admit[idx] = admit_sig;
                } else {
                    cache.slots[idx].store(meta, name, value, wire);
                }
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
    fn enc_sec_sig64(seed: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool) -> u64 {
        let mut h = seed ^ (headers.len() as u64) ^ ((sens_mask as u64) << 16) ^ (u64::from(use_huff) << 63);
        for &(n, v) in headers {
            h = seeded_hash_pair(h, n, v);
        }
        h | 1
    }
    #[inline(always)]
    fn enc_sec_matches(secs: &EncSecCache, sec: &EncSecSlot, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool) -> bool {
        sec.valid && sec.sig == sig && sec.sens_mask == sens_mask && (sec.hdr_len as usize) == headers.len() && sec.use_huff == use_huff && secs.kv_matches(sec, headers)
    }
    #[inline(always)]
    fn admit_enc_sec(cache: &mut EncodeLitCache, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, wire: &[u8], out_meta: OutboundMeta) {
        cache.sections.store(sig, headers, sens_mask, use_huff, wire, out_meta);
    }
    #[cold]
    #[inline(never)]
    fn promote_tpl_to_sec(cache: &mut EncodeLitCache, headers: &[(&[u8], &[u8])], use_huff: bool, written: usize) {
        let sig = Self::enc_sec_sig64(cache.seed, headers, 0, use_huff);
        cache.sections.store(sig, headers, 0, use_huff, &cache.stage[..written], OutboundMeta::NONE);
        cache.last_was_tpl = false;
    }
    #[inline(always)]
    fn maybe_promote_tpl_hashed(cache: &mut EncodeLitCache, headers: &[(&[u8], &[u8])], vh: u64, use_huff: bool, written: usize) {
        if let Some(tpl) = cache.tpl.as_deref_mut() {
            let vh = vh | 1;
            if tpl.last_var_hash == vh {
                Self::promote_tpl_to_sec(cache, headers, use_huff, written);
            } else {
                tpl.last_var_hash = vh;
            }
        }
    }
    #[inline(always)]
    fn maybe_promote_tpl(cache: &mut EncodeLitCache, headers: &[(&[u8], &[u8])], value: &[u8], use_huff: bool, written: usize) {
        Self::maybe_promote_tpl_hashed(cache, headers, hash_bytes_wy::<false>(value, cache.seed), use_huff, written);
    }
    #[inline]
    fn try_encode_static_tpl_slow(
        cache: &mut EncodeLitCache, headers: &[(&[u8], &[u8])], (name, value): (&[u8], &[u8]), (pwl, swl): (usize, usize), (use_huff, cacheable): (bool, bool), field_section_out: &mut dyn ByteSink,
    ) -> Result<usize, H3Error> {
        let start_len = field_section_out.len();
        let mut pos = match probe_lit_slot(cache.seed, &cache.slots, cache.long_slots.as_deref(), name, value, IndexingMode::Indexed, use_huff) {
            LitProbe::Hit(_, w) => {
                let mut p = pwl;
                if let Err(e) = stage_lit_hit(&mut cache.stage, &mut p, w, field_section_out) {
                    cache.tpl_staged = false;
                    return Self::rollback_err(field_section_out, start_len, e);
                }
                p
            }
            LitProbe::Miss(k) => match Self::encode_static_miss(cache, pwl, field_section_out, (name, value, IndexingMode::Indexed), use_huff, k.map(|(t, i, l)| (t, i, l, 0))) {
                Ok(p) => p,
                Err(e) => {
                    cache.tpl_staged = false;
                    return Self::rollback_err(field_section_out, start_len, e);
                }
            },
        };
        if swl > 0
            && let Some(tpl) = cache.tpl.as_deref()
        {
            if pos + swl > STAGE_BUF_LEN {
                cache.tpl_staged = false;
                if let Err(e) = field_section_out.try_extend_from_slice(&cache.stage[..pos]) {
                    return Self::rollback_err(field_section_out, start_len, H3Error::from(e));
                }
                pos = 0;
            }
            cache.stage[pos..pos + swl].copy_from_slice(&tpl.wire[pwl..pwl + swl]);
            pos += swl;
        }
        let flushed = field_section_out.len() != start_len;
        if flushed {
            cache.tpl_staged = false;
        }
        if pos > 0
            && let Err(e) = field_section_out.try_extend_from_slice(&cache.stage[..pos])
        {
            return Self::rollback_err(field_section_out, start_len, H3Error::from(e));
        }
        let written = field_section_out.len() - start_len;
        cache.last_was_tpl = true;
        if cacheable && !flushed && written <= ENC_SEC_WIRE_MAX && written == pos {
            Self::maybe_promote_tpl(cache, headers, value, use_huff, written);
        }
        Ok(written)
    }
    #[inline(never)]
    fn try_encode_static_tpl(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut dyn ByteSink) -> Option<Result<usize, H3Error>> {
        let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
        if headers.len() < 2 || headers.len() > SEC_KV_HDR_MAX + 1 {
            return None;
        }
        let cache = self.lit_cache.as_deref_mut()?;
        let tpl = cache.tpl.as_deref()?;
        if !tpl.valid || tpl.use_huff != use_huff {
            return None;
        }
        let (pn, sn) = (tpl.pfx_hdr_len as usize, tpl.sfx_hdr_len as usize);
        if pn + 1 + sn != headers.len() || !kv_matches_split(&tpl.kv, &headers[..pn], &headers[pn + 1..]) {
            return None;
        }
        let (pwl, swl) = (tpl.pfx_wire_len as usize, tpl.sfx_wire_len as usize);
        if !cache.tpl_staged {
            cache.stage[..pwl].copy_from_slice(&tpl.wire[..pwl]);
            cache.tpl_staged = true;
        }
        let (name, value) = headers[pn];
        let vnwl = tpl.var_name_wire_len as usize;
        let vn_hit = vnwl != 0 && (tpl.var_name_len as usize) == name.len() && eq_bytes_eqlen(&tpl.var_name[..name.len()], name);
        if vn_hit && pwl + vnwl + 2 + value.len() + swl <= STAGE_FLUSH_LIM {
            copy_short_inline(&mut cache.stage[pwl..pwl + vnwl], &tpl.var_name_wire[..vnwl]);
            let mut pos = pwl + vnwl;
            let vh = hash_bytes_wy::<false>(value, cache.seed);
            if ValWireCache::push_val_hashed(&mut self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed).val_cache, vh, &mut cache.stage[..STAGE_FLUSH_LIM], &mut pos, value, use_huff)
                && pos + swl <= STAGE_BUF_LEN
            {
                if swl > 0 {
                    cache.stage[pos..pos + swl].copy_from_slice(&tpl.wire[pwl..pwl + swl]);
                    pos += swl;
                }
                if let Err(e) = field_section_out.try_extend_from_slice(&cache.stage[..pos]) {
                    return Some(Err(H3Error::from(e)));
                }
                cache.last_was_tpl = true;
                if cacheable && pos <= ENC_SEC_WIRE_MAX {
                    Self::maybe_promote_tpl_hashed(cache, headers, vh, use_huff, pos);
                }
                return Some(Ok(pos));
            }
        }
        Some(Self::try_encode_static_tpl_slow(cache, headers, (name, value), (pwl, swl), (use_huff, cacheable), field_section_out))
    }
    #[inline(never)]
    fn encode_static_only_pairs_miss(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut dyn ByteSink, tpl_checked: bool) -> Result<usize, H3Error> {
        let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
        if sens_mask == 0
            && !tpl_checked
            && let Some(res) = self.try_encode_static_tpl(headers, field_section_out)
        {
            return res;
        }
        let sig = if cacheable { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, use_huff) } else { 0 };
        if cacheable && let Some(cache) = self.lit_cache.as_deref_mut() {
            let secs = &mut cache.sections;
            let set = EncSecCache::set_of(sig);
            for ord in 0..ENC_SEC_WAYS {
                let idx = secs.arena.slot_idx(set, ord);
                let sec = secs.arena.slots[idx];
                if Self::enc_sec_matches(secs, &sec, sig, headers, sens_mask, use_huff) {
                    let wire = secs.wire_raw(&sec);
                    let wl = wire.len();
                    field_section_out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                    secs.arena.promote(set, ord);
                    secs.last_slot = idx as u8;
                    cache.last_was_tpl = false;
                    return Ok(wl);
                }
            }
        }
        let mut spill = Vec::new();
        let hslice = if sens_mask == 0 { HeaderSlice::Pairs(headers) } else { HeaderSlice::PairsSens(headers, sens_mask) };
        let (written, spilled) = self.encode_static_only_core(hslice, field_section_out, if cacheable { Some(&mut spill) } else { None })?;
        if cacheable
            && written <= ENC_SEC_WIRE_MAX
            && let Some(cache) = self.lit_cache.as_deref_mut()
        {
            if spilled {
                Self::admit_enc_sec(cache, sig, headers, sens_mask, use_huff, &spill, OutboundMeta::NONE);
            } else if written <= cache.stage.len() {
                cache.sections.store(sig, headers, sens_mask, use_huff, &cache.stage[..written], OutboundMeta::NONE);
            }
            cache.last_was_tpl = false;
        }
        Ok(written)
    }
    #[inline(always)]
    fn encode_static_only_pairs<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut S) -> Result<usize, H3Error> {
        let mut tpl_checked = false;
        if !headers.is_empty()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            if !cache.last_was_tpl || sens_mask != 0 {
                if let Some(wire) = cache.sections.lookup_mru_raw(headers, sens_mask, self.use_huffman) {
                    field_section_out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                    return Ok(wire.len());
                }
            } else {
                if let Some(res) = self.try_encode_static_tpl(headers, &mut as_dyn_sink(field_section_out)) {
                    return res;
                }
                tpl_checked = true;
            }
        }
        self.encode_static_only_pairs_miss(headers, sens_mask, &mut as_dyn_sink(field_section_out), tpl_checked)
    }
    #[inline(never)]
    fn encode_static_cached_hdr(
        cache: &mut EncodeLitCache, seed: u64, pos: &mut usize, out: &mut dyn ByteSink, (name, value, raw_mode): (&[u8], &[u8], IndexingMode), use_huff: bool,
        on_step: &mut dyn FnMut(bool, bool) -> Result<OutboundStep, H3Error>,
    ) -> Result<(bool, bool), H3Error> {
        let cache_key = match probe_lit_slot(seed, &cache.slots, cache.long_slots.as_deref(), name, value, raw_mode, use_huff) {
            LitProbe::Hit(meta, w) => {
                let OutboundStep::Continue(_) = on_step((meta & LIT_SAFE_REG_BIT) != 0, (meta & LIT_SAFE_TRL_BIT) != 0)? else {
                    return Ok((false, false));
                };
                let flushed = stage_lit_hit(&mut cache.stage, pos, w, out)?;
                return Ok((true, flushed));
            }
            LitProbe::Miss(k) => k,
        };
        let OutboundStep::Continue(safe_bits) = on_step(false, false)? else {
            return Ok((false, false));
        };
        let extra_flags = (if (safe_bits & 1) != 0 { LIT_SAFE_REG_BIT } else { 0 }) | (if (safe_bits & 2) != 0 { LIT_SAFE_TRL_BIT } else { 0 });
        let prev = out.len();
        *pos = Self::encode_static_miss(cache, *pos, out, (name, value, raw_mode), use_huff, cache_key.map(|(t, i, l)| (t, i, l, extra_flags)))?;
        Ok((true, out.len() != prev))
    }
    #[inline(always)]
    fn encode_static_only(&mut self, headers: HeaderSlice<'_>, field_section_out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        self.encode_static_only_core(headers, field_section_out, None).map(|(w, _)| w)
    }
    #[inline(never)]
    fn encode_static_uncached_loop<'a>(
        headers: HeaderSlice<'a>, start_pos: usize, use_huff: bool, out: &mut dyn ByteSink, on_step: Option<StaticStepFn<'a, '_>>,
    ) -> Result<Option<([u8; STAGE_BUF_LEN], usize, bool)>, H3Error> {
        let (mut buf, mut pos, mut spilled) = ([0u8; STAGE_BUF_LEN], start_pos, false);
        let mut on_step = on_step;
        for i in 0..headers.len() {
            let (name, value, mode) = headers.get(i);
            if let Some(f) = on_step.as_deref_mut()
                && !f(name, value)?
            {
                return Ok(None);
            }
            let prev = out.len();
            pos = Self::encode_static_uncached(&mut buf, pos, out, (name, value, mode), use_huff)?;
            if !spilled && out.len() != prev {
                spilled = true;
            }
        }
        Ok(Some((buf, pos, spilled)))
    }
    #[inline(never)]
    fn encode_static_cached_loop<'a>(
        cache: &mut EncodeLitCache, (seed, start_pos, use_huff): (u64, usize, bool), headers: HeaderSlice<'a>, out: &mut dyn ByteSink, mut hdr_offs: Option<&mut [u16; SEC_KV_HDR_MAX + 2]>,
        on_step: &mut dyn FnMut(&'a [u8], &'a [u8], bool, bool) -> Result<OutboundStep, H3Error>,
    ) -> Result<Option<(usize, bool)>, H3Error> {
        cache.tpl_staged = false;
        let (mut pos, mut spilled) = (start_pos, false);
        (cache.stage[start_pos - 2], cache.stage[start_pos - 1]) = (0, 0);
        for i in 0..headers.len() {
            if let Some(offs) = hdr_offs.as_deref_mut()
                && i < offs.len()
            {
                offs[i] = pos as u16;
            }
            let (name, value, mode) = headers.get(i);
            let (ok, flushed) = Self::encode_static_cached_hdr(cache, seed, &mut pos, out, (name, value, mode), use_huff, &mut |sr, st| on_step(name, value, sr, st))?;
            if !ok {
                return Ok(None);
            }
            if flushed {
                spilled = true;
            }
        }
        Ok(Some((pos, spilled)))
    }
    #[inline(never)]
    fn encode_static_only_core(&mut self, headers: HeaderSlice<'_>, field_section_out: &mut dyn ByteSink, mut spill: Option<&mut Vec<u8>>) -> Result<(usize, bool), H3Error> {
        let (use_huff, start_len) = (self.use_huffman, field_section_out.len());
        if self.lit_cache.is_none() && !self.static_enc_seen {
            self.static_enc_seen = true;
            let (buf, pos, _) = match Self::encode_static_uncached_loop(headers, 2, use_huff, field_section_out, None) {
                Ok(Some(v)) => v,
                Ok(None) => return Ok((0, false)),
                Err(e) => return Self::rollback_err(field_section_out, start_len, e).map(|w| (w, false)),
            };
            if pos > 0
                && let Err(e) = field_section_out.try_extend_from_slice(&buf[..pos])
            {
                return Self::rollback_err(field_section_out, start_len, H3Error::from(e)).map(|w| (w, false));
            }
            return Ok((field_section_out.len() - start_len, false));
        }
        let seed = self.dynamic.hash_seed();
        let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
        let mut hdr_offs = [0u16; SEC_KV_HDR_MAX + 2];
        let mut noop = |_: &[u8], _: &[u8], _: bool, _: bool| Ok(OutboundStep::Continue(0));
        let res = match spill.as_deref_mut() {
            Some(sp) => Self::encode_static_cached_loop(cache, (seed, 2, use_huff), headers, sp, Some(&mut hdr_offs), &mut noop),
            None => Self::encode_static_cached_loop(cache, (seed, 2, use_huff), headers, field_section_out, Some(&mut hdr_offs), &mut noop),
        };
        let (pos, spilled) = match res {
            Ok(Some(v)) => v,
            Ok(None) => return Ok((0, false)),
            Err(e) => return Self::rollback_err(field_section_out, start_len, e).map(|w| (w, false)),
        };
        if spilled && let Some(sp) = spill {
            if pos > 0 {
                sp.extend_from_slice(&cache.stage[..pos]);
            }
            if let Err(e) = field_section_out.try_extend_from_slice(sp) {
                return Self::rollback_err(field_section_out, start_len, H3Error::from(e)).map(|w| (w, false));
            }
            return Ok((sp.len(), true));
        }
        if pos > 0
            && let Err(e) = field_section_out.try_extend_from_slice(&cache.stage[..pos])
        {
            return Self::rollback_err(field_section_out, start_len, H3Error::from(e)).map(|w| (w, false));
        }
        let written = field_section_out.len() - start_len;
        if let HeaderSlice::Pairs(hdrs) = headers
            && hdrs.len() >= 2
            && hdrs.len() <= SEC_KV_HDR_MAX + 1
            && written == pos
            && pos <= ENC_TPL_WIRE_MAX
        {
            hdr_offs[hdrs.len()] = pos as u16;
            let tpl = cache.tpl.get_or_insert_with(EncTemplate::alloc_boxed);
            let mut var_idx = hdrs.len() - 1;
            if tpl.valid && tpl.use_huff == use_huff && (tpl.pfx_hdr_len as usize) + (tpl.sfx_hdr_len as usize) + 1 == hdrs.len() {
                let mut diff_idx = None;
                let mut diff_cnt = 0usize;
                for (i, &(n, v)) in hdrs.iter().enumerate() {
                    let prev_slot = if i < tpl.pfx_hdr_len as usize {
                        Some(i)
                    } else if i > tpl.pfx_hdr_len as usize {
                        Some(i - 1)
                    } else {
                        None
                    };
                    if let Some(ps) = prev_slot
                        && !kv_matches_at(&tpl.kv, ps, &[(n, v)])
                    {
                        diff_idx = Some(i);
                        diff_cnt += 1;
                    }
                }
                if diff_cnt == 1
                    && let Some(di) = diff_idx
                {
                    var_idx = di;
                }
            }
            let (pwl, sstart) = (hdr_offs[var_idx] as usize, hdr_offs[var_idx + 1] as usize);
            let swl = pos - sstart;
            if pwl + swl <= ENC_TPL_WIRE_MAX && store_kv_split(&mut tpl.kv, &hdrs[..var_idx], &hdrs[var_idx + 1..]) {
                let (vname, vval) = hdrs[var_idx];
                let vh = hash_bytes_wy::<false>(vval, seed) | 1;
                let (vnl, vnwl) = Self::cache_var_name_wire(vname, use_huff, &mut tpl.var_name, &mut tpl.var_name_wire);
                (tpl.valid, tpl.use_huff, tpl.pfx_hdr_len, tpl.sfx_hdr_len, tpl.pfx_wire_len, tpl.sfx_wire_len, tpl.var_name_len, tpl.var_name_wire_len, tpl.last_var_hash) =
                    (true, use_huff, var_idx as u8, (hdrs.len() - 1 - var_idx) as u8, pwl as u16, swl as u16, vnl, vnwl, vh);
                tpl.wire[..pwl].copy_from_slice(&cache.stage[..pwl]);
                if swl > 0 {
                    tpl.wire[pwl..pwl + swl].copy_from_slice(&cache.stage[sstart..pos]);
                }
                cache.tpl_staged = true;
            }
        }
        Ok((written, false))
    }
    #[inline]
    fn cache_var_name_wire(vname: &[u8], use_huff: bool, dst_name: &mut [u8; LIT_NAME_MAX], dst_wire: &mut [u8; LIT_NAME_WIRE_MAX]) -> (u8, u8) {
        if vname.len().wrapping_sub(1) < LIT_NAME_MAX && !is_sensitive_header(vname) && static_lookup(vname, b"").is_none() {
            let mut npos = 0usize;
            if push_str_slice(dst_wire, &mut npos, vname, (7, 0x08, 0x20), use_huff) && npos <= LIT_NAME_WIRE_MAX {
                dst_name[..vname.len()].copy_from_slice(vname);
                return (vname.len() as u8, npos as u8);
            }
        }
        (0, 0)
    }
    #[inline]
    fn maybe_announce_zero_cap(&mut self, out: &mut dyn ByteSink, out_start: usize, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>) -> Result<(), H3Error> {
        if self.needs_capacity_announcement()
            && self.dynamic.capacity() == 0
            && let Some(enc_out) = encoder_stream_out
            && let Err(e) = self.ensure_capacity_announced(enc_out)
        {
            out.truncate(out_start);
            return Err(e);
        }
        Ok(())
    }
    #[inline(never)]
    fn finish_framed_static_buf(buf: &mut [u8; STAGE_BUF_LEN], pos: usize, spilled: bool, spill: &mut Vec<u8>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        if !spilled {
            let fstart = prepend_headers_prefix(buf, 3, pos - 3);
            out.try_extend_from_slice(&buf[fstart..pos]).map_err(H3Error::from)?;
            return Ok(pos - fstart);
        }
        if pos > 0 {
            spill.extend_from_slice(&buf[..pos]);
        }
        crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: &spill[3..] }, out)
    }
    fn finish_framed_static_stage(
        &mut self, buf: &mut [u8; STAGE_BUF_LEN], pos: usize, spilled: bool, spill: &mut Vec<u8>, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
    ) -> Result<usize, H3Error> {
        let out_start = out.len();
        let written = Self::finish_framed_static_buf(buf, pos, spilled, spill, out)?;
        self.maybe_announce_zero_cap(out, out_start, encoder_stream_out)?;
        Ok(written)
    }
    #[inline(always)]
    pub(crate) fn try_encode_framed_static_cached_slice<R>(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, check_meta: impl FnOnce(OutboundMeta) -> Result<Option<R>, H3Error>) -> Result<Option<(&[u8], R)>, H3Error> {
        if !headers.is_empty()
            && !self.needs_capacity_announcement()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            let secs = &cache.sections;
            let sec = &secs.arena.slots[(secs.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
            if sec.valid
                && sec.out_meta.valid
                && sec.sens_mask == sens_mask
                && (sec.hdr_len as usize) == headers.len()
                && sec.use_huff == self.use_huffman
                && secs.kv_matches(sec, headers)
                && let Some(res) = check_meta(sec.out_meta)?
            {
                return Ok(Some((secs.wire_framed(sec), res)));
            }
        }
        Ok(None)
    }
    #[inline(always)]
    pub(crate) fn try_encode_framed_static_cached<R>(
        &self, headers: &[(&[u8], &[u8])], sens_mask: u32, out: &mut dyn ByteSink, check_meta: impl FnOnce(OutboundMeta) -> Result<Option<R>, H3Error>,
    ) -> Result<Option<(usize, R)>, H3Error> {
        if let Some((wire, res)) = self.try_encode_framed_static_cached_slice(headers, sens_mask, check_meta)? {
            out.try_extend_from_slice(wire).map_err(H3Error::from)?;
            return Ok(Some((wire.len(), res)));
        }
        Ok(None)
    }
    #[inline(never)]
    pub(crate) fn try_encode_framed_dyn_cached<R>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], has_enc_stream: bool, out: &mut dyn ByteSink, check_meta: impl FnOnce(OutboundMeta) -> Result<Option<R>, H3Error>,
    ) -> Result<Option<(usize, R)>, H3Error> {
        if headers.is_empty() || headers.len() > ENC_SEC_HDR_MAX || self.needs_capacity_announcement() || self.dynamic.is_empty() {
            return Ok(None);
        }
        let Some(cache) = self.dyn_sec.as_deref_mut() else {
            return Ok(None);
        };
        let last = (cache.last_slot as usize) & (DYN_ENC_SEC_SLOTS - 1);
        let mru = cache.arena.slots[last];
        let hit = if mru.valid && mru.out_meta.valid && (mru.hdr_len as usize) == headers.len() && (!has_enc_stream || mru.drain_ok) && cache.kv_matches(&mru, headers) {
            Some((last, mru, None))
        } else {
            let sig = Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, 0, false);
            let set = DynSecCache::set_of(sig);
            let mut found = None;
            for ord in 0..DYN_ENC_SEC_WAYS {
                let idx = cache.arena.slot_idx(set, ord);
                let ds = cache.arena.slots[idx];
                if ds.valid && ds.out_meta.valid && ds.sig == sig && (ds.hdr_len as usize) == headers.len() && (!has_enc_stream || ds.drain_ok) && cache.kv_matches(&ds, headers) {
                    found = Some((idx, ds, Some((set, ord))));
                    break;
                }
            }
            found
        };
        let Some((idx, ds, promote)) = hit else {
            return Ok(None);
        };
        let can_use = if self.total_unacked_sections == 0 && ds.ric <= self.known_received_count { self.max_tracked_sections > 0 } else { self.can_use_dyn_mru_slow(Some(stream_id), ds.ric) };
        if !can_use {
            return Ok(None);
        }
        let Some(res) = check_meta(ds.out_meta)? else {
            return Ok(None);
        };
        let total = {
            let Some(cache) = self.dyn_sec.as_deref_mut() else {
                return Ok(None);
            };
            let wire = cache.wire_slice(&ds, true);
            let len = wire.len();
            out.try_extend_from_slice(wire).map_err(H3Error::from)?;
            if let Some((set, ord)) = promote {
                cache.arena.promote(set, ord);
                cache.last_slot = idx as u8;
            }
            cache.last_was_tpl = false;
            len
        };
        if ds.ric > 0 {
            self.record_dyn_mru_hit(stream_id, ds.ric, ds.refs_len as usize, ds.ref_abs, ds.ref_rels);
        }
        Ok(Some((total, res)))
    }
    #[inline(always)]
    pub(crate) fn encode_framed_static_fused_miss<'a, V: OutboundValidator<'a>>(
        &mut self, headers: &'a [(&'a [u8], &'a [u8])], sens_mask: u32, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, validator: &mut V,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        self.encode_framed_static_fused_inner(headers, sens_mask, out, encoder_stream_out, validator)
    }
    #[inline(never)]
    fn encode_framed_static_fused_inner<'a, V: OutboundValidator<'a>>(
        &mut self, headers: &'a [(&'a [u8], &'a [u8])], sens_mask: u32, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, validator: &mut V,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        let use_huff = self.use_huffman;
        let hslice = if sens_mask == 0 { HeaderSlice::Pairs(headers) } else { HeaderSlice::PairsSens(headers, sens_mask) };
        if self.lit_cache.is_none() && !self.static_enc_seen {
            self.static_enc_seen = true;
            let mut spill = Vec::new();
            let mut step = |name: &'a [u8], value: &'a [u8]| Ok(matches!(validator.step(name, value, false, false)?, OutboundStep::Continue(_)));
            let Some((mut buf, pos, spilled)) = Self::encode_static_uncached_loop(hslice, 5, use_huff, &mut spill, Some(&mut step))? else {
                return Ok(None);
            };
            let Some((_, res)) = validator.finish()? else {
                return Ok(None);
            };
            let written = self.finish_framed_static_stage(&mut buf, pos, spilled, &mut spill, out, encoder_stream_out)?;
            return Ok(Some((written, res)));
        }
        let cacheable = (1..=ENC_SEC_HDR_MAX).contains(&headers.len());
        let sig = if cacheable { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, use_huff) } else { 0 };
        if cacheable && let Some(cache) = self.lit_cache.as_deref_mut() {
            let secs = &mut cache.sections;
            let set = EncSecCache::set_of(sig);
            for ord in 0..ENC_SEC_WAYS {
                let idx = secs.arena.slot_idx(set, ord);
                let sec = secs.arena.slots[idx];
                if sec.valid && sec.out_meta.valid && sec.sig == sig && sec.sens_mask == sens_mask && (sec.hdr_len as usize) == headers.len() && sec.use_huff == use_huff && secs.kv_matches(&sec, headers) {
                    if let Some(res) = validator.check_cached(sec.out_meta)? {
                        let wire = secs.wire_framed(&sec);
                        let (out_start, total) = (out.len(), wire.len());
                        out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                        secs.arena.promote(set, ord);
                        secs.last_slot = idx as u8;
                        self.maybe_announce_zero_cap(out, out_start, encoder_stream_out)?;
                        return Ok(Some((total, res)));
                    }
                    break;
                }
            }
        }
        let seed = self.dynamic.hash_seed();
        let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
        let mut spill = Vec::new();
        let Some((mut pos, spilled)) = Self::encode_static_cached_loop(cache, (seed, 5, use_huff), hslice, &mut spill, None, &mut |name, value, sr, st| validator.step(name, value, sr, st))? else {
            return Ok(None);
        };
        let Some((out_meta, res)) = validator.finish()? else {
            return Ok(None);
        };
        if spilled && pos > 0 {
            spill.extend_from_slice(&cache.stage[..pos]);
            pos = 0;
        }
        if out_meta.valid && cacheable {
            let wire = if spilled { &spill[3..] } else { &cache.stage[3..pos] };
            if wire.len() <= ENC_SEC_WIRE_MAX {
                cache.sections.store(sig, headers, sens_mask, use_huff, wire, out_meta);
            }
        }
        let out_start = out.len();
        let written = Self::finish_framed_static_buf(&mut cache.stage, pos, spilled, &mut spill, out)?;
        self.maybe_announce_zero_cap(out, out_start, encoder_stream_out)?;
        Ok(Some((written, res)))
    }
    #[inline]
    fn encode_framed_slice_fused<'a, V: OutboundValidator<'a>>(
        &mut self, (stream_id, push_meta): (u64, Option<(u64, usize)>), headers: HeaderSlice<'a>, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, validator: &mut V,
        post_check: impl FnOnce(&V::Output) -> Result<(), H3Error>,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        let mut out_val: Option<V::Output> = None;
        let mut post_check = Some(post_check);
        let mut fused_fn = |item: Option<(&'a [u8], &'a [u8])>| -> Result<bool, H3Error> {
            match item {
                Some((name, val)) => Ok(matches!(validator.step(name, val, false, false)?, OutboundStep::Continue(_))),
                None => {
                    let Some((_, v)) = validator.finish()? else {
                        return Ok(false);
                    };
                    if let Some(pc) = post_check.take() {
                        pc(&v)?;
                    }
                    out_val = Some(v);
                    Ok(true)
                }
            }
        };
        let Some(written) = self.encode_inner_core((Some(stream_id), true, push_meta), headers, out, encoder_stream_out, None, Some(&mut fused_fn))? else {
            return Ok(None);
        };
        Ok(out_val.map(|v| (written, v)))
    }
    #[inline]
    pub(crate) fn encode_framed_dyn_fused<'a, V: OutboundValidator<'a>>(
        &mut self, (stream_id, sens_mask, push_meta): (u64, u32, Option<(u64, usize)>), headers: &'a [(&'a [u8], &'a [u8])], out: &mut dyn ByteSink, mut encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
        validator: &mut V, post_check: impl FnOnce(&V::Output) -> Result<(), H3Error>,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        if push_meta.is_none() {
            let (st_len, st_max_ric) = self.stream_ref_info(stream_id);
            let tracking_full = self.total_unacked_sections >= self.max_tracked_sections || st_len >= MAX_TRACKED_SECTIONS_PER_STREAM;
            let (can_insert, max_ref_abs) = (!tracking_full && encoder_stream_out.is_some() && self.dynamic.capacity() > 0, self.max_ref_abs(st_max_ric));
            let static_only_path = tracking_full || (!can_insert && (self.dynamic.insert_count() == 0 || max_ref_abs <= self.dynamic.dropped_count()));
            if static_only_path {
                let out_start = out.len();
                let res = if let Some((w, v)) = self.try_encode_framed_static_cached(headers, sens_mask, out, |meta| validator.check_cached(meta))? {
                    Some((w, v))
                } else {
                    self.encode_framed_static_fused_inner(headers, sens_mask, out, None, validator)?
                };
                if let Some((w, v)) = res {
                    if let Err(e) = post_check(&v) {
                        out.truncate(out_start);
                        return Err(e);
                    }
                    if self.needs_capacity_announcement()
                        && let Some(enc_out) = encoder_stream_out
                        && let Err(e) = self.ensure_capacity_announced(enc_out)
                    {
                        out.truncate(out_start);
                        return Err(e);
                    }
                    return Ok(Some((w, v)));
                }
                return Ok(None);
            }
            if sens_mask == 0 && !self.dynamic.is_empty() && headers.len() <= WARM_MAX_HEADERS && !self.needs_capacity_announcement() {
                let has_enc_stream = encoder_stream_out.is_some();
                let drain_before = if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) {
                    self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2)
                } else {
                    0
                };
                let mut plans = [0u64; WARM_MAX_HEADERS];
                let (matched, ric, _) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], max_ref_abs, drain_before, STATIC_SENSITIVE_MASK);
                if matched == headers.len() {
                    let mut all_ok = true;
                    for &(name, val) in headers {
                        if !matches!(validator.step(name, val, false, false)?, OutboundStep::Continue(_)) {
                            all_ok = false;
                            break;
                        }
                    }
                    if !all_ok {
                        return Ok(None);
                    }
                    let Some((out_meta, v)) = validator.finish()? else {
                        return Ok(None);
                    };
                    post_check(&v)?;
                    let mut cache_wire = [0u8; DYN_ENC_WIRE_MAX];
                    if let Some(res) = self.emit_warm_planned_inner((true, Some(stream_id), ric), headers, &plans[..headers.len()], &mut cache_wire, out) {
                        let (w, pending, cache_info) = res?;
                        if let Some((ric, min_abs, wl, ref_rels, refs_len)) = cache_info {
                            self.store_dyn_sec((ric, min_abs), headers, &cache_wire[..wl], (ref_rels, refs_len), out_meta);
                        }
                        self.commit_pending(pending);
                        return Ok(Some((w, v)));
                    }
                    let written = self.encode_inner((Some(stream_id), true, None), HeaderSlice::Pairs(headers), out, encoder_stream_out.as_deref_mut(), Some((&plans[..headers.len()], ric, 0)))?;
                    return Ok(Some((written, v)));
                }
            }
        }
        let hslice = if sens_mask == 0 { HeaderSlice::Pairs(headers) } else { HeaderSlice::PairsSens(headers, sens_mask) };
        self.encode_framed_slice_fused((stream_id, push_meta), hslice, out, encoder_stream_out, validator, post_check)
    }
    #[inline]
    pub(crate) fn encode_framed_modes_fused<'a, V: OutboundValidator<'a>>(
        &mut self, stream_id: u64, headers: &'a [(&'a [u8], &'a [u8], IndexingMode)], out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, validator: &mut V,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        self.encode_framed_slice_fused((stream_id, None), HeaderSlice::Modes(headers), out, encoder_stream_out, validator, |_| Ok(()))
    }
    #[inline(never)]
    fn encode_inner<'a>(
        &mut self, meta: (Option<u64>, bool, Option<(u64, usize)>), headers: HeaderSlice<'a>, field_section_out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
        preplanned: Option<(&[u64], u64, u64)>,
    ) -> Result<usize, H3Error> {
        Ok(self.encode_inner_core(meta, headers, field_section_out, encoder_stream_out, preplanned, None)?.unwrap_or(0))
    }
    #[inline(never)]
    fn encode_inner_core<'a>(
        &mut self, (stream_id, framed, push_meta): (Option<u64>, bool, Option<(u64, usize)>), headers: HeaderSlice<'a>, field_section_out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
        preplanned: Option<(&[u64], u64, u64)>, mut fused: Option<FusedValFn<'a, '_>>,
    ) -> Result<Option<usize>, H3Error> {
        let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
        let tracking_full = stream_id.is_some() && (self.total_unacked_sections >= self.max_tracked_sections || st_len >= MAX_TRACKED_SECTIONS_PER_STREAM);
        let (can_insert, need_cap, max_ref_abs) = (!tracking_full && encoder_stream_out.is_some() && self.dynamic.capacity() > 0, self.needs_capacity_announcement(), self.max_ref_abs(st_max_ric));
        let static_only_path = tracking_full || (!can_insert && (self.dynamic.insert_count() == 0 || max_ref_abs <= self.dynamic.dropped_count()));
        if static_only_path {
            if let Some(f) = fused {
                for i in 0..headers.len() {
                    let (name, val, _) = headers.get(i);
                    if !f(Some((name, val)))? {
                        return Ok(None);
                    }
                }
                if !f(None)? {
                    return Ok(None);
                }
            }
            let fs_start = field_section_out.len();
            let w = if framed { write_framed_via_stack(push_meta, field_section_out, |sink| self.encode_static_only(headers, sink))? } else { self.encode_static_only(headers, field_section_out)? };
            if need_cap
                && let Some(enc_out) = encoder_stream_out
                && let Err(e) = self.ensure_capacity_announced(enc_out)
            {
                field_section_out.truncate(fs_start);
                return Err(e);
            }
            return Ok(Some(w));
        }
        let (eff_can_insert, eff_max_ref_abs, base, use_huff) = (can_insert && !static_only_path, if static_only_path { 0 } else { max_ref_abs }, self.dynamic.insert_count(), self.use_huffman);
        if eff_can_insert {
            self.flush_inline_refs();
        }
        let (mut sim_size, mut sim_dropped, mut sim_ic) = (self.dynamic.size(), self.dynamic.dropped_count(), base);
        let (mut body, mut enc_stage, mut stack_muts, mut stack_muts_len, mut heap_muts) = (StageBuf::new(PREFIX_RESERVE), StageBuf::new(0), [DynMut::None; 8], 0usize, Vec::<DynMut<'a>>::new());
        let mut push_mut = |m: DynMut<'a>| {
            if stack_muts_len < 8 {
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
                let val = p & PLAN_VAL_MASK;
                if (p & PLAN_STATIC_BIT) != 0 {
                    body.push_prefixed_int(val, 6, 0xc0);
                } else {
                    body.push_prefixed_int(base - val - 1, 6, 0x80);
                    push_ref(val);
                }
                continue;
            }
            let (name, value, raw_mode) = headers.get(i);
            if let Some(f) = fused.as_mut()
                && !f(Some((name, value)))?
            {
                return Ok(None);
            }
            let (mode, static_hit) = (effective_indexing_mode(name, raw_mode), static_lookup(name, value));
            if mode == IndexingMode::Indexed {
                if let Some((s, true)) = static_hit {
                    body.push_prefixed_int(s as u64, 6, 0xc0);
                    continue;
                }
                let pair_hash = seeded_hash_pair(self.dynamic.hash_seed(), name, value);
                if let Some(mut abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, eff_max_ref_abs).filter(|&a| a >= sim_dropped) {
                    if eff_can_insert && self.dynamic.is_draining(abs) && sim_ic < eff_max_ref_abs {
                        let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                        if esz * 2 <= self.dynamic.capacity() && self.dynamic.sim_evict(esz, &mut sim_size, &mut sim_dropped, min_ref.min(abs)) {
                            let (na, rel_idx) = (sim_ic, sim_ic - abs - 1);
                            sim_ic += 1;
                            enc_stage.push_prefixed_int(rel_idx, 5, 0x00);
                            push_mut(DynMut::Dup(rel_idx));
                            abs = na;
                        }
                    }
                    (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                    push_ref(abs);
                    if abs < base {
                        body.push_prefixed_int(base - abs - 1, 6, 0x80);
                    } else {
                        body.push_prefixed_int(abs - base, 4, 0x10);
                    }
                    continue;
                }
                if eff_can_insert {
                    let (entry_size, mut try_size, mut try_drop) = (name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD), sim_size, sim_dropped);
                    if self.dynamic.sim_evict(entry_size, &mut try_size, &mut try_drop, min_ref) {
                        let (name_hash, need_admit) =
                            (hash_bytes_wy::<false>(name, self.dynamic.hash_seed()), !pp_slice.is_empty() && (try_drop > sim_dropped || try_size.saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3)));
                        let dyn_name = self.dynamic.find_name_fast_hashed(name_hash, name, u64::MAX);
                        if !need_admit || self.check_dyn_admit(pair_hash) {
                            let dyn_rel = if static_hit.is_none() { dyn_name.filter(|&na| na >= try_drop).and_then(|na| sim_ic.checked_sub(na + 1)) } else { None };
                            (sim_size, sim_dropped) = (try_size, try_drop);
                            let abs = sim_ic;
                            sim_ic += 1;
                            if let Some((s, _)) = static_hit {
                                enc_stage.push_prefixed_int(s as u64, 6, 0xc0);
                                enc_stage.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
                            } else if let Some(rel) = dyn_rel {
                                enc_stage.push_prefixed_int(rel, 6, 0x80);
                                enc_stage.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
                            } else {
                                enc_stage.push_str_prefixed(name, (5, 0x20, 0x40), use_huff);
                                enc_stage.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
                            }
                            push_mut(DynMut::Insert(name, value, pair_hash, name_hash));
                            if abs < eff_max_ref_abs {
                                (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                                push_ref(abs);
                                body.push_prefixed_int(abs - base, 4, 0x10);
                                continue;
                            }
                        }
                    }
                }
            }
            let never = mode == IndexingMode::NeverIndexed;
            if let Some((s, _)) = static_hit {
                body.push_prefixed_int(s as u64, 4, if never { 0x70 } else { 0x50 });
            } else if let Some(abs) = self.dynamic.find_name_fast(name, eff_max_ref_abs).filter(|&a| a >= sim_dropped) {
                (ric, min_ref) = (ric.max(abs + 1), min_ref.min(abs));
                push_ref(abs);
                body.push_prefixed_int(base - abs - 1, 4, if never { 0x60 } else { 0x40 });
            } else {
                let seed = self.dynamic.hash_seed();
                let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
                let cseed = cache.seed;
                let _ = push_lit_name(cseed, cache.name_slots_mut(), &mut body, name, never, use_huff);
            }
            body.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
        }
        if let Some(f) = fused
            && !f(None)?
        {
            return Ok(None);
        }
        let fs_start = field_section_out.len();
        let written = self.finish_encode_inner_frame(&mut body, (ric, base), (framed, push_meta), field_section_out)?;
        if let Err(e) = self.commit_encode_inner_muts(need_cap, encoder_stream_out, &enc_stage, &stack_muts[..stack_muts_len], heap_muts) {
            field_section_out.truncate(fs_start);
            return Err(e);
        }
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            let mut sec = sec_refs.unwrap_or_else(|| SectionRef::new(ric));
            sec.ric = ric;
            self.commit_pending(Some(PendingSectionRefs { stream_id: sid, ric, sec }));
        }
        Ok(Some(written))
    }
    #[cold]
    #[inline(never)]
    fn finish_encode_inner_frame(&self, body: &mut StageBuf, (ric, base): (u64, u64), (framed, push_meta): (bool, Option<(u64, usize)>), field_section_out: &mut dyn ByteSink) -> Result<usize, H3Error> {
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
        let (pfx, payload) = (&pfx_buf[..pfx_len], body.payload_from(PREFIX_RESERVE));
        let fs_len = pfx_len + payload.len();
        if push_meta.is_none() && body.spilled.is_empty() && pfx_len + if framed { 3 } else { 0 } <= PREFIX_RESERVE && (!framed || fs_len <= 16_383) {
            let pstart = PREFIX_RESERVE - pfx_len;
            body.stack[pstart..PREFIX_RESERVE].copy_from_slice(pfx);
            let start = if framed { prepend_headers_prefix(&mut body.stack, pstart, fs_len) } else { pstart };
            field_section_out.try_extend_from_slice(&body.stack[start..body.pos]).map_err(H3Error::from)?;
            return Ok(body.pos - start);
        }
        if let Some((push_id, max_payload)) = push_meta {
            let payload_len = crate::varint::varint_len(push_id).ok_or(H3Error::VarIntOverflow)?.saturating_add(fs_len);
            bail_if!(payload_len > max_payload, H3Error::FrameTooLarge);
            return crate::write_atomic(field_section_out, |o| {
                H3FrameHeader { frame_type: H3FrameType::PushPromise, length: payload_len as u64 }.encode(o)?;
                crate::varint::encode_varint_vec(push_id, o)?;
                o.try_extend_from_slice(pfx)?;
                o.try_extend_from_slice(payload)?;
                Ok::<(), H3Error>(())
            });
        }
        crate::write_atomic(field_section_out, |o| {
            if framed {
                H3FrameHeader { frame_type: H3FrameType::Headers, length: fs_len as u64 }.encode(o)?;
            }
            o.try_extend_from_slice(pfx)?;
            o.try_extend_from_slice(payload)?;
            Ok::<(), H3Error>(())
        })
    }
    #[cold]
    #[inline(never)]
    fn commit_encode_inner_muts(&mut self, need_cap: bool, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, enc_stage: &StageBuf, stack_muts: &[DynMut<'_>], heap_muts: Vec<DynMut<'_>>) -> Result<(), H3Error> {
        let emit_cap = need_cap && (!stack_muts.is_empty() || self.dynamic.capacity() < self.announced_capacity);
        if let Some(enc_out) = encoder_stream_out
            && (emit_cap || !stack_muts.is_empty())
        {
            let enc_start = enc_out.len();
            if emit_cap {
                encode_encoder_instruction_into(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, enc_out)?;
            }
            if !stack_muts.is_empty()
                && let Err(e) = enc_out.try_extend_from_slice(enc_stage.payload_from(0)).map_err(H3Error::from)
            {
                enc_out.truncate(enc_start);
                return Err(e);
            }
            if emit_cap {
                self.announced_capacity = self.dynamic.capacity();
                self.invalidate_dyn_sec();
            }
            if !stack_muts.is_empty() {
                self.invalidate_dyn_sec();
                for m in stack_muts.iter().copied().chain(heap_muts) {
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
        Ok(())
    }
}
