//! Transactional RFC 9204 QPACK encoder with RAII rollback, sensitive-header enforcement, and zero-copy single-pass staging.

use crate::{
    error::H3Error,
    frame::{H3FrameHeader, H3FrameType},
    qpack::{
        drain_decoder_stream, encode_encoder_instruction_into, encode_prefixed_int_into, encode_required_insert_count, seeded_hash_pair, seeded_hash_pair_and_name, static_lookup, IndexingMode, QpackDecoderInstruction,
        QpackDynamicTable, QpackEncoderInstruction, QPACK_ENTRY_OVERHEAD, STATIC_SENSITIVE_MASK,
    },
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};
use marbhttp_header_secure::{
    _swar::{copy_lower_ascii_swar, has_ascii_upper, hash_bytes_wy},
    binary_http::{as_dyn_sink, copy_short_inline, encode_string_prefixed, eq_bytes_eqlen, eq_diff_eqlen, is_sensitive_header, push_str_slice, IntMap, Lru4ArenaSlot, Lru4SectionArena, StageBuf},
    ByteSink, HeaderMap, SliceSink,
};
const DEFAULT_MAX_TRACKED_SECTIONS: usize = 4096;
const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4;
const INLINE_SECTION_REFS: usize = 8;
const INLINE_STREAMS: usize = 16;
const WARM_MAX_HEADERS: usize = 64;
const LIT_NAME_SLOTS: usize = 8;
const LIT_NAME_MAX: usize = 24;
const LIT_NAME_WIRE_MAX: usize = 28;
const SEC_KV_VAL_MAX: usize = 192;
const ENC_SEC_SETS: usize = 4;
const ENC_SEC_SLOTS: usize = ENC_SEC_SETS * 4;
const DYN_ENC_SEC_SLOTS: usize = ENC_SEC_SLOTS;
const DYN_ENC_WIRE_MAX: usize = 256;
const DYN_ENC_POOL_MAX: usize = 8_192;
const DYN_ENC_META_MAX: usize = 256;
const DYN_ENC_REFS_MAX: usize = 16;
const SEC_KV_HDR_MAX: usize = 24;
pub(crate) const ENC_SEC_HDR_MAX: usize = 32;
const ENC_SEC_WIRE_MAX: usize = 2048;
const ENC_SEC_KV_MAX: usize = 4096;
const ENC_SEC_POOL_MAX: usize = 8_192;
const ENC_SEC_META_MAX: usize = 256;
const ENC_TPL_WIRE_MAX: usize = 512;
const TPL_SLOTS: usize = 4;
const TPL_VAR_NONE: u8 = 0;
pub(crate) const TPL_VAR_REG: u8 = 1;
pub(crate) const TPL_VAR_PATH: u8 = 2;
const TPL_VAR_NEVER: u8 = 1;
const TPL_VAR_STATIC_EXACT: u8 = 2;
const TPL_VAR_NO_DYN_EXACT: u8 = 4;
const DYN_TPL_WIRE_MAX: usize = 64;
const DYN_TPL_BUF_LEN: usize = 256;
const SEC_KV_USABLE: usize = 512;
const STAGE_BUF_LEN: usize = 512;
const STAGE_FLUSH_LIM: usize = 448;
const PREFIX_RESERVE: usize = 24;
const VAL_WIRE_SETS: usize = 64;
const VAL_WIRE_WAYS: usize = 4;
const VAL_WIRE_MAX: usize = 30;
const VAL_WIRE_ENC_MAX: usize = 31;
const PLAN_STATIC_BIT: u64 = 1u64 << 60;
const PLAN_VAL_MASK: u64 = (1u64 << 59) - 1;
type DynTplOutcome<R> = Option<Result<Result<(usize, R), H3Error>, ()>>;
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
pub(crate) fn for_each_header_map_entry<'a>(prefix: &[(&'a [u8], &'a [u8])], headers: &'a HeaderMap, (skip_host, skip_protocol): (bool, bool), mut emit: impl FnMut(&[u8], &'a [u8], IndexingMode)) {
    let all_lower = headers._all_custom_names_lowercase();
    let mut lower_heap = Vec::new();
    for &(k, v) in prefix {
        emit(k, v, IndexingMode::Indexed);
    }
    for (name, value, known, sensitive) in headers._iter_outbound() {
        if marbhttp_header_secure::binary_http::should_skip_head_entry(skip_host, skip_protocol, name, known) {
            continue;
        }
        let mode = if sensitive { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
        if known.is_none() && !all_lower && has_ascii_upper(name) {
            with_lowered_header_name(name, &mut lower_heap, |lower| emit(lower, value, mode));
        } else {
            emit(name, value, mode);
        }
    }
}
#[inline]
pub(crate) fn with_header_map_stack<R>(prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), on_packed: impl FnOnce(&[(&[u8], &[u8])], u32) -> R) -> Option<R> {
    if prefix.len() > ENC_SEC_HDR_MAX {
        return None;
    }
    let all_lower = headers._all_custom_names_lowercase();
    let mut stack_pairs = [(&[][..], &[][..]); ENC_SEC_HDR_MAX];
    let mut lower_buf = [0u8; 256];
    let mut lower_spans = [(0u16, 0u16); ENC_SEC_HDR_MAX];
    let (mut n, mut lower_len, mut sens_mask) = (prefix.len(), 0usize, 0u32);
    stack_pairs[..n].copy_from_slice(prefix);
    for (name, value, known, sensitive) in headers._iter_outbound() {
        if marbhttp_header_secure::binary_http::should_skip_head_entry(skip_host, skip_protocol, name, known) {
            continue;
        }
        if n >= ENC_SEC_HDR_MAX {
            return None;
        }
        if known.is_none() && !all_lower && has_ascii_upper(name) {
            let end = lower_len.saturating_add(name.len());
            if end > lower_buf.len() {
                return None;
            }
            copy_lower_ascii_swar(&mut lower_buf[lower_len..end], name);
            lower_spans[n] = (lower_len as u16, end as u16);
            lower_len = end;
            stack_pairs[n] = (&[], value);
        } else {
            stack_pairs[n] = (name, value);
        }
        if sensitive {
            sens_mask |= 1u32 << n;
        }
        n += 1;
    }
    if lower_len != 0 {
        for i in prefix.len()..n {
            let (s, e) = lower_spans[i];
            if e != 0 {
                stack_pairs[i].0 = &lower_buf[s as usize..e as usize];
            }
        }
    }
    Some(on_packed(&stack_pairs[..n], sens_mask))
}
#[inline(always)]
const fn raw_mode_for(sens_mask: u32, idx: usize) -> IndexingMode {
    if sens_mask != 0 && idx < 32 && ((sens_mask >> idx) & 1) != 0 {
        IndexingMode::NeverIndexed
    } else {
        IndexingMode::Indexed
    }
}
#[inline(always)]
fn record_dyn_ref_rel(val: u64, rel: u64, min_abs: &mut u64, ref_rels: &mut [u8; DYN_ENC_REFS_MAX], refs_len: &mut u8, refs_ok: &mut bool) {
    *min_abs = (*min_abs).min(val);
    if (*refs_len as usize) < DYN_ENC_REFS_MAX && rel < 191 {
        ref_rels[*refs_len as usize] = rel as u8;
        *refs_len += 1;
    } else {
        *refs_ok = false;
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
type StaticStepFn<'a, 'b> = &'b mut dyn FnMut(&'a [u8], &'a [u8]) -> Result<bool, H3Error>;

#[derive(Clone, Copy)]
enum HeaderSlice<'a> {
    Pairs(&'a [(&'a [u8], &'a [u8])], u32),
    Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]),
}
impl<'a> HeaderSlice<'a> {
    #[inline(always)]
    const fn len(self) -> usize {
        match self {
            Self::Pairs(h, _) => h.len(),
            Self::Modes(h) => h.len(),
        }
    }
    #[inline(always)]
    fn get(self, i: usize) -> (&'a [u8], &'a [u8], IndexingMode) {
        match self {
            Self::Pairs(h, sens_mask) => (h[i].0, h[i].1, raw_mode_for(sens_mask, i)),
            Self::Modes(h) => h[i],
        }
    }
}
#[derive(Clone, Copy)]
enum DynMut<'a> {
    None,
    Dup(u64),
    Insert(&'a [u8], &'a [u8], u64, u64),
    InsertLowered(usize, usize, &'a [u8], u64, u64),
}
struct DynSimState<'a> {
    stream_id: Option<u64>,
    can_insert: bool,
    max_ref_abs: u64,
    has_preplanned: bool,
    base: u64,
    sim_size: usize,
    sim_dropped: u64,
    sim_ic: u64,
    ric: u64,
    min_ref: u64,
    body: StageBuf,
    enc_stage: StageBuf,
    stack_muts: [DynMut<'a>; 8],
    stack_muts_len: usize,
    heap_muts: Vec<DynMut<'a>>,
    sec_refs: Option<SectionRef>,
}
impl<'a> DynSimState<'a> {
    #[inline]
    fn new(dynamic: &QpackDynamicTable, (stream_id, can_insert, max_ref_abs, has_preplanned): (Option<u64>, bool, u64, bool), (ric, min_ref): (u64, u64)) -> Self {
        let base = dynamic.insert_count();
        Self {
            stream_id,
            can_insert,
            max_ref_abs,
            has_preplanned,
            base,
            sim_size: dynamic.size(),
            sim_dropped: dynamic.dropped_count(),
            sim_ic: base,
            ric,
            min_ref,
            body: StageBuf::new(PREFIX_RESERVE),
            enc_stage: StageBuf::new(0),
            stack_muts: [DynMut::None; 8],
            stack_muts_len: 0,
            heap_muts: Vec::new(),
            sec_refs: None,
        }
    }
    #[inline(always)]
    fn push_mut(&mut self, m: DynMut<'a>) {
        if self.stack_muts_len < 8 {
            self.stack_muts[self.stack_muts_len] = m;
            self.stack_muts_len += 1;
        } else {
            self.heap_muts.push(m);
        }
    }
    #[inline(always)]
    fn record_ref(&mut self, abs: u64) {
        self.ric = self.ric.max(abs + 1);
        self.min_ref = self.min_ref.min(abs);
        if self.stream_id.is_some() {
            self.sec_refs.get_or_insert_with(|| SectionRef::new(0)).push(abs);
        }
    }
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
            (self.inline_refs[l], self.inline_len) = (abs, (l + 1) as u8);
        } else {
            self.extra_refs.push(abs);
        }
    }
    #[inline(always)]
    fn from_refs(ric: u64, refs: impl IntoIterator<Item = u64>) -> Self {
        let mut sec = Self::new(ric);
        refs.into_iter().for_each(|abs| sec.push(abs));
        sec
    }
    #[inline(always)]
    fn apply_refs(&self, d: &mut QpackDynamicTable, add: bool) {
        for &a in self.inline_refs[..self.inline_len as usize].iter().chain(self.extra_refs.iter()) {
            if add {
                d.add_ref(a);
            } else {
                d.release_ref(a);
            }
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
        self.first = self.more.pop_front();
        Some(sec)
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
    bytes: Box<[u8]>,
}
trait EncSlotExtra: Copy {
    const EMPTY: Self;
}
#[derive(Clone, Copy, Debug)]
struct StaticEncExtra {
    sens_mask: u32,
    use_huff: bool,
}
impl EncSlotExtra for StaticEncExtra {
    const EMPTY: Self = Self { sens_mask: 0, use_huff: false };
}
#[derive(Clone, Copy, Debug)]
struct DynSecRefs {
    ref_abs: [u64; INLINE_SECTION_REFS],
    ref_rels: [u8; DYN_ENC_REFS_MAX],
}
#[derive(Clone, Copy, Debug)]
struct DynEncExtra {
    ric: u64,
    sens_mask: u32,
    min_abs_delta: u16,
    refs_len: u8,
}
impl DynEncExtra {
    #[inline(always)]
    const fn min_abs(&self) -> u64 {
        if self.ric == 0 {
            u64::MAX
        } else {
            self.ric.saturating_sub(self.min_abs_delta as u64)
        }
    }
}
impl EncSlotExtra for DynEncExtra {
    const EMPTY: Self = Self { ric: 0, sens_mask: 0, min_abs_delta: 0, refs_len: 0 };
}
#[derive(Clone, Copy, Debug)]
struct EncSecSlot<E: EncSlotExtra = StaticEncExtra> {
    sig: u64,
    kv_off: u32,
    wire_off: u32,
    meta_off: u16,
    wire_len: u16,
    hdr_len: u8,
    hdr_pfx_len: u8,
    valid: bool,
    out_meta: OutboundMeta,
    extra: E,
}
#[inline(always)]
fn pooled_kv_matches(buf: &[u8], kv_meta: &[u32], (kv_off, wire_off, meta_off): (usize, usize, usize), headers: &[(&[u8], &[u8])]) -> bool {
    let Some(mut rest) = buf.get(kv_off..wire_off) else {
        return false;
    };
    let Some(metas) = kv_meta.get(meta_off..meta_off + headers.len()) else {
        return false;
    };
    if let (Some(&lm), Some(&(ln, lv))) = (metas.last(), headers.last()) {
        let (lo, lnlu, lvlu) = ((lm >> 20) as usize, ((lm >> 12) & 0xff) as usize, (lm & 0xfff) as usize);
        if ((ln.len() ^ lnlu) | (lv.len() ^ lvlu)) != 0 {
            return false;
        }
        let Some(lpair) = rest.get(lo..lo + lnlu + lvlu) else {
            return false;
        };
        let (lsn, lsv) = lpair.split_at(lnlu);
        if (eq_diff_eqlen::<false>(lsn, ln) | eq_diff_eqlen::<true>(lsv, lv)) != 0 {
            return false;
        }
        rest = &rest[..lo];
    }
    for (&m, &(name, val)) in metas[..metas.len().saturating_sub(1)].iter().zip(headers) {
        let (nlu, vlu) = (((m >> 12) & 0xff) as usize, (m & 0xfff) as usize);
        if ((name.len() ^ nlu) | (val.len() ^ vlu)) != 0 {
            return false;
        }
        let Some((pair, next)) = rest.split_at_checked(nlu + vlu) else {
            return false;
        };
        rest = next;
        let (sn, sv) = pair.split_at(nlu);
        if (eq_diff_eqlen::<false>(sn, name) | eq_diff_eqlen::<true>(sv, val)) != 0 {
            return false;
        }
    }
    true
}
impl<E: EncSlotExtra> Lru4ArenaSlot for EncSecSlot<E> {
    const EMPTY: Self = Self { sig: 0, kv_off: 0, wire_off: 0, meta_off: 0, wire_len: 0, hdr_len: 0, hdr_pfx_len: 0, valid: false, out_meta: OutboundMeta::NONE, extra: E::EMPTY };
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
#[cold]
#[inline(never)]
fn validate_enc_sec_kv(headers: &[(&[u8], &[u8])], wire: &[u8], max_wire: usize) -> Option<(usize, [u8; 3], usize)> {
    if headers.is_empty() || headers.len() > ENC_SEC_HDR_MAX || wire.len() < 2 || wire.len() > max_wire {
        return None;
    }
    let mut kv_len = 0usize;
    for &(n, v) in headers {
        if n.len() > 255 || v.len() > 4095 {
            return None;
        }
        kv_len = kv_len.saturating_add(n.len()).saturating_add(v.len());
        if kv_len > ENC_SEC_KV_MAX {
            return None;
        }
    }
    let mut hdr = [0u8; 3];
    let hs = write_headers_prefix(wire.len(), &mut hdr);
    Some((kv_len + hs + wire.len(), hdr, hs))
}
trait EncSecArenaExt<E: EncSlotExtra> {
    fn kv_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])]) -> bool;
    fn wire_slice(&self, slot: &EncSecSlot<E>, framed: bool) -> &[u8];
    fn pack_enc_slot(&mut self, loc_sig: (usize, usize, Option<usize>, u64), headers: &[(&[u8], &[u8])], wire_info: (&[u8; 3], usize, &[u8]), meta_extra: (OutboundMeta, E), limits: (usize, usize, usize)) -> bool;
}
impl<E: EncSlotExtra, const SETS: usize, const SLOTS: usize> EncSecArenaExt<E> for Lru4SectionArena<EncSecSlot<E>, u32, SETS, SLOTS> {
    #[inline(always)]
    fn kv_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])]) -> bool {
        pooled_kv_matches(&self.buf, &self.aux, (slot.kv_off as usize, slot.wire_off as usize, slot.meta_off as usize), headers)
    }
    #[inline(always)]
    fn wire_slice(&self, slot: &EncSecSlot<E>, framed: bool) -> &[u8] {
        let w0 = slot.wire_off as usize;
        if framed {
            &self.buf[w0..w0 + (slot.hdr_pfx_len as usize) + (slot.wire_len as usize)]
        } else {
            let start = w0 + (slot.hdr_pfx_len as usize);
            &self.buf[start..start + (slot.wire_len as usize)]
        }
    }
    #[cold]
    #[inline(never)]
    fn pack_enc_slot(
        &mut self, (set, victim, existing_ord, sig): (usize, usize, Option<usize>, u64), headers: &[(&[u8], &[u8])], (hdr, hs, wire): (&[u8; 3], usize, &[u8]), (out_meta, extra): (OutboundMeta, E),
        (need_bytes, max_pool, max_meta): (usize, usize, usize),
    ) -> bool {
        if !self.ensure_space(victim, need_bytes, headers.len(), max_pool, max_meta) {
            return false;
        }
        let (meta_off, kv_off) = (self.aux.len() as u16, self.buf.len() as u32);
        let mut rel = 0usize;
        for &(n, v) in headers {
            self.aux.push(((rel as u32) << 20) | ((n.len() as u32) << 12) | (v.len() as u32));
            self.buf.extend_from_slice(n);
            self.buf.extend_from_slice(v);
            rel += n.len() + v.len();
        }
        let wire_off = self.buf.len() as u32;
        self.buf.extend_from_slice(&hdr[..hs]);
        self.buf.extend_from_slice(wire);
        self.slots[victim] = EncSecSlot { sig, kv_off, wire_off, meta_off, wire_len: wire.len() as u16, hdr_len: headers.len() as u8, hdr_pfx_len: hs as u8, valid: true, out_meta, extra };
        if let Some(ord) = existing_ord {
            self.promote(set, ord);
        } else {
            self.promote_victim(set);
        }
        self.set_tag(victim, sig);
        true
    }
}
#[inline(always)]
fn probe_lru4_set<S: Lru4ArenaSlot, A: Copy, const SETS: usize, const SLOTS: usize>(arena: &Lru4SectionArena<S, A, SETS, SLOTS>, sig: u64, mut matches: impl FnMut(&S) -> bool) -> Option<(usize, usize, usize)> {
    let (set, tag) = (Lru4SectionArena::<S, A, SETS, SLOTS>::set_of(sig), Lru4SectionArena::<S, A, SETS, SLOTS>::tag_of(sig));
    if !arena.has_tag_in_set(set, tag) {
        return None;
    }
    for ord in 0..4 {
        let idx = arena.slot_idx(set, ord);
        if arena.tags[idx] == tag && matches(&arena.slots[idx]) {
            return Some((set, ord, idx));
        }
    }
    None
}
#[derive(Clone, Debug)]
struct TplBase {
    valid: bool,
    pfx_hdr_len: u8,
    sfx_hdr_len: u8,
    var_name_len: u8,
    var_name_wire_len: u8,
    var_flags: u8,
    var_kind: u8,
    sens_mask: u32,
    fixed_max_val: u16,
    fixed_total_size: u64,
    out_meta: OutboundMeta,
    var_name: [u8; LIT_NAME_MAX],
    var_name_wire: [u8; LIT_NAME_WIRE_MAX],
    kv: SecKv,
}
impl TplBase {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self {
            valid: false,
            pfx_hdr_len: 0,
            sfx_hdr_len: 0,
            var_name_len: 0,
            var_name_wire_len: 0,
            var_flags: 0,
            var_kind: TPL_VAR_NONE,
            sens_mask: 0,
            fixed_max_val: 0,
            fixed_total_size: 0,
            out_meta: OutboundMeta::NONE,
            var_name: [0; LIT_NAME_MAX],
            var_name_wire: [0; LIT_NAME_WIRE_MAX],
            kv: SecKv::new(),
        }
    }
    #[inline(always)]
    fn matches_common(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, require_meta: bool) -> bool {
        let p = self.pfx_hdr_len as usize;
        self.valid
            && self.sens_mask == sens_mask
            && (!require_meta || (self.out_meta.valid && self.var_kind != TPL_VAR_NONE))
            && p + 1 + (self.sfx_hdr_len as usize) == headers.len()
            && (p == 0 || kv_matches_at(&self.kv, 0, &headers[..p]))
            && (p + 1 == headers.len() || kv_matches_at(&self.kv, p, &headers[p + 1..]))
    }
    #[inline(always)]
    fn matches_var_name(&self, name: &[u8]) -> bool {
        self.var_name_wire_len != 0 && (self.var_name_len as usize) == name.len() && eq_bytes_eqlen(&self.var_name[..name.len()], name)
    }
    #[inline]
    fn populate(&mut self, headers: &[(&[u8], &[u8])], var_idx: usize, sens_mask: u32, out_meta: OutboundMeta, (vnl, vnwl, var_flags): (u8, u8, u8)) {
        let (var_kind, fixed_total_size, fixed_max_val) = classify_tpl_var(headers, var_idx, out_meta);
        self.valid = true;
        self.pfx_hdr_len = var_idx as u8;
        self.sfx_hdr_len = (headers.len() - 1 - var_idx) as u8;
        self.var_name_len = vnl;
        self.var_name_wire_len = vnwl;
        self.var_flags = var_flags;
        self.var_kind = var_kind;
        self.sens_mask = sens_mask;
        self.fixed_max_val = fixed_max_val;
        self.fixed_total_size = fixed_total_size;
        self.out_meta = out_meta;
    }
}
#[inline]
fn classify_tpl_var(headers: &[(&[u8], &[u8])], var_idx: usize, out_meta: OutboundMeta) -> (u8, u64, u16) {
    if !out_meta.valid {
        return (TPL_VAR_NONE, 0, 0);
    }
    let (vn, vv) = headers[var_idx];
    let fixed_total_size = out_meta.total_size.saturating_sub((vn.len() as u64).saturating_add(vv.len() as u64).saturating_add(32));
    let fmv = headers[..var_idx].iter().chain(&headers[var_idx + 1..]).map(|(_, v)| v.len()).max().unwrap_or(0).min(u16::MAX as usize) as u16;
    let kind = if vn == b":path" && out_meta.is_client_req && !out_meta.is_trailers {
        TPL_VAR_PATH
    } else if !vn.is_empty() && vn[0] != b':' && !matches!(vn, b"host" | b"te" | b"content-length" | b"priority" | b"capsule-protocol") && !marbhttp_header_secure::binary_http::is_forbidden_header_name(vn) {
        TPL_VAR_REG
    } else {
        TPL_VAR_NONE
    };
    (kind, fixed_total_size, fmv)
}
#[derive(Clone, Debug)]
struct TemplateSlot<E> {
    base: TplBase,
    extra: E,
}
impl<E> core::ops::Deref for TemplateSlot<E> {
    type Target = TplBase;
    #[inline(always)]
    fn deref(&self) -> &TplBase {
        &self.base
    }
}
impl<E> core::ops::DerefMut for TemplateSlot<E> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut TplBase {
        &mut self.base
    }
}
trait TemplateSlotExtra: Sized {
    fn new_extra() -> Self;
}
#[derive(Clone, Debug)]
struct StaticTemplateExtra {
    use_huff: bool,
    pfx_wire_len: u16,
    sfx_wire_len: u16,
    last_var_hash: u64,
    wire: Box<[u8]>,
}
impl TemplateSlotExtra for StaticTemplateExtra {
    #[cold]
    #[inline(never)]
    fn new_extra() -> Self {
        Self { use_huff: false, pfx_wire_len: 0, sfx_wire_len: 0, last_var_hash: 0, wire: alloc::vec![0u8; ENC_TPL_WIRE_MAX].into_boxed_slice() }
    }
}
#[derive(Clone, Debug)]
struct TemplateSet<E> {
    last: u8,
    lru: [u8; TPL_SLOTS],
    slots: [TemplateSlot<E>; TPL_SLOTS],
}
impl<E: TemplateSlotExtra> TemplateSet<E> {
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self { last: 0, lru: [0, 1, 2, 3], slots: core::array::from_fn(|_| TemplateSlot { base: TplBase::new(), extra: E::new_extra() }) })
    }
    #[inline(always)]
    fn promote(&mut self, slot: usize) {
        let s = slot as u8;
        self.last = s;
        if let Some(pos) = self.lru.iter().position(|&x| x == s).filter(|&p| p != 0) {
            self.lru.copy_within(0..pos, 1);
            self.lru[0] = s;
        }
    }
    #[inline(always)]
    fn victim(&self) -> usize {
        self.slots.iter().position(|s| !s.valid).unwrap_or(self.lru[TPL_SLOTS - 1] as usize)
    }
    #[cold]
    #[inline(never)]
    fn find_and_promote_rest(&mut self, last_i: usize, mut matches: impl FnMut(&TemplateSlot<E>) -> bool) -> Option<usize> {
        for step in 1..TPL_SLOTS {
            let ti = (last_i + step) & (TPL_SLOTS - 1);
            if matches(&self.slots[ti]) {
                self.promote(ti);
                return Some(ti);
            }
        }
        None
    }
    #[inline(always)]
    fn find_and_promote(&mut self, mut matches: impl FnMut(&TemplateSlot<E>) -> bool) -> Option<usize> {
        let last_i = (self.last as usize) & (TPL_SLOTS - 1);
        if matches(&self.slots[last_i]) {
            return Some(last_i);
        }
        self.find_and_promote_rest(last_i, matches)
    }
}
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct ValWireSlot {
    val_len: u8,
    wire_len: u8,
    flags: u8,
    val: [u8; VAL_WIRE_MAX],
    wire: [u8; VAL_WIRE_ENC_MAX],
}
const _: () = assert!(core::mem::size_of::<ValWireSlot>() == 64);
impl ValWireSlot {
    const EMPTY: Self = Self { val_len: 0, wire_len: 0, flags: 0, val: [0; VAL_WIRE_MAX], wire: [0; VAL_WIRE_ENC_MAX] };
}
#[derive(Clone, Debug)]
struct ValWireTable {
    tags: [u64; VAL_WIRE_SETS],
    slots: Box<[ValWireSlot]>,
}
struct ValWireCache;
impl ValWireCache {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<ValWireTable> {
        Box::new(ValWireTable { tags: [0; VAL_WIRE_SETS], slots: crate::alloc_boxed_slice_cold(ValWireSlot::EMPTY, VAL_WIRE_SETS * VAL_WIRE_WAYS) })
    }
    #[inline(always)]
    fn set_idx_hashed(val_hash: u64, use_huff: bool) -> usize {
        ((val_hash ^ u64::from(use_huff)) & (VAL_WIRE_SETS as u64 - 1)) as usize
    }
    #[inline(always)]
    fn val_tag(vl: usize, val_hash: u64, use_huff: bool) -> u16 {
        ((vl as u16) << 8) | ((val_hash as u16) & 0xfe) | u16::from(use_huff)
    }
    #[cold]
    #[inline(never)]
    fn push_val_miss(cache: &mut Option<Box<ValWireTable>>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let start = *pos;
        if !push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff) {
            return false;
        }
        let (vl, wl) = (value.len(), *pos - start);
        if wl <= VAL_WIRE_ENC_MAX {
            let set_idx = Self::set_idx_hashed(val_hash, use_huff);
            let tbl = cache.get_or_insert_with(Self::alloc_boxed);
            let sbase = set_idx * VAL_WIRE_WAYS;
            let set = &mut tbl.slots[sbase..sbase + VAL_WIRE_WAYS];
            let victim = set.iter().position(|s| s.wire_len == 0).or_else(|| set.iter().position(|s| (s.flags & 2) == 0)).unwrap_or_else(|| {
                set.iter_mut().for_each(|s| s.flags &= !2);
                0
            });
            let s = &mut set[victim];
            s.val_len = vl as u8;
            s.wire_len = wl as u8;
            s.flags = u8::from(use_huff) | (((val_hash >> 32) as u8) & 0xfc);
            s.val[..vl].copy_from_slice(value);
            s.wire[..wl].copy_from_slice(&buf[start..*pos]);
            crate::swar_set_u16x4(&mut tbl.tags[set_idx], victim, Self::val_tag(vl, val_hash, use_huff));
        }
        true
    }
    #[inline]
    fn push_val_hashed(cache: &mut Option<Box<ValWireTable>>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let vl = value.len();
        if vl.wrapping_sub(1) < VAL_WIRE_MAX {
            if let Some(tbl) = cache.as_deref_mut() {
                let set_idx = Self::set_idx_hashed(val_hash, use_huff);
                let tag = Self::val_tag(vl, val_hash, use_huff);
                let mut m = crate::swar_match_u16x4(tbl.tags[set_idx], tag);
                while m != 0 {
                    let way = (m.trailing_zeros() >> 4) as usize;
                    m &= m - 1;
                    let s = &mut tbl.slots[set_idx * VAL_WIRE_WAYS + way];
                    if eq_bytes_eqlen(&s.val[..vl], value) {
                        if (s.flags & 2) == 0 {
                            s.flags |= 2;
                        }
                        let wl = s.wire_len as usize;
                        if *pos + wl > buf.len() {
                            return false;
                        }
                        if *pos + VAL_WIRE_ENC_MAX <= buf.len() {
                            buf[*pos..*pos + VAL_WIRE_ENC_MAX].copy_from_slice(&s.wire);
                        } else {
                            copy_short_inline(&mut buf[*pos..*pos + wl], &s.wire[..wl]);
                        }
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
type DynSecEntry = EncSecSlot<DynEncExtra>;
#[derive(Clone, Debug)]
struct DynamicTemplateExtra {
    dyn_base: u64,
    ric: u64,
    min_ref: u64,
    var_name_hash: u64,
    var_name_abs: u64,
    pfx_wire_len: u8,
    sfx_wire_len: u8,
    refs_len: u8,
    var_use_huff: bool,
    refs: [u64; SEC_KV_HDR_MAX],
    wire: [u8; DYN_TPL_WIRE_MAX],
}
impl TemplateSlotExtra for DynamicTemplateExtra {
    #[cold]
    #[inline(never)]
    fn new_extra() -> Self {
        Self {
            dyn_base: 0,
            ric: 0,
            min_ref: u64::MAX,
            var_name_hash: 0,
            var_name_abs: u64::MAX,
            pfx_wire_len: 0,
            sfx_wire_len: 0,
            refs_len: 0,
            var_use_huff: false,
            refs: [0; SEC_KV_HDR_MAX],
            wire: [0; DYN_TPL_WIRE_MAX],
        }
    }
}
#[inline(always)]
fn tpl_shape_bit(headers: &[(&[u8], &[u8])]) -> u32 {
    let Some(&(n0, v0)) = headers.first() else {
        return 0;
    };
    let (nl, _) = headers[headers.len() - 1];
    let h = (headers.len() as u32).wrapping_mul(7) ^ ((n0.len() as u32) << 3) ^ ((nl.len() as u32) << 1) ^ (v0.first().copied().unwrap_or(0) as u32) ^ (nl.first().copied().unwrap_or(0) as u32);
    1u32 << (h & 31)
}
#[inline(always)]
fn prefer_template_mask(mask: u32, headers: &[(&[u8], &[u8])]) -> bool {
    mask != 0 && (mask & tpl_shape_bit(headers)) != 0
}
#[inline(always)]
fn set_prefer_template_mask(mask: &mut u32, headers: &[(&[u8], &[u8])], is_tpl: bool) {
    let bit = tpl_shape_bit(headers);
    if is_tpl {
        *mask |= bit;
    } else {
        *mask &= !bit;
    }
}
#[derive(Clone, Debug)]
struct DynSecCache {
    drain_before: u64,
    mru_ric: u64,
    tpl_shape_mask: u32,
    last_slot: u8,
    tpl: Option<Box<TemplateSet<DynamicTemplateExtra>>>,
    arena: Lru4SectionArena<DynSecEntry, u32, ENC_SEC_SETS, DYN_ENC_SEC_SLOTS>,
    refs: Box<[DynSecRefs]>,
}
#[derive(Clone, Debug)]
struct EncodeLitCache {
    tpl_shape_mask: u32,
    tpl_staged_slot: u8,
    last_slot: u8,
    tpl: Option<Box<TemplateSet<StaticTemplateExtra>>>,
    seed: u64,
    stage: Box<[u8]>,
    arena: Lru4SectionArena<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>,
    name_slots: Option<Box<[LitNameSlot]>>,
}
impl SecKv {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self { meta: [(0, 0, 0); SEC_KV_HDR_MAX], bytes: alloc::vec![0u8; ENC_SEC_KV_MAX].into_boxed_slice() }
    }
}
impl EncodeLitCache {
    const EMPTY_NAME: LitNameSlot = LitNameSlot { tag: 0, wire_len: 0, name_len: 0, name: [0; LIT_NAME_MAX], wire: [0; LIT_NAME_WIRE_MAX] };
    #[inline(always)]
    fn alloc_boxed(seed: u64) -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            seed,
            tpl_shape_mask: 0,
            tpl_staged_slot: u8::MAX,
            last_slot: 0,
            arena: Lru4SectionArena::new(),
            name_slots: None,
            stage: alloc::vec![0u8; STAGE_BUF_LEN].into_boxed_slice(),
            tpl: None,
        })
    }
    #[inline(always)]
    fn name_slots_mut(&mut self) -> &mut [LitNameSlot] {
        self.name_slots.get_or_insert_with(|| crate::alloc_boxed_slice_cold(Self::EMPTY_NAME, LIT_NAME_SLOTS))
    }
    #[inline(always)]
    fn probe_set(&self, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, require_out_meta: bool) -> Option<(usize, usize, usize)> {
        probe_lru4_set(&self.arena, sig, |sec| {
            sec.valid
                && (!require_out_meta || sec.out_meta.valid)
                && sec.sig == sig
                && sec.extra.sens_mask == sens_mask
                && (sec.hdr_len as usize) == headers.len()
                && sec.extra.use_huff == use_huff
                && self.arena.kv_matches(sec, headers)
        })
    }
    #[cold]
    #[inline(never)]
    fn store_section(&mut self, sig: u64, headers: &[(&[u8], &[u8])], extra: StaticEncExtra, wire: Option<&[u8]>, stage_range: (usize, usize), out_meta: OutboundMeta) {
        let Some(wire) = wire.or_else(|| self.stage.get(stage_range.0..stage_range.1)) else {
            return;
        };
        let Some((need_bytes, hdr, hs)) = validate_enc_sec_kv(headers, wire, ENC_SEC_WIRE_MAX) else {
            return;
        };
        let set = Lru4SectionArena::<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>::set_of(sig);
        let victim = self.arena.victim_idx(set);
        if self.arena.pack_enc_slot((set, victim, None, sig), headers, (&hdr, hs, wire), (out_meta, extra), (need_bytes, ENC_SEC_POOL_MAX, ENC_SEC_META_MAX)) {
            self.last_slot = victim as u8;
        }
    }
}
impl DynSecCache {
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            drain_before: 0,
            mru_ric: 0,
            tpl_shape_mask: 0,
            last_slot: 0,
            tpl: None,
            refs: crate::alloc_boxed_slice_cold(DynSecRefs { ref_abs: [0; INLINE_SECTION_REFS], ref_rels: [0; DYN_ENC_REFS_MAX] }, DYN_ENC_SEC_SLOTS),
            arena: Lru4SectionArena::new(),
        })
    }
    #[inline(always)]
    fn set_mru(&mut self, idx: usize) {
        self.last_slot = idx as u8;
        self.mru_ric = self.arena.slots[idx].extra.ric;
    }
    #[inline(always)]
    fn lookup_mru(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, drain_before: u64, require_meta: bool) -> Option<usize> {
        let idx = (self.last_slot as usize) & (DYN_ENC_SEC_SLOTS - 1);
        let ds = &self.arena.slots[idx];
        (ds.valid && (!require_meta || ds.out_meta.valid) && ds.extra.sens_mask == sens_mask && (ds.hdr_len as usize) == headers.len() && ds.extra.min_abs() >= drain_before && self.arena.kv_matches(ds, headers))
            .then_some(idx)
    }
    #[inline(always)]
    fn probe_set(&self, sig: u64, headers: &[(&[u8], &[u8])], (sens_mask, drain_before, max_abs, require_out_meta): (u32, u64, u64, bool)) -> Option<(usize, usize, usize)> {
        probe_lru4_set(&self.arena, sig, |ds| {
            ds.valid
                && (!require_out_meta || ds.out_meta.valid)
                && ds.sig == sig
                && ds.extra.sens_mask == sens_mask
                && (ds.hdr_len as usize) == headers.len()
                && ds.extra.min_abs() >= drain_before
                && (ds.extra.ric == 0 || ds.extra.ric <= max_abs)
                && self.arena.kv_matches(ds, headers)
        })
    }
    #[cold]
    #[inline(never)]
    fn store(
        &mut self, sig: u64, headers: &[(&[u8], &[u8])], wire: &[u8], (ric, min_abs, sens_mask, ref_rels, ref_abs, refs_len): (u64, u64, u32, [u8; DYN_ENC_REFS_MAX], [u64; INLINE_SECTION_REFS], u8),
        out_meta: OutboundMeta,
    ) {
        let Some((need_bytes, hdr, hs)) = validate_enc_sec_kv(headers, wire, DYN_ENC_WIRE_MAX) else {
            return;
        };
        let set = Lru4SectionArena::<DynSecEntry, u32, ENC_SEC_SETS, DYN_ENC_SEC_SLOTS>::set_of(sig);
        let (victim, existing_ord) = match probe_lru4_set(&self.arena, sig, |e| e.valid && e.sig == sig && e.extra.sens_mask == sens_mask && (e.hdr_len as usize) == headers.len() && self.arena.kv_matches(e, headers)) {
            Some((_, ord, idx)) => (idx, Some(ord)),
            None => (self.arena.victim_idx(set), None),
        };
        let min_abs_delta = if ric == 0 {
            0u16
        } else {
            let delta = ric.saturating_sub(min_abs);
            if delta > (u16::MAX as u64) {
                return;
            }
            delta as u16
        };
        if self.arena.pack_enc_slot((set, victim, existing_ord, sig), headers, (&hdr, hs, wire), (out_meta, DynEncExtra { ric, sens_mask, min_abs_delta, refs_len }), (need_bytes, DYN_ENC_POOL_MAX, DYN_ENC_META_MAX)) {
            self.refs[victim] = DynSecRefs { ref_abs, ref_rels };
            self.set_mru(victim);
            set_prefer_template_mask(&mut self.tpl_shape_mask, headers, false);
        }
    }
}
#[inline(always)]
fn store_kv_split(kv: &mut SecKv, pfx: &[(&[u8], &[u8])], sfx: &[(&[u8], &[u8])]) -> bool {
    if pfx.len() + sfx.len() > SEC_KV_HDR_MAX {
        return false;
    }
    let mut off = 0usize;
    for (m, &(n, v)) in kv.meta.iter_mut().zip(pfx.iter().chain(sfx.iter())) {
        if n.len().wrapping_sub(1) >= LIT_NAME_MAX || v.len().wrapping_sub(1) >= SEC_KV_VAL_MAX || off + n.len() + v.len() > SEC_KV_USABLE {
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
fn kv_matches_at(kv: &SecKv, start_idx: usize, headers: &[(&[u8], &[u8])]) -> bool {
    let Some(metas) = kv.meta.get(start_idx..start_idx + headers.len()) else {
        return false;
    };
    let mut diff = 0u64;
    for (&(o, nl, vl), &(name, value)) in metas.iter().zip(headers) {
        let (o, nlu, vlu) = (o as usize, nl as usize, vl as usize);
        if name.len() != nlu || value.len() != vlu {
            return false;
        }
        let Some(pair) = kv.bytes.get(o..o + nlu + vlu) else {
            return false;
        };
        let (sn, sv) = pair.split_at(nlu);
        diff |= eq_diff_eqlen::<false>(sn, name) | eq_diff_eqlen::<true>(sv, value);
    }
    diff == 0
}
#[inline]
fn lookup_or_encode_lit_name<'a>(seed: u64, name_slots: &'a mut [LitNameSlot], name: &[u8], never: bool, use_huff: bool) -> Option<&'a [u8]> {
    let nl = name.len();
    if nl.wrapping_sub(1) >= LIT_NAME_MAX {
        return None;
    }
    let idx = (hash_bytes_wy::<false>(name, seed) >> 61) as usize;
    let tag = (nl as u16) | (u16::from(never) << 8) | (u16::from(use_huff) << 9) | 0x8000;
    let s = &mut name_slots[idx];
    if s.tag == tag && eq_bytes_eqlen(&s.name[..nl], name) {
        return Some(&s.wire[..s.wire_len as usize]);
    }
    let mut wl = 0usize;
    if !push_str_slice(&mut s.wire, &mut wl, name, (7, 0x08, if never { 0x30 } else { 0x20 }), use_huff) {
        s.tag = 0;
        return None;
    }
    (s.tag, s.wire_len, s.name_len) = (tag, wl as u8, nl as u8);
    s.name[..nl].copy_from_slice(name);
    Some(&s.wire[..wl])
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
fn push_str_buf(buf: &mut [u8], pos: &mut usize, out: &mut dyn ByteSink, input: &[u8], (prefix_bits, h_bit, pfx): (u8, u8, u8), use_huff: bool) -> Result<bool, H3Error> {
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
    let mut hdr = [0u8; 3];
    let n = write_headers_prefix(len, &mut hdr);
    let start = payload_start - n;
    buf[start..payload_start].copy_from_slice(&hdr[..n]);
    start
}
#[inline(always)]
fn maybe_framed(framed: bool, push_meta: Option<(u64, usize)>, out: &mut dyn ByteSink, mut encode: impl FnMut(&mut dyn ByteSink) -> Result<usize, H3Error>) -> Result<usize, H3Error> {
    if framed {
        write_framed_via_stack(push_meta, out, encode)
    } else {
        encode(out)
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
    if n <= 16_383
        && let Some((stack, pos)) = stage.inline_slice_mut()
    {
        let start = prepend_headers_prefix(stack, 3, n);
        out.try_extend_from_slice(&stack[start..pos]).map_err(H3Error::from)?;
        return Ok(pos - start);
    }
    crate::frame::encode_h3_frame(&crate::frame::H3Frame::Headers { encoded_field_section: stage.payload_from(3) }, out)
}
type FusedValFn<'a, 'b> = &'b mut dyn FnMut(Option<(&'a [u8], &'a [u8])>) -> Result<bool, H3Error>;
#[derive(Clone, Debug)]
struct EncoderRefState {
    stream_refs: IntMap<StreamRefState>,
    ric_buckets: BTreeMap<u64, u64>,
    min_blocked_ric: u64,
}
#[derive(Clone, Copy, Debug)]
struct InlineStreamSlot {
    sid: u64,
    ric: u64,
    refs: [u64; INLINE_SECTION_REFS],
    refs_len: u8,
    count: u8,
    committed_count: u8,
    lazy_slot: u8,
}
impl InlineStreamSlot {
    const EMPTY: Self = Self { sid: u64::MAX, ric: 0, refs: [0; INLINE_SECTION_REFS], refs_len: 0, count: 0, committed_count: 0, lazy_slot: u8::MAX };
    #[inline(always)]
    fn matches_bump(&self, ric: u64, refs: &[u64]) -> bool {
        self.lazy_slot == u8::MAX && (self.count as usize) < MAX_TRACKED_SECTIONS_PER_STREAM && self.ric == ric && (self.refs_len as usize) == refs.len() && self.refs[..refs.len()] == *refs
    }
}
type DynAdmitTable = ([(u32, u32); 32], u32);
#[repr(C)]
#[derive(Clone, Debug)]
struct EncoderDynState {
    inline_mask: u16,
    inline_uncommitted_mask: u16,
    tpl_staged_slot: u8,
    inline_slots: [InlineStreamSlot; INLINE_STREAMS],
    refs: Option<Box<EncoderRefState>>,
    dyn_admit: Option<Box<DynAdmitTable>>,
    tpl_buf: [u8; DYN_TPL_BUF_LEN],
}
impl EncoderDynState {
    #[inline(never)]
    fn find_inline_multi(&self, sid: u64) -> Option<usize> {
        let mut m = self.inline_mask & !1;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.inline_slots[i].sid == sid {
                return Some(i);
            }
        }
        None
    }
    #[inline(always)]
    fn find_inline(&self, sid: u64) -> Option<usize> {
        let m = self.inline_mask;
        if m == 0 || sid == u64::MAX {
            return None;
        }
        if (m & 1) != 0 && self.inline_slots[0].sid == sid {
            return Some(0);
        }
        if m <= 1 {
            return None;
        }
        self.find_inline_multi(sid)
    }
    #[inline(always)]
    fn set_inline_raw(&mut self, idx: usize, sid: u64, ric: u64, refs_len: u8, lazy_slot: u8) {
        let bit = 1u16 << idx;
        self.inline_mask |= bit;
        self.inline_uncommitted_mask |= bit;
        let s = &mut self.inline_slots[idx];
        s.sid = sid;
        s.ric = ric;
        s.refs_len = refs_len;
        s.count = 1;
        s.committed_count = 0;
        s.lazy_slot = lazy_slot;
    }
    #[inline(always)]
    fn clear_inline_slot(&mut self, idx: usize) {
        let bit = !(1u16 << idx);
        self.inline_mask &= bit;
        self.inline_uncommitted_mask &= bit;
    }
    #[inline(always)]
    fn check_admit(&mut self, pair_hash: u64) -> bool {
        let sig = ((pair_hash as u32) ^ ((pair_hash >> 32) as u32)) | 1;
        let idx = ((pair_hash >> 16) as usize) & 31;
        let (slots, epoch) = &mut **self.dyn_admit.get_or_insert_with(|| Box::new(([(0u32, 0u32); 32], 0)));
        let now = *epoch;
        let slot = &mut slots[idx];
        if slot.0 == sig && now.wrapping_sub(slot.1) <= 16 {
            true
        } else {
            *slot = (sig, now);
            *epoch = now.wrapping_add(1);
            false
        }
    }
    #[inline]
    fn flush_uncommitted_into(&mut self, dynamic: &mut QpackDynamicTable, dyn_sec: Option<&DynSecCache>) {
        let mut m = self.inline_uncommitted_mask;
        self.inline_uncommitted_mask = 0;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let s = &mut self.inline_slots[i];
            let n = s.refs_len as usize;
            if s.lazy_slot != u8::MAX
                && let Some(ds) = dyn_sec
            {
                s.refs[..n].copy_from_slice(&ds.refs[s.lazy_slot as usize].ref_abs[..n]);
                s.lazy_slot = u8::MAX;
            }
            let pending = s.count.saturating_sub(s.committed_count);
            for _ in 0..pending {
                for &abs in &s.refs[..n] {
                    dynamic.add_ref(abs);
                }
            }
            s.committed_count = s.count;
        }
    }
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            inline_mask: 0,
            inline_uncommitted_mask: 0,
            tpl_staged_slot: u8::MAX,
            inline_slots: [InlineStreamSlot::EMPTY; INLINE_STREAMS],
            refs: None,
            dyn_admit: None,
            tpl_buf: [0; DYN_TPL_BUF_LEN],
        })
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
    val_cache: Option<Box<ValWireTable>>,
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
        val_cache: None,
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
            max_blocked_streams: u64::MAX,
            max_tracked_sections: DEFAULT_MAX_TRACKED_SECTIONS,
            ..Self::EMPTY_STATIC
        }
    }
    #[inline(always)]
    fn stream_ref_info(&self, sid: u64) -> (usize, u64) {
        if self.total_unacked_sections == 0 {
            (0, 0)
        } else if let Some(d) = self.dyn_state.as_deref() {
            if let Some(idx) = d.find_inline(sid) {
                let s = &d.inline_slots[idx];
                (s.count as usize, s.ric)
            } else {
                d.refs.as_deref().and_then(|r| r.stream_refs.get(sid)).map_or((0, 0), |st| (st.len(), st.max_ric))
            }
        } else {
            (0, 0)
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
    #[inline]
    fn invalidate_dyn_sec_below(&mut self, min_keep: u64, flush: bool) {
        if flush {
            self.flush_inline_refs();
        }
        let drain_before = self.dyn_drain_before(true);
        if let Some(ds) = self.dyn_sec.as_deref_mut() {
            ds.drain_before = drain_before;
            if min_keep == u64::MAX {
                ds.arena.slots.iter_mut().for_each(|e| e.valid = false);
                ds.arena.tags.fill(0);
                ds.arena.buf.clear();
                ds.arena.aux.clear();
            } else {
                for (i, e) in ds.arena.slots.iter_mut().enumerate() {
                    if e.valid && e.extra.min_abs() < min_keep {
                        e.valid = false;
                        ds.arena.tags[i] = 0;
                    }
                }
            }
            if let Some(tset) = ds.tpl.as_deref_mut() {
                for t in tset.slots.iter_mut() {
                    if t.valid && (min_keep == u64::MAX || t.extra.min_ref < min_keep || (t.extra.var_name_abs != u64::MAX && t.extra.var_name_abs < min_keep)) {
                        t.valid = false;
                    }
                }
            }
        }
        if let Some(d) = self.dyn_state.as_deref_mut() {
            d.tpl_staged_slot = u8::MAX;
        }
    }
    #[inline]
    fn ensure_capacity_announced(&mut self, out: &mut dyn ByteSink) -> Result<(), H3Error> {
        if self.announced_capacity != self.dynamic.capacity() {
            encode_encoder_instruction_into(&QpackEncoderInstruction::SetDynamicTableCapacity(self.dynamic.capacity() as u64), self.use_huffman, out)?;
            self.announced_capacity = self.dynamic.capacity();
            self.invalidate_dyn_sec_below(u64::MAX, true);
        }
        Ok(())
    }
    #[inline(always)]
    fn flush_inline_refs(&mut self) {
        if let Some(d) = self.dyn_state.as_deref_mut()
            && d.inline_uncommitted_mask != 0
        {
            d.flush_uncommitted_into(&mut self.dynamic, self.dyn_sec.as_deref());
        }
    }
    #[doc = "Configures the encoder's dynamic table maximum capacity (RFC 9204 §3.2.2 leaves capacity unchanged if shrinking would evict referenced entries)."]
    pub fn set_max_table_capacity(&mut self, max_capacity: usize, encoder_stream_out: Option<&mut Vec<u8>>) {
        self.invalidate_dyn_sec_below(u64::MAX, true);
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
        self.invalidate_dyn_sec_below(u64::MAX, true);
    }
    #[doc = "Configures the peer's `SETTINGS_QPACK_BLOCKED_STREAMS` limit for RFC 9204 §2.1.2 KRC gating."]
    #[inline]
    pub fn set_max_blocked_streams(&mut self, max_blocked_streams: u64) {
        self.max_blocked_streams = max_blocked_streams;
        self.invalidate_dyn_sec_below(u64::MAX, true);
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
            self.invalidate_dyn_sec_below(u64::MAX, true);
        };
        let old_dropped = self.dynamic.dropped_count();
        let res = self.dynamic.insert_from_self(rel_idx, None);
        if res.is_ok() {
            self.on_dyn_mutated(old_dropped);
        }
        res
    }
    #[inline(always)]
    fn on_dyn_mutated(&mut self, old_dropped: u64) {
        let new_dropped = self.dynamic.dropped_count();
        self.invalidate_dyn_sec_below(if new_dropped == old_dropped { 0 } else { new_dropped }, false);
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
        }
        r.min_blocked_ric = if *blocked_streams_count == 0 { u64::MAX } else { r.ric_buckets.first_key_value().map_or(u64::MAX, |(&ric, _)| ric) };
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
        while let Some(entry) = r.ric_buckets.first_entry() {
            if *entry.key() > new_krc {
                break;
            }
            let cnt = entry.remove();
            self.blocked_streams_count = self.blocked_streams_count.saturating_sub(cnt);
        }
        r.min_blocked_ric = if self.blocked_streams_count == 0 { u64::MAX } else { r.ric_buckets.first_key_value().map_or(u64::MAX, |(&ric, _)| ric) };
    }
    #[inline]
    fn advance_krc(&mut self, new_krc: u64) {
        let old_krc = self.known_received_count;
        if new_krc <= old_krc {
            return;
        }
        self.known_received_count = new_krc;
        if self.blocked_streams_count == 0 {
            return;
        }
        if let Some(d) = self.dyn_state.as_deref() {
            let mut m = d.inline_mask;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                let ric = d.inline_slots[i].ric;
                if ric > old_krc && ric <= new_krc {
                    self.blocked_streams_count = self.blocked_streams_count.saturating_sub(1);
                }
            }
            if d.refs.is_none() || self.blocked_streams_count == 0 {
                return;
            }
        }
        self.advance_krc_slow(new_krc);
    }
    #[cold]
    #[inline(never)]
    fn record_section_refs_slow(&mut self, sid: u64, ric: u64, sec: SectionRef) {
        sec.apply_refs(&mut self.dynamic, true);
        let (krc, seed) = (self.known_received_count, self.dynamic.hash_seed());
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        let spilled = d.find_inline(sid).map(|idx| {
            let s = d.inline_slots[idx];
            d.clear_inline_slot(idx);
            s
        });
        let r = d.refs.get_or_insert_with(|| Box::new(EncoderRefState { stream_refs: IntMap::with_seed(seed), ric_buckets: BTreeMap::new(), min_blocked_ric: u64::MAX }));
        if let Some(mut s) = spilled {
            let (isid, iric, icnt, ccnt, n) = (s.sid, s.ric, s.count.max(1), s.committed_count, s.refs_len as usize);
            if s.lazy_slot != u8::MAX
                && let Some(ds) = self.dyn_sec.as_deref()
            {
                s.refs[..n].copy_from_slice(&ds.refs[s.lazy_slot as usize].ref_abs[..n]);
            }
            let isec = SectionRef { ric: iric, inline_refs: s.refs, inline_len: s.refs_len, extra_refs: Vec::new() };
            let st = r.stream_refs.get_or_insert_with(isid, StreamRefState::default);
            for _ in 0..icnt {
                st.push_back(isec.clone());
            }
            for _ in 0..icnt.saturating_sub(ccnt) as usize {
                isec.apply_refs(&mut self.dynamic, true);
            }
            st.max_ric = iric;
            if iric > krc {
                *r.ric_buckets.entry(iric).or_insert(0) += 1;
                r.min_blocked_ric = r.min_blocked_ric.min(iric);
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
    #[inline(always)]
    fn insert_inline_slot(&mut self, idx: usize, sid: u64, ric: u64, refs: &[u64]) {
        let krc = self.known_received_count;
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        d.set_inline_raw(idx, sid, ric, refs.len() as u8, u8::MAX);
        d.inline_slots[idx].refs[..refs.len()].copy_from_slice(refs);
        self.total_unacked_sections += 1;
        self.blocked_streams_count += u64::from(ric > krc);
    }
    #[inline(never)]
    fn try_record_inline_multi(&mut self, sid: u64, ric: u64, refs: &[u64]) -> bool {
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        if let Some(idx) = d.find_inline(sid) {
            if d.inline_slots[idx].matches_bump(ric, refs) {
                d.inline_slots[idx].count += 1;
                d.inline_uncommitted_mask |= 1u16 << idx;
                self.total_unacked_sections += 1;
                return true;
            }
            return false;
        }
        if d.inline_mask != u16::MAX && d.refs.as_deref().is_none_or(|r| !r.stream_refs.contains_key(sid)) {
            let idx = (!d.inline_mask).trailing_zeros() as usize;
            self.insert_inline_slot(idx, sid, ric, refs);
            return true;
        }
        false
    }
    #[inline(always)]
    fn try_record_inline(&mut self, sid: u64, ric: u64, refs: &[u64]) -> bool {
        if sid == u64::MAX || refs.len() > INLINE_SECTION_REFS {
            return false;
        }
        if self.total_unacked_sections == 0 {
            self.insert_inline_slot(0, sid, ric, refs);
            return true;
        }
        if let Some(d) = self.dyn_state.as_deref_mut()
            && (d.inline_mask & 1) != 0
            && d.inline_slots[0].sid == sid
            && d.inline_slots[0].matches_bump(ric, refs)
        {
            d.inline_slots[0].count += 1;
            d.inline_uncommitted_mask |= 1;
            self.total_unacked_sections += 1;
            return true;
        }
        self.try_record_inline_multi(sid, ric, refs)
    }
    #[inline(always)]
    fn record_section_refs(&mut self, sid: u64, ric: u64, sec: SectionRef) {
        if sec.extra_refs.is_empty() && self.try_record_inline(sid, ric, &sec.inline_refs[..sec.inline_len as usize]) {
            self.flush_inline_refs();
            return;
        }
        self.record_section_refs_slow(sid, ric, sec);
    }
    #[cold]
    #[inline(never)]
    fn release_inline_refs_at_cold(&mut self, idx: usize, n: usize, cnt: u8) {
        let Some(d) = self.dyn_state.as_deref() else {
            return;
        };
        let refs = d.inline_slots[idx].refs;
        for _ in 0..cnt {
            for &abs in &refs[..n] {
                self.dynamic.release_ref(abs);
            }
        }
    }
    #[inline(always)]
    fn clear_inline_slot_at(&mut self, idx: usize) {
        let Some((n, cnt, ric, ccnt)) = self.dyn_state.as_deref().map(|d| {
            let s = &d.inline_slots[idx];
            (s.refs_len as usize, s.count.max(1), s.ric, s.committed_count)
        }) else {
            return;
        };
        if ccnt > 0 {
            self.release_inline_refs_at_cold(idx, n, ccnt);
        }
        if let Some(d) = self.dyn_state.as_deref_mut() {
            d.clear_inline_slot(idx);
        }
        self.total_unacked_sections = self.total_unacked_sections.saturating_sub(cnt as usize);
        self.blocked_streams_count = self.blocked_streams_count.saturating_sub(u64::from(ric > self.known_received_count));
    }
    #[inline(always)]
    fn ack_inline_slot_at(&mut self, idx: usize) {
        let Some(d) = self.dyn_state.as_deref_mut() else {
            return;
        };
        let s = &mut d.inline_slots[idx];
        let (ric, cnt, n, ccnt) = (s.ric, s.count, s.refs_len as usize, s.committed_count);
        if cnt > 1 {
            s.count = cnt - 1;
            self.total_unacked_sections = self.total_unacked_sections.saturating_sub(1);
            if cnt <= ccnt {
                s.committed_count = ccnt - 1;
                self.release_inline_refs_at_cold(idx, n, 1);
            } else if s.count == ccnt {
                d.inline_uncommitted_mask &= !(1u16 << idx);
            }
        } else {
            self.clear_inline_slot_at(idx);
        }
        if ric > self.known_received_count {
            self.advance_krc(ric);
        }
    }
    #[cold]
    #[inline(never)]
    fn apply_decoder_instruction_slow(&mut self, inst: QpackDecoderInstruction) -> Result<(), H3Error> {
        match inst {
            QpackDecoderInstruction::SectionAck(stream_id) => {
                if let Some(idx) = self.dyn_state.as_deref().and_then(|d| d.find_inline(stream_id)) {
                    self.ack_inline_slot_at(idx);
                    return Ok(());
                }
                let (krc, r) = (self.known_received_count, self.dyn_state.as_deref_mut().and_then(|d| d.refs.as_deref_mut()).ok_or(H3Error::QpackDecoderStreamError)?);
                let (sec, old_max, new_max, remove_stream) = {
                    let st = r.stream_refs.get_mut(stream_id).ok_or(H3Error::QpackDecoderStreamError)?;
                    let sec = st.pop_front().ok_or(H3Error::QpackDecoderStreamError)?;
                    let (om, nm) = (st.max_ric, st.more.iter().fold(st.first.as_ref().map_or(0, |s| s.ric), |m, s| m.max(s.ric)));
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
                sec.apply_refs(&mut self.dynamic, false);
                self.advance_krc(ric);
            }
            QpackDecoderInstruction::StreamCancellation(stream_id) => {
                if let Some(idx) = self.dyn_state.as_deref().and_then(|d| d.find_inline(stream_id)) {
                    self.clear_inline_slot_at(idx);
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
                        sec.apply_refs(&mut self.dynamic, false);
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
            && let Some(idx) = self.dyn_state.as_deref().and_then(|d| d.find_inline(stream_id))
        {
            self.ack_inline_slot_at(idx);
            return Ok(());
        }
        self.apply_decoder_instruction_slow(inst)
    }
    #[doc = "Decodes and applies all complete RFC 9204 §4.4 decoder stream instructions in `buf`, returning bytes consumed."]
    #[inline(always)]
    pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        if let &[b] = buf
            && (0x80..0xff).contains(&b)
            && let Some(idx) = self.dyn_state.as_deref().and_then(|d| d.find_inline((b & 0x7f) as u64))
        {
            self.ack_inline_slot_at(idx);
            return Ok(1);
        }
        drain_decoder_stream(buf, |inst| self.apply_decoder_instruction(inst))
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_sec(&mut self, (ric, min_abs, sens_mask): (u64, u64, u32), headers: &[(&[u8], &[u8])], wire: &[u8], (ref_rels, refs_len): ([u8; DYN_ENC_REFS_MAX], u8), out_meta: OutboundMeta) {
        if headers.is_empty() || wire.len() < 2 || wire.len() > DYN_ENC_WIRE_MAX || headers.len() > ENC_SEC_HDR_MAX || self.needs_capacity_announcement() || self.dynamic.is_empty() {
            return;
        }
        let sig = Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, false);
        let mut ref_abs = [0u64; INLINE_SECTION_REFS];
        let n_abs = (refs_len as usize).min(INLINE_SECTION_REFS);
        for (slot, &rel) in ref_abs[..n_abs].iter_mut().zip(&ref_rels[..n_abs]) {
            *slot = ric - 1 - (rel as u64);
        }
        let drain_before = self.dyn_drain_before(true);
        self.flush_inline_refs();
        let cache = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        cache.drain_before = drain_before;
        cache.store(sig, headers, wire, (ric, min_abs, sens_mask, ref_rels, ref_abs, refs_len), out_meta);
    }
    #[inline(always)]
    fn lit_cache_mut(&mut self) -> &mut EncodeLitCache {
        let seed = self.dynamic.hash_seed();
        self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed))
    }
    #[inline(always)]
    fn set_dynamic_prefer_template(&mut self, headers: &[(&[u8], &[u8])], is_tpl: bool) {
        if let Some(ds) = self.dyn_sec.as_deref_mut() {
            set_prefer_template_mask(&mut ds.tpl_shape_mask, headers, is_tpl);
        }
    }
    #[inline(always)]
    fn dyn_drain_before(&self, has_enc_stream: bool) -> u64 {
        if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) {
            self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2)
        } else {
            0
        }
    }
    #[inline]
    fn try_encode_dyn_tpl_core<S: ByteSink + ?Sized, R>(
        &mut self, (framed, stream_id, sens_mask, require_meta): (bool, Option<u64>, u32, bool), headers: &[(&[u8], &[u8])], field_section_out: &mut S, has_enc_stream: bool,
        check_var: impl FnOnce(u8, &[u8], &[u8], u64, u16, OutboundMeta) -> Result<Option<R>, H3Error>,
    ) -> DynTplOutcome<R> {
        if self.dynamic.is_empty() || headers.len() < 2 || headers.len() > SEC_KV_HDR_MAX + 1 || self.needs_capacity_announcement() || (stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections) {
            return None;
        }
        let (st_len, st_max_ric) = if self.total_unacked_sections == 0 { (0, 0) } else { stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid)) };
        if st_len >= MAX_TRACKED_SECTIONS_PER_STREAM {
            return None;
        }
        let (max_abs, drain_before, dropped) = (self.max_ref_abs(st_max_ric), self.dyn_drain_before(has_enc_stream), self.dynamic.dropped_count());
        let ti = {
            let tset = self.dyn_sec.as_deref_mut()?.tpl.as_deref_mut()?;
            tset.find_and_promote(|tpl| {
                tpl.matches_common(headers, sens_mask, require_meta)
                    && tpl.extra.min_ref >= dropped
                    && (tpl.extra.var_name_abs == u64::MAX || tpl.extra.var_name_abs >= dropped)
                    && tpl.extra.min_ref >= drain_before
                    && (tpl.extra.ric == 0 || tpl.extra.ric <= max_abs)
            })?
        };
        let tpl = &self.dyn_sec.as_deref()?.tpl.as_deref()?.slots[ti];
        let (name, value) = headers[tpl.pfx_hdr_len as usize];
        let (pwl, swl, rlen) = (tpl.extra.pfx_wire_len as usize, tpl.extra.sfx_wire_len as usize, tpl.extra.refs_len as usize);
        const BUF_N: usize = DYN_TPL_BUF_LEN;
        const BODY_START: usize = 8;
        if !(tpl.extra.var_use_huff == self.use_huffman && tpl.matches_var_name(name)) || BODY_START + pwl + swl + 2 > BUF_N {
            return None;
        }
        let checked_out = match check_var(tpl.var_kind, name, value, tpl.fixed_total_size, tpl.fixed_max_val, tpl.out_meta) {
            Ok(Some(v)) => v,
            Ok(None) => return None,
            Err(e) => return Some(Ok(Err(e))),
        };
        let (pwire, swire) = (&tpl.extra.wire[..pwl], &tpl.extra.wire[pwl..pwl + swl]);
        let (mut ric, min_ref, base, var_flags, var_name_abs, var_name_hash) = (tpl.extra.ric, tpl.extra.min_ref, tpl.extra.dyn_base, tpl.var_flags, tpl.extra.var_name_abs, tpl.extra.var_name_hash);
        let (cap, cur_size, use_huff) = (self.dynamic.capacity(), self.dynamic.size(), self.use_huffman);
        let eff_max_abs = max_abs.min(base);
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        if d.tpl_staged_slot != (ti as u8) {
            copy_short_inline(&mut d.tpl_buf[BODY_START..BODY_START + pwl], pwire);
            d.tpl_staged_slot = ti as u8;
        }
        let mut pos = BODY_START + pwl;
        let pair_hash = hash_bytes_wy::<false>(value, var_name_hash);
        let (mut matched_slot, mut extra_ref) = (false, None);
        if (var_flags & TPL_VAR_NEVER) == 0 {
            if (var_flags & TPL_VAR_STATIC_EXACT) != 0
                && value.len() <= 47
                && let Some((s_idx, true)) = static_lookup(name, value)
            {
                if !push_short_prefixed(&mut d.tpl_buf, &mut pos, s_idx as u64, 63, 0xc0) {
                    return None;
                }
                matched_slot = true;
            } else if (var_flags & TPL_VAR_NO_DYN_EXACT) == 0
                && let Some(abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, eff_max_abs).filter(|&a| a >= drain_before)
            {
                ric = ric.max(abs + 1);
                extra_ref = Some(abs);
                matched_slot = true;
                if !push_short_prefixed(&mut d.tpl_buf, &mut pos, base - abs - 1, 63, 0x80) {
                    return None;
                }
            } else if has_enc_stream && Self::should_fallback_for_insert_parts(&mut self.dynamic, d, self.dyn_sec.as_deref(), (name, value), (cur_size, cap), min_ref, Some(pair_hash)) {
                self.set_dynamic_prefer_template(headers, false);
                return Some(Err(()));
            }
        }
        if !matched_slot {
            let vnwl = tpl.var_name_wire_len as usize;
            if (var_name_abs != u64::MAX && var_name_abs >= eff_max_abs) || pos + vnwl > BUF_N {
                return None;
            }
            if var_name_abs != u64::MAX {
                ric = ric.max(var_name_abs + 1);
                extra_ref = Some(var_name_abs);
            }
            copy_short_inline(&mut d.tpl_buf[pos..pos + vnwl], &tpl.var_name_wire[..vnwl]);
            pos += vnwl;
            if !ValWireCache::push_val_hashed(&mut self.val_cache, pair_hash, &mut d.tpl_buf, &mut pos, value, use_huff) {
                return None;
            }
        }
        if !swire.is_empty() {
            if pos + swl > BUF_N {
                return None;
            }
            copy_short_inline(&mut d.tpl_buf[pos..pos + swl], swire);
            pos += swl;
        }
        let total_refs = rlen + usize::from(extra_ref.is_some());
        if total_refs > INLINE_SECTION_REFS {
            return None;
        }
        let written = match Self::write_fixed_dyn_wire_parts(self.peer_max_table_capacity, framed, (&mut d.tpl_buf, BODY_START, pos), (base, ric), field_section_out)? {
            Ok(w) => w,
            Err(e) => {
                self.set_dynamic_prefer_template(headers, false);
                return Some(Ok(Err(e)));
            }
        };
        self.set_dynamic_prefer_template(headers, true);
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            let mut all_refs = [0u64; INLINE_SECTION_REFS];
            if let Some(tpl) = self.dyn_sec.as_deref().and_then(|c| c.tpl.as_deref()).map(|t| &t.slots[ti]) {
                all_refs[..rlen].copy_from_slice(&tpl.extra.refs[..rlen]);
            }
            if let Some(a) = extra_ref {
                all_refs[rlen] = a;
            }
            if !self.try_record_inline(sid, ric, &all_refs[..total_refs]) {
                self.record_section_refs_slow(sid, ric, SectionRef::from_refs(ric, all_refs[..total_refs].iter().copied()));
            }
        }
        Some(Ok(Ok((written, checked_out))))
    }
    #[inline]
    fn emit_dynamic_section_slot(&mut self, (idx, ric, promote): (usize, u64, Option<(usize, usize)>), headers: &[(&[u8], &[u8])], framed: bool, stream_id: Option<u64>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let total = {
            let cache = self.dyn_sec.as_deref_mut().ok_or(H3Error::QpackEncoderStreamError)?;
            let wire = cache.arena.wire_slice(&cache.arena.slots[idx], framed);
            let len = wire.len();
            out.try_extend_from_slice(wire).map_err(H3Error::from)?;
            if let Some((set, ord)) = promote {
                cache.arena.promote(set, ord);
                cache.set_mru(idx);
            }
            set_prefer_template_mask(&mut cache.tpl_shape_mask, headers, false);
            len
        };
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            self.record_dynamic_mru_hit(sid, idx);
        }
        Ok(total)
    }
    #[inline(never)]
    fn encode_dyn_pairs_miss(
        &mut self, (framed, stream_id, sens_mask): (bool, Option<u64>, u32), headers: &[(&[u8], &[u8])], field_section_out: &mut dyn ByteSink, enc_out: Option<&mut dyn ByteSink>,
        (tpl_checked, mut skip_mixed_warm): (bool, bool),
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        if !self.dynamic.is_empty() && headers.len() <= WARM_MAX_HEADERS && !self.needs_capacity_announcement() && !(stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections) {
            let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
            if st_len < MAX_TRACKED_SECTIONS_PER_STREAM {
                let (max_abs, drain_before) = (self.max_ref_abs(st_max_ric), self.dyn_drain_before(has_enc_stream));
                let sig = if (1..=ENC_SEC_HDR_MAX).contains(&headers.len()) { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, false) } else { 0 };
                if sig != 0
                    && let Some((set, ord, idx, ric)) = self.dyn_sec.as_deref().and_then(|c| c.probe_set(sig, headers, (sens_mask, drain_before, max_abs, false)).map(|(s, o, i)| (s, o, i, c.arena.slots[i].extra.ric)))
                {
                    return self.emit_dynamic_section_slot((idx, ric, Some((set, ord))), headers, framed, stream_id, field_section_out);
                }
                if !tpl_checked {
                    match self.try_encode_dyn_tpl_core((framed, stream_id, sens_mask, false), headers, field_section_out, has_enc_stream, |_, _, _, _, _, _| Ok(Some(()))) {
                        Some(Ok(r)) => return r.map(|(w, ())| w),
                        Some(Err(())) => skip_mixed_warm = true,
                        None => {}
                    }
                }
                let mut plans = [0u64; WARM_MAX_HEADERS];
                let (matched, ric, min_ref) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], max_abs, drain_before, STATIC_SENSITIVE_MASK, sens_mask);
                return self.emit_planned_dyn_headers((framed, stream_id, sens_mask, skip_mixed_warm, OutboundMeta::NONE), headers, &plans[..headers.len()], (matched, ric, min_ref, max_abs), field_section_out, enc_out);
            }
        }
        Ok(self.encode_inner_core((stream_id, framed, None), HeaderSlice::Pairs(headers, sens_mask), field_section_out, enc_out, None, None)?.unwrap_or(0))
    }
    #[inline]
    fn emit_planned_dyn_headers(
        &mut self, (framed, stream_id, sens_mask, skip_mixed_warm, out_meta): (bool, Option<u64>, u32, bool, OutboundMeta), headers: &[(&[u8], &[u8])], plans: &[u64],
        (matched, ric, min_ref, max_abs): (usize, u64, u64, u64), field_section_out: &mut dyn ByteSink, enc_out: Option<&mut (dyn ByteSink + '_)>,
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        if (matched == headers.len() || (!skip_mixed_warm && matched > 0))
            && let Some((res, cached_sec)) = self.emit_mixed_warm_inner((framed, stream_id, sens_mask), headers, plans, (ric, min_ref, max_abs, has_enc_stream), out_meta, field_section_out)
        {
            let w = res?;
            if headers.len() >= 2
                && headers.len() <= SEC_KV_HDR_MAX + 1
                && matched == headers.len() - 1
                && let Some(var_idx) = plans.iter().position(|&p| p == 0)
            {
                self.store_dyn_tpl(headers, plans, var_idx, sens_mask, out_meta, !cached_sec);
            }
            return Ok(w);
        }
        Ok(self.encode_inner_core((stream_id, framed, None), HeaderSlice::Pairs(headers, sens_mask), field_section_out, enc_out, if matched > 0 { Some((plans, ric, min_ref)) } else { None }, None)?.unwrap_or(0))
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_tpl(&mut self, headers: &[(&[u8], &[u8])], plans: &[u64], var_idx: usize, sens_mask: u32, out_meta: OutboundMeta, set_last_tpl: bool) {
        let (base, mut wire, mut wpos, mut pwl, mut ric, mut min_ref, mut refs, mut rlen) = (self.dynamic.insert_count(), [0u8; DYN_TPL_WIRE_MAX], 0usize, 0usize, 0u64, u64::MAX, [0u64; SEC_KV_HDR_MAX], 0usize);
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
        let (vname, _) = headers[var_idx];
        let var_never = (sens_mask != 0 && var_idx < 32 && ((sens_mask >> var_idx) & 1) != 0) || is_sensitive_header(vname);
        let (mut vname_buf, mut vname_wire, mut vname_abs) = ([0u8; LIT_NAME_MAX], [0u8; LIT_NAME_WIRE_MAX], u64::MAX);
        let (vnl, vnwl, var_flags) = if !var_never && static_lookup(vname, b"").is_none() {
            if let Some(na) = self.dynamic.find_name_fast(vname, u64::MAX) {
                let mut npos = 0usize;
                if vname.len().wrapping_sub(1) < LIT_NAME_MAX && push_short_prefixed(&mut vname_wire, &mut npos, base - na - 1, 15, 0x40) {
                    vname_buf[..vname.len()].copy_from_slice(vname);
                    vname_abs = na;
                    (vname.len() as u8, npos as u8, 0u8)
                } else {
                    (0, 0, 0)
                }
            } else {
                let (vnl, vnwl, vf) = Self::cache_var_name_wire(vname, var_never, self.use_huffman, &mut vname_buf, &mut vname_wire);
                (vnl, vnwl, vf | TPL_VAR_NO_DYN_EXACT)
            }
        } else {
            Self::cache_var_name_wire(vname, var_never, self.use_huffman, &mut vname_buf, &mut vname_wire)
        };
        let seed = self.dynamic.hash_seed();
        let vname_hash = if vnwl != 0 { hash_bytes_wy::<false>(vname, seed).rotate_left(17) ^ seed.wrapping_mul(0x94d0_49bb_1331_11eb) } else { 0 };
        let use_huff = self.use_huffman;
        let ds = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        let tset = ds.tpl.get_or_insert_with(TemplateSet::<DynamicTemplateExtra>::alloc_boxed);
        let ti = tset.slots.iter().position(|e| e.matches_common(headers, sens_mask, false) && (e.pfx_hdr_len as usize) == var_idx).unwrap_or_else(|| tset.victim());
        if !store_kv_split(&mut tset.slots[ti].kv, &headers[..var_idx], &headers[var_idx + 1..]) {
            return;
        }
        tset.promote(ti);
        if set_last_tpl {
            ds.tpl_shape_mask |= tpl_shape_bit(headers);
        }
        if let Some(d) = self.dyn_state.as_deref_mut()
            && d.tpl_staged_slot == (ti as u8)
        {
            d.tpl_staged_slot = u8::MAX;
        }
        let tpl = &mut tset.slots[ti];
        tpl.base.populate(headers, var_idx, sens_mask, out_meta, (vnl, vnwl, var_flags));
        tpl.base.var_name = vname_buf;
        tpl.base.var_name_wire = vname_wire;
        tpl.extra = DynamicTemplateExtra {
            dyn_base: base,
            ric,
            min_ref,
            var_name_hash: vname_hash,
            var_name_abs: vname_abs,
            pfx_wire_len: pwl as u8,
            sfx_wire_len: swl as u8,
            refs_len: rlen as u8,
            var_use_huff: use_huff,
            refs,
            wire,
        };
    }
    #[inline(never)]
    fn emit_dynamic_literal_fixed(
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
            let cache = self.lit_cache_mut();
            if let Some(w) = lookup_or_encode_lit_name(cache.seed, cache.name_slots_mut(), name, never, use_huff) {
                if *pos + w.len() > buf.len() {
                    return false;
                }
                copy_short_inline(&mut buf[*pos..*pos + w.len()], w);
                *pos += w.len();
            } else if !push_str_slice(buf, pos, name, (7, 0x08, if never { 0x30 } else { 0x20 }), use_huff) {
                return false;
            }
        }
        push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff)
    }
    #[inline(always)]
    fn write_fixed_dyn_wire_parts<S: ByteSink + ?Sized>(
        peer_max_table_capacity: usize, framed: bool, (buf, body_start, pos): (&mut [u8], usize, usize), (base, ric): (u64, u64), out: &mut S,
    ) -> Option<Result<usize, H3Error>> {
        let (enc_ric, delta) = if ric == 0 { (0u64, 0u64) } else { (encode_required_insert_count(ric, peer_max_table_capacity), base - ric) };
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
        let written = match Self::write_fixed_dyn_wire_parts(self.peer_max_table_capacity, framed, (buf, body_start, pos), (base, ric), field_section_out)? {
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
    #[cold]
    #[inline(never)]
    fn record_dynamic_mru_hit_slow(&mut self, sid: u64, slot_idx: usize, ric: u64, refs_len: usize) {
        let Some(refs) = self.dyn_sec.as_deref().and_then(|c| c.refs.get(slot_idx).copied()) else {
            return;
        };
        if !(refs_len <= INLINE_SECTION_REFS && self.try_record_inline(sid, ric, &refs.ref_abs[..refs_len])) {
            self.record_section_refs_slow(sid, ric, SectionRef::from_refs(ric, refs.ref_rels[..refs_len].iter().map(|&rel| ric - 1 - (rel as u64))));
        }
    }
    #[inline(always)]
    fn record_dynamic_mru_hit(&mut self, sid: u64, slot_idx: usize) {
        let Some(extra) = self.dyn_sec.as_deref().and_then(|c| c.arena.slots.get(slot_idx).map(|s| s.extra)) else {
            return;
        };
        let (ric, refs_len) = (extra.ric, extra.refs_len as usize);
        if self.total_unacked_sections == 0 && sid != u64::MAX && refs_len <= INLINE_SECTION_REFS {
            let krc = self.known_received_count;
            self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed).set_inline_raw(0, sid, ric, refs_len as u8, slot_idx as u8);
            self.total_unacked_sections = 1;
            if ric > krc {
                self.blocked_streams_count += 1;
            }
            return;
        }
        self.record_dynamic_mru_hit_slow(sid, slot_idx, ric, refs_len);
    }
    #[inline(always)]
    fn can_use_dynamic_mru(&self, stream_id: Option<u64>, ric: u64) -> bool {
        (ric <= self.known_received_count && (stream_id.is_none() || (self.total_unacked_sections < MAX_TRACKED_SECTIONS_PER_STREAM && self.total_unacked_sections < self.max_tracked_sections)))
            || self.can_use_dyn_mru_slow(stream_id, ric)
    }
    #[inline(always)]
    fn encode_dyn_pairs<S: ByteSink + ?Sized>(
        &mut self, framed: bool, stream_id: Option<u64>, sens_mask: u32, headers: &[(&[u8], &[u8])], field_section_out: &mut S, enc_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        let (mut tpl_checked, mut skip_mixed_warm) = (false, false);
        if let Some(cache) = self.dyn_sec.as_deref() {
            if prefer_template_mask(cache.tpl_shape_mask, headers) {
                tpl_checked = true;
                match self.try_encode_dyn_tpl_core((framed, stream_id, sens_mask, false), headers, field_section_out, has_enc_stream, |_, _, _, _, _, _| Ok(Some(()))) {
                    Some(Ok(r)) => return r.map(|(w, ())| w),
                    Some(Err(())) => skip_mixed_warm = true,
                    None => {}
                }
            } else if let Some(slot_idx) = cache.lookup_mru(headers, sens_mask, if has_enc_stream { cache.drain_before } else { 0 }, false) {
                let (wire, ric) = (cache.arena.wire_slice(&cache.arena.slots[slot_idx], framed), cache.mru_ric);
                if self.can_use_dynamic_mru(stream_id, ric) {
                    let total = wire.len();
                    let res = field_section_out.try_extend_from_slice(wire).map(|()| total).map_err(H3Error::from);
                    if res.is_ok()
                        && let Some(sid) = stream_id.filter(|_| ric > 0)
                    {
                        self.record_dynamic_mru_hit(sid, slot_idx);
                    }
                    return res;
                }
            }
        }
        self.encode_dyn_pairs_miss((framed, stream_id, sens_mask), headers, &mut as_dyn_sink(field_section_out), enc_out, (tpl_checked, skip_mixed_warm))
    }
    #[inline(always)]
    fn encode_pairs_dispatch<S: ByteSink + ?Sized>(
        &mut self, (framed, sid, sens_mask, push_meta): (bool, Option<u64>, u32, Option<(u64, usize)>), headers: &[(&[u8], &[u8])], out: &mut S, enc_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        if self.is_static_only() {
            if framed {
                write_framed_via_stack(push_meta, &mut as_dyn_sink(out), |sink| self.encode_static_only_pairs(headers, sens_mask, sink))
            } else {
                self.encode_static_only_pairs(headers, sens_mask, out)
            }
        } else if push_meta.is_none() {
            self.encode_dyn_pairs(framed, sid, sens_mask, headers, out, enc_out)
        } else {
            Ok(self.encode_inner_core((sid, framed, push_meta), HeaderSlice::Pairs(headers, sens_mask), &mut as_dyn_sink(out), enc_out, None, None)?.unwrap_or(0))
        }
    }
    #[inline(never)]
    fn encode_modes_dispatch(&mut self, framed: bool, sid: Option<u64>, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut dyn ByteSink, enc_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        if self.is_static_only() {
            maybe_framed(framed, None, out, |sink| self.encode_static_only_core(HeaderSlice::Modes(headers), sink, None).map(|(w, _, _)| w))
        } else {
            Ok(self.encode_inner_core((sid, framed, None), HeaderSlice::Modes(headers), out, enc_out, None, None)?.unwrap_or(0))
        }
    }
    #[doc = "Encodes `headers` into any [`ByteSink`], returning bytes written, and optionally appends dynamic-table insertions to `encoder_stream_out`."]
    #[inline(always)]
    pub fn encode_field_section_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_field_section_into_sinks(headers, field_section_out, encoder_stream_out)
    }
    #[doc = "Transactionally encodes `headers` into any [`ByteSink`] pair (`field_section_out` and optional `encoder_stream_out`), rolling back both sinks and encoder state on `SinkOverflow`."]
    #[inline(always)]
    pub fn encode_field_section_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut E>) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_pairs_dispatch((false, None, 0, None), headers, field_section_out, enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Encodes `headers` for `stream_id` into any [`ByteSink`] with dynamic-table reference tracking, returning bytes written."]
    #[inline(always)]
    pub fn encode_field_section_for_stream_into<S: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>,
    ) -> Result<usize, H3Error> {
        self.encode_field_section_for_stream_into_sinks(stream_id, headers, field_section_out, encoder_stream_out)
    }
    #[doc = "Transactionally encodes `headers` for `stream_id` into any [`ByteSink`] pair with dynamic-table reference tracking, rolling back both sinks and encoder state on `SinkOverflow`."]
    #[inline(always)]
    pub fn encode_field_section_for_stream_into_sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], field_section_out: &mut S, encoder_stream_out: Option<&mut E>,
    ) -> Result<usize, H3Error> {
        let mut enc_dyn = encoder_stream_out.map(as_dyn_sink);
        self.encode_pairs_dispatch((false, Some(stream_id), 0, None), headers, field_section_out, enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink))
    }
    #[doc = "Encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`], returning bytes written."]
    #[inline(always)]
    pub fn encode_field_section_with_modes_into<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
        self.encode_field_section_with_modes_into_sinks(headers, field_section_out, encoder_stream_out)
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
        self.encode_field_section_for_stream_with_modes_into_sinks(stream_id, headers, field_section_out, encoder_stream_out)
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
        self.encode_pairs_dispatch((true, Some(stream_id), 0, None), headers, out, encoder_stream_out)
    }
    #[inline(always)]
    pub(crate) fn encode_framed_push_promise(
        &mut self, stream_id: u64, push_meta: (u64, usize), headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((true, Some(stream_id), 0, Some(push_meta)), headers, out, encoder_stream_out)
    }
    #[inline(always)]
    pub(crate) fn encode_framed_headers_with_modes(&mut self, stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        self.encode_modes_dispatch(true, Some(stream_id), headers, out, encoder_stream_out)
    }
    #[inline(always)]
    pub(crate) fn encode_framed_headers_with_sens_mask(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        self.encode_pairs_dispatch((true, Some(stream_id), sens_mask, None), headers, out, encoder_stream_out)
    }
    #[inline(never)]
    fn encode_header_map_unified(
        &mut self, (stream_id, framed): (Option<u64>, bool), prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
        mut encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        if !skip_host && !skip_protocol && prefix.len().saturating_add(headers.len()) > ENC_SEC_HDR_MAX {
            return self.encode_header_map_heap_cold((stream_id, framed), prefix, headers, (skip_host, skip_protocol), field_section_out, encoder_stream_out);
        }
        if let Some(res) =
            with_header_map_stack(prefix, headers, (skip_host, skip_protocol), |slice, sens_mask| self.encode_pairs_dispatch((framed, stream_id, sens_mask, None), slice, field_section_out, encoder_stream_out.take()))
        {
            return res;
        }
        self.encode_header_map_heap_cold((stream_id, framed), prefix, headers, (skip_host, skip_protocol), field_section_out, encoder_stream_out)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn encode_header_map_static_stream(
        &mut self, framed: bool, prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
    ) -> Result<usize, H3Error> {
        let use_huff = self.use_huffman;
        let encode_body = |sink: &mut dyn ByteSink| -> Result<usize, H3Error> {
            let (start, mut buf, mut pos) = (sink.len(), [0u8; STAGE_BUF_LEN], Ok(2usize));
            for_each_header_map_entry(prefix, headers, (skip_host, skip_protocol), |name, value, raw_mode| {
                if let Ok(p) = pos {
                    pos = Self::encode_static_uncached(&mut buf, p, sink, (name, value, raw_mode), use_huff);
                }
            });
            let res = pos.and_then(|p| {
                if p > 0 {
                    sink.try_extend_from_slice(&buf[..p])?;
                }
                Ok(sink.len() - start)
            });
            res.inspect_err(|_| sink.truncate(start))
        };
        maybe_framed(framed, None, field_section_out, encode_body)
    }
    #[inline]
    fn prepare_dyn_path(&self, stream_id: Option<u64>, has_enc_stream: bool) -> (bool, bool, u64, bool) {
        let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
        let tracking_full = stream_id.is_some() && (self.total_unacked_sections >= self.max_tracked_sections || st_len >= MAX_TRACKED_SECTIONS_PER_STREAM);
        let (can_insert, need_cap, max_ref_abs) = (!tracking_full && has_enc_stream && self.dynamic.capacity() > 0, self.needs_capacity_announcement(), self.max_ref_abs(st_max_ric));
        let static_only_path = tracking_full || (!can_insert && (self.dynamic.insert_count() == 0 || max_ref_abs <= self.dynamic.dropped_count()));
        (can_insert, need_cap, max_ref_abs, static_only_path)
    }
    fn sim_encode_header<'a>(&mut self, sim: &mut DynSimState<'a>, (name, value, raw_mode): (&[u8], &'a [u8], IndexingMode), make_insert: impl FnOnce(u64, u64) -> DynMut<'a>) {
        let (use_huff, mode, static_hit) = (self.use_huffman, effective_indexing_mode(name, raw_mode), static_lookup(name, value));
        if mode == IndexingMode::Indexed {
            if let Some((s, true)) = static_hit {
                sim.body.push_prefixed_int(s as u64, 6, 0xc0);
                return;
            }
            let (pair_hash, name_hash) = seeded_hash_pair_and_name(self.dynamic.hash_seed(), name, value);
            if let Some(mut abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, sim.max_ref_abs).filter(|&a| a >= sim.sim_dropped) {
                if sim.can_insert && self.dynamic.is_draining(abs) && sim.sim_ic < sim.max_ref_abs {
                    let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                    if esz * 2 <= self.dynamic.capacity() && self.dynamic.sim_evict(esz, &mut sim.sim_size, &mut sim.sim_dropped, sim.min_ref.min(abs)) {
                        let (na, rel_idx) = (sim.sim_ic, sim.sim_ic - abs - 1);
                        sim.sim_ic += 1;
                        sim.enc_stage.push_prefixed_int(rel_idx, 5, 0x00);
                        sim.push_mut(DynMut::Dup(rel_idx));
                        abs = na;
                    }
                }
                sim.record_ref(abs);
                if abs < sim.base {
                    sim.body.push_prefixed_int(sim.base - abs - 1, 6, 0x80);
                } else {
                    sim.body.push_prefixed_int(abs - sim.base, 4, 0x10);
                }
                return;
            }
            if sim.can_insert {
                let (entry_size, mut try_size, mut try_drop) = (name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD), sim.sim_size, sim.sim_dropped);
                if self.dynamic.sim_evict(entry_size, &mut try_size, &mut try_drop, sim.min_ref) {
                    let need_admit = sim.has_preplanned && (try_drop > sim.sim_dropped || try_size.saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3));
                    let dyn_name = self.dynamic.find_name_fast_hashed(name_hash, name, u64::MAX);
                    if !need_admit || self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed).check_admit(pair_hash) {
                        let dyn_rel = if static_hit.is_none() { dyn_name.filter(|&na| na >= try_drop).and_then(|na| sim.sim_ic.checked_sub(na + 1)) } else { None };
                        (sim.sim_size, sim.sim_dropped) = (try_size, try_drop);
                        let abs = sim.sim_ic;
                        sim.sim_ic += 1;
                        if let Some((s, _)) = static_hit {
                            sim.enc_stage.push_prefixed_int(s as u64, 6, 0xc0);
                        } else if let Some(rel) = dyn_rel {
                            sim.enc_stage.push_prefixed_int(rel, 6, 0x80);
                        } else {
                            sim.enc_stage.push_str_prefixed(name, (5, 0x20, 0x40), use_huff);
                        }
                        sim.enc_stage.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
                        sim.push_mut(make_insert(pair_hash, name_hash));
                        if abs < sim.max_ref_abs {
                            sim.record_ref(abs);
                            sim.body.push_prefixed_int(abs - sim.base, 4, 0x10);
                            return;
                        }
                    }
                }
            }
        }
        let never = mode == IndexingMode::NeverIndexed;
        if let Some((s, _)) = static_hit {
            sim.body.push_prefixed_int(s as u64, 4, if never { 0x70 } else { 0x50 });
        } else if let Some(abs) = self.dynamic.find_name_fast(name, sim.max_ref_abs).filter(|&a| a >= sim.sim_dropped) {
            sim.record_ref(abs);
            sim.body.push_prefixed_int(sim.base - abs - 1, 4, if never { 0x60 } else { 0x40 });
        } else {
            let cache = self.lit_cache_mut();
            if let Some(w) = lookup_or_encode_lit_name(cache.seed, cache.name_slots_mut(), name, never, use_huff) {
                let _ = sim.body.try_extend_from_slice(w);
            } else {
                let _ = encode_string_prefixed(name, 3, 0x08, if never { 0x30 } else { 0x20 }, use_huff, &mut sim.body);
            }
        }
        sim.body.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
    }
    fn finish_dyn_sim(
        &mut self, mut sim: DynSimState<'_>, (framed, push_meta, need_cap): (bool, Option<(u64, usize)>, bool), field_section_out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
        lower_arena: &[u8],
    ) -> Result<usize, H3Error> {
        let fs_start = field_section_out.len();
        let written = self.finish_encode_inner_frame(&mut sim.body, (sim.ric, sim.base), (framed, push_meta), field_section_out)?;
        if let Err(e) = self.commit_encode_inner_muts(need_cap, encoder_stream_out, &sim.enc_stage, &sim.stack_muts[..sim.stack_muts_len], sim.heap_muts, lower_arena) {
            field_section_out.truncate(fs_start);
            return Err(e);
        }
        if let Some(sid) = sim.stream_id.filter(|_| sim.ric > 0) {
            let mut sec = sim.sec_refs.unwrap_or_else(|| SectionRef::new(sim.ric));
            sec.ric = sim.ric;
            self.record_section_refs(sid, sim.ric, sec);
        }
        Ok(written)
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
        let (can_insert, need_cap, max_ref_abs, static_only_path) = self.prepare_dyn_path(stream_id, encoder_stream_out.is_some());
        if static_only_path {
            let fs_start = field_section_out.len();
            let w = self.encode_header_map_static_stream(framed, prefix, headers, (skip_host, skip_protocol), field_section_out)?;
            self.maybe_announce_cap(need_cap, field_section_out, fs_start, encoder_stream_out)?;
            return Ok(w);
        }
        if can_insert {
            self.flush_inline_refs();
        }
        let mut sim = DynSimState::new(&self.dynamic, (stream_id, can_insert, max_ref_abs, false), (0, u64::MAX));
        let mut lower_mut_arena = Vec::<u8>::new();
        for_each_header_map_entry(prefix, headers, (skip_host, skip_protocol), |name, value, raw_mode| {
            self.sim_encode_header(&mut sim, (name, value, raw_mode), |ph, nh| {
                let off = lower_mut_arena.len();
                lower_mut_arena.extend_from_slice(name);
                DynMut::InsertLowered(off, name.len(), value, ph, nh)
            });
        });
        self.finish_dyn_sim(sim, (framed, None, need_cap), field_section_out, encoder_stream_out, &lower_mut_arena)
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
    fn emit_mixed_warm_inner(
        &mut self, (framed, stream_id, sens_mask): (bool, Option<u64>, u32), headers: &[(&[u8], &[u8])], plans: &[u64], (mut ric, mut min_ref, max_abs, can_insert): (u64, u64, u64, bool), out_meta: OutboundMeta,
        field_section_out: &mut dyn ByteSink,
    ) -> Option<(Result<usize, H3Error>, bool)> {
        const BUF_N: usize = 320;
        const BODY_START: usize = 8;
        let all_unmatched_sensitive = plans.iter().enumerate().all(|(i, &p)| p != 0 || effective_indexing_mode(headers[i].0, raw_mode_for(sens_mask, i)) == IndexingMode::NeverIndexed);
        let cache_sec = all_unmatched_sensitive && headers.len() <= ENC_SEC_HDR_MAX;
        let (base, cap, cur_size, mut buf, mut pos, mut sec) = (if cache_sec { ric } else { self.dynamic.insert_count() }, self.dynamic.capacity(), self.dynamic.size(), [0u8; BUF_N], BODY_START, SectionRef::new(0));
        let (mut ref_rels, mut refs_len, mut refs_ok) = ([0u8; DYN_ENC_REFS_MAX], 0u8, cache_sec);
        let eff_max_abs = if cache_sec { ric } else { max_abs };
        for (i, &p) in plans.iter().enumerate() {
            if p != 0 {
                let val = p & PLAN_VAL_MASK;
                let (v, pfx) = if (p & PLAN_STATIC_BIT) != 0 {
                    (val, 0xc0u8)
                } else {
                    let rel = base - val - 1;
                    if cache_sec {
                        record_dyn_ref_rel(val, rel, &mut min_ref, &mut ref_rels, &mut refs_len, &mut refs_ok);
                    }
                    if stream_id.is_some() {
                        sec.push(val);
                    }
                    (rel, 0x80u8)
                };
                if !push_short_prefixed(&mut buf, &mut pos, v, 63, pfx) {
                    return None;
                }
                continue;
            }
            let (name, value) = headers[i];
            let (mode, static_hit) = (effective_indexing_mode(name, raw_mode_for(sens_mask, i)), static_lookup(name, value));
            if mode == IndexingMode::Indexed && can_insert {
                let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
                if Self::should_fallback_for_insert_parts(&mut self.dynamic, d, self.dyn_sec.as_deref(), (name, value), (cur_size, cap), min_ref, None) {
                    return None;
                }
            }
            let prev_refs = sec.inline_len as usize + sec.extra_refs.len();
            if !self.emit_dynamic_literal_fixed(&mut buf, &mut pos, (name, value, mode), static_hit, (base, eff_max_abs, stream_id.is_some() || cache_sec), (&mut ric, &mut sec)) {
                return None;
            }
            if cache_sec {
                let new_refs = sec.inline_len as usize + sec.extra_refs.len();
                if new_refs > prev_refs {
                    let na = if new_refs <= INLINE_SECTION_REFS { sec.inline_refs[new_refs - 1] } else { sec.extra_refs[sec.extra_refs.len() - 1] };
                    record_dyn_ref_rel(na, base - na - 1, &mut min_ref, &mut ref_rels, &mut refs_len, &mut refs_ok);
                    if stream_id.is_none() {
                        if new_refs <= INLINE_SECTION_REFS {
                            sec.inline_len -= 1;
                        } else {
                            let _ = sec.extra_refs.pop();
                        }
                    }
                }
            }
        }
        let res = self.finish_fixed_dyn_buf(framed, stream_id, (&mut buf, BODY_START, pos), (base, ric, &mut sec), field_section_out)?;
        let mut did_cache = false;
        if res.is_ok() && cache_sec && refs_ok {
            let pstart = BODY_START - 2;
            let flen = pos - pstart;
            if flen <= DYN_ENC_WIRE_MAX {
                self.store_dyn_sec((ric, min_ref, sens_mask), headers, &buf[pstart..pos], (ref_rels, refs_len), out_meta);
                did_cache = true;
            }
        }
        Some((res, did_cache))
    }
    #[cold]
    #[inline(never)]
    fn should_fallback_for_insert_parts(
        dynamic: &mut QpackDynamicTable, d: &mut EncoderDynState, dyn_sec: Option<&DynSecCache>, (name, value): (&[u8], &[u8]), (cur_size, cap): (usize, usize), min_ref: u64, pair_hash: Option<u64>,
    ) -> bool {
        let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        if cap == 0 || esz.saturating_mul(2) > cap {
            return false;
        }
        let admitted = cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) || d.check_admit(pair_hash.unwrap_or_else(|| seeded_hash_pair(dynamic.hash_seed(), name, value)));
        if admitted {
            if d.inline_uncommitted_mask != 0 {
                d.flush_uncommitted_into(dynamic, dyn_sec);
            }
            let (mut ts, mut td) = (cur_size, dynamic.dropped_count());
            return dynamic.sim_evict(esz, &mut ts, &mut td, min_ref);
        }
        false
    }
    #[cold]
    #[inline(never)]
    fn encode_static_uncached(buf: &mut [u8], mut pos: usize, out: &mut dyn ByteSink, (name, value, raw_mode): (&[u8], &[u8], IndexingMode), use_huff: bool) -> Result<usize, H3Error> {
        let mode = effective_indexing_mode(name, raw_mode);
        let never = mode == IndexingMode::NeverIndexed;
        if let Some((s_idx, exact)) = static_lookup(name, value) {
            if pos + 2 > STAGE_FLUSH_LIM {
                out.try_extend_from_slice(&buf[..pos])?;
                pos = 0;
            }
            if exact && !never {
                let _ = push_short_prefixed(buf, &mut pos, s_idx as u64, 63, 0xc0);
                return Ok(pos);
            }
            let _ = push_short_prefixed(buf, &mut pos, s_idx as u64, 15, if never { 0x70 } else { 0x50 });
        } else {
            push_str_buf(buf, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?;
        }
        push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?;
        Ok(pos)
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
    fn emit_static_section_slot(cache: &mut EncodeLitCache, (set, ord, idx): (usize, usize, usize), headers: &[(&[u8], &[u8])], framed: bool, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let wire = cache.arena.wire_slice(&cache.arena.slots[idx], framed);
        let wl = wire.len();
        out.try_extend_from_slice(wire).map_err(H3Error::from)?;
        cache.arena.promote(set, ord);
        cache.last_slot = idx as u8;
        set_prefer_template_mask(&mut cache.tpl_shape_mask, headers, false);
        Ok(wl)
    }
    #[inline(never)]
    fn try_encode_static_tpl_core<const ALREADY_PREFERRED: bool, S: ByteSink + ?Sized, R>(
        &mut self, (framed, sens_mask): (bool, u32), headers: &[(&[u8], &[u8])], out: &mut S, check_var: impl FnOnce(u8, &[u8], &[u8], u64, u16, OutboundMeta) -> Result<Option<R>, H3Error>,
    ) -> Result<Option<(usize, R)>, H3Error> {
        let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
        if headers.len() < 2 || headers.len() > SEC_KV_HDR_MAX + 1 || (framed && self.needs_capacity_announcement()) {
            return Ok(None);
        }
        let Some(cache) = self.lit_cache.as_deref_mut() else {
            return Ok(None);
        };
        let Some(tset) = cache.tpl.as_deref_mut() else {
            return Ok(None);
        };
        let Some(ti) = tset.find_and_promote(|tpl| tpl.extra.use_huff == use_huff && tpl.matches_common(headers, sens_mask, framed)) else {
            return Ok(None);
        };
        let tpl = &tset.slots[ti];
        let (pwl, swl, vnwl, var_flags) = (tpl.extra.pfx_wire_len as usize, tpl.extra.sfx_wire_len as usize, tpl.var_name_wire_len as usize, tpl.var_flags);
        let (name, value) = headers[tpl.pfx_hdr_len as usize];
        let base_off = if framed { 3 } else { 0 };
        if !tpl.matches_var_name(name) || base_off + pwl + vnwl + 2 + value.len() + swl > STAGE_FLUSH_LIM {
            return Ok(None);
        }
        let Some(checked) = check_var(tpl.var_kind, name, value, tpl.fixed_total_size, tpl.fixed_max_val, tpl.out_meta)? else {
            return Ok(None);
        };
        let staged_tag = if framed { 0x80 | (ti as u8) } else { ti as u8 };
        if cache.tpl_staged_slot != staged_tag {
            cache.stage[base_off..base_off + pwl].copy_from_slice(&tpl.extra.wire[..pwl]);
            cache.tpl_staged_slot = staged_tag;
        }
        let mut pos = base_off + pwl;
        let vh = if let (Some(&f8), Some(&l8)) = (value.first_chunk::<8>(), value.last_chunk::<8>()) {
            let h = (u64::from_ne_bytes(f8) ^ u64::from_ne_bytes(l8).rotate_left(19) ^ cache.seed ^ (value.len() as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h ^ (h >> 33)
        } else {
            hash_bytes_wy::<false>(value, cache.seed)
        };
        let encoded_var = if (var_flags & TPL_VAR_STATIC_EXACT) != 0
            && value.len() <= 47
            && let Some((s_idx, true)) = static_lookup(name, value)
        {
            let _ = push_short_prefixed(&mut cache.stage, &mut pos, s_idx as u64, 63, 0xc0);
            true
        } else {
            copy_short_inline(&mut cache.stage[pos..pos + vnwl], &tpl.var_name_wire[..vnwl]);
            pos += vnwl;
            ValWireCache::push_val_hashed(&mut self.val_cache, vh, &mut cache.stage[..STAGE_FLUSH_LIM], &mut pos, value, use_huff)
        };
        if !encoded_var || pos + swl > STAGE_BUF_LEN {
            return Ok(None);
        }
        if swl > 0 {
            cache.stage[pos..pos + swl].copy_from_slice(&tpl.extra.wire[pwl..pwl + swl]);
            pos += swl;
        }
        let fstart = if framed { prepend_headers_prefix(&mut cache.stage, 3, pos - 3) } else { 0 };
        let written = pos - fstart;
        out.try_extend_from_slice(&cache.stage[fstart..pos]).map_err(H3Error::from)?;
        let promote = !framed && cacheable && pos <= ENC_SEC_WIRE_MAX && {
            let vh_tag = vh | 1;
            let prev = core::mem::replace(&mut tset.slots[ti].extra.last_var_hash, vh_tag);
            prev == vh_tag
        };
        if !ALREADY_PREFERRED {
            set_prefer_template_mask(&mut cache.tpl_shape_mask, headers, true);
        }
        if promote {
            let sig = Self::enc_sec_sig64(cache.seed, headers, sens_mask, use_huff);
            cache.store_section(sig, headers, StaticEncExtra { sens_mask, use_huff }, None, (0, pos), OutboundMeta::NONE);
            set_prefer_template_mask(&mut cache.tpl_shape_mask, headers, false);
        }
        Ok(Some((written, checked)))
    }
    #[inline(always)]
    pub(crate) fn prefer_static_tpl(&self, headers: &[(&[u8], &[u8])]) -> bool {
        self.lit_cache.as_deref().is_some_and(|c| prefer_template_mask(c.tpl_shape_mask, headers))
    }
    #[inline(always)]
    pub(crate) fn try_encode_framed_static_tpl<R>(
        &mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, out: &mut dyn ByteSink, check_var: impl FnOnce(u8, &[u8], &[u8], u64, u16, OutboundMeta) -> Result<Option<R>, H3Error>,
    ) -> Result<Option<(usize, R)>, H3Error> {
        self.try_encode_static_tpl_core::<false, dyn ByteSink, R>((true, sens_mask), headers, out, check_var)
    }
    #[inline(never)]
    fn encode_static_only_pairs_miss(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut dyn ByteSink, tpl_checked: bool) -> Result<usize, H3Error> {
        let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
        if !tpl_checked && let Some((w, ())) = self.try_encode_static_tpl_core::<false, dyn ByteSink, ()>((false, sens_mask), headers, field_section_out, |_, _, _, _, _, _| Ok(Some(())))? {
            return Ok(w);
        }
        let sig = if cacheable { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, use_huff) } else { 0 };
        if cacheable
            && let Some(cache) = self.lit_cache.as_deref_mut()
            && let Some(hit) = cache.probe_set(sig, headers, sens_mask, use_huff, false)
        {
            return Self::emit_static_section_slot(cache, hit, headers, false, field_section_out);
        }
        let mut spill = Vec::new();
        let (written, spilled, varied_tpl) = self.encode_static_only_core(HeaderSlice::Pairs(headers, sens_mask), field_section_out, if cacheable { Some(&mut spill) } else { None })?;
        if cacheable
            && !varied_tpl
            && written <= ENC_SEC_WIRE_MAX
            && let Some(cache) = self.lit_cache.as_deref_mut()
        {
            cache.store_section(sig, headers, StaticEncExtra { sens_mask, use_huff }, spilled.then_some(spill.as_slice()), (0, written), OutboundMeta::NONE);
            set_prefer_template_mask(&mut cache.tpl_shape_mask, headers, false);
        }
        Ok(written)
    }
    #[inline(always)]
    fn encode_static_only_pairs<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut S) -> Result<usize, H3Error> {
        let mut tpl_checked = false;
        if !headers.is_empty()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            if !prefer_template_mask(cache.tpl_shape_mask, headers) {
                let sec = &cache.arena.slots[(cache.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
                if sec.valid && sec.extra.sens_mask == sens_mask && (sec.hdr_len as usize) == headers.len() && sec.extra.use_huff == self.use_huffman && cache.arena.kv_matches(sec, headers) {
                    let wire = cache.arena.wire_slice(sec, false);
                    field_section_out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                    return Ok(wire.len());
                }
            } else {
                if let Some((w, ())) = self.try_encode_static_tpl_core::<true, S, ()>((false, sens_mask), headers, field_section_out, |_, _, _, _, _, _| Ok(Some(())))? {
                    return Ok(w);
                }
                tpl_checked = true;
            }
        }
        self.encode_static_only_pairs_miss(headers, sens_mask, &mut as_dyn_sink(field_section_out), tpl_checked)
    }
    #[inline(never)]
    fn encode_static_loop<'a>(
        buf: &mut [u8], headers: HeaderSlice<'a>, start_pos: usize, use_huff: bool, out: &mut dyn ByteSink, mut hdr_offs: Option<&mut [u16; SEC_KV_HDR_MAX + 2]>, mut on_step: Option<StaticStepFn<'a, '_>>,
    ) -> Result<Option<(usize, bool)>, H3Error> {
        let (mut pos, mut spilled) = (start_pos, false);
        (buf[start_pos - 2], buf[start_pos - 1]) = (0, 0);
        for i in 0..headers.len() {
            if let Some(offs) = hdr_offs.as_deref_mut()
                && i < offs.len()
            {
                offs[i] = pos as u16;
            }
            let (name, value, mode) = headers.get(i);
            if let Some(f) = on_step.as_deref_mut()
                && !f(name, value)?
            {
                return Ok(None);
            }
            let prev = out.len();
            pos = Self::encode_static_uncached(buf, pos, out, (name, value, mode), use_huff)?;
            spilled |= out.len() != prev;
        }
        Ok(Some((pos, spilled)))
    }
    #[cold]
    #[inline(never)]
    fn store_static_tpl_from_stage(
        cache: &mut EncodeLitCache, hdrs: &[(&[u8], &[u8])], (sens_mask, use_huff, framed): (u32, bool, bool), out_meta: OutboundMeta, (stage_base, pos): (usize, usize), hdr_offs: &mut [u16; SEC_KV_HDR_MAX + 2],
    ) -> bool {
        let sec_len = pos - stage_base;
        if hdrs.len() < 2 || hdrs.len() > SEC_KV_HDR_MAX + 1 || sec_len > ENC_TPL_WIRE_MAX {
            return false;
        }
        hdr_offs[hdrs.len()] = pos as u16;
        let seed = cache.seed;
        let tset = cache.tpl.get_or_insert_with(TemplateSet::<StaticTemplateExtra>::alloc_boxed);
        let diff_slot = tset.slots.iter().enumerate().find_map(|(ti, tpl)| {
            if !(tpl.valid && tpl.extra.use_huff == use_huff && tpl.sens_mask == sens_mask && (tpl.pfx_hdr_len as usize) + (tpl.sfx_hdr_len as usize) + 1 == hdrs.len()) {
                return None;
            }
            let (mut diff_idx, mut diff_cnt) = (None, 0usize);
            for (i, &(n, v)) in hdrs.iter().enumerate() {
                let ps = if i < tpl.pfx_hdr_len as usize { Some(i) } else { (i > tpl.pfx_hdr_len as usize).then(|| i - 1) };
                if let Some(ps) = ps
                    && !kv_matches_at(&tpl.kv, ps, &[(n, v)])
                {
                    diff_idx = Some(i);
                    diff_cnt += 1;
                    if diff_cnt > 1 {
                        return None;
                    }
                }
            }
            (diff_cnt == 1).then_some(diff_idx).flatten().map(|di| (ti, di))
        });
        let (ti, var_idx, detected_varied) = match diff_slot {
            Some((ti, di)) => (ti, di, true),
            None => (tset.victim(), hdrs.len() - 1, false),
        };
        let (pwl, sstart) = ((hdr_offs[var_idx] as usize) - stage_base, (hdr_offs[var_idx + 1] as usize) - stage_base);
        let swl = sec_len - sstart;
        if pwl + swl <= ENC_TPL_WIRE_MAX {
            let tpl = &mut tset.slots[ti];
            if store_kv_split(&mut tpl.kv, &hdrs[..var_idx], &hdrs[var_idx + 1..]) {
                let (vname, vval) = hdrs[var_idx];
                let var_never = (sens_mask != 0 && var_idx < 32 && ((sens_mask >> var_idx) & 1) != 0) || is_sensitive_header(vname);
                let vw = Self::cache_var_name_wire(vname, var_never, use_huff, &mut tpl.base.var_name, &mut tpl.base.var_name_wire);
                tpl.base.populate(hdrs, var_idx, sens_mask, out_meta, vw);
                tpl.extra.use_huff = use_huff;
                tpl.extra.pfx_wire_len = pwl as u16;
                tpl.extra.sfx_wire_len = swl as u16;
                tpl.extra.last_var_hash = hash_bytes_wy::<false>(vval, seed) | 1;
                tpl.extra.wire[..pwl].copy_from_slice(&cache.stage[stage_base..stage_base + pwl]);
                if swl > 0 {
                    tpl.extra.wire[pwl..pwl + swl].copy_from_slice(&cache.stage[stage_base + sstart..pos]);
                }
                tset.promote(ti);
                cache.tpl_staged_slot = if framed { 0x80 | (ti as u8) } else { ti as u8 };
                if detected_varied {
                    set_prefer_template_mask(&mut cache.tpl_shape_mask, hdrs, true);
                }
                return detected_varied;
            }
        }
        false
    }
    #[inline(never)]
    fn encode_static_only_core(&mut self, headers: HeaderSlice<'_>, field_section_out: &mut dyn ByteSink, mut spill: Option<&mut Vec<u8>>) -> Result<(usize, bool, bool), H3Error> {
        let (use_huff, start_len, first_call) = (self.use_huffman, field_section_out.len(), self.lit_cache.is_none() && !self.static_enc_seen);
        let res: Result<(usize, bool, bool), H3Error> = (|| {
            let (mut stack_buf, mut hdr_offs) = ([0u8; STAGE_BUF_LEN], [0u16; SEC_KV_HDR_MAX + 2]);
            let (stage, offs, target): (&mut [u8], Option<&mut [u16; SEC_KV_HDR_MAX + 2]>, &mut dyn ByteSink) = if first_call {
                self.static_enc_seen = true;
                (&mut stack_buf, None, field_section_out)
            } else {
                let cache = self.lit_cache_mut();
                cache.tpl_staged_slot = u8::MAX;
                (
                    &mut cache.stage,
                    Some(&mut hdr_offs),
                    match spill.as_deref_mut() {
                        Some(sp) => sp,
                        None => field_section_out,
                    },
                )
            };
            let Some((pos, spilled)) = Self::encode_static_loop(stage, headers, 2, use_huff, target, offs, None)? else {
                return Ok((0, false, false));
            };
            if !first_call
                && spilled
                && let Some(sp) = spill
            {
                if pos > 0 {
                    sp.extend_from_slice(&stage[..pos]);
                }
                field_section_out.try_extend_from_slice(sp)?;
                return Ok((sp.len(), true, false));
            }
            if pos > 0 {
                field_section_out.try_extend_from_slice(&stage[..pos])?;
            }
            let written = field_section_out.len() - start_len;
            let varied_tpl = if !first_call
                && written == pos
                && let Some(cache) = self.lit_cache.as_deref_mut()
            {
                match headers {
                    HeaderSlice::Pairs(hdrs, sm) => Self::store_static_tpl_from_stage(cache, hdrs, (sm, use_huff, false), OutboundMeta::NONE, (0, pos), &mut hdr_offs),
                    HeaderSlice::Modes(_) => false,
                }
            } else {
                false
            };
            Ok((written, false, varied_tpl))
        })();
        res.inspect_err(|_| field_section_out.truncate(start_len))
    }
    #[inline]
    fn cache_var_name_wire(vname: &[u8], never: bool, use_huff: bool, dst_name: &mut [u8; LIT_NAME_MAX], dst_wire: &mut [u8; LIT_NAME_WIRE_MAX]) -> (u8, u8, u8) {
        if vname.len().wrapping_sub(1) >= LIT_NAME_MAX {
            return (0, 0, 0);
        }
        let is_never = never || is_sensitive_header(vname);
        if let Some((s_idx, _)) = static_lookup(vname, b"") {
            let mut npos = 0usize;
            if push_short_prefixed(dst_wire, &mut npos, s_idx as u64, 15, if is_never { 0x70 } else { 0x50 }) {
                dst_name[..vname.len()].copy_from_slice(vname);
                return (vname.len() as u8, npos as u8, if is_never { TPL_VAR_NEVER } else { TPL_VAR_STATIC_EXACT });
            }
            return (0, 0, 0);
        }
        let mut npos = 0usize;
        if push_str_slice(dst_wire, &mut npos, vname, (7, 0x08, if is_never { 0x30 } else { 0x20 }), use_huff) && npos <= LIT_NAME_WIRE_MAX {
            dst_name[..vname.len()].copy_from_slice(vname);
            return (vname.len() as u8, npos as u8, if is_never { TPL_VAR_NEVER } else { 0 });
        }
        (0, 0, 0)
    }
    #[inline]
    fn maybe_announce_cap(&mut self, cond: bool, out: &mut dyn ByteSink, out_start: usize, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>) -> Result<(), H3Error> {
        if cond
            && let Some(enc_out) = encoder_stream_out
            && let Err(e) = self.ensure_capacity_announced(enc_out)
        {
            out.truncate(out_start);
            return Err(e);
        }
        Ok(())
    }
    #[inline(never)]
    fn finish_framed_static_buf(buf: &mut [u8], pos: usize, spilled: bool, spill: &mut Vec<u8>, out: &mut dyn ByteSink) -> Result<usize, H3Error> {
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
    #[inline(always)]
    pub(crate) fn try_encode_framed_static_cached_slice(&self, headers: &[(&[u8], &[u8])], sens_mask: u32) -> Option<(&[u8], OutboundMeta)> {
        if !headers.is_empty()
            && !self.needs_capacity_announcement()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            let sec = &cache.arena.slots[(cache.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
            if sec.valid && sec.out_meta.valid && sec.extra.sens_mask == sens_mask && (sec.hdr_len as usize) == headers.len() && sec.extra.use_huff == self.use_huffman && cache.arena.kv_matches(sec, headers) {
                return Some((cache.arena.wire_slice(sec, true), sec.out_meta));
            }
        }
        None
    }
    #[inline(always)]
    pub(crate) fn try_encode_framed_static_cached<R>(
        &self, headers: &[(&[u8], &[u8])], sens_mask: u32, out: &mut dyn ByteSink, check_meta: impl FnOnce(OutboundMeta) -> Result<Option<R>, H3Error>,
    ) -> Result<Option<(usize, R)>, H3Error> {
        if let Some((wire, meta)) = self.try_encode_framed_static_cached_slice(headers, sens_mask)
            && let Some(res) = check_meta(meta)?
        {
            out.try_extend_from_slice(wire).map_err(H3Error::from)?;
            return Ok(Some((wire.len(), res)));
        }
        Ok(None)
    }
    #[inline(never)]
    pub(crate) fn try_encode_framed_dyn_cached<R>(
        &mut self, (stream_id, sens_mask, has_enc_stream): (u64, u32, bool), headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink, check_meta: impl FnOnce(OutboundMeta) -> Result<Option<R>, H3Error>,
        check_var: impl FnOnce(u8, &[u8], &[u8], u64, u16, OutboundMeta) -> Result<Option<R>, H3Error>,
    ) -> Result<Option<(usize, R)>, H3Error> {
        if headers.is_empty() || headers.len() > ENC_SEC_HDR_MAX || self.needs_capacity_announcement() || self.dynamic.is_empty() {
            return Ok(None);
        }
        let drain_before = self.dyn_drain_before(has_enc_stream);
        let prefer_tpl = self.dyn_sec.as_deref().is_some_and(|c| prefer_template_mask(c.tpl_shape_mask, headers));
        let mut check_var = Some(check_var);
        if prefer_tpl && let Some(cv) = check_var.take() {
            match self.try_encode_dyn_tpl_core((true, Some(stream_id), sens_mask, true), headers, out, has_enc_stream, cv) {
                Some(Ok(r)) => return r.map(Some),
                Some(Err(())) => return Ok(None),
                None => {}
            }
        }
        let hit = self.dyn_sec.as_deref().and_then(|cache| {
            if let Some(last) = cache.lookup_mru(headers, sens_mask, drain_before, true) {
                let mru = &cache.arena.slots[last];
                Some((last, mru.extra.ric, mru.out_meta, None))
            } else {
                let sig = Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, false);
                cache.probe_set(sig, headers, (sens_mask, drain_before, u64::MAX, true)).map(|(set, ord, idx)| {
                    let ds = &cache.arena.slots[idx];
                    (idx, ds.extra.ric, ds.out_meta, Some((set, ord)))
                })
            }
        });
        let Some((idx, ric, out_meta, promote)) = hit else {
            if let Some(cv) = check_var.take()
                && let Some(Ok(r)) = self.try_encode_dyn_tpl_core((true, Some(stream_id), sens_mask, true), headers, out, has_enc_stream, cv)
            {
                return r.map(Some);
            }
            return Ok(None);
        };
        let Some(res) = self.can_use_dynamic_mru(Some(stream_id), ric).then(|| check_meta(out_meta)).transpose()?.flatten() else {
            return Ok(None);
        };
        Ok(Some((self.emit_dynamic_section_slot((idx, ric, promote), headers, true, Some(stream_id), out)?, res)))
    }
    #[inline(never)]
    pub(crate) fn encode_framed_static_fused_miss<'a, V: OutboundValidator<'a>>(
        &mut self, headers: &'a [(&'a [u8], &'a [u8])], sens_mask: u32, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, validator: &mut V,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        let (use_huff, hslice, first_call) = (self.use_huffman, HeaderSlice::Pairs(headers, sens_mask), self.lit_cache.is_none() && !self.static_enc_seen);
        let cacheable = !first_call && (1..=ENC_SEC_HDR_MAX).contains(&headers.len());
        let sig = if cacheable { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, use_huff) } else { 0 };
        if cacheable
            && let Some(cache) = self.lit_cache.as_deref_mut()
            && let Some(hit) = cache.probe_set(sig, headers, sens_mask, use_huff, true)
            && let Some(res) = validator.check_cached(cache.arena.slots[hit.2].out_meta)?
        {
            let out_start = out.len();
            let total = Self::emit_static_section_slot(cache, hit, headers, true, out)?;
            self.maybe_announce_cap(self.needs_capacity_announcement() && self.dynamic.capacity() == 0, out, out_start, encoder_stream_out)?;
            return Ok(Some((total, res)));
        }
        let (mut spill, mut stack_buf, mut hdr_offs) = (Vec::new(), [0u8; STAGE_BUF_LEN], [0u16; SEC_KV_HDR_MAX + 2]);
        let mut step = |name: &'a [u8], value: &'a [u8]| Ok(matches!(validator.step(name, value, false, false)?, OutboundStep::Continue(_)));
        let (stage_ref, offs): (&mut [u8], Option<&mut [u16; SEC_KV_HDR_MAX + 2]>) = if first_call {
            self.static_enc_seen = true;
            (&mut stack_buf, None)
        } else {
            let cache = self.lit_cache_mut();
            cache.tpl_staged_slot = u8::MAX;
            (&mut cache.stage, Some(&mut hdr_offs))
        };
        let Some((mut pos, spilled)) = Self::encode_static_loop(stage_ref, hslice, 5, use_huff, &mut spill, offs, Some(&mut step))? else {
            return Ok(None);
        };
        let Some((out_meta, res)) = validator.finish()? else {
            return Ok(None);
        };
        let stage: &mut [u8] = if first_call {
            &mut stack_buf
        } else {
            let cache = self.lit_cache.as_deref_mut().ok_or(H3Error::QpackEncoderStreamError)?;
            if spilled && pos > 0 {
                spill.extend_from_slice(&cache.stage[..pos]);
                pos = 0;
            }
            let varied_tpl = out_meta.valid && !spilled && Self::store_static_tpl_from_stage(cache, headers, (sens_mask, use_huff, true), out_meta, (3, pos), &mut hdr_offs);
            if out_meta.valid && cacheable && !varied_tpl {
                let wire_len = if spilled { spill.len().saturating_sub(3) } else { pos.saturating_sub(3) };
                if wire_len <= ENC_SEC_WIRE_MAX {
                    cache.store_section(sig, headers, StaticEncExtra { sens_mask, use_huff }, spilled.then(|| &spill[3..]), (3, pos), out_meta);
                    set_prefer_template_mask(&mut cache.tpl_shape_mask, headers, false);
                }
            }
            &mut cache.stage
        };
        let out_start = out.len();
        let written = Self::finish_framed_static_buf(stage, pos, spilled, &mut spill, out)?;
        self.maybe_announce_cap(self.needs_capacity_announcement() && self.dynamic.capacity() == 0, out, out_start, encoder_stream_out)?;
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
            let (_, need_cap, max_ref_abs, static_only_path) = self.prepare_dyn_path(Some(stream_id), encoder_stream_out.is_some());
            if static_only_path {
                let out_start = out.len();
                let res = match self.try_encode_framed_static_cached(headers, sens_mask, out, |meta| validator.check_cached(meta))? {
                    Some(hit) => Some(hit),
                    None => self.encode_framed_static_fused_miss(headers, sens_mask, out, None, validator)?,
                };
                if let Some((w, v)) = res {
                    if let Err(e) = post_check(&v) {
                        out.truncate(out_start);
                        return Err(e);
                    }
                    self.maybe_announce_cap(need_cap, out, out_start, encoder_stream_out)?;
                    return Ok(Some((w, v)));
                }
                return Ok(None);
            }
            if !self.dynamic.is_empty() && headers.len() <= WARM_MAX_HEADERS && !self.needs_capacity_announcement() {
                let has_enc_stream = encoder_stream_out.is_some();
                let drain_before = self.dyn_drain_before(has_enc_stream);
                let mut plans = [0u64; WARM_MAX_HEADERS];
                let (matched, ric, min_ref) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], max_ref_abs, drain_before, STATIC_SENSITIVE_MASK, sens_mask);
                if matched > 0 {
                    for &(name, val) in headers {
                        if !matches!(validator.step(name, val, false, false)?, OutboundStep::Continue(_)) {
                            return Ok(None);
                        }
                    }
                    let Some((out_meta, v)) = validator.finish()? else {
                        return Ok(None);
                    };
                    post_check(&v)?;
                    let w =
                        self.emit_planned_dyn_headers((true, Some(stream_id), sens_mask, false, out_meta), headers, &plans[..headers.len()], (matched, ric, min_ref, max_ref_abs), out, encoder_stream_out.as_deref_mut())?;
                    return Ok(Some((w, v)));
                }
            }
        }
        self.encode_framed_slice_fused((stream_id, push_meta), HeaderSlice::Pairs(headers, sens_mask), out, encoder_stream_out, validator, post_check)
    }
    #[inline]
    pub(crate) fn encode_framed_modes_fused<'a, V: OutboundValidator<'a>>(
        &mut self, stream_id: u64, headers: &'a [(&'a [u8], &'a [u8], IndexingMode)], out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, validator: &mut V,
    ) -> Result<Option<(usize, V::Output)>, H3Error> {
        self.encode_framed_slice_fused((stream_id, None), HeaderSlice::Modes(headers), out, encoder_stream_out, validator, |_| Ok(()))
    }
    #[inline(never)]
    fn encode_inner_core<'a>(
        &mut self, (stream_id, framed, push_meta): (Option<u64>, bool, Option<(u64, usize)>), headers: HeaderSlice<'a>, field_section_out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
        preplanned: Option<(&[u64], u64, u64)>, mut fused: Option<FusedValFn<'a, '_>>,
    ) -> Result<Option<usize>, H3Error> {
        let (can_insert, need_cap, max_ref_abs, static_only_path) = self.prepare_dyn_path(stream_id, encoder_stream_out.is_some());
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
            let w = maybe_framed(framed, push_meta, field_section_out, |sink| self.encode_static_only_core(headers, sink, None).map(|(w, _, _)| w))?;
            self.maybe_announce_cap(need_cap, field_section_out, fs_start, encoder_stream_out)?;
            return Ok(Some(w));
        }
        if can_insert {
            self.flush_inline_refs();
        }
        let (pp_slice, init_ric, init_min_ref) = preplanned.unwrap_or((&[], 0u64, u64::MAX));
        let mut sim = DynSimState::new(&self.dynamic, (stream_id, can_insert, max_ref_abs, !pp_slice.is_empty()), (init_ric, init_min_ref));
        for i in 0..headers.len() {
            if let Some(&p) = pp_slice.get(i)
                && p != 0
            {
                let val = p & PLAN_VAL_MASK;
                if (p & PLAN_STATIC_BIT) != 0 {
                    sim.body.push_prefixed_int(val, 6, 0xc0);
                } else {
                    sim.body.push_prefixed_int(sim.base - val - 1, 6, 0x80);
                    if sim.stream_id.is_some() {
                        sim.sec_refs.get_or_insert_with(|| SectionRef::new(0)).push(val);
                    }
                }
                continue;
            }
            let (name, value, raw_mode) = headers.get(i);
            if let Some(f) = fused.as_mut()
                && !f(Some((name, value)))?
            {
                return Ok(None);
            }
            self.sim_encode_header(&mut sim, (name, value, raw_mode), |ph, nh| DynMut::Insert(name, value, ph, nh));
        }
        if let Some(f) = fused
            && !f(None)?
        {
            return Ok(None);
        }
        Ok(Some(self.finish_dyn_sim(sim, (framed, push_meta, need_cap), field_section_out, encoder_stream_out, &[])?))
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
        let pfx = &pfx_buf[..pfx_len];
        let fs_len = pfx_len + body.payload_from(PREFIX_RESERVE).len();
        if push_meta.is_none()
            && pfx_len + if framed { 3 } else { 0 } <= PREFIX_RESERVE
            && (!framed || fs_len <= 16_383)
            && let Some((stack, pos)) = body.inline_slice_mut()
        {
            let pstart = PREFIX_RESERVE - pfx_len;
            stack[pstart..PREFIX_RESERVE].copy_from_slice(pfx);
            let start = if framed { prepend_headers_prefix(stack, pstart, fs_len) } else { pstart };
            field_section_out.try_extend_from_slice(&stack[start..pos]).map_err(H3Error::from)?;
            return Ok(pos - start);
        }
        let payload = body.payload_from(PREFIX_RESERVE);
        let push_hdr = match push_meta {
            Some((push_id, max_payload)) => {
                let payload_len = crate::varint::varint_len(push_id).ok_or(H3Error::VarIntOverflow)?.saturating_add(fs_len);
                bail_if!(payload_len > max_payload, H3Error::FrameTooLarge);
                Some((push_id, payload_len))
            }
            None => None,
        };
        crate::write_atomic(field_section_out, |o| {
            if let Some((push_id, payload_len)) = push_hdr {
                H3FrameHeader { frame_type: H3FrameType::PushPromise, length: payload_len as u64 }.encode(o)?;
                crate::varint::encode_varint_vec(push_id, o)?;
            } else if framed {
                H3FrameHeader { frame_type: H3FrameType::Headers, length: fs_len as u64 }.encode(o)?;
            }
            o.try_extend_from_slice(pfx)?;
            o.try_extend_from_slice(payload)?;
            Ok::<(), H3Error>(())
        })
    }
    #[cold]
    #[inline(never)]
    fn commit_encode_inner_muts(
        &mut self, need_cap: bool, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, enc_stage: &StageBuf, stack_muts: &[DynMut<'_>], heap_muts: Vec<DynMut<'_>>, lower_arena: &[u8],
    ) -> Result<(), H3Error> {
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
                self.invalidate_dyn_sec_below(u64::MAX, true);
            }
            if !stack_muts.is_empty() {
                let old_dropped = self.dynamic.dropped_count();
                for m in stack_muts.iter().copied().chain(heap_muts) {
                    match m {
                        DynMut::None => {}
                        DynMut::Dup(rel) => {
                            let _ = self.dynamic.insert_from_self(rel, None);
                        }
                        DynMut::Insert(n, v, ph, nh) => {
                            let _ = self.dynamic.insert_unvalidated_hashed_pair(n, v, ph, nh);
                        }
                        DynMut::InsertLowered(off, len, v, ph, nh) => {
                            let _ = self.dynamic.insert_unvalidated_hashed_pair(&lower_arena[off..off + len], v, ph, nh);
                        }
                    }
                }
                self.on_dyn_mutated(old_dropped);
            }
        }
        Ok(())
    }
}
