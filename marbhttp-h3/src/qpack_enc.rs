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
const LIT_CACHE_SLOTS: usize = 32;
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
const ENC_SEC_SETS: usize = 4;
const ENC_SEC_WAYS: usize = 4;
const ENC_SEC_SLOTS: usize = ENC_SEC_SETS * ENC_SEC_WAYS;
const DYN_ENC_SEC_SETS: usize = 4;
const DYN_ENC_SEC_WAYS: usize = 4;
const DYN_ENC_SEC_SLOTS: usize = DYN_ENC_SEC_SETS * DYN_ENC_SEC_WAYS;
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
const SEC_KV_BYTES: usize = SEC_KV_USABLE;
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
    const fn from_pairs(headers: &'a [(&'a [u8], &'a [u8])], sens_mask: u32) -> Self {
        if sens_mask == 0 {
            Self::Pairs(headers)
        } else {
            Self::PairsSens(headers, sens_mask)
        }
    }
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
    fn push_ref(&mut self, abs: u64) {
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
            self.inline_refs[l] = abs;
            self.inline_len = (l + 1) as u8;
        } else {
            self.extra_refs.push(abs);
        }
    }
    #[inline(always)]
    fn from_refs(ric: u64, refs: impl IntoIterator<Item = u64>) -> Self {
        let mut sec = Self::new(ric);
        for abs in refs {
            sec.push(abs);
        }
        sec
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
impl DynSecRefs {
    const EMPTY: Self = Self { ref_abs: [0; INLINE_SECTION_REFS], ref_rels: [0; DYN_ENC_REFS_MAX] };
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
impl<E: EncSlotExtra> EncSecSlot<E> {
    const EMPTY: Self = Self { sig: 0, kv_off: 0, wire_off: 0, meta_off: 0, wire_len: 0, hdr_len: 0, hdr_pfx_len: 0, valid: false, out_meta: OutboundMeta::NONE, extra: E::EMPTY };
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
#[derive(Clone, Debug)]
struct EncSecCache {
    last_slot: u8,
    arena: Lru4SectionArena<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>,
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
impl EncSecCache {
    #[cold]
    #[inline(never)]
    fn empty() -> Self {
        Self { last_slot: 0, arena: Lru4SectionArena::new() }
    }
    #[inline(never)]
    fn lookup_mru_raw(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool) -> Option<&[u8]> {
        let sec = &self.arena.slots[(self.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
        if sec.valid && sec.extra.sens_mask == sens_mask && (sec.hdr_len as usize) == headers.len() && sec.extra.use_huff == use_huff && self.arena.kv_matches(sec, headers) {
            Some(self.arena.wire_slice(sec, false))
        } else {
            None
        }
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
    fn store(&mut self, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, wire: &[u8], out_meta: OutboundMeta) {
        let Some((need_bytes, hdr, hs)) = validate_enc_sec_kv(headers, wire, ENC_SEC_WIRE_MAX) else {
            return;
        };
        let set = Lru4SectionArena::<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>::set_of(sig);
        let victim = self.arena.victim_idx(set);
        if self.arena.pack_enc_slot((set, victim, None, sig), headers, (&hdr, hs, wire), (out_meta, StaticEncExtra { sens_mask, use_huff }), (need_bytes, ENC_SEC_POOL_MAX, ENC_SEC_META_MAX)) {
            self.last_slot = victim as u8;
        }
    }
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
}
#[inline]
fn classify_tpl_var(headers: &[(&[u8], &[u8])], var_idx: usize, out_meta: OutboundMeta) -> (u8, u64, u16) {
    if !out_meta.valid {
        return (TPL_VAR_NONE, 0, 0);
    }
    let (vn, vv) = headers[var_idx];
    let var_sz = (vn.len() as u64).saturating_add(vv.len() as u64).saturating_add(32);
    let fixed_total_size = out_meta.total_size.saturating_sub(var_sz);
    let mut fixed_max_val = 0usize;
    for &(n, v) in headers[..var_idx].iter().chain(headers[var_idx + 1..].iter()) {
        let _ = n;
        if v.len() > fixed_max_val {
            fixed_max_val = v.len();
        }
    }
    let fmv = fixed_max_val.min(u16::MAX as usize) as u16;
    let kind = if vn == b":path" && out_meta.is_client_req && !out_meta.is_trailers {
        TPL_VAR_PATH
    } else if !vn.is_empty()
        && vn[0] != b':'
        && vn != b"host"
        && vn != b"te"
        && vn != b"content-length"
        && vn != b"priority"
        && vn != b"capsule-protocol"
        && !marbhttp_header_secure::binary_http::is_forbidden_header_name(vn)
    {
        TPL_VAR_REG
    } else {
        TPL_VAR_NONE
    };
    (kind, fixed_total_size, fmv)
}
#[inline(always)]
fn tpl_promote(last: &mut u8, lru: &mut [u8; TPL_SLOTS], slot: usize) {
    let s = slot as u8;
    *last = s;
    if lru[0] == s {
        return;
    }
    if let Some(pos) = lru.iter().position(|&x| x == s) {
        for i in (1..=pos).rev() {
            lru[i] = lru[i - 1];
        }
        lru[0] = s;
    }
}
#[derive(Clone, Debug)]
struct EncTemplate {
    base: TplBase,
    use_huff: bool,
    pfx_wire_len: u16,
    sfx_wire_len: u16,
    last_var_hash: u64,
    wire: Box<[u8]>,
}
impl core::ops::Deref for EncTemplate {
    type Target = TplBase;
    #[inline(always)]
    fn deref(&self) -> &TplBase {
        &self.base
    }
}
impl core::ops::DerefMut for EncTemplate {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut TplBase {
        &mut self.base
    }
}
impl EncTemplate {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self { base: TplBase::new(), use_huff: false, pfx_wire_len: 0, sfx_wire_len: 0, last_var_hash: 0, wire: alloc::vec![0u8; ENC_TPL_WIRE_MAX].into_boxed_slice() }
    }
}
trait TemplateSlot: core::ops::Deref<Target = TplBase> {
    fn new_slot() -> Self;
}
impl TemplateSlot for EncTemplate {
    fn new_slot() -> Self {
        Self::new()
    }
}
#[derive(Clone, Debug)]
struct TemplateSet<T> {
    last: u8,
    lru: [u8; TPL_SLOTS],
    slots: [T; TPL_SLOTS],
}
impl<T: TemplateSlot> TemplateSet<T> {
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self { last: 0, lru: [0, 1, 2, 3], slots: core::array::from_fn(|_| T::new_slot()) })
    }
    #[inline(always)]
    fn promote(&mut self, slot: usize) {
        tpl_promote(&mut self.last, &mut self.lru, slot);
    }
    #[inline(always)]
    fn victim(&self) -> usize {
        self.slots.iter().position(|s| !s.valid).unwrap_or(self.lru[TPL_SLOTS - 1] as usize)
    }
    #[cold]
    #[inline(never)]
    fn find_and_promote_rest(&mut self, last_i: usize, mut matches: impl FnMut(&T) -> bool) -> Option<usize> {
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
    fn find_and_promote(&mut self, mut matches: impl FnMut(&T) -> bool) -> Option<usize> {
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
struct ValWireSet {
    tags: u64,
    slots: [ValWireSlot; VAL_WIRE_WAYS],
}
impl ValWireSet {
    const EMPTY: Self = Self { tags: 0, slots: [ValWireSlot::EMPTY; VAL_WIRE_WAYS] };
}
type ValWireTable = Box<[ValWireSet]>;
struct ValWireCache;
impl ValWireCache {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> ValWireTable {
        crate::alloc_boxed_slice_cold(ValWireSet::EMPTY, VAL_WIRE_SETS)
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
    fn push_val_miss(cache: &mut Option<ValWireTable>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let start = *pos;
        if !push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff) {
            return false;
        }
        let (vl, wl) = (value.len(), *pos - start);
        if wl <= VAL_WIRE_ENC_MAX {
            let set_idx = Self::set_idx_hashed(val_hash, use_huff);
            let ws = &mut cache.get_or_insert_with(Self::alloc_boxed)[set_idx];
            let set = &mut ws.slots;
            let victim = set.iter().position(|s| s.wire_len == 0).or_else(|| set.iter().position(|s| (s.flags & 2) == 0)).unwrap_or_else(|| {
                set.iter_mut().for_each(|s| s.flags &= !2);
                0
            });
            let s = &mut set[victim];
            (s.val_len, s.wire_len, s.flags) = (vl as u8, wl as u8, u8::from(use_huff) | (((val_hash >> 32) as u8) & 0xfc));
            s.val[..vl].copy_from_slice(value);
            s.wire[..wl].copy_from_slice(&buf[start..*pos]);
            crate::swar_set_u16x4(&mut ws.tags, victim, Self::val_tag(vl, val_hash, use_huff));
        }
        true
    }
    #[inline]
    fn push_val_hashed(cache: &mut Option<ValWireTable>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let vl = value.len();
        if vl.wrapping_sub(1) < VAL_WIRE_MAX {
            if let Some(c) = cache.as_deref_mut() {
                let ws = &mut c[Self::set_idx_hashed(val_hash, use_huff)];
                let tag = Self::val_tag(vl, val_hash, use_huff);
                let mut m = crate::swar_match_u16x4(ws.tags, tag);
                while m != 0 {
                    let way = (m.trailing_zeros() >> 4) as usize;
                    m &= m - 1;
                    let s = &mut ws.slots[way];
                    if eq_bytes_eqlen(&s.val[..vl], value) {
                        if (s.flags & 2) == 0 {
                            s.flags |= 2;
                        }
                        let wl = s.wire_len as usize;
                        if *pos + wl > buf.len() {
                            return false;
                        }
                        if wl <= 32 && *pos + 32 <= buf.len() {
                            buf[*pos..*pos + 32].copy_from_slice(&s.wire[..32]);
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
struct DynSecTemplate {
    base: TplBase,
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
impl core::ops::Deref for DynSecTemplate {
    type Target = TplBase;
    #[inline(always)]
    fn deref(&self) -> &TplBase {
        &self.base
    }
}
impl core::ops::DerefMut for DynSecTemplate {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut TplBase {
        &mut self.base
    }
}
impl DynSecTemplate {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self {
            base: TplBase::new(),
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
impl TemplateSlot for DynSecTemplate {
    fn new_slot() -> Self {
        Self::new()
    }
}
#[inline(always)]
fn tpl_shape_bit(headers: &[(&[u8], &[u8])]) -> u32 {
    if headers.is_empty() {
        return 0;
    }
    let n = headers.len();
    let (n0, v0) = headers[0];
    let (nl, _) = headers[n - 1];
    let h = (n as u32).wrapping_mul(7) ^ ((n0.len() as u32) << 3) ^ ((nl.len() as u32) << 1) ^ (v0.first().copied().unwrap_or(0) as u32) ^ (nl.first().copied().unwrap_or(0) as u32);
    1u32 << (h & 31)
}
#[derive(Clone, Debug)]
struct DynSecCache {
    drain_before: u64,
    mru_ric: u64,
    tpl_shape_mask: u32,
    last_slot: u8,
    mru_refs_len: u8,
    tpl: Option<Box<TemplateSet<DynSecTemplate>>>,
    arena: Lru4SectionArena<DynSecEntry, u32, DYN_ENC_SEC_SETS, DYN_ENC_SEC_SLOTS>,
    refs: Box<[DynSecRefs]>,
}
#[derive(Clone, Debug)]
struct EncodeLitCache {
    tpl_shape_mask: u32,
    tpl_staged_slot: u8,
    tpl: Option<Box<TemplateSet<EncTemplate>>>,
    seed: u64,
    stage: Box<[u8]>,
    sections: EncSecCache,
    slots: Box<[LitSlot]>,
    long_slots: Option<Box<[LongLitSlot]>>,
    name_slots: Option<Box<[LitNameSlot]>>,
    lit_admit: [u32; LIT_CACHE_SLOTS],
}
impl SecKv {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self { meta: [(0, 0, 0); SEC_KV_HDR_MAX], bytes: alloc::vec![0u8; SEC_KV_BYTES].into_boxed_slice() }
    }
}
impl EncodeLitCache {
    const EMPTY_NAME: LitNameSlot = LitNameSlot { tag: 0, wire_len: 0, name_len: 0, name: [0; LIT_NAME_MAX], wire: [0; LIT_NAME_WIRE_MAX] };
    #[inline(always)]
    fn prefer_tpl(&self, headers: &[(&[u8], &[u8])]) -> bool {
        self.tpl_shape_mask != 0 && (self.tpl_shape_mask & tpl_shape_bit(headers)) != 0
    }
    #[inline(always)]
    fn set_prefer_tpl(&mut self, headers: &[(&[u8], &[u8])], is_tpl: bool) {
        let bit = tpl_shape_bit(headers);
        if is_tpl {
            self.tpl_shape_mask |= bit;
        } else {
            self.tpl_shape_mask &= !bit;
        }
    }
    #[inline(always)]
    fn alloc_boxed(seed: u64) -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            seed,
            tpl_shape_mask: 0,
            tpl_staged_slot: u8::MAX,
            lit_admit: [0; LIT_CACHE_SLOTS],
            sections: EncSecCache::empty(),
            slots: alloc::vec![LitSlot::EMPTY; LIT_CACHE_SLOTS].into_boxed_slice(),
            long_slots: None,
            name_slots: None,
            stage: alloc::vec![0u8; STAGE_BUF_LEN].into_boxed_slice(),
            tpl: None,
        })
    }
    #[inline(always)]
    fn name_slots_mut(&mut self) -> &mut [LitNameSlot] {
        self.name_slots.get_or_insert_with(|| crate::alloc_boxed_slice_cold(Self::EMPTY_NAME, LIT_NAME_SLOTS))
    }
}
impl DynSecCache {
    #[inline(always)]
    fn prefer_tpl(&self, headers: &[(&[u8], &[u8])]) -> bool {
        self.tpl_shape_mask != 0 && (self.tpl_shape_mask & tpl_shape_bit(headers)) != 0
    }
    #[inline(always)]
    fn set_prefer_tpl(&mut self, headers: &[(&[u8], &[u8])], is_tpl: bool) {
        let bit = tpl_shape_bit(headers);
        if is_tpl {
            self.tpl_shape_mask |= bit;
        } else {
            self.tpl_shape_mask &= !bit;
        }
    }
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            drain_before: 0,
            mru_ric: 0,
            tpl_shape_mask: 0,
            last_slot: 0,
            mru_refs_len: 0,
            tpl: None,
            refs: crate::alloc_boxed_slice_cold(DynSecRefs::EMPTY, DYN_ENC_SEC_SLOTS),
            arena: Lru4SectionArena::new(),
        })
    }
    #[inline(always)]
    fn set_mru(&mut self, idx: usize) {
        self.last_slot = idx as u8;
        let extra = self.arena.slots[idx].extra;
        self.mru_ric = extra.ric;
        self.mru_refs_len = extra.refs_len;
    }
    #[inline(always)]
    fn lookup_mru(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, has_enc_stream: bool, framed: bool) -> Option<&[u8]> {
        let slot_idx = (self.last_slot as usize) & (DYN_ENC_SEC_SLOTS - 1);
        let ds = &self.arena.slots[slot_idx];
        if ds.valid && ds.extra.sens_mask == sens_mask && (ds.hdr_len as usize) == headers.len() && (!has_enc_stream || ds.extra.min_abs() >= self.drain_before) && self.arena.kv_matches(ds, headers) {
            Some(self.arena.wire_slice(ds, framed))
        } else {
            None
        }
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
        let set = Lru4SectionArena::<DynSecEntry, u32, DYN_ENC_SEC_SETS, DYN_ENC_SEC_SLOTS>::set_of(sig);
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
            self.set_prefer_tpl(headers, false);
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
    (seeded_hash_pair(seed ^ (tag_len as u64), name, value) >> (64 - LIT_CACHE_SLOTS.trailing_zeros())) as usize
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
#[inline]
fn lookup_or_encode_lit_name<'a>(seed: u64, name_slots: &'a mut [LitNameSlot], name: &[u8], never: bool, use_huff: bool) -> Option<&'a [u8]> {
    let nl = name.len();
    if nl.wrapping_sub(1) >= LIT_NAME_MAX {
        return None;
    }
    let (idx, tag, pfx) = (lit_name_idx(seed, name), lit_name_tag(nl, never, use_huff), if never { 0x30 } else { 0x20 });
    let s = &mut name_slots[idx];
    if s.tag == tag && eq_bytes_eqlen(&s.name[..nl], name) {
        return Some(&s.wire[..s.wire_len as usize]);
    }
    let mut wl = 0usize;
    if !push_str_slice(&mut s.wire, &mut wl, name, (7, 0x08, pfx), use_huff) {
        s.tag = 0;
        return None;
    }
    (s.tag, s.wire_len, s.name_len) = (tag, wl as u8, nl as u8);
    s.name[..nl].copy_from_slice(name);
    Some(&s.wire[..wl])
}
enum LitProbe<'a> {
    Hit(u32, &'a [u8]),
    Miss(Option<(u32, usize, bool)>),
}
#[inline(always)]
fn probe_lit_slot<'a>(seed: u64, slots: &'a [LitSlot], long_slots: Option<&'a [LongLitSlot]>, name: &[u8], value: &[u8], raw_mode: IndexingMode, use_huff: bool) -> LitProbe<'a> {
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
fn stage_lit_hit(buf: &mut [u8], pos: &mut usize, wire: &[u8], out: &mut dyn ByteSink) -> Result<bool, H3Error> {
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
fn push_short_idx_buf(buf: &mut [u8], pos: &mut usize, idx: usize, pfx: u8, max1: usize) {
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
impl EncoderRefState {
    #[cold]
    #[inline(never)]
    fn with_seed(seed: u64) -> Self {
        Self { stream_refs: IntMap::with_seed(seed), ric_buckets: BTreeMap::new(), min_blocked_ric: u64::MAX }
    }
}
#[derive(Clone, Copy, Debug)]
struct InlineStreamSlot {
    sid: u64,
    ric: u64,
    lazy_extra_ref: u64,
    refs: [u64; INLINE_SECTION_REFS],
    refs_len: u8,
    count: u8,
    lazy_slot: u8,
    committed_count: u8,
}
impl InlineStreamSlot {
    const EMPTY: Self = Self { sid: u64::MAX, ric: 0, lazy_extra_ref: u64::MAX, refs: [0; INLINE_SECTION_REFS], refs_len: 0, count: 0, lazy_slot: u8::MAX, committed_count: 0 };
    #[inline]
    fn materialize_from(&mut self, ds: Option<&DynSecCache>) {
        let slot = self.lazy_slot as usize;
        if slot == u8::MAX as usize {
            return;
        }
        self.lazy_slot = u8::MAX;
        let extra = self.lazy_extra_ref;
        self.lazy_extra_ref = u64::MAX;
        if let Some(ds) = ds {
            if (0xf0..0xf0 + TPL_SLOTS).contains(&slot) {
                if let Some(tset) = ds.tpl.as_deref() {
                    let tpl = &tset.slots[slot - 0xf0];
                    let n = (tpl.refs_len as usize).min(INLINE_SECTION_REFS);
                    self.refs[..n].copy_from_slice(&tpl.refs[..n]);
                    if extra != u64::MAX && n < INLINE_SECTION_REFS {
                        self.refs[n] = extra;
                    }
                }
            } else if slot < ds.refs.len() {
                self.refs = ds.refs[slot].ref_abs;
            }
        }
    }
}
type DynAdmitTable = ([(u32, u32); 32], u32);
#[repr(C)]
#[derive(Clone, Debug)]
struct EncoderDynState {
    inline_mask: u16,
    inline_lazy_mask: u16,
    inline_uncommitted_mask: u16,
    tpl_staged_slot: u8,
    inline_slots: [InlineStreamSlot; INLINE_STREAMS],
    refs: Option<Box<EncoderRefState>>,
    dyn_admit: Option<Box<DynAdmitTable>>,
    tpl_buf: [u8; DYN_TPL_BUF_LEN],
}
#[derive(Clone, Copy)]
enum InlineRefSpec<'a> {
    Eager(&'a [u64]),
    Lazy { refs_len: usize, lazy_slot: u8, lazy_extra_ref: u64 },
}
impl InlineRefSpec<'_> {
    #[inline(always)]
    fn refs_len(self) -> usize {
        match self {
            Self::Eager(refs) => refs.len(),
            Self::Lazy { refs_len, .. } => refs_len,
        }
    }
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
    fn set_inline_slot(&mut self, idx: usize, sid: u64, ric: u64, refs_len: u8, lazy_slot: u8, lazy_extra_ref: u64) {
        let bit = 1u16 << idx;
        self.inline_mask |= bit;
        self.inline_uncommitted_mask |= bit;
        if lazy_slot != u8::MAX {
            self.inline_lazy_mask |= bit;
        } else {
            self.inline_lazy_mask &= !bit;
        }
        let s = &mut self.inline_slots[idx];
        (s.sid, s.ric, s.lazy_extra_ref, s.refs_len, s.count, s.lazy_slot, s.committed_count) = (sid, ric, lazy_extra_ref, refs_len, 1, lazy_slot, 0);
    }
    #[inline(always)]
    fn clear_inline_slot(&mut self, idx: usize) {
        let bit = !(1u16 << idx);
        self.inline_mask &= bit;
        self.inline_lazy_mask &= bit;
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
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            inline_mask: 0,
            inline_lazy_mask: 0,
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
    val_cache: Option<ValWireTable>,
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
    fn dyn_state_mut(&mut self) -> &mut EncoderDynState {
        self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed)
    }
    #[inline(always)]
    fn check_dyn_admit(&mut self, pair_hash: u64) -> bool {
        self.dyn_state_mut().check_admit(pair_hash)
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
            && let Some(idx) = d.find_inline(sid)
        {
            let s = &d.inline_slots[idx];
            (s.count as usize, s.ric)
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
    #[cold]
    #[inline(never)]
    fn materialize_inline_lazy_cold(&mut self) {
        if let Some(d) = self.dyn_state.as_deref_mut()
            && d.inline_lazy_mask != 0
        {
            let mut m = d.inline_lazy_mask;
            d.inline_lazy_mask = 0;
            let ds = self.dyn_sec.as_deref();
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                d.inline_slots[i].materialize_from(ds);
            }
        }
    }
    #[inline(always)]
    fn materialize_inline_lazy(&mut self) {
        if self.dyn_state.as_deref().is_some_and(|d| d.inline_lazy_mask != 0) {
            self.materialize_inline_lazy_cold();
        }
    }
    #[inline(always)]
    fn invalidate_dyn_sec(&mut self) {
        self.materialize_inline_lazy();
        if let Some(ds) = self.dyn_sec.as_deref_mut() {
            for e in ds.arena.slots.iter_mut() {
                e.valid = false;
            }
            ds.arena.tags.fill(0);
            ds.arena.buf.clear();
            ds.arena.aux.clear();
            if let Some(tset) = ds.tpl.as_deref_mut() {
                for t in tset.slots.iter_mut() {
                    t.valid = false;
                }
            }
        }
        if let Some(d) = self.dyn_state.as_deref_mut() {
            d.tpl_staged_slot = u8::MAX;
        }
    }
    #[inline]
    fn invalidate_evicted_dyn_sec(&mut self, old_dropped: u64) {
        let drain_before = self.dyn_drain_before(true);
        let new_dropped = self.dynamic.dropped_count();
        if new_dropped == old_dropped {
            if let Some(ds) = self.dyn_sec.as_deref_mut() {
                ds.drain_before = drain_before;
            }
            return;
        }
        self.materialize_inline_lazy();
        if let Some(ds) = self.dyn_sec.as_deref_mut() {
            ds.drain_before = drain_before;
            for (i, e) in ds.arena.slots.iter_mut().enumerate() {
                if e.valid && e.extra.min_abs() < new_dropped {
                    e.valid = false;
                    ds.arena.tags[i] = 0;
                }
            }
            if let Some(tset) = ds.tpl.as_deref_mut() {
                for t in tset.slots.iter_mut() {
                    if t.valid && (t.min_ref < new_dropped || (t.var_name_abs != u64::MAX && t.var_name_abs < new_dropped)) {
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
            self.invalidate_dyn_sec();
        }
        Ok(())
    }
    #[cold]
    #[inline(never)]
    fn flush_inline_refs_cold(&mut self) {
        self.materialize_inline_lazy();
        if let Some(d) = self.dyn_state.as_deref_mut() {
            let mut m = d.inline_uncommitted_mask;
            d.inline_uncommitted_mask = 0;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                let s = &mut d.inline_slots[i];
                let (n, pending) = (s.refs_len as usize, s.count.saturating_sub(s.committed_count));
                for _ in 0..pending {
                    for &abs in &s.refs[..n] {
                        self.dynamic.add_ref(abs);
                    }
                }
                s.committed_count = s.count;
            }
        }
    }
    #[inline(always)]
    fn flush_inline_refs(&mut self) {
        if self.dyn_state.as_deref().is_some_and(|d| d.inline_uncommitted_mask != 0) {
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
            self.invalidate_dyn_sec();
        };
        let old_dropped = self.dynamic.dropped_count();
        let res = self.dynamic.insert_from_self(rel_idx, None);
        if res.is_ok() {
            self.invalidate_evicted_dyn_sec(old_dropped);
        }
        res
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
        sec.add_all_refs(&mut self.dynamic);
        self.materialize_inline_lazy();
        let (krc, seed) = (self.known_received_count, self.dynamic.hash_seed());
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        let spilled = d.find_inline(sid).map(|idx| {
            let s = d.inline_slots[idx];
            d.clear_inline_slot(idx);
            s
        });
        let r = d.refs.get_or_insert_with(|| Box::new(EncoderRefState::with_seed(seed)));
        if let Some(s) = spilled {
            let (isid, iric, icnt, ccnt) = (s.sid, s.ric, s.count.max(1), s.committed_count);
            let isec = SectionRef { ric: iric, inline_refs: s.refs, inline_len: s.refs_len, extra_refs: Vec::new() };
            let st = r.stream_refs.get_or_insert_with(isid, StreamRefState::default);
            for _ in 0..icnt {
                st.push_back(isec.clone());
            }
            for _ in 0..icnt.saturating_sub(ccnt) as usize {
                isec.add_all_refs(&mut self.dynamic);
            }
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
        self.total_unacked_sections += 1;
    }
    #[inline(always)]
    fn insert_inline_slot(&mut self, idx: usize, sid: u64, ric: u64, spec: InlineRefSpec<'_>) {
        let krc = self.known_received_count;
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        match spec {
            InlineRefSpec::Eager(refs) => {
                d.set_inline_slot(idx, sid, ric, refs.len() as u8, u8::MAX, u64::MAX);
                d.inline_slots[idx].refs[..refs.len()].copy_from_slice(refs);
            }
            InlineRefSpec::Lazy { refs_len, lazy_slot, lazy_extra_ref } => {
                d.set_inline_slot(idx, sid, ric, refs_len as u8, lazy_slot, lazy_extra_ref);
            }
        }
        self.total_unacked_sections += 1;
        if ric > krc {
            self.blocked_streams_count += 1;
        }
    }
    #[inline(always)]
    fn bump_inline_slot(d: &mut EncoderDynState, total_unacked: &mut usize, idx: usize) {
        d.inline_slots[idx].count += 1;
        d.inline_uncommitted_mask |= 1u16 << idx;
        *total_unacked += 1;
    }
    #[inline(never)]
    fn try_record_inline_multi(&mut self, sid: u64, ric: u64, spec: InlineRefSpec<'_>) -> bool {
        let refs_len = spec.refs_len();
        let ds = self.dyn_sec.as_deref();
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        if let Some(idx) = d.find_inline(sid) {
            let bit = 1u16 << idx;
            let matched = match spec {
                InlineRefSpec::Eager(refs) => {
                    if (d.inline_lazy_mask & bit) != 0 {
                        d.inline_lazy_mask &= !bit;
                        d.inline_slots[idx].materialize_from(ds);
                    }
                    let s = &d.inline_slots[idx];
                    (s.count as usize) < MAX_TRACKED_SECTIONS_PER_STREAM && s.ric == ric && (s.refs_len as usize) == refs_len && s.refs[..refs_len] == *refs
                }
                InlineRefSpec::Lazy { lazy_slot, lazy_extra_ref, .. } => {
                    let s = &mut d.inline_slots[idx];
                    if (s.count as usize) < MAX_TRACKED_SECTIONS_PER_STREAM && s.ric == ric && (s.refs_len as usize) == refs_len {
                        if s.lazy_slot == lazy_slot && s.lazy_extra_ref == lazy_extra_ref {
                            true
                        } else if s.lazy_slot == u8::MAX
                            && (lazy_slot as usize) < DYN_ENC_SEC_SLOTS
                            && let Some(slot_refs) = ds.and_then(|c| c.refs.get(lazy_slot as usize)).map(|r| &r.ref_abs[..refs_len])
                            && s.refs[..refs_len] == *slot_refs
                        {
                            s.lazy_slot = lazy_slot;
                            s.lazy_extra_ref = lazy_extra_ref;
                            d.inline_lazy_mask |= bit;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
            };
            if matched {
                Self::bump_inline_slot(d, &mut self.total_unacked_sections, idx);
            }
            return matched;
        }
        if d.inline_mask != u16::MAX && d.refs.as_deref().is_none_or(|r| !r.stream_refs.contains_key(sid)) {
            let idx = (!d.inline_mask).trailing_zeros() as usize;
            self.insert_inline_slot(idx, sid, ric, spec);
            return true;
        }
        false
    }
    #[inline(always)]
    fn try_record_inline_spec(&mut self, sid: u64, ric: u64, spec: InlineRefSpec<'_>) -> bool {
        let refs_len = spec.refs_len();
        if sid == u64::MAX || refs_len > INLINE_SECTION_REFS {
            return false;
        }
        if self.total_unacked_sections == 0 {
            self.insert_inline_slot(0, sid, ric, spec);
            return true;
        }
        if let InlineRefSpec::Lazy { lazy_slot, lazy_extra_ref, .. } = spec
            && let Some(d) = self.dyn_state.as_deref_mut()
            && (d.inline_mask & 1) != 0
            && d.inline_slots[0].sid == sid
        {
            let s = &d.inline_slots[0];
            if (s.count as usize) < MAX_TRACKED_SECTIONS_PER_STREAM && s.ric == ric && s.lazy_slot == lazy_slot && s.lazy_extra_ref == lazy_extra_ref && (s.refs_len as usize) == refs_len {
                Self::bump_inline_slot(d, &mut self.total_unacked_sections, 0);
                return true;
            }
        }
        self.try_record_inline_multi(sid, ric, spec)
    }
    #[inline(never)]
    fn try_record_inline(&mut self, sid: u64, ric: u64, refs: &[u64]) -> bool {
        self.try_record_inline_spec(sid, ric, InlineRefSpec::Eager(refs))
    }
    #[inline(always)]
    fn try_record_inline_lazy(&mut self, sid: u64, ric: u64, refs_len: usize, lazy_slot: u8, lazy_extra_ref: u64) -> bool {
        self.try_record_inline_spec(sid, ric, InlineRefSpec::Lazy { refs_len, lazy_slot, lazy_extra_ref })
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
    fn record_refs_or_slow(&mut self, sid: u64, ric: u64, inline_refs: Option<&[u64]>, fallback: impl FnOnce() -> SectionRef) {
        if let Some(refs) = inline_refs
            && self.try_record_inline(sid, ric, refs)
        {
            return;
        }
        self.record_section_refs_slow(sid, ric, fallback());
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
        if let Some(d) = self.dyn_state.as_deref_mut() {
            let s = &d.inline_slots[idx];
            let (n, cnt, ric, ccnt) = (s.refs_len as usize, s.count.max(1), s.ric, s.committed_count);
            if ccnt > 0 {
                self.release_inline_refs_at_cold(idx, n, ccnt);
                if let Some(d2) = self.dyn_state.as_deref_mut() {
                    d2.clear_inline_slot(idx);
                }
            } else {
                d.clear_inline_slot(idx);
            }
            self.total_unacked_sections = self.total_unacked_sections.saturating_sub(cnt as usize);
            if ric > self.known_received_count {
                self.blocked_streams_count = self.blocked_streams_count.saturating_sub(1);
            }
        }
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
            && let Some(idx) = self.dyn_state.as_deref().and_then(|d| d.find_inline(stream_id))
        {
            self.ack_inline_slot_at(idx);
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
    #[inline(always)]
    pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, H3Error> {
        if let &[b] = buf
            && (0x80..0xff).contains(&b)
            && let Some(idx) = self.dyn_state.as_deref().and_then(|d| d.find_inline((b & 0x7f) as u64))
        {
            self.ack_inline_slot_at(idx);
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
        self.materialize_inline_lazy();
        let drain_before = self.dyn_drain_before(true);
        let cache = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        cache.drain_before = drain_before;
        cache.store(sig, headers, wire, (ric, min_abs, sens_mask, ref_rels, ref_abs, refs_len), out_meta);
    }
    #[inline(always)]
    fn dyn_drain_before(&self, has_enc_stream: bool) -> u64 {
        if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) {
            self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2)
        } else {
            0
        }
    }
    #[cold]
    #[inline(never)]
    fn emit_dyn_tpl_unmatched_var_cold(
        (dynamic, lit_cache, use_huff): (&QpackDynamicTable, &mut Option<Box<EncodeLitCache>>, bool), (buf, pos): (&mut [u8], &mut usize), hdr: (&[u8], &[u8], IndexingMode), ctx: (u64, u64, bool), ric: &mut u64,
    ) -> Option<Option<u64>> {
        let mut sec = SectionRef::new(0);
        if !Self::emit_dyn_literal_fixed_parts((dynamic, lit_cache, use_huff), (buf, pos), hdr, static_lookup(hdr.0, hdr.1), ctx, (ric, &mut sec)) {
            return None;
        }
        Some((sec.inline_len > 0).then(|| sec.inline_refs[0]))
    }
    #[cold]
    #[inline(never)]
    fn finish_dyn_tpl_overflow_wrapper(
        &mut self, (framed, stream_id, tpl_idx): (bool, Option<u64>, usize), (body_start, pos): (usize, usize), (base, ric): (u64, u64), extra_ref: Option<u64>, headers: &[(&[u8], &[u8])],
        field_section_out: &mut dyn ByteSink,
    ) -> Option<Result<Result<usize, H3Error>, ()>> {
        let mut prefs_copy = [0u64; SEC_KV_HDR_MAX];
        let rlen = {
            let tpl = &self.dyn_sec.as_deref()?.tpl.as_deref()?.slots[tpl_idx];
            let n = tpl.refs_len as usize;
            prefs_copy[..n].copy_from_slice(&tpl.refs[..n]);
            n
        };
        let mut tmp = [0u8; DYN_TPL_BUF_LEN];
        let d = self.dyn_state.as_deref()?;
        tmp[body_start..pos].copy_from_slice(&d.tpl_buf[body_start..pos]);
        let res = self.finish_dyn_tpl_overflow_cold((framed, stream_id), (&mut tmp, body_start, pos), (base, ric), &prefs_copy[..rlen], extra_ref, field_section_out);
        if let Some(ds) = self.dyn_sec.as_deref_mut() {
            ds.set_prefer_tpl(headers, matches!(res, Some(Ok(Ok(_)))));
        }
        res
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
            let ds = self.dyn_sec.as_deref_mut()?;
            let tset = ds.tpl.as_deref_mut()?;
            tset.find_and_promote(|tpl| {
                tpl.valid
                    && tpl.sens_mask == sens_mask
                    && (!require_meta || (tpl.out_meta.valid && tpl.var_kind != TPL_VAR_NONE))
                    && (tpl.pfx_hdr_len as usize) + 1 + (tpl.sfx_hdr_len as usize) == headers.len()
                    && tpl.min_ref >= dropped
                    && (tpl.var_name_abs == u64::MAX || tpl.var_name_abs >= dropped)
                    && tpl.min_ref >= drain_before
                    && (tpl.ric == 0 || tpl.ric <= max_abs)
                    && kv_matches_split(&tpl.kv, &headers[..tpl.pfx_hdr_len as usize], &headers[tpl.pfx_hdr_len as usize + 1..])
            })?
        };
        let ds = self.dyn_sec.as_deref()?;
        let tpl = &ds.tpl.as_deref()?.slots[ti];
        let pn = tpl.pfx_hdr_len as usize;
        let (name, value) = headers[pn];
        let vn_hit = tpl.var_name_wire_len != 0 && tpl.var_use_huff == self.use_huffman && (tpl.var_name_len as usize) == name.len() && eq_bytes_eqlen(&tpl.var_name[..name.len()], name);
        if require_meta && !vn_hit {
            return None;
        }
        let checked_out = match check_var(tpl.var_kind, name, value, tpl.fixed_total_size, tpl.fixed_max_val, tpl.out_meta) {
            Ok(Some(v)) => v,
            Ok(None) => return None,
            Err(e) => return Some(Ok(Err(e))),
        };
        let (pwl, swl, rlen) = (tpl.pfx_wire_len as usize, tpl.sfx_wire_len as usize, tpl.refs_len as usize);
        let (pwire, swire) = (&tpl.wire[..pwl], &tpl.wire[pwl..pwl + swl]);
        let (mut ric, min_ref, base) = (tpl.ric, tpl.min_ref, tpl.dyn_base);
        const BUF_N: usize = DYN_TPL_BUF_LEN;
        const BODY_START: usize = 8;
        let (cap, cur_size, use_huff) = (self.dynamic.capacity(), self.dynamic.size(), self.use_huffman);
        if BODY_START + pwl + swl + 2 > BUF_N {
            return None;
        }
        let eff_max_abs = max_abs.min(base);
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        if d.tpl_staged_slot != (ti as u8) {
            copy_short_inline(&mut d.tpl_buf[BODY_START..BODY_START + pwl], pwire);
            d.tpl_staged_slot = ti as u8;
        }
        let mut pos = BODY_START + pwl;
        let seed = self.dynamic.hash_seed();
        let var_flags = tpl.var_flags;
        let raw_mode = if sens_mask != 0 && pn < 32 && ((sens_mask >> pn) & 1) != 0 { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
        let (mode, pair_hash, mut matched_slot, mut extra_ref) = if vn_hit {
            let m = if (var_flags & TPL_VAR_NEVER) != 0 { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
            (m, hash_bytes_wy::<false>(value, tpl.var_name_hash), false, None)
        } else {
            (effective_indexing_mode(name, raw_mode), seeded_hash_pair(seed, name, value), false, None)
        };
        if mode == IndexingMode::Indexed {
            if (var_flags & TPL_VAR_STATIC_EXACT) != 0
                && value.len() <= 47
                && let Some((s_idx, true)) = static_lookup(name, value)
            {
                if !push_short_prefixed(&mut d.tpl_buf, &mut pos, s_idx as u64, 63, 0xc0) {
                    return None;
                }
                matched_slot = true;
            } else if !(vn_hit && (var_flags & TPL_VAR_NO_DYN_EXACT) != 0)
                && let Some(abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, eff_max_abs).filter(|&a| a >= drain_before)
            {
                let rel = base - abs - 1;
                ric = ric.max(abs + 1);
                extra_ref = Some(abs);
                if !push_short_prefixed(&mut d.tpl_buf, &mut pos, rel, 63, 0x80) {
                    return None;
                }
                matched_slot = true;
            } else if has_enc_stream {
                let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                if cap > 0
                    && esz.saturating_mul(2) <= cap
                    && (cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) || d.check_admit(pair_hash))
                    && Self::should_fallback_for_insert_parts(&mut self.dynamic, d, Some(ds), (name, value), (cur_size, cap), min_ref, Some(pair_hash))
                {
                    if let Some(ds_mut) = self.dyn_sec.as_deref_mut() {
                        ds_mut.set_prefer_tpl(headers, false);
                    }
                    return Some(Err(()));
                }
            }
        }
        if !matched_slot {
            let vn_wire_ok = vn_hit && (tpl.var_name_abs == u64::MAX || tpl.var_name_abs < eff_max_abs);
            if vn_wire_ok {
                let vnwl = tpl.var_name_wire_len as usize;
                if pos + vnwl > BUF_N {
                    return None;
                }
                if tpl.var_name_abs != u64::MAX {
                    ric = ric.max(tpl.var_name_abs + 1);
                    extra_ref = Some(tpl.var_name_abs);
                }
                copy_short_inline(&mut d.tpl_buf[pos..pos + vnwl], &tpl.var_name_wire[..vnwl]);
                pos += vnwl;
                if !ValWireCache::push_val_hashed(&mut self.val_cache, pair_hash, &mut d.tpl_buf, &mut pos, value, use_huff) {
                    return None;
                }
            } else {
                extra_ref = Self::emit_dyn_tpl_unmatched_var_cold((&self.dynamic, &mut self.lit_cache, use_huff), (&mut d.tpl_buf, &mut pos), (name, value, mode), (base, eff_max_abs, stream_id.is_some()), &mut ric)?;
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
        if total_refs <= INLINE_SECTION_REFS {
            let written = match Self::write_fixed_dyn_wire_parts(self.peer_max_table_capacity, framed, (&mut d.tpl_buf, BODY_START, pos), (base, ric), field_section_out)? {
                Ok(w) => w,
                Err(e) => {
                    if let Some(ds_mut) = self.dyn_sec.as_deref_mut() {
                        ds_mut.set_prefer_tpl(headers, false);
                    }
                    return Some(Ok(Err(e)));
                }
            };
            if let Some(ds_mut) = self.dyn_sec.as_deref_mut()
                && !ds_mut.prefer_tpl(headers)
            {
                ds_mut.set_prefer_tpl(headers, true);
            }
            if let Some(sid) = stream_id.filter(|_| ric > 0)
                && !self.try_record_inline_lazy(sid, ric, total_refs, (0xf0 + ti) as u8, extra_ref.unwrap_or(u64::MAX))
            {
                let mut all_refs = [0u64; INLINE_SECTION_REFS];
                if let Some(tpl) = self.dyn_sec.as_deref().and_then(|c| c.tpl.as_deref()).map(|t| &t.slots[ti]) {
                    all_refs[..rlen].copy_from_slice(&tpl.refs[..rlen]);
                }
                if let Some(a) = extra_ref {
                    all_refs[rlen] = a;
                }
                self.record_refs_or_slow(sid, ric, Some(&all_refs[..total_refs]), || SectionRef::from_refs(ric, all_refs[..total_refs].iter().copied()));
            }
            return Some(Ok(Ok((written, checked_out))));
        }
        self.finish_dyn_tpl_overflow_wrapper((framed, stream_id, ti), (BODY_START, pos), (base, ric), extra_ref, headers, &mut as_dyn_sink(field_section_out)).map(|r| r.map(|res| res.map(|w| (w, checked_out))))
    }
    #[inline(always)]
    fn try_encode_dyn_tpl_direct<S: ByteSink + ?Sized>(
        &mut self, framed: bool, stream_id: Option<u64>, sens_mask: u32, headers: &[(&[u8], &[u8])], field_section_out: &mut S, has_enc_stream: bool,
    ) -> Option<Result<Result<usize, H3Error>, ()>> {
        self.try_encode_dyn_tpl_core((framed, stream_id, sens_mask, false), headers, field_section_out, has_enc_stream, |_, _, _, _, _, _| Ok(Some(()))).map(|r| r.map(|res| res.map(|(w, ())| w)))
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
                    && let Some(cache) = self.dyn_sec.as_deref_mut()
                    && let Some((set, ord, idx)) = cache.probe_set(sig, headers, (sens_mask, drain_before, max_abs, false))
                {
                    let ds = &cache.arena.slots[idx];
                    let (ric, refs_len) = (ds.extra.ric, ds.extra.refs_len);
                    let wire = cache.arena.wire_slice(ds, framed);
                    let total = wire.len();
                    let res = field_section_out.try_extend_from_slice(wire).map(|()| total).map_err(H3Error::from);
                    cache.arena.promote(set, ord);
                    cache.set_mru(idx);
                    cache.set_prefer_tpl(headers, false);
                    if res.is_ok()
                        && let Some(sid) = stream_id
                        && ric > 0
                    {
                        self.record_dyn_mru_hit_lazy(sid, ric, refs_len as usize, idx);
                    }
                    return res;
                }
                if !tpl_checked {
                    match self.try_encode_dyn_tpl_direct(framed, stream_id, sens_mask, headers, field_section_out, has_enc_stream) {
                        Some(Ok(r)) => return r,
                        Some(Err(())) => skip_mixed_warm = true,
                        None => {}
                    }
                }
                let mut plans = [0u64; WARM_MAX_HEADERS];
                let (matched, ric, min_ref) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], max_abs, drain_before, STATIC_SENSITIVE_MASK, sens_mask);
                return self.emit_planned_dyn_headers((framed, stream_id, sens_mask, skip_mixed_warm, OutboundMeta::NONE), headers, &plans[..headers.len()], (matched, ric, min_ref, max_abs), field_section_out, enc_out);
            }
        }
        self.encode_inner((stream_id, framed, None), HeaderSlice::from_pairs(headers, sens_mask), field_section_out, enc_out, None)
    }
    #[inline]
    fn emit_planned_dyn_headers(
        &mut self, (framed, stream_id, sens_mask, skip_mixed_warm, out_meta): (bool, Option<u64>, u32, bool, OutboundMeta), headers: &[(&[u8], &[u8])], plans: &[u64],
        (matched, ric, min_ref, max_abs): (usize, u64, u64, u64), field_section_out: &mut dyn ByteSink, enc_out: Option<&mut (dyn ByteSink + '_)>,
    ) -> Result<usize, H3Error> {
        if matched == headers.len() {
            let mut cache_wire = [0u8; DYN_ENC_WIRE_MAX];
            if let Some(res) = self.emit_warm_planned_inner((framed, stream_id, ric), headers, plans, &mut cache_wire, field_section_out) {
                let (w, pending, cache_info) = res?;
                if let Some((ric, min_abs, wl, ref_rels, refs_len)) = cache_info {
                    self.store_dyn_sec((ric, min_abs, sens_mask), headers, &cache_wire[..wl], (ref_rels, refs_len), out_meta);
                }
                self.commit_pending(pending);
                return Ok(w);
            }
        }
        let has_enc_stream = enc_out.is_some();
        if !skip_mixed_warm
            && matched > 0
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
        self.encode_inner((stream_id, framed, None), HeaderSlice::from_pairs(headers, sens_mask), field_section_out, enc_out, if matched > 0 { Some((plans, ric, min_ref)) } else { None })
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_tpl(&mut self, headers: &[(&[u8], &[u8])], plans: &[u64], var_idx: usize, sens_mask: u32, out_meta: OutboundMeta, set_last_tpl: bool) {
        self.materialize_inline_lazy();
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
                if vname.len().wrapping_sub(1) < LIT_NAME_MAX {
                    let mut npos = 0usize;
                    if push_short_prefixed(&mut vname_wire, &mut npos, base - na - 1, 15, 0x40) {
                        vname_buf[..vname.len()].copy_from_slice(vname);
                        vname_abs = na;
                        (vname.len() as u8, npos as u8, 0u8)
                    } else {
                        (0, 0, 0)
                    }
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
        let (var_kind, fixed_total_size, fixed_max_val) = classify_tpl_var(headers, var_idx, out_meta);
        let seed = self.dynamic.hash_seed();
        let vname_hash = if vnwl != 0 { hash_bytes_wy::<false>(vname, seed).rotate_left(17) ^ seed.wrapping_mul(0x94d0_49bb_1331_11eb) } else { 0 };
        let use_huff = self.use_huffman;
        let ds = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        let tset = ds.tpl.get_or_insert_with(TemplateSet::<DynSecTemplate>::alloc_boxed);
        let mut slot_idx = None;
        for (ti, existing) in tset.slots.iter().enumerate() {
            if existing.valid
                && existing.sens_mask == sens_mask
                && (existing.pfx_hdr_len as usize) == var_idx
                && (existing.sfx_hdr_len as usize) == headers.len() - 1 - var_idx
                && kv_matches_split(&existing.kv, &headers[..var_idx], &headers[var_idx + 1..])
            {
                slot_idx = Some(ti);
                break;
            }
        }
        let ti = slot_idx.unwrap_or_else(|| tset.victim());
        let tpl = &mut tset.slots[ti];
        if !store_kv_split(&mut tpl.kv, &headers[..var_idx], &headers[var_idx + 1..]) {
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
        (tpl.dyn_base, tpl.ric, tpl.min_ref, tpl.var_name_hash, tpl.var_name_abs, tpl.valid) = (base, ric, min_ref, vname_hash, vname_abs, true);
        (tpl.pfx_hdr_len, tpl.sfx_hdr_len, tpl.pfx_wire_len, tpl.sfx_wire_len, tpl.refs_len) = (var_idx as u8, (headers.len() - 1 - var_idx) as u8, pwl as u8, swl as u8, rlen as u8);
        (tpl.var_name_len, tpl.var_name_wire_len, tpl.var_flags, tpl.var_kind, tpl.sens_mask, tpl.fixed_max_val, tpl.fixed_total_size, tpl.out_meta) =
            (vnl, vnwl, var_flags, var_kind, sens_mask, fixed_max_val, fixed_total_size, out_meta);
        (tpl.var_use_huff, tpl.var_name, tpl.var_name_wire, tpl.refs, tpl.wire) = (use_huff, vname_buf, vname_wire, refs, wire);
    }
    #[inline(never)]
    fn emit_dyn_literal_fixed_parts(
        (dynamic, lit_cache, use_huff): (&QpackDynamicTable, &mut Option<Box<EncodeLitCache>>, bool), (buf, pos): (&mut [u8], &mut usize), (name, value, mode): (&[u8], &[u8], IndexingMode),
        static_hit: Option<(usize, bool)>, (base, max_abs, track_refs): (u64, u64, bool), (ric, sec): (&mut u64, &mut SectionRef),
    ) -> bool {
        let never = mode == IndexingMode::NeverIndexed;
        if let Some((s, _)) = static_hit {
            if !push_short_prefixed(buf, pos, s as u64, 15, if never { 0x70 } else { 0x50 }) {
                return false;
            }
        } else if let Some(na) = dynamic.find_name_fast(name, max_abs) {
            let rel = base - na - 1;
            *ric = (*ric).max(na + 1);
            if track_refs {
                sec.push(na);
            }
            if !push_short_prefixed(buf, pos, rel, 15, if never { 0x60 } else { 0x40 }) {
                return false;
            }
        } else {
            let seed = dynamic.hash_seed();
            let cache = lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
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
    fn emit_dyn_literal_fixed(
        &mut self, buf: &mut [u8], pos: &mut usize, (name, value, mode): (&[u8], &[u8], IndexingMode), static_hit: Option<(usize, bool)>, (base, max_abs, track_refs): (u64, u64, bool),
        (ric, sec): (&mut u64, &mut SectionRef),
    ) -> bool {
        Self::emit_dyn_literal_fixed_parts((&self.dynamic, &mut self.lit_cache, self.use_huffman), (buf, pos), (name, value, mode), static_hit, (base, max_abs, track_refs), (ric, sec))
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
    #[inline(always)]
    fn write_fixed_dyn_wire(&self, framed: bool, (buf, body_start, pos): (&mut [u8], usize, usize), (base, ric): (u64, u64), out: &mut dyn ByteSink) -> Option<Result<usize, H3Error>> {
        Self::write_fixed_dyn_wire_parts(self.peer_max_table_capacity, framed, (buf, body_start, pos), (base, ric), out)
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
    #[cold]
    #[inline(never)]
    fn record_dyn_mru_hit_slow(&mut self, sid: u64, slot_idx: usize) {
        let Some((extra, refs)) = self.dyn_sec.as_deref().and_then(|c| Some((c.arena.slots.get(slot_idx)?.extra, *c.refs.get(slot_idx)?))) else {
            return;
        };
        let (ric, refs_len) = (extra.ric, extra.refs_len as usize);
        self.record_refs_or_slow(sid, ric, (refs_len <= INLINE_SECTION_REFS).then(|| &refs.ref_abs[..refs_len]), || SectionRef::from_refs(ric, refs.ref_rels[..refs_len].iter().map(|&rel| ric - 1 - (rel as u64))));
    }
    #[inline(always)]
    fn record_dyn_mru_hit_lazy(&mut self, sid: u64, ric: u64, refs_len: usize, slot_idx: usize) {
        if !self.try_record_inline_lazy(sid, ric, refs_len, slot_idx as u8, u64::MAX) {
            self.record_dyn_mru_hit_slow(sid, slot_idx);
        }
    }
    #[inline(always)]
    fn encode_dyn_pairs<S: ByteSink + ?Sized>(
        &mut self, framed: bool, stream_id: Option<u64>, sens_mask: u32, headers: &[(&[u8], &[u8])], field_section_out: &mut S, enc_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        let (mut tpl_checked, mut skip_mixed_warm) = (false, false);
        if let Some(cache) = self.dyn_sec.as_deref() {
            if cache.prefer_tpl(headers) {
                tpl_checked = true;
                match self.try_encode_dyn_tpl_direct(framed, stream_id, sens_mask, headers, field_section_out, has_enc_stream) {
                    Some(Ok(r)) => return r,
                    Some(Err(())) => skip_mixed_warm = true,
                    None => {}
                }
            } else if let Some(wire) = cache.lookup_mru(headers, sens_mask, has_enc_stream, framed) {
                let (slot_idx, ric, refs_len) = ((cache.last_slot as usize) & (DYN_ENC_SEC_SLOTS - 1), cache.mru_ric, cache.mru_refs_len);
                let can_use = if ric <= self.known_received_count && (stream_id.is_none() || (self.total_unacked_sections < MAX_TRACKED_SECTIONS_PER_STREAM && self.total_unacked_sections < self.max_tracked_sections)) {
                    true
                } else {
                    self.can_use_dyn_mru_slow(stream_id, ric)
                };
                if can_use {
                    let total = wire.len();
                    let res = field_section_out.try_extend_from_slice(wire).map(|()| total).map_err(H3Error::from);
                    if res.is_ok()
                        && let Some(sid) = stream_id
                        && ric > 0
                    {
                        self.record_dyn_mru_hit_lazy(sid, ric, refs_len as usize, slot_idx);
                    }
                    return res;
                }
            }
        }
        self.encode_dyn_pairs_miss((framed, stream_id, sens_mask), headers, &mut as_dyn_sink(field_section_out), enc_out, (tpl_checked, skip_mixed_warm))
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
            self.encode_dyn_pairs(framed, sid, 0, headers, out, enc_out)
        } else {
            self.encode_inner((sid, framed, push_meta), HeaderSlice::Pairs(headers), &mut as_dyn_sink(out), enc_out, None)
        }
    }
    #[inline(never)]
    fn encode_modes_dispatch(&mut self, framed: bool, sid: Option<u64>, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut dyn ByteSink, enc_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        if self.is_static_only() {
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
        self.encode_field_section_into_sinks(headers, field_section_out, encoder_stream_out)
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
        self.encode_field_section_for_stream_into_sinks(stream_id, headers, field_section_out, encoder_stream_out)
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
    pub(crate) fn encode_framed_headers_with_sens_mask(
        &mut self, stream_id: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        if self.is_static_only() {
            write_framed_via_stack(None, out, |sink| self.encode_static_only(HeaderSlice::PairsSens(headers, sens_mask), sink))
        } else {
            self.encode_inner((Some(stream_id), true, None), HeaderSlice::PairsSens(headers, sens_mask), out, encoder_stream_out, None)
        }
    }
    #[inline(never)]
    fn encode_header_map_unified(
        &mut self, (stream_id, framed): (Option<u64>, bool), prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
        mut encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        if !skip_host && !skip_protocol && prefix.len().saturating_add(headers.len()) > ENC_SEC_HDR_MAX {
            return self.encode_header_map_heap_cold((stream_id, framed), prefix, headers, (skip_host, skip_protocol), field_section_out, encoder_stream_out);
        }
        if let Some(res) = with_header_map_stack(prefix, headers, (skip_host, skip_protocol), |slice, sens_mask| {
            if sens_mask == 0 {
                return self.encode_pairs_dispatch((framed, stream_id, None), slice, field_section_out, encoder_stream_out.take());
            }
            if self.is_static_only() {
                return if framed {
                    write_framed_via_stack(None, field_section_out, |sink| self.encode_static_only_pairs(slice, sens_mask, sink))
                } else {
                    self.encode_static_only_pairs(slice, sens_mask, field_section_out)
                };
            }
            self.encode_dyn_pairs(framed, stream_id, sens_mask, slice, field_section_out, encoder_stream_out.take())
        }) {
            return res;
        }
        self.encode_header_map_heap_cold((stream_id, framed), prefix, headers, (skip_host, skip_protocol), field_section_out, encoder_stream_out)
    }
    #[cold]
    #[inline(never)]
    fn encode_entries_static_stream(&mut self, framed: bool, field_section_out: &mut dyn ByteSink, mut visit: impl FnMut(&mut dyn FnMut(&[u8], &[u8], IndexingMode))) -> Result<usize, H3Error> {
        let use_huff = self.use_huffman;
        let mut encode_body = |sink: &mut dyn ByteSink| -> Result<usize, H3Error> {
            let start = sink.len();
            let mut buf = [0u8; STAGE_BUF_LEN];
            let mut pos = Ok(2usize);
            visit(&mut |name, value, raw_mode| {
                if let Ok(p) = pos {
                    pos = Self::encode_static_uncached(&mut buf, p, sink, (name, value, raw_mode), use_huff);
                }
            });
            let res: Result<usize, H3Error> = (|| {
                let pos = pos?;
                if pos > 0 {
                    sink.try_extend_from_slice(&buf[..pos])?;
                }
                Ok(sink.len() - start)
            })();
            res.or_else(|e| Self::rollback_err(sink, start, e))
        };
        if framed {
            write_framed_via_stack(None, field_section_out, encode_body)
        } else {
            encode_body(field_section_out)
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn encode_header_map_static_stream(
        &mut self, framed: bool, prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
    ) -> Result<usize, H3Error> {
        self.encode_entries_static_stream(framed, field_section_out, |cb| {
            for_each_header_map_entry(prefix, headers, (skip_host, skip_protocol), |n, v, m| cb(n, v, m));
        })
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
                (sim.ric, sim.min_ref) = (sim.ric.max(abs + 1), sim.min_ref.min(abs));
                sim.push_ref(abs);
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
                    if !need_admit || self.check_dyn_admit(pair_hash) {
                        let dyn_rel = if static_hit.is_none() { dyn_name.filter(|&na| na >= try_drop).and_then(|na| sim.sim_ic.checked_sub(na + 1)) } else { None };
                        (sim.sim_size, sim.sim_dropped) = (try_size, try_drop);
                        let abs = sim.sim_ic;
                        sim.sim_ic += 1;
                        if let Some((s, _)) = static_hit {
                            sim.enc_stage.push_prefixed_int(s as u64, 6, 0xc0);
                            sim.enc_stage.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
                        } else if let Some(rel) = dyn_rel {
                            sim.enc_stage.push_prefixed_int(rel, 6, 0x80);
                            sim.enc_stage.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
                        } else {
                            sim.enc_stage.push_str_prefixed(name, (5, 0x20, 0x40), use_huff);
                            sim.enc_stage.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
                        }
                        sim.push_mut(make_insert(pair_hash, name_hash));
                        if abs < sim.max_ref_abs {
                            (sim.ric, sim.min_ref) = (sim.ric.max(abs + 1), sim.min_ref.min(abs));
                            sim.push_ref(abs);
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
            (sim.ric, sim.min_ref) = (sim.ric.max(abs + 1), sim.min_ref.min(abs));
            sim.push_ref(abs);
            sim.body.push_prefixed_int(sim.base - abs - 1, 4, if never { 0x60 } else { 0x40 });
        } else {
            let seed = self.dynamic.hash_seed();
            let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
            let cseed = cache.seed;
            if let Some(w) = lookup_or_encode_lit_name(cseed, cache.name_slots_mut(), name, never, use_huff) {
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
            self.commit_pending(Some(PendingSectionRefs { stream_id: sid, ric: sim.ric, sec }));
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
                        record_dyn_ref_rel(val, rel, &mut min_abs, &mut ref_rels, &mut refs_len, &mut refs_ok);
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
                let (v, pfx) = if (p & PLAN_STATIC_BIT) != 0 { (val, 0xc0u8) } else { (ric - val - 1, 0x80u8) };
                stage.push_prefixed_int(v, 6, pfx);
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
        &mut self, (framed, stream_id, sens_mask): (bool, Option<u64>, u32), headers: &[(&[u8], &[u8])], plans: &[u64], (mut ric, mut min_ref, max_abs, can_insert): (u64, u64, u64, bool), out_meta: OutboundMeta,
        field_section_out: &mut dyn ByteSink,
    ) -> Option<(Result<usize, H3Error>, bool)> {
        const BUF_N: usize = 320;
        const BODY_START: usize = 8;
        let mut all_unmatched_sensitive = true;
        for (i, &p) in plans.iter().enumerate() {
            if p == 0 && effective_indexing_mode(headers[i].0, raw_mode_for(sens_mask, i)) != IndexingMode::NeverIndexed {
                all_unmatched_sensitive = false;
                break;
            }
        }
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
            if mode == IndexingMode::Indexed && can_insert && self.should_fallback_for_insert(name, value, cur_size, cap, min_ref, None) {
                return None;
            }
            let prev_refs = sec.inline_len as usize + sec.extra_refs.len();
            if !self.emit_dyn_literal_fixed(&mut buf, &mut pos, (name, value, mode), static_hit, (base, eff_max_abs, stream_id.is_some() || cache_sec), (&mut ric, &mut sec)) {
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
        dynamic: &mut QpackDynamicTable, d: &mut EncoderDynState, ds: Option<&DynSecCache>, (name, value): (&[u8], &[u8]), (cur_size, cap): (usize, usize), min_ref: u64, pair_hash: Option<u64>,
    ) -> bool {
        let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        if cap == 0 || esz.saturating_mul(2) > cap {
            return false;
        }
        let admitted = if cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) {
            true
        } else {
            let ph = pair_hash.unwrap_or_else(|| seeded_hash_pair(dynamic.hash_seed(), name, value));
            d.check_admit(ph)
        };
        if admitted {
            if d.inline_uncommitted_mask != 0 {
                let mut m = d.inline_uncommitted_mask;
                d.inline_uncommitted_mask = 0;
                while m != 0 {
                    let i = m.trailing_zeros() as usize;
                    m &= m - 1;
                    let bit = 1u16 << i;
                    if (d.inline_lazy_mask & bit) != 0 {
                        d.inline_lazy_mask &= !bit;
                        d.inline_slots[i].materialize_from(ds);
                    }
                    let s = &mut d.inline_slots[i];
                    let (n, pending) = (s.refs_len as usize, s.count.saturating_sub(s.committed_count));
                    for _ in 0..pending {
                        for &abs in &s.refs[..n] {
                            dynamic.add_ref(abs);
                        }
                    }
                    s.committed_count = s.count;
                }
            }
            let (mut ts, mut td) = (cur_size, dynamic.dropped_count());
            return dynamic.sim_evict(esz, &mut ts, &mut td, min_ref);
        }
        false
    }
    #[cold]
    #[inline(never)]
    fn should_fallback_for_insert(&mut self, name: &[u8], value: &[u8], cur_size: usize, cap: usize, min_ref: u64, pair_hash: Option<u64>) -> bool {
        self.materialize_inline_lazy();
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        Self::should_fallback_for_insert_parts(&mut self.dynamic, d, None, (name, value), (cur_size, cap), min_ref, pair_hash)
    }
    #[cold]
    #[inline(never)]
    fn encode_static_uncached(buf: &mut [u8], mut pos: usize, out: &mut dyn ByteSink, (name, value, raw_mode): (&[u8], &[u8], IndexingMode), use_huff: bool) -> Result<usize, H3Error> {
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
                let name_slots = cache.name_slots.get_or_insert_with(|| alloc::vec![EncodeLitCache::EMPTY_NAME; LIT_NAME_SLOTS].into_boxed_slice());
                let f1 = if let Some(w) = lookup_or_encode_lit_name(seed, name_slots, name, never, use_huff) {
                    stage_lit_hit(&mut cache.stage, &mut pos, w, out)?
                } else {
                    push_str_buf(&mut cache.stage, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?
                };
                push_str_buf(&mut cache.stage, &mut pos, out, value, (7, 0x80, 0x00), use_huff)? || f1
            }
        };
        if let Some((tag, idx, is_long, extra_flags)) = cache_key
            && !flushed
        {
            let (nl, vl, wl, meta) = (name.len(), value.len(), pos - start, tag | (((pos - start) as u32) << 16) | extra_flags);
            let wire = &cache.stage[start..pos];
            if is_long && wl <= LONG_LIT_WIRE_MAX {
                cache.long_slots.get_or_insert_with(|| alloc::vec![LongLitSlot::EMPTY; LONG_LIT_SLOTS].into_boxed_slice())[idx].store(meta, name, value, wire);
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
    fn admit_enc_sec(cache: &mut EncodeLitCache, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, wire: &[u8], out_meta: OutboundMeta) {
        cache.sections.store(sig, headers, sens_mask, use_huff, wire, out_meta);
    }
    #[cold]
    #[inline(never)]
    fn promote_tpl_to_sec(cache: &mut EncodeLitCache, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, (wire_start, wire_end): (usize, usize), out_meta: OutboundMeta) {
        let sig = Self::enc_sec_sig64(cache.seed, headers, sens_mask, use_huff);
        cache.sections.store(sig, headers, sens_mask, use_huff, &cache.stage[wire_start..wire_end], out_meta);
        cache.set_prefer_tpl(headers, false);
    }
    fn maybe_promote_tpl_hashed(cache: &mut EncodeLitCache, ti: usize, headers: &[(&[u8], &[u8])], (sens_mask, vh, use_huff): (u32, u64, bool), (wire_start, wire_end): (usize, usize), out_meta: OutboundMeta) {
        if let Some(tset) = cache.tpl.as_deref_mut() {
            let tpl = &mut tset.slots[ti];
            let vh = vh | 1;
            if tpl.last_var_hash == vh {
                if wire_end - wire_start <= ENC_SEC_WIRE_MAX {
                    Self::promote_tpl_to_sec(cache, headers, sens_mask, use_huff, (wire_start, wire_end), out_meta);
                }
            } else {
                tpl.last_var_hash = vh;
            }
        }
    }
    #[inline(always)]
    fn maybe_promote_tpl(cache: &mut EncodeLitCache, ti: usize, headers: &[(&[u8], &[u8])], (sens_mask, value, use_huff): (u32, &[u8], bool), (wire_start, wire_end): (usize, usize), out_meta: OutboundMeta) {
        Self::maybe_promote_tpl_hashed(cache, ti, headers, (sens_mask, hash_bytes_wy::<false>(value, cache.seed), use_huff), (wire_start, wire_end), out_meta);
    }
    #[inline]
    fn try_encode_static_tpl_slow(
        cache: &mut EncodeLitCache, ti: usize, headers: &[(&[u8], &[u8])], (name, value, raw_mode): (&[u8], &[u8], IndexingMode), (pwl, swl): (usize, usize), (sens_mask, use_huff, cacheable): (u32, bool, bool),
        field_section_out: &mut dyn ByteSink,
    ) -> Result<usize, H3Error> {
        let start_len = field_section_out.len();
        let mut pos = match probe_lit_slot(cache.seed, &cache.slots, cache.long_slots.as_deref(), name, value, raw_mode, use_huff) {
            LitProbe::Hit(_, w) => {
                let mut p = pwl;
                if let Err(e) = stage_lit_hit(&mut cache.stage, &mut p, w, field_section_out) {
                    cache.tpl_staged_slot = u8::MAX;
                    return Self::rollback_err(field_section_out, start_len, e);
                }
                p
            }
            LitProbe::Miss(k) => match Self::encode_static_miss(cache, pwl, field_section_out, (name, value, raw_mode), use_huff, k.map(|(t, i, l)| (t, i, l, 0))) {
                Ok(p) => p,
                Err(e) => {
                    cache.tpl_staged_slot = u8::MAX;
                    return Self::rollback_err(field_section_out, start_len, e);
                }
            },
        };
        if swl > 0
            && let Some(tset) = cache.tpl.as_deref()
        {
            let tpl = &tset.slots[ti];
            if pos + swl > STAGE_BUF_LEN {
                cache.tpl_staged_slot = u8::MAX;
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
            cache.tpl_staged_slot = u8::MAX;
        }
        if pos > 0
            && let Err(e) = field_section_out.try_extend_from_slice(&cache.stage[..pos])
        {
            return Self::rollback_err(field_section_out, start_len, H3Error::from(e));
        }
        let written = field_section_out.len() - start_len;
        cache.set_prefer_tpl(headers, true);
        if cacheable && !flushed && written <= ENC_SEC_WIRE_MAX && written == pos {
            Self::maybe_promote_tpl(cache, ti, headers, (sens_mask, value, use_huff), (0, written), OutboundMeta::NONE);
        }
        Ok(written)
    }
    #[inline(always)]
    fn find_static_tpl(tset: &mut TemplateSet<EncTemplate>, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, require_meta: bool) -> Option<usize> {
        tset.find_and_promote(|tpl| {
            tpl.valid
                && tpl.use_huff == use_huff
                && tpl.sens_mask == sens_mask
                && (!require_meta || (tpl.out_meta.valid && tpl.var_kind != TPL_VAR_NONE))
                && (tpl.pfx_hdr_len as usize) + 1 + (tpl.sfx_hdr_len as usize) == headers.len()
                && kv_matches_split(&tpl.kv, &headers[..tpl.pfx_hdr_len as usize], &headers[tpl.pfx_hdr_len as usize + 1..])
        })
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
        let Some(ti) = Self::find_static_tpl(tset, headers, sens_mask, use_huff, framed) else {
            return Ok(None);
        };
        let tpl = &tset.slots[ti];
        let (pn, pwl, swl, vnwl, var_flags) = (tpl.pfx_hdr_len as usize, tpl.pfx_wire_len as usize, tpl.sfx_wire_len as usize, tpl.var_name_wire_len as usize, tpl.var_flags);
        let (name, value) = headers[pn];
        let vn_hit = vnwl != 0 && (tpl.var_name_len as usize) == name.len() && eq_bytes_eqlen(&tpl.var_name[..name.len()], name);
        let base_off = if framed { 3 } else { 0 };
        let fast_fit = vn_hit && base_off + pwl + vnwl + 2 + value.len() + swl <= STAGE_FLUSH_LIM;
        if framed && !fast_fit {
            return Ok(None);
        }
        let Some(checked) = check_var(tpl.var_kind, name, value, tpl.fixed_total_size, tpl.fixed_max_val, tpl.out_meta)? else {
            return Ok(None);
        };
        let staged_tag = if framed { 0x80 | (ti as u8) } else { ti as u8 };
        if cache.tpl_staged_slot != staged_tag {
            cache.stage[base_off..base_off + pwl].copy_from_slice(&tpl.wire[..pwl]);
            cache.tpl_staged_slot = staged_tag;
        }
        if fast_fit {
            let mut pos = base_off + pwl;
            let vh = if let (Some(&f8), Some(&l8)) = (value.first_chunk::<8>(), value.last_chunk::<8>()) {
                (u64::from_ne_bytes(f8) ^ u64::from_ne_bytes(l8).rotate_left(19) ^ cache.seed ^ (value.len() as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            } else {
                hash_bytes_wy::<false>(value, cache.seed)
            };
            let encoded_var = if (var_flags & TPL_VAR_STATIC_EXACT) != 0
                && value.len() <= 47
                && let Some((s_idx, true)) = static_lookup(name, value)
            {
                push_short_idx_buf(&mut cache.stage, &mut pos, s_idx, 0xc0, 63);
                true
            } else {
                copy_short_inline(&mut cache.stage[pos..pos + vnwl], &tpl.var_name_wire[..vnwl]);
                pos += vnwl;
                ValWireCache::push_val_hashed(&mut self.val_cache, vh, &mut cache.stage[..STAGE_FLUSH_LIM], &mut pos, value, use_huff)
            };
            if encoded_var && pos + swl <= STAGE_BUF_LEN {
                if swl > 0 {
                    cache.stage[pos..pos + swl].copy_from_slice(&tpl.wire[pwl..pwl + swl]);
                    pos += swl;
                }
                let fstart = if framed { prepend_headers_prefix(&mut cache.stage, 3, pos - 3) } else { 0 };
                let written = pos - fstart;
                out.try_extend_from_slice(&cache.stage[fstart..pos]).map_err(H3Error::from)?;
                let promote = if !framed && cacheable && pos <= ENC_SEC_WIRE_MAX {
                    let vh_nz = vh | 1;
                    let slot = &mut tset.slots[ti];
                    if slot.last_var_hash == vh_nz {
                        true
                    } else {
                        slot.last_var_hash = vh_nz;
                        false
                    }
                } else {
                    false
                };
                if !ALREADY_PREFERRED && !cache.prefer_tpl(headers) {
                    cache.set_prefer_tpl(headers, true);
                }
                if promote {
                    Self::promote_tpl_to_sec(cache, headers, sens_mask, use_huff, (0, pos), OutboundMeta::NONE);
                }
                return Ok(Some((written, checked)));
            }
        }
        if framed {
            return Ok(None);
        }
        let written = Self::try_encode_static_tpl_slow(cache, ti, headers, (name, value, raw_mode_for(sens_mask, pn)), (pwl, swl), (sens_mask, use_huff, cacheable), &mut as_dyn_sink(out))?;
        Ok(Some((written, checked)))
    }
    #[inline(always)]
    fn try_encode_static_tpl<const ALREADY_PREFERRED: bool, S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut S) -> Option<Result<usize, H3Error>> {
        match self.try_encode_static_tpl_core::<ALREADY_PREFERRED, S, ()>((false, sens_mask), headers, field_section_out, |_, _, _, _, _, _| Ok(Some(()))) {
            Ok(Some((w, ()))) => Some(Ok(w)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }
    #[inline(always)]
    pub(crate) fn prefer_static_tpl(&self, headers: &[(&[u8], &[u8])]) -> bool {
        self.lit_cache.as_deref().is_some_and(|c| c.prefer_tpl(headers))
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
        if !tpl_checked && let Some(res) = self.try_encode_static_tpl::<false, dyn ByteSink>(headers, sens_mask, field_section_out) {
            return res;
        }
        let sig = if cacheable { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, use_huff) } else { 0 };
        if cacheable
            && let Some(cache) = self.lit_cache.as_deref_mut()
            && let Some((set, ord, idx)) = cache.sections.probe_set(sig, headers, sens_mask, use_huff, false)
        {
            let wire = cache.sections.arena.wire_slice(&cache.sections.arena.slots[idx], false);
            let wl = wire.len();
            field_section_out.try_extend_from_slice(wire).map_err(H3Error::from)?;
            cache.sections.arena.promote(set, ord);
            cache.sections.last_slot = idx as u8;
            cache.set_prefer_tpl(headers, false);
            return Ok(wl);
        }
        let mut spill = Vec::new();
        let (written, spilled, varied_tpl) = self.encode_static_only_core(HeaderSlice::from_pairs(headers, sens_mask), field_section_out, if cacheable { Some(&mut spill) } else { None })?;
        if cacheable
            && !varied_tpl
            && written <= ENC_SEC_WIRE_MAX
            && let Some(cache) = self.lit_cache.as_deref_mut()
        {
            if spilled {
                Self::admit_enc_sec(cache, sig, headers, sens_mask, use_huff, &spill, OutboundMeta::NONE);
            } else if written <= cache.stage.len() {
                cache.sections.store(sig, headers, sens_mask, use_huff, &cache.stage[..written], OutboundMeta::NONE);
            }
            cache.set_prefer_tpl(headers, false);
        }
        Ok(written)
    }
    #[inline(always)]
    fn encode_static_only_pairs<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut S) -> Result<usize, H3Error> {
        let mut tpl_checked = false;
        if !headers.is_empty()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            if !cache.prefer_tpl(headers) {
                if let Some(wire) = cache.sections.lookup_mru_raw(headers, sens_mask, self.use_huffman) {
                    field_section_out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                    return Ok(wire.len());
                }
            } else {
                if let Some(res) = self.try_encode_static_tpl::<true, S>(headers, sens_mask, field_section_out) {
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
        self.encode_static_only_core(headers, field_section_out, None).map(|(w, _, _)| w)
    }
    #[inline(never)]
    fn encode_static_uncached_loop<'a>(
        buf: &mut [u8; STAGE_BUF_LEN], headers: HeaderSlice<'a>, start_pos: usize, use_huff: bool, out: &mut dyn ByteSink, on_step: Option<StaticStepFn<'a, '_>>,
    ) -> Result<Option<(usize, bool)>, H3Error> {
        let (mut pos, mut spilled) = (start_pos, false);
        let mut on_step = on_step;
        for i in 0..headers.len() {
            let (name, value, mode) = headers.get(i);
            if let Some(f) = on_step.as_deref_mut()
                && !f(name, value)?
            {
                return Ok(None);
            }
            let prev = out.len();
            pos = Self::encode_static_uncached(buf, pos, out, (name, value, mode), use_huff)?;
            if !spilled && out.len() != prev {
                spilled = true;
            }
        }
        Ok(Some((pos, spilled)))
    }
    #[inline(never)]
    fn encode_static_cached_loop<'a>(
        cache: &mut EncodeLitCache, (seed, start_pos, use_huff): (u64, usize, bool), headers: HeaderSlice<'a>, out: &mut dyn ByteSink, mut hdr_offs: Option<&mut [u16; SEC_KV_HDR_MAX + 2]>,
        on_step: &mut dyn FnMut(&'a [u8], &'a [u8], bool, bool) -> Result<OutboundStep, H3Error>,
    ) -> Result<Option<(usize, bool)>, H3Error> {
        cache.tpl_staged_slot = u8::MAX;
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
        let tset = cache.tpl.get_or_insert_with(TemplateSet::<EncTemplate>::alloc_boxed);
        let mut diff_slot = None;
        for (ti, tpl) in tset.slots.iter().enumerate() {
            if tpl.valid && tpl.use_huff == use_huff && tpl.sens_mask == sens_mask && (tpl.pfx_hdr_len as usize) + (tpl.sfx_hdr_len as usize) + 1 == hdrs.len() {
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
                        if diff_cnt > 1 {
                            break;
                        }
                    }
                }
                if diff_cnt == 1
                    && let Some(di) = diff_idx
                {
                    diff_slot = Some((ti, di));
                    break;
                }
            }
        }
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
                let vh = hash_bytes_wy::<false>(vval, seed) | 1;
                let (vnl, vnwl, var_flags) = Self::cache_var_name_wire(vname, var_never, use_huff, &mut tpl.base.var_name, &mut tpl.base.var_name_wire);
                let (var_kind, fixed_total_size, fixed_max_val) = classify_tpl_var(hdrs, var_idx, out_meta);
                (tpl.valid, tpl.use_huff, tpl.pfx_hdr_len, tpl.sfx_hdr_len, tpl.pfx_wire_len, tpl.sfx_wire_len, tpl.last_var_hash) =
                    (true, use_huff, var_idx as u8, (hdrs.len() - 1 - var_idx) as u8, pwl as u16, swl as u16, vh);
                (tpl.var_name_len, tpl.var_name_wire_len, tpl.var_flags, tpl.var_kind, tpl.sens_mask, tpl.fixed_max_val, tpl.fixed_total_size, tpl.out_meta) =
                    (vnl, vnwl, var_flags, var_kind, sens_mask, fixed_max_val, fixed_total_size, out_meta);
                tpl.wire[..pwl].copy_from_slice(&cache.stage[stage_base..stage_base + pwl]);
                if swl > 0 {
                    tpl.wire[pwl..pwl + swl].copy_from_slice(&cache.stage[stage_base + sstart..pos]);
                }
                tset.promote(ti);
                cache.tpl_staged_slot = if framed { 0x80 | (ti as u8) } else { ti as u8 };
                if detected_varied {
                    cache.set_prefer_tpl(hdrs, true);
                }
                return detected_varied;
            }
        }
        false
    }
    #[inline(never)]
    fn encode_static_only_core(&mut self, headers: HeaderSlice<'_>, field_section_out: &mut dyn ByteSink, mut spill: Option<&mut Vec<u8>>) -> Result<(usize, bool, bool), H3Error> {
        let (use_huff, start_len) = (self.use_huffman, field_section_out.len());
        let res: Result<(usize, bool, bool), H3Error> = (|| {
            if self.lit_cache.is_none() && !self.static_enc_seen {
                self.static_enc_seen = true;
                let mut buf = [0u8; STAGE_BUF_LEN];
                let Some((pos, _)) = Self::encode_static_uncached_loop(&mut buf, headers, 2, use_huff, field_section_out, None)? else {
                    return Ok((0, false, false));
                };
                if pos > 0 {
                    field_section_out.try_extend_from_slice(&buf[..pos])?;
                }
                return Ok((field_section_out.len() - start_len, false, false));
            }
            let seed = self.dynamic.hash_seed();
            let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
            let mut hdr_offs = [0u16; SEC_KV_HDR_MAX + 2];
            let mut noop = |_: &[u8], _: &[u8], _: bool, _: bool| Ok(OutboundStep::Continue(0));
            let Some((pos, spilled)) = (match spill.as_deref_mut() {
                Some(sp) => Self::encode_static_cached_loop(cache, (seed, 2, use_huff), headers, sp, Some(&mut hdr_offs), &mut noop)?,
                None => Self::encode_static_cached_loop(cache, (seed, 2, use_huff), headers, field_section_out, Some(&mut hdr_offs), &mut noop)?,
            }) else {
                return Ok((0, false, false));
            };
            if spilled && let Some(sp) = spill {
                if pos > 0 {
                    sp.extend_from_slice(&cache.stage[..pos]);
                }
                field_section_out.try_extend_from_slice(sp)?;
                return Ok((sp.len(), true, false));
            }
            if pos > 0 {
                field_section_out.try_extend_from_slice(&cache.stage[..pos])?;
            }
            let written = field_section_out.len() - start_len;
            let varied_tpl = match headers {
                HeaderSlice::Pairs(hdrs) if written == pos => Self::store_static_tpl_from_stage(cache, hdrs, (0, use_huff, false), OutboundMeta::NONE, (0, pos), &mut hdr_offs),
                HeaderSlice::PairsSens(hdrs, sm) if written == pos => Self::store_static_tpl_from_stage(cache, hdrs, (sm, use_huff, false), OutboundMeta::NONE, (0, pos), &mut hdr_offs),
                _ => false,
            };
            Ok((written, false, varied_tpl))
        })();
        res.or_else(|e| Self::rollback_err(field_section_out, start_len, e).map(|w| (w, false, false)))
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
    #[inline]
    fn maybe_announce_zero_cap(&mut self, out: &mut dyn ByteSink, out_start: usize, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>) -> Result<(), H3Error> {
        self.maybe_announce_cap(self.needs_capacity_announcement() && self.dynamic.capacity() == 0, out, out_start, encoder_stream_out)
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
    fn finish_framed_static_stage(
        &mut self, buf: &mut [u8; STAGE_BUF_LEN], pos: usize, spilled: bool, spill: &mut Vec<u8>, out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
    ) -> Result<usize, H3Error> {
        let out_start = out.len();
        let written = Self::finish_framed_static_buf(buf, pos, spilled, spill, out)?;
        self.maybe_announce_zero_cap(out, out_start, encoder_stream_out)?;
        Ok(written)
    }
    #[inline(always)]
    pub(crate) fn try_encode_framed_static_cached_slice(&self, headers: &[(&[u8], &[u8])], sens_mask: u32) -> Option<(&[u8], OutboundMeta)> {
        if !headers.is_empty()
            && !self.needs_capacity_announcement()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            let secs = &cache.sections;
            let sec = &secs.arena.slots[(secs.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
            if sec.valid && sec.out_meta.valid && sec.extra.sens_mask == sens_mask && (sec.hdr_len as usize) == headers.len() && sec.extra.use_huff == self.use_huffman && secs.arena.kv_matches(sec, headers) {
                return Some((secs.arena.wire_slice(sec, true), sec.out_meta));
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
        let prefer_tpl = self.dyn_sec.as_deref().is_some_and(|c| c.prefer_tpl(headers));
        let mut check_var = Some(check_var);
        if prefer_tpl && let Some(cv) = check_var.take() {
            match self.try_encode_dyn_tpl_core((true, Some(stream_id), sens_mask, true), headers, out, has_enc_stream, cv) {
                Some(Ok(r)) => return r.map(Some),
                Some(Err(())) => return Ok(None),
                None => {}
            }
        }
        let hit = if let Some(cache) = self.dyn_sec.as_deref() {
            let last = (cache.last_slot as usize) & (DYN_ENC_SEC_SLOTS - 1);
            let mru = &cache.arena.slots[last];
            if mru.valid && mru.out_meta.valid && mru.extra.sens_mask == sens_mask && (mru.hdr_len as usize) == headers.len() && mru.extra.min_abs() >= drain_before && cache.arena.kv_matches(mru, headers) {
                Some((last, mru.extra.ric, mru.extra.refs_len, mru.out_meta, None))
            } else {
                let sig = Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, false);
                cache.probe_set(sig, headers, (sens_mask, drain_before, u64::MAX, true)).map(|(set, ord, idx)| {
                    let ds = &cache.arena.slots[idx];
                    (idx, ds.extra.ric, ds.extra.refs_len, ds.out_meta, Some((set, ord)))
                })
            }
        } else {
            None
        };
        let Some((idx, ric, refs_len, out_meta, promote)) = hit else {
            if let Some(cv) = check_var.take()
                && let Some(Ok(r)) = self.try_encode_dyn_tpl_core((true, Some(stream_id), sens_mask, true), headers, out, has_enc_stream, cv)
            {
                return r.map(Some);
            }
            return Ok(None);
        };
        let can_use = if self.total_unacked_sections == 0 && ric <= self.known_received_count { self.max_tracked_sections > 0 } else { self.can_use_dyn_mru_slow(Some(stream_id), ric) };
        if !can_use {
            return Ok(None);
        }
        let Some(res) = check_meta(out_meta)? else {
            return Ok(None);
        };
        let total = {
            let Some(cache) = self.dyn_sec.as_deref_mut() else {
                return Ok(None);
            };
            let wire = cache.arena.wire_slice(&cache.arena.slots[idx], true);
            let len = wire.len();
            out.try_extend_from_slice(wire).map_err(H3Error::from)?;
            if let Some((set, ord)) = promote {
                cache.arena.promote(set, ord);
                cache.set_mru(idx);
            }
            cache.set_prefer_tpl(headers, false);
            len
        };
        if ric > 0 {
            self.record_dyn_mru_hit_lazy(stream_id, ric, refs_len as usize, idx);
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
        let hslice = HeaderSlice::from_pairs(headers, sens_mask);
        if self.lit_cache.is_none() && !self.static_enc_seen {
            self.static_enc_seen = true;
            let mut spill = Vec::new();
            let mut buf = [0u8; STAGE_BUF_LEN];
            let mut step = |name: &'a [u8], value: &'a [u8]| Ok(matches!(validator.step(name, value, false, false)?, OutboundStep::Continue(_)));
            let Some((pos, spilled)) = Self::encode_static_uncached_loop(&mut buf, hslice, 5, use_huff, &mut spill, Some(&mut step))? else {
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
        if cacheable
            && let Some(cache) = self.lit_cache.as_deref_mut()
            && let Some((set, ord, idx)) = cache.sections.probe_set(sig, headers, sens_mask, use_huff, true)
            && let Some(res) = validator.check_cached(cache.sections.arena.slots[idx].out_meta)?
        {
            let wire = cache.sections.arena.wire_slice(&cache.sections.arena.slots[idx], true);
            let (out_start, total) = (out.len(), wire.len());
            out.try_extend_from_slice(wire).map_err(H3Error::from)?;
            cache.sections.arena.promote(set, ord);
            cache.sections.last_slot = idx as u8;
            cache.set_prefer_tpl(headers, false);
            self.maybe_announce_zero_cap(out, out_start, encoder_stream_out)?;
            return Ok(Some((total, res)));
        }
        let seed = self.dynamic.hash_seed();
        let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(seed));
        let mut spill = Vec::new();
        let mut hdr_offs = [0u16; SEC_KV_HDR_MAX + 2];
        let Some((mut pos, spilled)) = Self::encode_static_cached_loop(cache, (seed, 5, use_huff), hslice, &mut spill, Some(&mut hdr_offs), &mut |name, value, sr, st| validator.step(name, value, sr, st))? else {
            return Ok(None);
        };
        let Some((out_meta, res)) = validator.finish()? else {
            return Ok(None);
        };
        if spilled && pos > 0 {
            spill.extend_from_slice(&cache.stage[..pos]);
            pos = 0;
        }
        let varied_tpl = if out_meta.valid && !spilled { Self::store_static_tpl_from_stage(cache, headers, (sens_mask, use_huff, true), out_meta, (3, pos), &mut hdr_offs) } else { false };
        if out_meta.valid && cacheable && !varied_tpl {
            let wire = if spilled { &spill[3..] } else { &cache.stage[3..pos] };
            if wire.len() <= ENC_SEC_WIRE_MAX {
                cache.sections.store(sig, headers, sens_mask, use_huff, wire, out_meta);
                cache.set_prefer_tpl(headers, false);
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
            let (_, need_cap, max_ref_abs, static_only_path) = self.prepare_dyn_path(Some(stream_id), encoder_stream_out.is_some());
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
        self.encode_framed_slice_fused((stream_id, push_meta), HeaderSlice::from_pairs(headers, sens_mask), out, encoder_stream_out, validator, post_check)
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
            let w = if framed { write_framed_via_stack(push_meta, field_section_out, |sink| self.encode_static_only(headers, sink))? } else { self.encode_static_only(headers, field_section_out)? };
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
                    sim.push_ref(val);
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
                self.invalidate_dyn_sec();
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
                self.invalidate_evicted_dyn_sec(old_dropped);
            }
        }
        Ok(())
    }
}
