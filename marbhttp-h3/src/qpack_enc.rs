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
    binary_http::{as_dyn_sink, copy_short_inline, encode_string_prefixed, eq_bytes_eqlen, eq_diff_eqlen, is_sensitive_header, push_str_slice, IntMap, Lru4, Lru4ArenaSlot, Lru4SectionArena, StageBuf},
    ByteSink, HeaderMap, SliceSink,
};
const DEFAULT_MAX_TRACKED_SECTIONS: usize = 4096;
const MAX_TRACKED_SECTIONS_PER_STREAM: usize = 4;
const INLINE_SECTION_REFS: usize = 8;
const INLINE_STREAMS: usize = 16;
const WARM_MAX_HEADERS: usize = 64;
const SEC_KV_NAME_MAX: usize = 24;
const SEC_KV_VAL_MAX: usize = 192;
const LIT_NAME_MAX: usize = 24;
const LIT_NAME_WIRE_MAX: usize = 28;
const ENC_SEC_SETS: usize = 4;
const ENC_SEC_WAYS: usize = 4;
const ENC_SEC_SLOTS: usize = ENC_SEC_SETS * ENC_SEC_WAYS;
const DYN_ENC_WIRE_MAX: usize = 256;
const DYN_ENC_REFS_MAX: usize = 16;
const SEC_KV_HDR_MAX: usize = 24;
pub(crate) const ENC_SEC_HDR_MAX: usize = 32;
const ENC_SEC_WIRE_MAX: usize = 2048;
const ENC_SEC_KV_MAX: usize = 4096;
const ENC_SEC_POOL_MAX: usize = 8_192;
const ENC_SEC_META_MAX: usize = 256;
const ENC_TPL_WIRE_MAX: usize = 512;
const TPL_SLOTS: usize = 4;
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
type DynTplOutcome = Option<Result<Result<usize, H3Error>, ()>>;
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
            if name.len() <= 64 {
                let mut stack = [0u8; 64];
                copy_lower_ascii_swar(&mut stack[..name.len()], name);
                emit(&stack[..name.len()], value, mode);
            } else {
                lower_heap.resize(name.len(), 0);
                copy_lower_ascii_swar(&mut lower_heap, name);
                emit(&lower_heap, value, mode);
            }
        } else {
            emit(name, value, mode);
        }
    }
}
#[inline]
pub(crate) fn with_header_map_stack<R>(prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), on_packed: impl FnOnce(&[(&[u8], &[u8])], u32) -> R) -> Option<R> {
    ret_if!(prefix.len() > ENC_SEC_HDR_MAX, None);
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
        ret_if!(n >= ENC_SEC_HDR_MAX, None);
        if known.is_none() && !all_lower && has_ascii_upper(name) {
            let end = lower_len.saturating_add(name.len());
            ret_if!(end > lower_buf.len(), None);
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
    sections: VecDeque<SectionRef>,
    max_ric: u64,
}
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
    InsertArena(usize, usize, &'a [u8], u64, u64),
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
    fn apply_refs(&self, d: &mut QpackDynamicTable, add: bool) {
        for &a in self.inline_refs[..self.inline_len as usize].iter().chain(&self.extra_refs) {
            d.adjust_ref(a, add);
        }
    }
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
    resp_meta: u64,
    resp_size: u32,
}
impl EncSlotExtra for StaticEncExtra {
    const EMPTY: Self = Self { sens_mask: 0, use_huff: false, resp_meta: 0, resp_size: 0 };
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
    extra: E,
}

impl<E: EncSlotExtra> EncSecSlot<E> {
    const EMPTY: Self = Self { sig: 0, kv_off: 0, wire_off: 0, meta_off: 0, wire_len: 0, hdr_len: 0, hdr_pfx_len: 0, valid: false, extra: E::EMPTY };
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
        ret_if!(((ln.len() ^ lnlu) | (lv.len() ^ lvlu)) != 0, false);
        let Some(lpair) = rest.get(lo..lo + lnlu + lvlu) else {
            return false;
        };
        let (lsn, lsv) = lpair.split_at(lnlu);
        ret_if!((eq_diff_eqlen::<false>(lsn, ln) | eq_diff_eqlen::<true>(lsv, lv)) != 0, false);
        rest = &rest[..lo];
    }
    let mut diff = 0u64;
    for (&m, &(name, val)) in metas[..metas.len().saturating_sub(1)].iter().zip(headers) {
        let (nlu, vlu) = (((m >> 12) & 0xff) as usize, (m & 0xfff) as usize);
        ret_if!(((name.len() ^ nlu) | (val.len() ^ vlu)) != 0, false);
        let Some((pair, next)) = rest.split_at_checked(nlu + vlu) else {
            return false;
        };
        rest = next;
        let (sn, sv) = pair.split_at(nlu);
        diff |= eq_diff_eqlen::<false>(sn, name) | eq_diff_eqlen::<true>(sv, val);
    }
    diff == 0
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
        (self.kv_off as usize, (self.wire_off as usize).saturating_sub(self.kv_off as usize) + (self.hdr_pfx_len as usize) + (self.wire_len as usize))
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
    ret_if!(headers.is_empty() || headers.len() > ENC_SEC_HDR_MAX || wire.len() < 2 || wire.len() > max_wire, None);
    let mut kv_len = 0usize;
    for &(n, v) in headers {
        ret_if!(n.len() > 255 || v.len() > 4095, None);
        kv_len = kv_len.saturating_add(n.len()).saturating_add(v.len());
        ret_if!(kv_len > ENC_SEC_KV_MAX, None);
    }
    let mut hdr = [0u8; 3];
    let hs = 3 - prepend_headers_prefix(&mut hdr, 3, wire.len());
    hdr.copy_within(3 - hs..3, 0);
    Some((kv_len + hs + wire.len(), hdr, hs))
}
trait EncSecArenaExt<E: EncSlotExtra> {
    fn kv_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])]) -> bool;
    fn wire_slice(&self, slot: &EncSecSlot<E>, framed: bool) -> &[u8];
    fn slot_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])], extra_ok: impl FnOnce(&E) -> bool) -> bool;
    fn pack_enc_slot(&mut self, loc_sig: (usize, usize, Option<usize>, u64), headers: &[(&[u8], &[u8])], wire_info: (&[u8; 3], usize, &[u8]), extra: E, limits: (usize, usize, usize)) -> bool;
}
impl<E: EncSlotExtra, const SETS: usize, const SLOTS: usize> EncSecArenaExt<E> for Lru4SectionArena<EncSecSlot<E>, u32, SETS, SLOTS> {
    #[inline(always)]
    fn kv_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])]) -> bool {
        pooled_kv_matches(&self.buf, &self.aux, (slot.kv_off as usize, slot.wire_off as usize, slot.meta_off as usize), headers)
    }
    #[inline(always)]
    fn slot_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])], extra_ok: impl FnOnce(&E) -> bool) -> bool {
        slot.valid && (slot.hdr_len as usize) == headers.len() && extra_ok(&slot.extra) && self.kv_matches(slot, headers)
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
        &mut self, (set, victim, existing_ord, sig): (usize, usize, Option<usize>, u64), headers: &[(&[u8], &[u8])], (hdr, hs, wire): (&[u8; 3], usize, &[u8]), extra: E,
        (need_bytes, max_pool, max_meta): (usize, usize, usize),
    ) -> bool {
        ret_if!(!self.ensure_space(victim, need_bytes, headers.len(), max_pool, max_meta), false);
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
        self.slots[victim] = EncSecSlot { sig, kv_off, wire_off, meta_off, wire_len: wire.len() as u16, hdr_len: headers.len() as u8, hdr_pfx_len: hs as u8, valid: true, extra };
        if let Some(ord) = existing_ord {
            self.promote(set, ord);
        } else {
            self.promote_victim(set);
        }
        self.set_tag(victim, sig);
        true
    }
}
#[inline]
fn has_never_indexed(headers: &[(&[u8], &[u8])], skip_idx: usize, sens_mask: u32) -> bool {
    if skip_idx == usize::MAX {
        sens_mask != 0 || headers.iter().any(|(n, _)| is_sensitive_header(n))
    } else {
        headers.iter().enumerate().any(|(i, (n, _))| i != skip_idx && (raw_mode_for(sens_mask, i) == IndexingMode::NeverIndexed || is_sensitive_header(n)))
    }
}
#[derive(Clone, Debug)]
struct EncSecCache {
    last_slot: u8,
    arena: Lru4SectionArena<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>,
}
impl EncSecCache {
    #[inline(never)]
    fn lookup_mru(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool) -> Option<&[u8]> {
        let sec = &self.arena.slots[(self.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
        self.arena.slot_matches(sec, headers, |e| e.sens_mask == sens_mask && e.use_huff == use_huff).then(|| self.arena.wire_slice(sec, false))
    }
    #[inline(always)]
    fn lookup_mru_validated_resp(&self, headers: &[(&[u8], &[u8])], use_huff: bool, peer_max: Option<u64>) -> Option<(usize, Option<u64>)> {
        let sec = &self.arena.slots[(self.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
        let meta = sec.extra.resp_meta;
        ret_if!((meta >> 63) == 0 || peer_max.is_some_and(|m| (sec.extra.resp_size as u64) > m), None);
        self.arena.slot_matches(sec, headers, |e| e.sens_mask == 0 && e.use_huff == use_huff).then(|| {
            let exp = ((meta & (1u64 << 62)) != 0).then_some(meta & ((1u64 << 62) - 1));
            ((sec.hdr_pfx_len as usize) + (sec.wire_len as usize), exp)
        })
    }

    #[inline(always)]
    fn mru_wire_framed(&self) -> &[u8] {
        self.arena.wire_slice(&self.arena.slots[(self.last_slot as usize) & (ENC_SEC_SLOTS - 1)], true)
    }

    #[cold]
    #[inline(never)]
    fn mark_mru_validated_resp(&mut self, headers: &[(&[u8], &[u8])], use_huff: bool, expected_body: Option<u64>, total_size: u64) {
        let Ok(sz) = u32::try_from(total_size) else { return };
        let sec = &self.arena.slots[(self.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
        ret_if!(!self.arena.slot_matches(sec, headers, |e| e.sens_mask == 0 && e.use_huff == use_huff));
        let meta = match expected_body {
            Some(v) if v < (1u64 << 62) => (1u64 << 63) | (1u64 << 62) | v,
            Some(_) => return,
            None => 1u64 << 63,
        };
        let slot = &mut self.arena.slots[(self.last_slot as usize) & (ENC_SEC_SLOTS - 1)];
        slot.extra.resp_meta = meta;
        slot.extra.resp_size = sz;
    }
    #[inline(always)]
    fn probe_set(&self, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool) -> Option<(usize, usize, usize)> {
        self.arena.probe_set(sig, |_, sec, _, _| sec.sig == sig && self.arena.slot_matches(sec, headers, |e| e.sens_mask == sens_mask && e.use_huff == use_huff))
    }
    #[inline(always)]
    fn emit_promoted(&mut self, (set, ord, idx): (usize, usize, usize), out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let wire = self.arena.wire_slice(&self.arena.slots[idx], false);
        let len = wire.len();
        out.try_extend_from_slice(wire).map_err(H3Error::from)?;
        self.arena.promote(set, ord);
        self.last_slot = idx as u8;
        Ok(len)
    }
    #[cold]
    #[inline(never)]
    fn store(&mut self, sig: u64, headers: &[(&[u8], &[u8])], sens_mask: u32, use_huff: bool, wire: &[u8]) {
        ret_if!(has_never_indexed(headers, usize::MAX, sens_mask));
        let Some((need_bytes, hdr, hs)) = validate_enc_sec_kv(headers, wire, ENC_SEC_WIRE_MAX) else {
            return;
        };
        let set = Lru4SectionArena::<EncSecSlot, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>::set_of(sig);
        let victim = self.arena.victim_idx(set);
        if self.arena.pack_enc_slot((set, victim, None, sig), headers, (&hdr, hs, wire), StaticEncExtra { sens_mask, use_huff, resp_meta: 0, resp_size: 0 }, (need_bytes, ENC_SEC_POOL_MAX, ENC_SEC_META_MAX)) {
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
    sens_mask: u32,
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
            sens_mask: 0,
            var_name: [0; LIT_NAME_MAX],
            var_name_wire: [0; LIT_NAME_WIRE_MAX],
            kv: SecKv { meta: [(0, 0, 0); SEC_KV_HDR_MAX], bytes: alloc::vec![0u8; SEC_KV_USABLE].into_boxed_slice() },
        }
    }
    #[inline(always)]
    fn matches_common(&self, headers: &[(&[u8], &[u8])], sens_mask: u32) -> bool {
        self.valid
            && self.sens_mask == sens_mask
            && (self.pfx_hdr_len as usize) + 1 + (self.sfx_hdr_len as usize) == headers.len()
            && kv_matches_split(&self.kv, &headers[..self.pfx_hdr_len as usize], &headers[self.pfx_hdr_len as usize + 1..])
    }

    #[inline(always)]
    fn var_name_matches(&self, name: &[u8]) -> bool {
        self.var_name_wire_len != 0 && (self.var_name_len as usize) == name.len() && eq_bytes_eqlen(&self.var_name[..name.len()], name)
    }
    #[inline(always)]
    fn try_push_static_exact(&self, buf: &mut [u8], pos: &mut usize, name: &[u8], value: &[u8]) -> Option<bool> {
        if (self.var_flags & TPL_VAR_STATIC_EXACT) != 0
            && value.len() <= 47
            && let Some((s_idx, true)) = static_lookup(name, value)
        {
            return Some(push_short_prefixed(buf, pos, s_idx as u64, 63, 0xc0));
        }
        None
    }

    #[inline(always)]
    fn push_var_wire_and_val(&self, val_cache: &mut Option<Box<ValWireTable>>, buf: &mut [u8], pos: &mut usize, value: &[u8], val_hash: u64, (never, use_huff): (bool, bool)) -> bool {
        let vnwl = self.var_name_wire_len as usize;
        ret_if!(*pos + vnwl > buf.len(), false);
        copy_short_inline(&mut buf[*pos..*pos + vnwl], &self.var_name_wire[..vnwl]);
        *pos += vnwl;
        if never {
            push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff)
        } else {
            ValWireTable::push_val_hashed(val_cache, val_hash, buf, pos, value, use_huff)
        }
    }

    #[inline(always)]
    fn push_suffix(buf: &mut [u8], pos: &mut usize, swire: &[u8]) -> bool {
        ret_if!(swire.is_empty(), true);
        let end = *pos + swire.len();
        ret_if!(end > buf.len(), false);
        buf[*pos..end].copy_from_slice(swire);
        *pos = end;
        true
    }

    #[inline]
    fn commit_meta(&mut self, var_idx: usize, hdr_len: usize, (vnl, vnwl, var_flags): (u8, u8, u8), sens_mask: u32) {
        (self.valid, self.pfx_hdr_len, self.sfx_hdr_len, self.var_name_len, self.var_name_wire_len, self.var_flags, self.sens_mask) = (true, var_idx as u8, (hdr_len - 1 - var_idx) as u8, vnl, vnwl, var_flags, sens_mask);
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
trait TemplateSlot {
    fn base(&self) -> &TplBase;
    fn new_slot() -> Self;
}
impl TemplateSlot for EncTemplate {
    #[inline(always)]
    fn base(&self) -> &TplBase {
        &self.base
    }
    #[cold]
    #[inline(never)]
    fn new_slot() -> Self {
        Self { base: TplBase::new(), use_huff: false, pfx_wire_len: 0, sfx_wire_len: 0, last_var_hash: 0, wire: alloc::vec![0u8; ENC_TPL_WIRE_MAX].into_boxed_slice() }
    }
}
#[derive(Clone, Debug)]
struct TemplateSet<T> {
    lru: Lru4,
    slots: [T; TPL_SLOTS],
}
impl<T: TemplateSlot> TemplateSet<T> {
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self { lru: Lru4::INIT, slots: core::array::from_fn(|_| T::new_slot()) })
    }
    #[inline(always)]
    fn last_slot(&self) -> usize {
        self.lru.slot(0)
    }
    #[inline(always)]
    fn promote(&mut self, slot: usize) {
        if self.lru.slot(0) != slot {
            for ord in 1..TPL_SLOTS {
                if self.lru.slot(ord) == slot {
                    self.lru.promote(ord);
                    break;
                }
            }
        }
    }
    #[inline(always)]
    fn victim(&self) -> usize {
        self.slots.iter().position(|s| !s.base().valid).unwrap_or_else(|| self.lru.victim())
    }
    #[inline(always)]
    fn find_slot_matching(&self, mut matches: impl FnMut(&T) -> bool) -> Option<usize> {
        self.slots.iter().position(&mut matches)
    }
    #[inline(always)]
    fn find_and_promote(&mut self, mut matches: impl FnMut(&T) -> bool) -> Option<usize> {
        let first = self.lru.slot(0);
        ret_if!(matches(&self.slots[first]), Some(first));
        for ord in 1..TPL_SLOTS {
            let ti = self.lru.slot(ord);
            if matches(&self.slots[ti]) {
                self.lru.promote(ord);
                return Some(ti);
            }
        }
        None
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
impl ValWireTable {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self { tags: [0; VAL_WIRE_SETS], slots: crate::alloc_boxed_slice_cold(ValWireSlot::EMPTY, VAL_WIRE_SETS * VAL_WIRE_WAYS) })
    }

    #[cold]
    #[inline(never)]
    fn push_val_miss(cache: &mut Option<Box<Self>>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let start = *pos;
        ret_if!(!push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff), false);
        let (vl, wl) = (value.len(), *pos - start);
        if wl <= VAL_WIRE_ENC_MAX {
            let set_idx = ((val_hash ^ u64::from(use_huff)) & (VAL_WIRE_SETS as u64 - 1)) as usize;
            let tbl = cache.get_or_insert_with(Self::alloc_boxed);
            let sbase = set_idx * VAL_WIRE_WAYS;
            let set = &mut tbl.slots[sbase..sbase + VAL_WIRE_WAYS];
            let victim = set.iter().position(|s| s.wire_len == 0).or_else(|| set.iter().position(|s| (s.flags & 2) == 0)).unwrap_or_else(|| {
                set.iter_mut().for_each(|s| s.flags &= !2);
                0
            });
            let s = &mut set[victim];
            (s.val_len, s.wire_len, s.flags) = (vl as u8, wl as u8, u8::from(use_huff) | (((val_hash >> 32) as u8) & 0xfc));
            s.val[..vl].copy_from_slice(value);
            s.wire[..wl].copy_from_slice(&buf[start..*pos]);
            crate::swar_set_u16x4(&mut tbl.tags[set_idx], victim, ((vl as u16) << 8) | ((val_hash as u16) & 0xfe) | u16::from(use_huff));
        }
        true
    }
    #[inline]
    fn push_val_hashed(cache: &mut Option<Box<Self>>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let vl = value.len();
        if vl.wrapping_sub(1) < VAL_WIRE_MAX {
            if let Some(tbl) = cache.as_deref_mut() {
                let set_idx = ((val_hash ^ u64::from(use_huff)) & (VAL_WIRE_SETS as u64 - 1)) as usize;
                let tag = ((vl as u16) << 8) | ((val_hash as u16) & 0xfe) | u16::from(use_huff);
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
                        ret_if!(*pos + wl > buf.len(), false);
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

impl TemplateSlot for DynSecTemplate {
    #[inline(always)]
    fn base(&self) -> &TplBase {
        &self.base
    }

    #[cold]
    #[inline(never)]
    fn new_slot() -> Self {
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
#[inline(always)]
fn tpl_shape_bit(headers: &[(&[u8], &[u8])]) -> u32 {
    ret_if!(headers.is_empty(), 0);
    let n = headers.len();
    let (n0, v0) = headers[0];
    let (nl, _) = headers[n - 1];
    let h = (n as u32).wrapping_mul(7) ^ ((n0.len() as u32) << 3) ^ ((nl.len() as u32) << 1) ^ (v0.first().copied().unwrap_or(0) as u32) ^ (nl.first().copied().unwrap_or(0) as u32);
    1u32 << (h & 31)
}
#[inline(always)]
fn set_tpl_mask(mask: &mut u32, headers: &[(&[u8], &[u8])], is_tpl: bool) {
    let bit = tpl_shape_bit(headers);
    if is_tpl {
        *mask |= bit;
    } else {
        *mask &= !bit;
    }
}
#[inline(always)]
fn has_tpl_mask(mask: u32, headers: &[(&[u8], &[u8])]) -> bool {
    mask != 0 && (mask & tpl_shape_bit(headers)) != 0
}

#[inline(always)]
fn fast_val_hash(value: &[u8], seed: u64) -> u64 {
    if let (Some(&f8), Some(&l8)) = (value.first_chunk::<8>(), value.last_chunk::<8>()) {
        let h = (u64::from_ne_bytes(f8) ^ u64::from_ne_bytes(l8).rotate_left(19) ^ seed ^ (value.len() as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^ (h >> 33)
    } else {
        hash_bytes_wy::<false>(value, seed)
    }
}

const DYN_VAR_SETS: usize = 64;
const DYN_VAR_WAYS: usize = 4;
const DYN_VAR_VAL_MAX: usize = 32;
const DYN_VAR_WIRE_MAX: usize = 40;
#[derive(Clone, Copy, Debug)]
struct DynTplVarSlot {
    val_len: u8,
    wire_len: u8,
    enc_ric: u8,
    delta: u8,
    ric: u64,
    extra_ref: u64,
    val: [u8; DYN_VAR_VAL_MAX],
    wire: [u8; DYN_VAR_WIRE_MAX],
}
impl DynTplVarSlot {
    const EMPTY: Self = Self { val_len: 0, wire_len: 0, enc_ric: 0, delta: 0, ric: 0, extra_ref: u64::MAX, val: [0; DYN_VAR_VAL_MAX], wire: [0; DYN_VAR_WIRE_MAX] };
}
#[derive(Clone, Debug)]
struct DynTplVarCache {
    slot_idx: u8,
    flags: u8,
    dyn_ic: u64,
    dropped: u64,
    drain_before: u64,
    peer_cap: usize,
    tags: [u64; DYN_VAR_SETS],
    slots: [DynTplVarSlot; DYN_VAR_SETS * DYN_VAR_WAYS],
}
impl DynTplVarCache {
    #[inline(always)]
    fn alloc_boxed() -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            slot_idx: u8::MAX,
            flags: 0,
            dyn_ic: u64::MAX,
            dropped: u64::MAX,
            drain_before: u64::MAX,
            peer_cap: 0,
            tags: [0; DYN_VAR_SETS],
            slots: [DynTplVarSlot::EMPTY; DYN_VAR_SETS * DYN_VAR_WAYS],
        })
    }

    #[inline(always)]
    fn env_flags(use_huff: bool, has_enc_stream: bool) -> u8 {
        u8::from(use_huff) | (u8::from(has_enc_stream) << 1)
    }
    #[inline(always)]
    fn matches_env(&self, ti: u8, flags: u8, dyn_ic: u64, dropped: u64, drain_before: u64, peer_cap: usize) -> bool {
        self.slot_idx == ti && self.flags == flags && self.dyn_ic == dyn_ic && self.dropped == dropped && drain_before <= self.drain_before && self.peer_cap == peer_cap
    }

    #[inline(always)]
    fn lookup(&self, vh: u64, value: &[u8], max_abs: u64) -> Option<&DynTplVarSlot> {
        let vl = value.len();
        ret_if!(vl.wrapping_sub(1) >= DYN_VAR_VAL_MAX, None);
        let set_idx = (vh as usize) & (DYN_VAR_SETS - 1);
        let tag = ((vl as u16) << 8) | ((vh >> 8) as u16 & 0xff);
        let mut m = crate::swar_match_u16x4(self.tags[set_idx], tag);
        while m != 0 {
            let way = (m.trailing_zeros() >> 4) as usize;
            m &= m - 1;
            let s = &self.slots[set_idx * DYN_VAR_WAYS + way];
            ret_if!(s.wire_len != 0 && (s.ric == 0 || s.ric <= max_abs) && eq_bytes_eqlen(&s.val[..vl], value), Some(s));
        }
        None
    }
    #[cold]
    #[inline(never)]
    fn store(&mut self, env: (u8, u8, u64, u64, u64, usize), vh: u64, value: &[u8], wire: &[u8], (enc_ric, delta, ric, extra_ref): (u8, u8, u64, u64)) {
        let (vl, wl) = (value.len(), wire.len());
        ret_if!(vl.wrapping_sub(1) >= DYN_VAR_VAL_MAX || wl.wrapping_sub(1) >= DYN_VAR_WIRE_MAX);
        let (ti, flags, dyn_ic, dropped, drain_before, peer_cap) = env;
        if !self.matches_env(ti, flags, dyn_ic, dropped, drain_before, peer_cap) {
            self.tags.fill(0);
            for s in &mut self.slots {
                s.wire_len = 0;
            }
            (self.slot_idx, self.flags, self.dyn_ic, self.dropped, self.drain_before, self.peer_cap) = (ti, flags, dyn_ic, dropped, drain_before, peer_cap);
        }
        let set_idx = (vh as usize) & (DYN_VAR_SETS - 1);
        let sbase = set_idx * DYN_VAR_WAYS;
        let set = &mut self.slots[sbase..sbase + DYN_VAR_WAYS];
        let victim = set.iter().position(|s| s.wire_len == 0).unwrap_or((vh >> 16) as usize & (DYN_VAR_WAYS - 1));
        let s = &mut set[victim];
        (s.val_len, s.wire_len, s.enc_ric, s.delta, s.ric, s.extra_ref) = (vl as u8, wl as u8, enc_ric, delta, ric, extra_ref);
        s.val[..vl].copy_from_slice(value);
        s.wire[..wl].copy_from_slice(wire);
        let tag = ((vl as u16) << 8) | ((vh >> 8) as u16 & 0xff);
        crate::swar_set_u16x4(&mut self.tags[set_idx], victim, tag);
    }
}

#[derive(Clone, Debug)]
struct DynSecCache {
    drain_before: u64,
    mru_ric: u64,
    tpl_shape_mask: u32,
    last_slot: u8,
    mru_refs_len: u8,
    tpl: Option<Box<TemplateSet<DynSecTemplate>>>,
    var_cache: Option<Box<DynTplVarCache>>,
    arena: Lru4SectionArena<DynSecEntry, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>,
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
}
impl EncodeLitCache {
    #[inline(always)]
    fn alloc_boxed(seed: u64) -> Box<Self> {
        crate::alloc_boxed_cold(|| Self {
            seed,
            tpl_shape_mask: 0,
            tpl_staged_slot: u8::MAX,
            sections: EncSecCache { last_slot: 0, arena: Lru4SectionArena::new() },
            stage: alloc::vec![0u8; STAGE_BUF_LEN].into_boxed_slice(),
            tpl: None,
        })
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
            mru_refs_len: 0,
            tpl: None,
            var_cache: None,
            refs: crate::alloc_boxed_slice_cold(DynSecRefs::EMPTY, ENC_SEC_SLOTS),
            arena: Lru4SectionArena::new(),
        })
    }

    #[inline(always)]
    fn set_mru(&mut self, idx: usize) {
        self.last_slot = idx as u8;
        let extra = self.arena.slots[idx].extra;
        (self.mru_ric, self.mru_refs_len) = (extra.ric, extra.refs_len);
    }

    #[inline(always)]
    fn lookup_mru(&self, headers: &[(&[u8], &[u8])], sens_mask: u32, drain_before: u64) -> Option<(usize, &DynSecEntry)> {
        let slot_idx = (self.last_slot as usize) & (ENC_SEC_SLOTS - 1);
        let ds = &self.arena.slots[slot_idx];
        self.arena.slot_matches(ds, headers, |e| e.sens_mask == sens_mask && e.min_abs() >= drain_before).then_some((slot_idx, ds))
    }
    #[inline(always)]
    fn emit_slot(&mut self, idx: usize, promote: Option<(usize, usize)>, framed: bool, headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let wire = self.arena.wire_slice(&self.arena.slots[idx], framed);
        let len = wire.len();
        out.try_extend_from_slice(wire).map_err(H3Error::from)?;
        if let Some((set, ord)) = promote {
            self.arena.promote(set, ord);
            self.set_mru(idx);
        }
        set_tpl_mask(&mut self.tpl_shape_mask, headers, false);
        Ok(len)
    }
    #[inline(always)]
    fn probe_set(&self, sig: u64, headers: &[(&[u8], &[u8])], (sens_mask, drain_before, max_abs): (u32, u64, u64)) -> Option<(usize, usize, usize)> {
        self.arena.probe_set(sig, |_, ds, _, _| ds.sig == sig && self.arena.slot_matches(ds, headers, |e| e.sens_mask == sens_mask && e.min_abs() >= drain_before && (e.ric == 0 || e.ric <= max_abs)))
    }
    #[cold]
    #[inline(never)]
    fn store(&mut self, sig: u64, headers: &[(&[u8], &[u8])], wire: &[u8], (ric, min_abs, sens_mask, ref_rels, ref_abs, refs_len): (u64, u64, u32, [u8; DYN_ENC_REFS_MAX], [u64; INLINE_SECTION_REFS], u8)) {
        let Some((need_bytes, hdr, hs)) = validate_enc_sec_kv(headers, wire, DYN_ENC_WIRE_MAX) else {
            return;
        };
        let set = Lru4SectionArena::<DynSecEntry, u32, ENC_SEC_SETS, ENC_SEC_SLOTS>::set_of(sig);
        let (victim, existing_ord) = match self.arena.probe_set(sig, |_, e, _, _| e.sig == sig && self.arena.slot_matches(e, headers, |x| x.sens_mask == sens_mask)) {
            Some((_, ord, idx)) => (idx, Some(ord)),
            None => (self.arena.victim_idx(set), None),
        };
        let Ok(min_abs_delta) = u16::try_from(if ric == 0 { 0 } else { ric.saturating_sub(min_abs) }) else {
            return;
        };
        if self.arena.pack_enc_slot((set, victim, existing_ord, sig), headers, (&hdr, hs, wire), DynEncExtra { ric, sens_mask, min_abs_delta, refs_len }, (need_bytes, ENC_SEC_POOL_MAX, ENC_SEC_META_MAX)) {
            self.refs[victim] = DynSecRefs { ref_abs, ref_rels };
            self.set_mru(victim);
            set_tpl_mask(&mut self.tpl_shape_mask, headers, false);
        }
    }
}
#[inline(always)]
fn store_kv_split(kv: &mut SecKv, pfx: &[(&[u8], &[u8])], sfx: &[(&[u8], &[u8])]) -> bool {
    ret_if!(pfx.len() + sfx.len() > SEC_KV_HDR_MAX, false);
    let mut off = 0usize;
    for (m, &(n, v)) in kv.meta.iter_mut().zip(pfx.iter().chain(sfx.iter())) {
        ret_if!(n.len().wrapping_sub(1) >= SEC_KV_NAME_MAX || v.len().wrapping_sub(1) >= SEC_KV_VAL_MAX || off + n.len() + v.len() > SEC_KV_USABLE, false);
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
    for (&(o, nlu, vlu), &(name, value)) in metas.iter().zip(headers) {
        let (o, nlu, vlu) = (o as usize, nlu as usize, vlu as usize);
        ret_if!(((name.len() ^ nlu) | (value.len() ^ vlu)) != 0, false);
        let Some(pair) = kv.bytes.get(o..o + nlu + vlu) else {
            return false;
        };
        let (sn, sv) = pair.split_at(nlu);
        diff |= eq_diff_eqlen::<false>(sn, name) | eq_diff_eqlen::<true>(sv, value);
    }
    diff == 0
}
#[inline(always)]
fn kv_matches_split(kv: &SecKv, pfx: &[(&[u8], &[u8])], sfx: &[(&[u8], &[u8])]) -> bool {
    (pfx.is_empty() || kv_matches_at(kv, 0, pfx)) && (sfx.is_empty() || kv_matches_at(kv, pfx.len(), sfx))
}
#[inline(always)]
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
}
impl InlineStreamSlot {
    const EMPTY: Self = Self { sid: u64::MAX, ric: 0, refs: [0; INLINE_SECTION_REFS], refs_len: 0, count: 0, committed_count: 0 };
    #[inline(always)]
    fn matches(&self, ric: u64, refs: &[u64]) -> bool {
        (self.count as usize) < MAX_TRACKED_SECTIONS_PER_STREAM && self.ric == ric && (self.refs_len as usize) == refs.len() && self.refs[..refs.len()] == *refs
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
    #[inline(always)]
    fn find_inline(&self, sid: u64) -> Option<usize> {
        let mut m = if sid == u64::MAX { 0 } else { self.inline_mask };
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            ret_if!(self.inline_slots[i].sid == sid, Some(i));
        }
        None
    }
    #[inline(always)]
    fn set_inline_slot(&mut self, idx: usize, sid: u64, ric: u64, refs: &[u64]) {
        let bit = 1u16 << idx;
        self.inline_mask |= bit;
        self.inline_uncommitted_mask |= bit;
        let s = &mut self.inline_slots[idx];
        (s.sid, s.ric, s.refs_len, s.count, s.committed_count) = (sid, ric, refs.len() as u8, 1, 0);
        s.refs[..refs.len()].copy_from_slice(refs);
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
macro_rules! qpack_enc_methods {
    (@const $($doc:literal $name:ident -> $ret:ty = |$s:ident| $body:expr;)*) => {$(
        #[doc = $doc] #[inline] pub const fn $name(&self) -> $ret { let $s = self; $body }
    )*};
    (@vec $($doc:literal $name:ident($($arg:ident: $ty:ty),*) => $target:ident($($targs:expr),*);)*) => {$(
        #[doc = $doc] #[inline(always)] pub fn $name(&mut self, $($arg: $ty,)* field_section_out: &mut Vec<u8>, encoder_stream_out: Option<&mut Vec<u8>>) {
            let _ = self.$target($($targs,)* field_section_out, encoder_stream_out);
        }
    )*};
    (@sinks $(
        $into_doc:literal $into:ident, $sinks_doc:literal $sinks:ident($($arg:ident: $ty:ty),*) => |$s:ident, $fs:ident, $enc:ident| $body:expr;
    )*) => {$(
        #[doc = $into_doc] #[inline(always)] pub fn $into<S: ByteSink + ?Sized>(&mut self, $($arg: $ty,)* field_section_out: &mut S, encoder_stream_out: Option<&mut Vec<u8>>) -> Result<usize, H3Error> {
            self.$sinks($($arg,)* field_section_out, encoder_stream_out)
        }
        #[doc = $sinks_doc] #[inline(always)] pub fn $sinks<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(&mut self, $($arg: $ty,)* $fs: &mut S, $enc: Option<&mut E>) -> Result<usize, H3Error> {
            let $s = self;
            $body
        }
    )*};
}
impl QpackEncoder {
    pub(crate) const EMPTY_STATIC: Self = Self {
        dynamic: QpackDynamicTable::with_seed(0, 0),
        peer_max_table_capacity: 0,
        use_huffman: true,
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
    qpack_enc_methods! {
        @const
        "Returns a reference to the encoder's [`QpackDynamicTable`]." dynamic_table -> &QpackDynamicTable = |s| &s.dynamic;
        "Returns the peer decoder's advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY` used for RFC 9204 §4.5.1.1 RIC encoding." peer_max_table_capacity -> usize = |s| s.peer_max_table_capacity;
        "Returns the peer's Known Received Count (RFC 9204 §2.1.4)." known_received_count -> u64 = |s| s.known_received_count;
        "Returns the configured peer `SETTINGS_QPACK_BLOCKED_STREAMS` limit." max_blocked_streams -> u64 = |s| s.max_blocked_streams;
        "Returns the configured maximum total unacknowledged sections tracked across streams." max_tracked_sections -> usize = |s| s.max_tracked_sections;
        "Returns the total number of unacknowledged field sections currently tracked across all streams." unacked_section_count -> usize = |s| s.total_unacked_sections;
        "Returns `true` if any unacknowledged field sections are currently tracked." has_tracked_sections -> bool = |s| s.total_unacked_sections > 0;
        "Returns the number of tracked streams currently referencing entries above `known_received_count` in O(1)." potentially_blocked_stream_count -> u64 = |s| s.blocked_streams_count;
    }
    qpack_enc_methods! {
        @vec
        "Encodes `headers` into `field_section_out`, optionally appending dynamic-table insertions to `encoder_stream_out`." encode_field_section(headers: &[(&[u8], &[u8])]) => encode_field_section_into(headers);
        "Encodes `headers` for `stream_id` with dynamic-table reference tracking." encode_field_section_for_stream(stream_id: u64, headers: &[(&[u8], &[u8])])
            => encode_field_section_for_stream_into(stream_id, headers);
        "Encodes `headers` with per-header [`IndexingMode`] controls (including `NeverIndexed` `N = 1`)." encode_field_section_with_modes(headers: &[(&[u8], &[u8], IndexingMode)])
            => encode_field_section_with_modes_into(headers);
        "Encodes `headers` for `stream_id` with both per-header [`IndexingMode`] and dynamic-table reference tracking." encode_field_section_for_stream_with_modes(stream_id: u64, headers: &[(&[u8], &[u8],
            IndexingMode)]) => encode_field_section_for_stream_with_modes_into(stream_id, headers);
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
                d.refs.as_deref().and_then(|r| r.stream_refs.get(sid)).map_or((0, 0), |st| (st.sections.len(), st.max_ric))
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
    #[inline(always)]
    const fn can_encode_ric(&self) -> bool {
        self.peer_max_table_capacity >= QPACK_ENTRY_OVERHEAD
    }

    #[inline(always)]
    fn invalidate_dyn_sec_below(&mut self, min_keep: u64, drain_before: Option<u64>) {
        if let Some(ds) = self.dyn_sec.as_deref_mut() {
            if let Some(db) = drain_before {
                ds.drain_before = db;
            }
            for (i, e) in ds.arena.slots.iter_mut().enumerate() {
                if min_keep == u64::MAX || (e.valid && e.extra.min_abs() < min_keep) {
                    e.valid = false;
                    ds.arena.tags[i] = 0;
                }
            }
            if min_keep == u64::MAX {
                ds.arena.buf.clear();
                ds.arena.aux.clear();
            }
            if let Some(tset) = ds.tpl.as_deref_mut() {
                for t in tset.slots.iter_mut() {
                    if min_keep == u64::MAX || (t.base.valid && (t.min_ref < min_keep || (t.var_name_abs != u64::MAX && t.var_name_abs < min_keep))) {
                        t.base.valid = false;
                    }
                }
            }
        }
        if let Some(d) = self.dyn_state.as_deref_mut() {
            d.tpl_staged_slot = u8::MAX;
        }
    }

    #[inline(always)]
    fn invalidate_dyn_sec(&mut self) {
        self.invalidate_dyn_sec_below(u64::MAX, None);
    }
    #[inline]
    fn invalidate_evicted_dyn_sec(&mut self, old_dropped: u64) {
        let (drain_before, new_dropped) = (self.dyn_drain_before(true), self.dynamic.dropped_count());
        if new_dropped == old_dropped {
            if let Some(ds) = self.dyn_sec.as_deref_mut() {
                ds.drain_before = drain_before;
            }
        } else {
            self.invalidate_dyn_sec_below(new_dropped, Some(drain_before));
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
    fn flush_uncommitted_refs(dynamic: &mut QpackDynamicTable, d: &mut EncoderDynState) {
        let mut m = d.inline_uncommitted_mask;
        d.inline_uncommitted_mask = 0;
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            let s = &mut d.inline_slots[i];
            let (n, pending) = (s.refs_len as usize, s.count.saturating_sub(s.committed_count));
            for _ in 0..pending {
                for &abs in &s.refs[..n] {
                    dynamic.adjust_ref(abs, true);
                }
            }
            s.committed_count = s.count;
        }
    }

    #[inline(always)]
    fn flush_inline_refs(&mut self) {
        if let Some(d) = self.dyn_state.as_deref_mut()
            && d.inline_uncommitted_mask != 0
        {
            Self::flush_uncommitted_refs(&mut self.dynamic, d);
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
        let res = self.dynamic.insert_from_self_inner::<true>(rel_idx, None);
        if res.is_ok() {
            self.invalidate_evicted_dyn_sec(old_dropped);
        }
        res
    }
    #[inline]
    fn refresh_min_blocked(r: &mut EncoderRefState, blocked_streams_count: u64) {
        r.min_blocked_ric = if blocked_streams_count == 0 { u64::MAX } else { r.ric_buckets.first_key_value().map_or(u64::MAX, |(&ric, _)| ric) };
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
        Self::refresh_min_blocked(r, *blocked_streams_count);
    }

    #[cold]
    #[inline(never)]
    fn advance_krc_slow(&mut self, new_krc: u64) {
        let Some(r) = self.dyn_state.as_deref_mut().and_then(|d| d.refs.as_deref_mut()).filter(|r| new_krc >= r.min_blocked_ric) else {
            return;
        };
        while let Some(entry) = r.ric_buckets.first_entry() {
            if *entry.key() > new_krc {
                break;
            }
            self.blocked_streams_count = self.blocked_streams_count.saturating_sub(entry.remove());
        }
        Self::refresh_min_blocked(r, self.blocked_streams_count);
    }

    #[inline]
    fn advance_krc(&mut self, new_krc: u64) {
        let old_krc = self.known_received_count;
        ret_if!(new_krc <= old_krc);
        self.known_received_count = new_krc;
        ret_if!(self.blocked_streams_count == 0);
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
            ret_if!(d.refs.is_none() || self.blocked_streams_count == 0);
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
        if let Some(s) = spilled {
            let (isid, iric, icnt, ccnt) = (s.sid, s.ric, s.count.max(1), s.committed_count);
            let isec = SectionRef { ric: iric, inline_refs: s.refs, inline_len: s.refs_len, extra_refs: Vec::new() };
            let st = r.stream_refs.get_or_insert_with(isid, StreamRefState::default);
            for _ in 0..icnt {
                st.sections.push_back(isec.clone());
            }
            for _ in 0..icnt.saturating_sub(ccnt) as usize {
                isec.apply_refs(&mut self.dynamic, true);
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
            st.sections.push_back(sec);
            st.max_ric = om.max(ric);
            (om, st.max_ric)
        };
        if new_max != old_max {
            Self::update_blocked_bucket_in(r, krc, &mut self.blocked_streams_count, old_max, new_max);
        }
        self.total_unacked_sections += 1;
    }

    #[inline(always)]
    fn record_inline_at(&mut self, idx: usize, sid: u64, ric: u64, refs: &[u64]) {
        self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed).set_inline_slot(idx, sid, ric, refs);
        self.total_unacked_sections += 1;
        if ric > self.known_received_count {
            self.blocked_streams_count += 1;
        }
    }

    #[inline(never)]
    fn try_record_inline_multi(&mut self, sid: u64, ric: u64, refs: &[u64]) -> bool {
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        if let Some(idx) = d.find_inline(sid) {
            if d.inline_slots[idx].matches(ric, refs) {
                d.inline_slots[idx].count += 1;
                d.inline_uncommitted_mask |= 1u16 << idx;
                self.total_unacked_sections += 1;
                return true;
            }
            return false;
        }
        if d.inline_mask != u16::MAX && d.refs.as_deref().is_none_or(|r| !r.stream_refs.contains_key(sid)) {
            let idx = (!d.inline_mask).trailing_zeros() as usize;
            self.record_inline_at(idx, sid, ric, refs);
            return true;
        }
        false
    }
    #[inline(always)]
    fn try_record_inline(&mut self, sid: u64, ric: u64, refs: &[u64]) -> bool {
        ret_if!(sid == u64::MAX || refs.len() > INLINE_SECTION_REFS, false);
        if self.total_unacked_sections == 0 {
            self.record_inline_at(0, sid, ric, refs);
            return true;
        }
        if let Some(d) = self.dyn_state.as_deref_mut()
            && (d.inline_mask & 1) != 0
            && d.inline_slots[0].sid == sid
            && d.inline_slots[0].matches(ric, refs)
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
    fn release_inline_refs(dynamic: &mut QpackDynamicTable, refs: &[u64], cnt: u8) {
        for _ in 0..cnt {
            for &abs in refs {
                dynamic.adjust_ref(abs, false);
            }
        }
    }

    #[inline(always)]
    fn clear_inline_slot_at(&mut self, idx: usize) {
        if let Some(d) = self.dyn_state.as_deref_mut() {
            let s = d.inline_slots[idx];
            if s.committed_count > 0 {
                Self::release_inline_refs(&mut self.dynamic, &s.refs[..s.refs_len as usize], s.committed_count);
            }
            d.clear_inline_slot(idx);
            self.total_unacked_sections = self.total_unacked_sections.saturating_sub(s.count.max(1) as usize);
            if s.ric > self.known_received_count {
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
                Self::release_inline_refs(&mut self.dynamic, &s.refs[..n], 1);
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
                let (krc, r) = (self.known_received_count, self.dyn_state.as_deref_mut().and_then(|d| d.refs.as_deref_mut()).ok_or(H3Error::QpackDecoderStreamError)?);
                let (sec, old_max, new_max, remove_stream) = {
                    let st = r.stream_refs.get_mut(stream_id).ok_or(H3Error::QpackDecoderStreamError)?;
                    let sec = st.sections.pop_front().ok_or(H3Error::QpackDecoderStreamError)?;
                    let (om, nm) = (st.max_ric, st.sections.iter().fold(0u64, |m, s| m.max(s.ric)));
                    st.max_ric = nm;
                    (sec, om, nm, st.sections.is_empty())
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
                    self.total_unacked_sections = self.total_unacked_sections.saturating_sub(st.sections.len());
                    if st.max_ric > 0 {
                        Self::update_blocked_bucket_in(r, krc, &mut self.blocked_streams_count, st.max_ric, 0);
                    }
                    for sec in st.sections {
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
    fn store_dyn_sec(&mut self, (ric, min_abs, sens_mask): (u64, u64, u32), headers: &[(&[u8], &[u8])], wire: &[u8], (ref_rels, refs_len): ([u8; DYN_ENC_REFS_MAX], u8)) {
        if headers.is_empty()
            || wire.len() < 2
            || wire.len() > DYN_ENC_WIRE_MAX
            || headers.len() > ENC_SEC_HDR_MAX
            || self.needs_capacity_announcement()
            || self.dynamic.is_empty()
            || has_never_indexed(headers, usize::MAX, sens_mask)
        {
            return;
        }
        let sig = Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, false);
        let mut ref_abs = [0u64; INLINE_SECTION_REFS];
        let n_abs = (refs_len as usize).min(INLINE_SECTION_REFS);
        for (slot, &rel) in ref_abs[..n_abs].iter_mut().zip(&ref_rels[..n_abs]) {
            *slot = ric - 1 - (rel as u64);
        }
        let drain_before = self.dyn_drain_before(true);
        let cache = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        cache.drain_before = drain_before;
        cache.store(sig, headers, wire, (ric, min_abs, sens_mask, ref_rels, ref_abs, refs_len));
    }

    #[inline(always)]
    fn dyn_drain_before(&self, has_enc_stream: bool) -> u64 {
        if has_enc_stream && self.dynamic.len() >= 4 && self.dynamic.size().saturating_mul(4) >= self.dynamic.capacity().saturating_mul(3) {
            self.dynamic.dropped_count() + ((self.dynamic.len() as u64) >> 2)
        } else {
            0
        }
    }

    #[inline(always)]
    fn set_dyn_tpl_mask(&mut self, headers: &[(&[u8], &[u8])], is_tpl: bool) {
        if let Some(ds_mut) = self.dyn_sec.as_deref_mut()
            && (!is_tpl || !has_tpl_mask(ds_mut.tpl_shape_mask, headers))
        {
            set_tpl_mask(&mut ds_mut.tpl_shape_mask, headers, is_tpl);
        }
    }
    #[inline(always)]
    fn record_dyn_tpl_refs(&mut self, sid: u64, ric: u64, ti: usize, rlen: usize, extra_ref: Option<u64>) {
        let total_refs = rlen + usize::from(extra_ref.is_some());
        if self.total_unacked_sections == 0 && sid != u64::MAX && total_refs <= INLINE_SECTION_REFS {
            let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
            d.inline_mask |= 1;
            d.inline_uncommitted_mask |= 1;
            let s = &mut d.inline_slots[0];
            (s.sid, s.ric, s.refs_len, s.count, s.committed_count) = (sid, ric, total_refs as u8, 1, 0);
            if let Some(tpl) = self.dyn_sec.as_deref().and_then(|c| c.tpl.as_deref()).map(|t| &t.slots[ti]) {
                s.refs[..rlen].copy_from_slice(&tpl.refs[..rlen]);
            }
            if let Some(a) = extra_ref {
                s.refs[rlen] = a;
            }
            self.total_unacked_sections = 1;
            if ric > self.known_received_count {
                self.blocked_streams_count += 1;
            }
            return;
        }
        let mut all_refs = [0u64; INLINE_SECTION_REFS];
        if let Some(tpl) = self.dyn_sec.as_deref().and_then(|c| c.tpl.as_deref()).map(|t| &t.slots[ti]) {
            all_refs[..rlen].copy_from_slice(&tpl.refs[..rlen]);
        }
        if let Some(a) = extra_ref {
            all_refs[rlen] = a;
        }
        if !self.try_record_inline(sid, ric, &all_refs[..total_refs]) {
            self.record_section_refs_slow(sid, ric, SectionRef::from_refs(ric, all_refs[..total_refs].iter().copied()));
        }
    }
    #[inline(never)]
    fn try_encode_dyn_tpl_core<S: ByteSink + ?Sized>(&mut self, (framed, stream_id, sens_mask): (bool, Option<u64>, u32), headers: &[(&[u8], &[u8])], field_section_out: &mut S, has_enc_stream: bool) -> DynTplOutcome {
        if self.dynamic.is_empty()
            || !self.can_encode_ric()
            || headers.len() < 2
            || headers.len() > SEC_KV_HDR_MAX + 1
            || self.needs_capacity_announcement()
            || (stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections)
        {
            return None;
        }
        let (st_len, st_max_ric) = if self.total_unacked_sections == 0 { (0, 0) } else { stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid)) };
        ret_if!(st_len >= MAX_TRACKED_SECTIONS_PER_STREAM, None);
        let (max_abs, drain_before, dropped) = (self.max_ref_abs(st_max_ric), self.dyn_drain_before(has_enc_stream), self.dynamic.dropped_count());
        let ti = self.dyn_sec.as_deref_mut()?.tpl.as_deref_mut()?.find_and_promote(|tpl| {
            tpl.min_ref >= dropped && (tpl.var_name_abs == u64::MAX || tpl.var_name_abs >= dropped) && tpl.min_ref >= drain_before && (tpl.ric == 0 || tpl.ric <= max_abs) && tpl.base.matches_common(headers, sens_mask)
        })?;
        let ds = self.dyn_sec.as_deref()?;
        let tpl = &ds.tpl.as_deref()?.slots[ti];
        let (pn, pwl, swl, rlen) = (tpl.base.pfx_hdr_len as usize, tpl.pfx_wire_len as usize, tpl.sfx_wire_len as usize, tpl.refs_len as usize);
        let (name, value) = headers[pn];
        let vn_hit = tpl.var_use_huff == self.use_huffman && tpl.base.var_name_matches(name);
        let (pwire, swire) = (&tpl.wire[..pwl], &tpl.wire[pwl..pwl + swl]);
        let (mut ric, min_ref, base) = (tpl.ric, tpl.min_ref, tpl.dyn_base);
        const BODY_START: usize = 8;
        let (cap, cur_size, use_huff, dyn_ic) = (self.dynamic.capacity(), self.dynamic.size(), self.use_huffman, self.dynamic.insert_count());
        ret_if!(BODY_START + pwl + swl + 2 > DYN_TPL_BUF_LEN, None);
        let eff_max_abs = max_abs.min(base);
        let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
        if d.tpl_staged_slot != (ti as u8) {
            copy_short_inline(&mut d.tpl_buf[BODY_START..BODY_START + pwl], pwire);
            d.tpl_staged_slot = ti as u8;
        }
        let mut pos = BODY_START + pwl;
        let (seed, var_flags, raw_mode) = (self.dynamic.hash_seed(), tpl.base.var_flags, raw_mode_for(sens_mask, pn));
        let env_flags = DynTplVarCache::env_flags(use_huff, has_enc_stream);
        let can_var_cache = vn_hit && (var_flags & TPL_VAR_NEVER) == 0 && raw_mode != IndexingMode::NeverIndexed;
        if can_var_cache
            && let Some(vc) = ds.var_cache.as_deref()
            && vc.matches_env(ti as u8, env_flags, dyn_ic, dropped, drain_before, self.peer_max_table_capacity)
            && let Some(slot) = vc.lookup(fast_val_hash(value, seed), value, max_abs)
        {
            let (wl, extra_ref) = (slot.wire_len as usize, (slot.extra_ref != u64::MAX).then_some(slot.extra_ref));
            if pos + wl + swl <= DYN_TPL_BUF_LEN && rlen + usize::from(extra_ref.is_some()) <= INLINE_SECTION_REFS {
                if pos + DYN_VAR_WIRE_MAX <= DYN_TPL_BUF_LEN {
                    d.tpl_buf[pos..pos + DYN_VAR_WIRE_MAX].copy_from_slice(&slot.wire);
                } else {
                    copy_short_inline(&mut d.tpl_buf[pos..pos + wl], &slot.wire[..wl]);
                }
                pos += wl;
                let _ = TplBase::push_suffix(&mut d.tpl_buf, &mut pos, swire);
                let pstart = BODY_START - 2;
                (d.tpl_buf[pstart], d.tpl_buf[pstart + 1]) = (slot.enc_ric, slot.delta);
                let ws = if framed { prepend_headers_prefix(&mut d.tpl_buf, pstart, pos - pstart) } else { pstart };
                let written = match field_section_out.try_extend_from_slice(&d.tpl_buf[ws..pos]).map(|()| pos - ws).map_err(H3Error::from) {
                    Ok(w) => w,
                    Err(e) => {
                        self.set_dyn_tpl_mask(headers, false);
                        return Some(Ok(Err(e)));
                    }
                };
                if let Some(sid) = stream_id.filter(|_| slot.ric > 0) {
                    self.record_dyn_tpl_refs(sid, slot.ric, ti, rlen, extra_ref);
                }
                self.set_dyn_tpl_mask(headers, true);
                return Some(Ok(Ok(written)));
            }
        }
        let var_wire_start = pos;
        let (mode, pair_hash, mut matched_slot, mut extra_ref) = if vn_hit {
            (if (var_flags & TPL_VAR_NEVER) != 0 { IndexingMode::NeverIndexed } else { IndexingMode::Indexed }, hash_bytes_wy::<false>(value, tpl.var_name_hash), false, None)
        } else {
            (effective_indexing_mode(name, raw_mode), seeded_hash_pair(seed, name, value), false, None)
        };
        if mode == IndexingMode::Indexed {
            if let Some(ok) = tpl.base.try_push_static_exact(&mut d.tpl_buf, &mut pos, name, value) {
                ret_if!(!ok, None);
                matched_slot = true;
            } else if !(vn_hit && (var_flags & TPL_VAR_NO_DYN_EXACT) != 0)
                && let Some(abs) = self.dynamic.find_exact_fast_hashed(pair_hash, name, value, eff_max_abs).filter(|&a| a >= drain_before)
            {
                (ric, extra_ref, matched_slot) = (ric.max(abs + 1), Some(abs), true);
                ret_if!(!push_short_prefixed(&mut d.tpl_buf, &mut pos, base - abs - 1, 63, 0x80), None);
            } else if has_enc_stream
                && {
                    let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
                    cap != 0 && esz.saturating_mul(2) <= cap && (cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) || d.check_admit(pair_hash))
                }
                && Self::should_fallback_for_insert_parts(&mut self.dynamic, d, (name, value), (cur_size, cap), min_ref, Some(pair_hash), true)
            {
                self.set_dyn_tpl_mask(headers, false);
                return Some(Err(()));
            }
        }
        if !matched_slot {
            ret_if!(!vn_hit || (tpl.var_name_abs != u64::MAX && tpl.var_name_abs >= eff_max_abs), None);
            if tpl.var_name_abs != u64::MAX {
                (ric, extra_ref) = (ric.max(tpl.var_name_abs + 1), Some(tpl.var_name_abs));
            }
            ret_if!(!tpl.base.push_var_wire_and_val(&mut self.val_cache, &mut d.tpl_buf, &mut pos, value, pair_hash, (mode == IndexingMode::NeverIndexed, use_huff)), None);
        }
        let var_wire_end = pos;
        ret_if!(!TplBase::push_suffix(&mut d.tpl_buf, &mut pos, swire) || rlen + usize::from(extra_ref.is_some()) > INLINE_SECTION_REFS, None);
        let written = match Self::write_fixed_dyn_wire_parts(self.peer_max_table_capacity, framed, (&mut d.tpl_buf, BODY_START, pos), (base, ric), field_section_out)? {
            Ok(w) => w,
            Err(e) => {
                self.set_dyn_tpl_mask(headers, false);
                return Some(Ok(Err(e)));
            }
        };
        if can_var_cache
            && (matched_slot || !has_enc_stream || cur_size.saturating_add(name.len() + value.len() + QPACK_ENTRY_OVERHEAD).saturating_mul(4) >= cap.saturating_mul(3))
            && let Some(ds_mut) = self.dyn_sec.as_deref_mut()
        {
            let pstart = BODY_START - 2;
            let vc = ds_mut.var_cache.get_or_insert_with(DynTplVarCache::alloc_boxed);
            vc.store(
                (ti as u8, env_flags, dyn_ic, dropped, drain_before, self.peer_max_table_capacity),
                fast_val_hash(value, seed),
                value,
                &d.tpl_buf[var_wire_start..var_wire_end],
                (d.tpl_buf[pstart], d.tpl_buf[pstart + 1], ric, extra_ref.unwrap_or(u64::MAX)),
            );
        }
        self.set_dyn_tpl_mask(headers, true);
        if let Some(sid) = stream_id.filter(|_| ric > 0) {
            self.record_dyn_tpl_refs(sid, ric, ti, rlen, extra_ref);
        }
        Some(Ok(Ok(written)))
    }
    #[inline(never)]
    fn encode_dyn_pairs_miss(
        &mut self, (framed, stream_id, sens_mask): (bool, Option<u64>, u32), headers: &[(&[u8], &[u8])], field_section_out: &mut dyn ByteSink, enc_out: Option<&mut dyn ByteSink>,
        (tpl_checked, mut skip_mixed_warm): (bool, bool),
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        if !self.dynamic.is_empty()
            && self.can_encode_ric()
            && headers.len() <= WARM_MAX_HEADERS
            && !self.needs_capacity_announcement()
            && !(stream_id.is_some() && self.total_unacked_sections >= self.max_tracked_sections)
        {
            let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
            if st_len < MAX_TRACKED_SECTIONS_PER_STREAM {
                let (max_abs, drain_before) = (self.max_ref_abs(st_max_ric), self.dyn_drain_before(has_enc_stream));
                let sig = if (1..=ENC_SEC_HDR_MAX).contains(&headers.len()) { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, false) } else { 0 };
                if sig != 0
                    && let Some(cache) = self.dyn_sec.as_deref_mut()
                    && let Some((set, ord, idx)) = cache.probe_set(sig, headers, (sens_mask, drain_before, max_abs))
                {
                    let extra = cache.arena.slots[idx].extra;
                    let total = cache.emit_slot(idx, Some((set, ord)), framed, headers, field_section_out)?;
                    if let Some(sid) = stream_id
                        && extra.ric > 0
                    {
                        self.record_dyn_mru_hit(sid, extra.ric, extra.refs_len as usize, idx);
                    }
                    return Ok(total);
                }
                if !tpl_checked {
                    match self.try_encode_dyn_tpl_core((framed, stream_id, sens_mask), headers, field_section_out, has_enc_stream) {
                        Some(Ok(r)) => return r,
                        Some(Err(())) => skip_mixed_warm = true,
                        None => {}
                    }
                }
                let mut plans = [0u64; WARM_MAX_HEADERS];
                let (matched, ric, min_ref) = self.dynamic.plan_warm_headers(headers, &mut plans[..headers.len()], max_abs, drain_before, STATIC_SENSITIVE_MASK, sens_mask);
                return self.emit_planned_dyn_headers((framed, stream_id, sens_mask, skip_mixed_warm), headers, &plans[..headers.len()], (matched, ric, min_ref, max_abs), field_section_out, enc_out);
            }
        }
        self.encode_inner((stream_id, framed, None), HeaderSlice::Pairs(headers, sens_mask), field_section_out, enc_out, None)
    }
    #[inline]
    fn emit_planned_dyn_headers(
        &mut self, (framed, stream_id, sens_mask, skip_mixed_warm): (bool, Option<u64>, u32, bool), headers: &[(&[u8], &[u8])], plans: &[u64], (matched, ric, min_ref, max_abs): (usize, u64, u64, u64),
        field_section_out: &mut dyn ByteSink, enc_out: Option<&mut (dyn ByteSink + '_)>,
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        if (!skip_mixed_warm || matched == headers.len())
            && matched > 0
            && let Some((res, cached_sec)) = self.emit_mixed_warm_inner((framed, stream_id, sens_mask), headers, plans, (ric, min_ref, max_abs, has_enc_stream), field_section_out)
        {
            let w = res?;
            if headers.len() >= 2
                && headers.len() <= SEC_KV_HDR_MAX + 1
                && matched == headers.len() - 1
                && let Some(var_idx) = plans.iter().position(|&p| p == 0)
            {
                self.store_dyn_tpl(headers, plans, var_idx, sens_mask, !cached_sec);
            }
            return Ok(w);
        }
        self.encode_inner((stream_id, framed, None), HeaderSlice::Pairs(headers, sens_mask), field_section_out, enc_out, if matched > 0 { Some((plans, ric, min_ref)) } else { None })
    }
    #[cold]
    #[inline(never)]
    fn store_dyn_tpl(&mut self, headers: &[(&[u8], &[u8])], plans: &[u64], var_idx: usize, sens_mask: u32, set_last_tpl: bool) {
        ret_if!(has_never_indexed(headers, var_idx, sens_mask));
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
                ret_if!(rlen >= SEC_KV_HDR_MAX);
                refs[rlen] = val;
                rlen += 1;
                (base - val - 1, 0x80u8)
            };
            ret_if!(!push_short_prefixed(&mut wire, &mut wpos, v, 63, pfx));
        }
        let swl = wpos - pwl;
        let (vname, var_never) = (headers[var_idx].0, raw_mode_for(sens_mask, var_idx) == IndexingMode::NeverIndexed || is_sensitive_header(headers[var_idx].0));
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
        let (seed, use_huff) = (self.dynamic.hash_seed(), self.use_huffman);
        let vname_hash = if vnwl != 0 { hash_bytes_wy::<false>(vname, seed).rotate_left(17) ^ seed.wrapping_mul(0x94d0_49bb_1331_11eb) } else { 0 };
        let ds = self.dyn_sec.get_or_insert_with(DynSecCache::alloc_boxed);
        let tset = ds.tpl.get_or_insert_with(TemplateSet::<DynSecTemplate>::alloc_boxed);
        let ti = tset
            .find_slot_matching(|e| {
                e.base.valid
                    && e.base.sens_mask == sens_mask
                    && (e.base.pfx_hdr_len as usize) == var_idx
                    && (e.base.sfx_hdr_len as usize) == headers.len() - 1 - var_idx
                    && kv_matches_split(&e.base.kv, &headers[..var_idx], &headers[var_idx + 1..])
            })
            .unwrap_or_else(|| tset.victim());
        ret_if!(!store_kv_split(&mut tset.slots[ti].base.kv, &headers[..var_idx], &headers[var_idx + 1..]));
        tset.promote(ti);
        if set_last_tpl {
            ds.tpl_shape_mask |= tpl_shape_bit(headers);
        }
        if let Some(vc) = ds.var_cache.as_deref_mut().filter(|vc| vc.slot_idx == (ti as u8)) {
            vc.slot_idx = u8::MAX;
        }
        if let Some(d) = self.dyn_state.as_deref_mut().filter(|d| d.tpl_staged_slot == (ti as u8)) {
            d.tpl_staged_slot = u8::MAX;
        }
        let tpl = &mut tset.slots[ti];
        tpl.base.commit_meta(var_idx, headers.len(), (vnl, vnwl, var_flags), sens_mask);
        (tpl.dyn_base, tpl.ric, tpl.min_ref, tpl.var_name_hash, tpl.var_name_abs) = (base, ric, min_ref, vname_hash, vname_abs);
        (tpl.pfx_wire_len, tpl.sfx_wire_len, tpl.refs_len, tpl.var_use_huff) = (pwl as u8, swl as u8, rlen as u8, use_huff);
        (tpl.base.var_name, tpl.base.var_name_wire, tpl.refs, tpl.wire) = (vname_buf, vname_wire, refs, wire);
    }
    #[inline(never)]
    fn emit_dyn_literal_fixed_parts(
        (dynamic, use_huff): (&QpackDynamicTable, bool), (buf, pos): (&mut [u8], &mut usize), (name, value, mode): (&[u8], &[u8], IndexingMode), static_hit: Option<(usize, bool)>,
        (base, max_abs, track_refs): (u64, u64, bool), (ric, sec): (&mut u64, &mut SectionRef),
    ) -> bool {
        let never = mode == IndexingMode::NeverIndexed;
        if let Some((s, _)) = static_hit {
            ret_if!(!push_short_prefixed(buf, pos, s as u64, 15, if never { 0x70 } else { 0x50 }), false);
        } else if let Some(na) = dynamic.find_name_fast(name, max_abs) {
            let rel = base - na - 1;
            *ric = (*ric).max(na + 1);
            if track_refs {
                sec.push(na);
            }
            ret_if!(!push_short_prefixed(buf, pos, rel, 15, if never { 0x60 } else { 0x40 }), false);
        } else if !push_str_slice(buf, pos, name, (7, 0x08, if never { 0x30 } else { 0x20 }), use_huff) {
            return false;
        }
        push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff)
    }
    #[inline(always)]
    fn write_fixed_dyn_wire_parts<S: ByteSink + ?Sized>(
        peer_max_table_capacity: usize, framed: bool, (buf, body_start, pos): (&mut [u8], usize, usize), (base, ric): (u64, u64), out: &mut S,
    ) -> Option<Result<usize, H3Error>> {
        let (enc_ric, delta) = if ric == 0 { (0u64, 0u64) } else { (encode_required_insert_count(ric, peer_max_table_capacity), base - ric) };
        ret_if!((ric > 0 && enc_ric == 0) || enc_ric >= 255 || delta >= 127, None);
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
        let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
        (stream_id.is_none() || (self.total_unacked_sections < self.max_tracked_sections && st_len < MAX_TRACKED_SECTIONS_PER_STREAM)) && (ric == 0 || ric <= self.max_ref_abs(st_max_ric))
    }

    #[cold]
    #[inline(never)]
    fn record_dyn_mru_hit_slow(&mut self, sid: u64, slot_idx: usize) {
        let Some((extra, refs)) = self.dyn_sec.as_deref().and_then(|c| Some((c.arena.slots.get(slot_idx)?.extra, *c.refs.get(slot_idx)?))) else {
            return;
        };
        let (ric, refs_len) = (extra.ric, extra.refs_len as usize);
        if refs_len > INLINE_SECTION_REFS || !self.try_record_inline(sid, ric, &refs.ref_abs[..refs_len]) {
            self.record_section_refs_slow(sid, ric, SectionRef::from_refs(ric, refs.ref_rels[..refs_len].iter().map(|&rel| ric - 1 - (rel as u64))));
        }
    }

    #[inline(always)]
    fn record_dyn_mru_hit(&mut self, sid: u64, ric: u64, refs_len: usize, slot_idx: usize) {
        if refs_len <= INLINE_SECTION_REFS
            && let Some(ref_abs) = self.dyn_sec.as_deref().map(|c| c.refs[slot_idx].ref_abs)
            && self.try_record_inline(sid, ric, &ref_abs[..refs_len])
        {
            return;
        }
        self.record_dyn_mru_hit_slow(sid, slot_idx);
    }

    #[inline(always)]
    fn encode_dyn_pairs<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(
        &mut self, framed: bool, stream_id: Option<u64>, sens_mask: u32, headers: &[(&[u8], &[u8])], field_section_out: &mut S, enc_out: Option<&mut E>,
    ) -> Result<usize, H3Error> {
        let has_enc_stream = enc_out.is_some();
        let (mut tpl_checked, mut skip_mixed_warm) = (false, false);
        if let Some(cache) = self.dyn_sec.as_deref() {
            if has_tpl_mask(cache.tpl_shape_mask, headers) {
                tpl_checked = true;
                match self.try_encode_dyn_tpl_core((framed, stream_id, sens_mask), headers, field_section_out, has_enc_stream) {
                    Some(Ok(r)) => return r,
                    Some(Err(())) => skip_mixed_warm = true,
                    None => {}
                }
            } else if let Some((slot_idx, ds)) = cache.lookup_mru(headers, sens_mask, if has_enc_stream { cache.drain_before } else { 0 }) {
                let (wire, ric, refs_len) = (cache.arena.wire_slice(ds, framed), cache.mru_ric, cache.mru_refs_len);
                let can_use = (ric <= self.known_received_count && (stream_id.is_none() || (self.total_unacked_sections < MAX_TRACKED_SECTIONS_PER_STREAM && self.total_unacked_sections < self.max_tracked_sections)))
                    || self.can_use_dyn_mru_slow(stream_id, ric);
                if can_use {
                    let total = wire.len();
                    field_section_out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                    if let Some(sid) = stream_id.filter(|_| ric > 0) {
                        self.record_dyn_mru_hit(sid, ric, refs_len as usize, slot_idx);
                    }
                    return Ok(total);
                }
            }
        }
        let mut enc_dyn = enc_out.map(as_dyn_sink);
        self.encode_dyn_pairs_miss((framed, stream_id, sens_mask), headers, &mut as_dyn_sink(field_section_out), enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink), (tpl_checked, skip_mixed_warm))
    }
    #[inline]
    fn write_maybe_framed(framed: bool, push_meta: Option<(u64, usize)>, out: &mut dyn ByteSink, mut encode: impl FnMut(&mut dyn ByteSink) -> Result<usize, H3Error>) -> Result<usize, H3Error> {
        if framed {
            write_framed_via_stack(push_meta, out, encode)
        } else {
            encode(out)
        }
    }
    #[inline(always)]
    fn encode_pairs_dispatch<S: ByteSink + ?Sized, E: ByteSink + ?Sized>(
        &mut self, (framed, sid, sens_mask, push_meta): (bool, Option<u64>, u32, Option<(u64, usize)>), headers: &[(&[u8], &[u8])], out: &mut S, enc_out: Option<&mut E>,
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
            let mut enc_dyn = enc_out.map(as_dyn_sink);
            self.encode_inner((sid, framed, push_meta), HeaderSlice::Pairs(headers, sens_mask), &mut as_dyn_sink(out), enc_dyn.as_mut().map(|s| s as &mut dyn ByteSink), None)
        }
    }
    #[inline(never)]
    fn encode_modes_dispatch(&mut self, framed: bool, sid: Option<u64>, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut dyn ByteSink, enc_out: Option<&mut dyn ByteSink>) -> Result<usize, H3Error> {
        if self.is_static_only() {
            Self::write_maybe_framed(framed, None, out, |sink| self.encode_static_only_core(HeaderSlice::Modes(headers), sink, None).map(|(w, _, _)| w))
        } else {
            self.encode_inner((sid, framed, None), HeaderSlice::Modes(headers), out, enc_out, None)
        }
    }
    qpack_enc_methods! {
        @sinks
        "Encodes `headers` into any [`ByteSink`], returning bytes written, and optionally appends dynamic-table insertions to `encoder_stream_out`."
        encode_field_section_into,
        "Transactionally encodes `headers` into any [`ByteSink`] pair, rolling back both sinks and encoder state on `SinkOverflow`."
        encode_field_section_into_sinks(headers: &[(&[u8], &[u8])]) => |s, fs, enc| s.encode_pairs_dispatch((false, None, 0, None), headers, fs, enc);
        "Encodes `headers` for `stream_id` into any [`ByteSink`] with dynamic-table reference tracking, returning bytes written."
        encode_field_section_for_stream_into,
        "Transactionally encodes `headers` for `stream_id` into any [`ByteSink`] pair with reference tracking, rolling back on `SinkOverflow`."
        encode_field_section_for_stream_into_sinks(stream_id: u64, headers: &[(&[u8], &[u8])]) => |s, fs, enc| s.encode_pairs_dispatch((false, Some(stream_id), 0, None), headers, fs, enc);
        "Encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`], returning bytes written."
        encode_field_section_with_modes_into,
        "Transactionally encodes `headers` with per-header [`IndexingMode`] controls into any [`ByteSink`] pair, rolling back on `SinkOverflow`."
        encode_field_section_with_modes_into_sinks(headers: &[(&[u8], &[u8], IndexingMode)]) => |s, fs, enc| {
            let mut enc_dyn = enc.map(as_dyn_sink);
            s.encode_modes_dispatch(false, None, headers, &mut as_dyn_sink(fs), enc_dyn.as_mut().map(|d| d as &mut dyn ByteSink))
        };
        "Encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`]."
        encode_field_section_for_stream_with_modes_into,
        "Transactionally encodes `headers` for `stream_id` with per-header [`IndexingMode`] controls and reference tracking into any [`ByteSink`] pair."
        encode_field_section_for_stream_with_modes_into_sinks(stream_id: u64, headers: &[(&[u8], &[u8], IndexingMode)]) => |s, fs, enc| {
            let mut enc_dyn = enc.map(as_dyn_sink);
            s.encode_modes_dispatch(false, Some(stream_id), headers, &mut as_dyn_sink(fs), enc_dyn.as_mut().map(|d| d as &mut dyn ByteSink))
        };
    }
    /// Encodes all entries of a [`HeaderMap`] into `field_section_out`, lowercasing custom names and marking sensitive entries Never-Indexed.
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
    pub(crate) fn is_static_only_mode(&self) -> bool {
        self.is_static_only()
    }

    #[inline(always)]
    pub(crate) fn lookup_static_mru_validated_resp(&self, headers: &[(&[u8], &[u8])], peer_max: Option<u64>) -> Option<(usize, Option<u64>)> {
        let cache = self.lit_cache.as_deref()?;
        ret_if!(headers.is_empty() || has_tpl_mask(cache.tpl_shape_mask, headers), None);
        cache.sections.lookup_mru_validated_resp(headers, self.use_huffman, peer_max)
    }

    #[inline(always)]
    pub(crate) fn static_mru_wire_framed(&self) -> &[u8] {
        self.lit_cache.as_deref().map_or(&[], |c| c.sections.mru_wire_framed())
    }

    #[inline]
    pub(crate) fn mark_static_mru_validated_resp(&mut self, headers: &[(&[u8], &[u8])], expected_body: Option<u64>, total_size: u64) {
        if let Some(cache) = self.lit_cache.as_deref_mut() {
            cache.sections.mark_mru_validated_resp(headers, self.use_huffman, expected_body, total_size);
        }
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
    #[inline(never)]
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
        with_header_map_stack(prefix, headers, (skip_host, skip_protocol), |slice, sens_mask| self.encode_pairs_dispatch((framed, stream_id, sens_mask, None), slice, field_section_out, encoder_stream_out.take()))
            .unwrap_or_else(|| self.encode_header_map_heap_cold((stream_id, framed), prefix, headers, (skip_host, skip_protocol), field_section_out, encoder_stream_out))
    }
    #[inline]
    fn prepare_dyn_path(&self, stream_id: Option<u64>, has_enc_stream: bool) -> (bool, bool, u64, bool) {
        ret_if!(!self.can_encode_ric(), (false, self.needs_capacity_announcement(), 0, true));
        let (st_len, st_max_ric) = stream_id.map_or((0, 0), |sid| self.stream_ref_info(sid));
        let tracking_full = stream_id.is_some() && (self.total_unacked_sections >= self.max_tracked_sections || st_len >= MAX_TRACKED_SECTIONS_PER_STREAM);
        let (can_insert, need_cap, max_ref_abs) = (!tracking_full && has_enc_stream && self.dynamic.capacity() > 0, self.needs_capacity_announcement(), self.max_ref_abs(st_max_ric));
        let static_only_path = tracking_full || (!can_insert && (self.dynamic.insert_count() == 0 || max_ref_abs <= self.dynamic.dropped_count()));
        (can_insert, need_cap, max_ref_abs, static_only_path)
    }
    fn sim_encode_header<'a>(&mut self, sim: &mut DynSimState<'a>, (name, value, raw_mode): (&[u8], &'a [u8], IndexingMode), make_insert: impl FnOnce(u64, u64) -> DynMut<'a>) {
        let (use_huff, mode, static_hit) = (self.use_huffman, effective_indexing_mode(name, raw_mode), static_lookup(name, value));
        let mut cached_name_hash: Option<u64> = None;
        let mut cached_dyn_name: Option<Option<u64>> = None;
        if mode == IndexingMode::Indexed {
            if let Some((s, true)) = static_hit {
                sim.body.push_prefixed_int(s as u64, 6, 0xc0);
                return;
            }
            let (pair_hash, name_hash) = seeded_hash_pair_and_name(self.dynamic.hash_seed(), name, value);
            cached_name_hash = Some(name_hash);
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
                    if !need_admit || self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed).check_admit(pair_hash) {
                        let dyn_rel = if static_hit.is_none() {
                            let dn = self.dynamic.find_name_fast_hashed(name_hash, name, u64::MAX);
                            cached_dyn_name = Some(dn);
                            dn.filter(|&na| na >= try_drop).and_then(|na| sim.sim_ic.checked_sub(na + 1))
                        } else {
                            None
                        };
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
        } else {
            let dyn_abs = match cached_dyn_name {
                Some(None) => None,
                Some(Some(a)) if a < sim.max_ref_abs => (a >= sim.sim_dropped).then_some(a),
                _ => match cached_name_hash {
                    Some(nh) => self.dynamic.find_name_fast_hashed(nh, name, sim.max_ref_abs).filter(|&a| a >= sim.sim_dropped),
                    None => self.dynamic.find_name_fast(name, sim.max_ref_abs).filter(|&a| a >= sim.sim_dropped),
                },
            };
            if let Some(abs) = dyn_abs {
                (sim.ric, sim.min_ref) = (sim.ric.max(abs + 1), sim.min_ref.min(abs));
                sim.push_ref(abs);
                sim.body.push_prefixed_int(sim.base - abs - 1, 4, if never { 0x60 } else { 0x40 });
            } else {
                let _ = encode_string_prefixed(name, 3, 0x08, if never { 0x30 } else { 0x20 }, use_huff, &mut sim.body);
            }
        }
        sim.body.push_str_prefixed(value, (7, 0x80, 0x00), use_huff);
    }
    fn finish_dyn_sim(
        &mut self, mut sim: DynSimState<'_>, (framed, push_meta, need_cap): (bool, Option<(u64, usize)>, bool), name_arena: &[u8], field_section_out: &mut dyn ByteSink,
        encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
    ) -> Result<usize, H3Error> {
        let fs_start = field_section_out.len();
        let written = self.finish_encode_inner_frame(&mut sim.body, (sim.ric, sim.base), (framed, push_meta), field_section_out)?;
        if let Err(e) = self.commit_encode_inner_muts(need_cap, encoder_stream_out, &sim.enc_stage, (&sim.stack_muts[..sim.stack_muts_len], sim.heap_muts, name_arena)) {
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
    fn encode_static_header_map_stream(&mut self, prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink) -> Result<usize, H3Error> {
        let (use_huff, start_len) = (self.use_huffman, field_section_out.len());
        let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(self.dynamic.hash_seed()));
        cache.tpl_staged_slot = u8::MAX;
        (cache.stage[0], cache.stage[1]) = (0, 0);
        let (mut pos, mut first_err) = (2usize, None::<H3Error>);
        for_each_header_map_entry(prefix, headers, (skip_host, skip_protocol), |name, value, mode| {
            ret_if!(first_err.is_some());
            match Self::encode_static_uncached(&mut cache.stage, pos, field_section_out, (name, value, mode), use_huff) {
                Ok(next_pos) => pos = next_pos,
                Err(e) => first_err = Some(e),
            }
        });
        let res = match first_err {
            Some(e) => Err(e),
            None if pos > 0 => field_section_out.try_extend_from_slice(&cache.stage[..pos]).map_err(H3Error::from).map(|()| field_section_out.len() - start_len),
            None => Ok(field_section_out.len() - start_len),
        };
        res.inspect_err(|_| field_section_out.truncate(start_len))
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn encode_header_map_heap_cold(
        &mut self, (stream_id, framed): (Option<u64>, bool), prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), field_section_out: &mut dyn ByteSink,
        encoder_stream_out: Option<&mut dyn ByteSink>,
    ) -> Result<usize, H3Error> {
        let (can_insert, need_cap, max_ref_abs, static_only_path) = self.prepare_dyn_path(stream_id, encoder_stream_out.is_some());
        if static_only_path {
            let fs_start = field_section_out.len();
            let w = Self::write_maybe_framed(framed, None, field_section_out, |sink| self.encode_static_header_map_stream(prefix, headers, (skip_host, skip_protocol), sink))?;
            if need_cap
                && let Some(enc_out) = encoder_stream_out
                && let Err(e) = self.ensure_capacity_announced(enc_out)
            {
                field_section_out.truncate(fs_start);
                return Err(e);
            }
            return Ok(w);
        }
        if can_insert {
            self.flush_inline_refs();
        }
        let mut sim = DynSimState::new(&self.dynamic, (stream_id, can_insert, max_ref_abs, false), (0, u64::MAX));
        let mut name_arena = Vec::new();
        for_each_header_map_entry(prefix, headers, (skip_host, skip_protocol), |name, value, mode| {
            self.sim_encode_header(&mut sim, (name, value, mode), |ph, nh| {
                let off = name_arena.len();
                name_arena.extend_from_slice(name);
                DynMut::InsertArena(off, name.len(), value, ph, nh)
            });
        });
        self.finish_dyn_sim(sim, (framed, None, need_cap), &name_arena, field_section_out, encoder_stream_out)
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
        &mut self, (framed, stream_id, sens_mask): (bool, Option<u64>, u32), headers: &[(&[u8], &[u8])], plans: &[u64], (mut ric, mut min_ref, max_abs, can_insert): (u64, u64, u64, bool),
        field_section_out: &mut dyn ByteSink,
    ) -> Option<(Result<usize, H3Error>, bool)> {
        const BUF_N: usize = 320;
        const BODY_START: usize = 8;
        let cache_sec = headers.len() <= ENC_SEC_HDR_MAX && !has_never_indexed(headers, usize::MAX, sens_mask) && plans.iter().all(|&p| p != 0);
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
                ret_if!(!push_short_prefixed(&mut buf, &mut pos, v, 63, pfx), None);
                continue;
            }
            let (name, value) = headers[i];
            let (mode, static_hit) = (effective_indexing_mode(name, raw_mode_for(sens_mask, i)), static_lookup(name, value));
            if mode == IndexingMode::Indexed && can_insert {
                let d = self.dyn_state.get_or_insert_with(EncoderDynState::alloc_boxed);
                ret_if!(Self::should_fallback_for_insert_parts(&mut self.dynamic, d, (name, value), (cur_size, cap), min_ref, None, false), None);
            }
            if !Self::emit_dyn_literal_fixed_parts((&self.dynamic, self.use_huffman), (&mut buf, &mut pos), (name, value, mode), static_hit, (base, eff_max_abs, stream_id.is_some()), (&mut ric, &mut sec)) {
                return None;
            }
        }
        let res = self.finish_fixed_dyn_buf(framed, stream_id, (&mut buf, BODY_START, pos), (base, ric, &mut sec), field_section_out)?;
        let mut did_cache = false;
        if res.is_ok() && cache_sec && refs_ok {
            let pstart = BODY_START - 2;
            let flen = pos - pstart;
            if flen <= DYN_ENC_WIRE_MAX {
                self.store_dyn_sec((ric, min_ref, sens_mask), headers, &buf[pstart..pos], (ref_rels, refs_len));
                did_cache = true;
            }
        }
        Some((res, did_cache))
    }
    #[cold]
    #[inline(never)]
    fn should_fallback_for_insert_parts(
        dynamic: &mut QpackDynamicTable, d: &mut EncoderDynState, (name, value): (&[u8], &[u8]), (cur_size, cap): (usize, usize), min_ref: u64, pair_hash: Option<u64>, already_admitted: bool,
    ) -> bool {
        let esz = name.len().saturating_add(value.len()).saturating_add(QPACK_ENTRY_OVERHEAD);
        ret_if!(cap == 0 || esz.saturating_mul(2) > cap, false);
        if already_admitted || cur_size.saturating_add(esz).saturating_mul(4) < cap.saturating_mul(3) || d.check_admit(pair_hash.unwrap_or_else(|| seeded_hash_pair(dynamic.hash_seed(), name, value))) {
            if d.inline_uncommitted_mask != 0 {
                Self::flush_uncommitted_refs(dynamic, d);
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
            if exact && mode == IndexingMode::Indexed {
                let _ = push_short_prefixed(buf, &mut pos, s_idx as u64, 63, 0xc0);
            } else {
                let _ = push_short_prefixed(buf, &mut pos, s_idx as u64, 15, if never { 0x70 } else { 0x50 });
                push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?;
            }
        } else {
            push_str_buf(buf, &mut pos, out, name, (3, 0x08, if never { 0x30 } else { 0x20 }), use_huff)?;
            push_str_buf(buf, &mut pos, out, value, (7, 0x80, 0x00), use_huff)?;
        }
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
    #[inline]
    fn try_encode_static_tpl<S: ByteSink + ?Sized>(&mut self, already_preferred: bool, sens_mask: u32, headers: &[(&[u8], &[u8])], out: &mut S) -> Option<Result<usize, H3Error>> {
        let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
        ret_if!(headers.len() < 2 || headers.len() > SEC_KV_HDR_MAX + 1, None);
        let cache = self.lit_cache.as_deref_mut()?;
        let tset = cache.tpl.as_deref_mut()?;
        let ti = tset.find_and_promote(|tpl| tpl.use_huff == use_huff && tpl.base.matches_common(headers, sens_mask))?;
        let tpl = &tset.slots[ti];
        let (pn, pwl, swl, vnwl, var_flags) = (tpl.base.pfx_hdr_len as usize, tpl.pfx_wire_len as usize, tpl.sfx_wire_len as usize, tpl.base.var_name_wire_len as usize, tpl.base.var_flags);
        let (name, value) = headers[pn];
        ret_if!(!tpl.base.var_name_matches(name) || pwl + vnwl + 2 + value.len() + swl > STAGE_FLUSH_LIM, None);
        if cache.tpl_staged_slot != (ti as u8) {
            cache.stage[..pwl].copy_from_slice(&tpl.wire[..pwl]);
            cache.tpl_staged_slot = ti as u8;
        }
        let (mut pos, vh) = (pwl, fast_val_hash(value, cache.seed));
        let encoded_var = tpl
            .base
            .try_push_static_exact(&mut cache.stage[..STAGE_FLUSH_LIM], &mut pos, name, value)
            .unwrap_or_else(|| tpl.base.push_var_wire_and_val(&mut self.val_cache, &mut cache.stage[..STAGE_FLUSH_LIM], &mut pos, value, vh, ((var_flags & TPL_VAR_NEVER) != 0, use_huff)));
        if encoded_var && TplBase::push_suffix(&mut cache.stage[..STAGE_BUF_LEN], &mut pos, &tpl.wire[pwl..pwl + swl]) {
            if let Err(e) = out.try_extend_from_slice(&cache.stage[..pos]).map_err(H3Error::from) {
                return Some(Err(e));
            }
            if !already_preferred && !has_tpl_mask(cache.tpl_shape_mask, headers) {
                set_tpl_mask(&mut cache.tpl_shape_mask, headers, true);
            }
            if cacheable && pos <= ENC_SEC_WIRE_MAX && core::mem::replace(&mut tset.slots[ti].last_var_hash, vh | 1) == (vh | 1) {
                cache.sections.store(Self::enc_sec_sig64(cache.seed, headers, sens_mask, use_huff), headers, sens_mask, use_huff, &cache.stage[..pos]);
                set_tpl_mask(&mut cache.tpl_shape_mask, headers, false);
            }
            return Some(Ok(pos));
        }
        None
    }
    #[inline(never)]
    fn encode_static_only_pairs_miss(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut dyn ByteSink, tpl_checked: bool) -> Result<usize, H3Error> {
        let (use_huff, cacheable) = (self.use_huffman, (1..=ENC_SEC_HDR_MAX).contains(&headers.len()));
        if !tpl_checked && let Some(res) = self.try_encode_static_tpl(false, sens_mask, headers, field_section_out) {
            return res;
        }
        let sig = if cacheable { Self::enc_sec_sig64(self.dynamic.hash_seed(), headers, sens_mask, use_huff) } else { 0 };
        if cacheable
            && let Some(cache) = self.lit_cache.as_deref_mut()
            && let Some(hit) = cache.sections.probe_set(sig, headers, sens_mask, use_huff)
        {
            let wl = cache.sections.emit_promoted(hit, field_section_out)?;
            set_tpl_mask(&mut cache.tpl_shape_mask, headers, false);
            return Ok(wl);
        }
        let mut spill = Vec::new();
        let (written, spilled, varied_tpl) = self.encode_static_only_core(HeaderSlice::Pairs(headers, sens_mask), field_section_out, if cacheable { Some(&mut spill) } else { None })?;
        if cacheable
            && !varied_tpl
            && written <= ENC_SEC_WIRE_MAX
            && let Some(cache) = self.lit_cache.as_deref_mut()
        {
            if spilled {
                cache.sections.store(sig, headers, sens_mask, use_huff, &spill);
            } else if written <= cache.stage.len() {
                cache.sections.store(sig, headers, sens_mask, use_huff, &cache.stage[..written]);
            }
            set_tpl_mask(&mut cache.tpl_shape_mask, headers, false);
        }
        Ok(written)
    }
    #[inline(always)]
    fn encode_static_only_pairs<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], sens_mask: u32, field_section_out: &mut S) -> Result<usize, H3Error> {
        let mut tpl_checked = false;
        if !headers.is_empty()
            && let Some(cache) = self.lit_cache.as_deref()
        {
            if !has_tpl_mask(cache.tpl_shape_mask, headers) {
                if let Some(wire) = cache.sections.lookup_mru(headers, sens_mask, self.use_huffman) {
                    field_section_out.try_extend_from_slice(wire).map_err(H3Error::from)?;
                    return Ok(wire.len());
                }
            } else {
                if let Some(res) = self.try_encode_static_tpl(true, sens_mask, headers, field_section_out) {
                    return res;
                }
                tpl_checked = true;
            }
        }
        self.encode_static_only_pairs_miss(headers, sens_mask, &mut as_dyn_sink(field_section_out), tpl_checked)
    }
    #[cold]
    #[inline(never)]
    fn store_static_tpl_from_stage(cache: &mut EncodeLitCache, hdrs: &[(&[u8], &[u8])], (sens_mask, use_huff): (u32, bool), (stage_base, pos): (usize, usize), hdr_offs: &mut [u16; SEC_KV_HDR_MAX + 2]) -> bool {
        let sec_len = pos - stage_base;
        ret_if!(hdrs.len() < 2 || hdrs.len() > SEC_KV_HDR_MAX + 1 || sec_len > ENC_TPL_WIRE_MAX, false);
        hdr_offs[hdrs.len()] = pos as u16;
        let seed = cache.seed;
        let tset = cache.tpl.get_or_insert_with(TemplateSet::<EncTemplate>::alloc_boxed);
        let last_ti = tset.last_slot();
        let (ti, var_idx, detected_varied) = {
            let tpl = &tset.slots[last_ti];
            let mut single_diff = None;
            if tpl.base.valid && tpl.use_huff == use_huff && tpl.base.sens_mask == sens_mask && (tpl.base.pfx_hdr_len as usize) + (tpl.base.sfx_hdr_len as usize) + 1 == hdrs.len() {
                let pfx = tpl.base.pfx_hdr_len as usize;
                let (mut diff, mut cnt) = (0usize, 0usize);
                for (i, &(n, v)) in hdrs.iter().enumerate() {
                    if i != pfx && !kv_matches_at(&tpl.base.kv, i - usize::from(i > pfx), &[(n, v)]) {
                        (diff, cnt) = (i, cnt + 1);
                    }
                }
                if cnt == 1 {
                    single_diff = Some((last_ti, diff, true));
                }
            }
            single_diff.unwrap_or_else(|| (tset.victim(), hdrs.len() - 1, false))
        };
        let (pwl, sstart) = ((hdr_offs[var_idx] as usize) - stage_base, (hdr_offs[var_idx + 1] as usize) - stage_base);
        let swl = sec_len - sstart;
        if pwl + swl <= ENC_TPL_WIRE_MAX && !has_never_indexed(hdrs, var_idx, sens_mask) {
            let tpl = &mut tset.slots[ti];
            if store_kv_split(&mut tpl.base.kv, &hdrs[..var_idx], &hdrs[var_idx + 1..]) {
                let (vname, vval) = hdrs[var_idx];
                let var_never = raw_mode_for(sens_mask, var_idx) == IndexingMode::NeverIndexed || is_sensitive_header(vname);
                let (vnl, vnwl, var_flags) = Self::cache_var_name_wire(vname, var_never, use_huff, &mut tpl.base.var_name, &mut tpl.base.var_name_wire);
                tpl.base.commit_meta(var_idx, hdrs.len(), (vnl, vnwl, var_flags), sens_mask);
                (tpl.use_huff, tpl.pfx_wire_len, tpl.sfx_wire_len, tpl.last_var_hash) = (use_huff, pwl as u16, swl as u16, hash_bytes_wy::<false>(vval, seed) | 1);
                tpl.wire[..pwl].copy_from_slice(&cache.stage[stage_base..stage_base + pwl]);
                if swl > 0 {
                    tpl.wire[pwl..pwl + swl].copy_from_slice(&cache.stage[stage_base + sstart..pos]);
                }
                tset.promote(ti);
                cache.tpl_staged_slot = ti as u8;
                if detected_varied {
                    set_tpl_mask(&mut cache.tpl_shape_mask, hdrs, true);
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
            let cache = self.lit_cache.get_or_insert_with(|| EncodeLitCache::alloc_boxed(self.dynamic.hash_seed()));
            cache.tpl_staged_slot = u8::MAX;
            let (mut hdr_offs, mut pos, mut spilled) = ([0u16; SEC_KV_HDR_MAX + 2], 2usize, false);
            (cache.stage[0], cache.stage[1]) = (0, 0);
            let sink: &mut dyn ByteSink = match spill.as_deref_mut() {
                Some(sp) => sp,
                None => field_section_out,
            };
            for i in 0..headers.len() {
                if i < hdr_offs.len() {
                    hdr_offs[i] = pos as u16;
                }
                let prev = sink.len();
                pos = Self::encode_static_uncached(&mut cache.stage, pos, sink, headers.get(i), use_huff)?;
                spilled |= sink.len() != prev;
            }
            if spilled && let Some(sp) = spill {
                sp.extend_from_slice(&cache.stage[..pos]);
                field_section_out.try_extend_from_slice(sp)?;
                return Ok((sp.len(), true, false));
            }
            if pos > 0 {
                field_section_out.try_extend_from_slice(&cache.stage[..pos])?;
            }
            let written = field_section_out.len() - start_len;
            let varied_tpl = match headers {
                HeaderSlice::Pairs(hdrs, sm) if written == pos => Self::store_static_tpl_from_stage(cache, hdrs, (sm, use_huff), (0, pos), &mut hdr_offs),
                _ => false,
            };
            Ok((written, false, varied_tpl))
        })();
        res.inspect_err(|_| field_section_out.truncate(start_len))
    }
    #[inline]
    fn cache_var_name_wire(vname: &[u8], never: bool, use_huff: bool, dst_name: &mut [u8; LIT_NAME_MAX], dst_wire: &mut [u8; LIT_NAME_WIRE_MAX]) -> (u8, u8, u8) {
        ret_if!(vname.len().wrapping_sub(1) >= LIT_NAME_MAX, (0, 0, 0));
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
    #[inline(never)]
    fn encode_inner(
        &mut self, (stream_id, framed, push_meta): (Option<u64>, bool, Option<(u64, usize)>), headers: HeaderSlice<'_>, field_section_out: &mut dyn ByteSink, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>,
        preplanned: Option<(&[u64], u64, u64)>,
    ) -> Result<usize, H3Error> {
        let (can_insert, need_cap, max_ref_abs, static_only_path) = self.prepare_dyn_path(stream_id, encoder_stream_out.is_some());
        if static_only_path {
            let fs_start = field_section_out.len();
            let w = Self::write_maybe_framed(framed, push_meta, field_section_out, |sink| self.encode_static_only_core(headers, sink, None).map(|(w, _, _)| w))?;
            if need_cap
                && let Some(enc_out) = encoder_stream_out
                && let Err(e) = self.ensure_capacity_announced(enc_out)
            {
                field_section_out.truncate(fs_start);
                return Err(e);
            }
            return Ok(w);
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
            self.sim_encode_header(&mut sim, (name, value, raw_mode), |ph, nh| DynMut::Insert(name, value, ph, nh));
        }
        self.finish_dyn_sim(sim, (framed, push_meta, need_cap), &[], field_section_out, encoder_stream_out)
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
                bail_if!(enc_ric == 0, H3Error::QpackEncoderStreamError);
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
        let push_payload_len = if let Some((push_id, max_payload)) = push_meta {
            let len = crate::varint::varint_len(push_id).ok_or(H3Error::VarIntOverflow)?.saturating_add(fs_len);
            bail_if!(len > max_payload, H3Error::FrameTooLarge);
            Some((push_id, len))
        } else {
            None
        };
        crate::write_atomic(field_section_out, |o| {
            if let Some((push_id, payload_len)) = push_payload_len {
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
        &mut self, need_cap: bool, encoder_stream_out: Option<&mut (dyn ByteSink + '_)>, enc_stage: &StageBuf, (stack_muts, heap_muts, name_arena): (&[DynMut<'_>], Vec<DynMut<'_>>, &[u8]),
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
                            let _ = self.dynamic.insert_from_self_inner::<true>(rel, None);
                        }
                        DynMut::Insert(n, v, ph, nh) => {
                            let _ = self.dynamic.insert_unvalidated_hashed_pair(n, v, ph, nh);
                        }
                        DynMut::InsertArena(off, len, v, ph, nh) => {
                            if let Some(n) = name_arena.get(off..off + len) {
                                let _ = self.dynamic.insert_unvalidated_hashed_pair(n, v, ph, nh);
                            }
                        }
                    }
                }
                self.invalidate_evicted_dyn_sec(old_dropped);
            }
        }
        Ok(())
    }
}
