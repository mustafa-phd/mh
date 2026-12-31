//! RFC 7541 HPACK encoder with O(1) seeded dynamic-table indexing, prefix/tail block caching, and single-pass Huffman compression.

use super::{
    admit_or_init_sig, eq_4_16, eq_4_16_diff, eq_le64, eq_le64_diff, eq_same_len_short, find_static, mix_val_hash, next_seed64, pack_exact_fp, static_name_at, static_name_hash,
    table::{probe_find, DynIndex, DynamicTable},
    CACHE_RECENT_LEN, CACHE_SETS, CACHE_SLOTS, CACHE_WAYS, DEFAULT_HEADER_TABLE_SIZE, HASH_MAX_PROBE, HPACK_ENTRY_OVERHEAD, STATIC_LEN,
};
use crate::{
    error::H2Error,
    outbound::{H2OutboundMeta, OutboundHeaders},
};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    _swar::{eq_ascii_ci, has_ascii_upper, hash_bytes_wy},
    binary_http::{
        as_dyn_sink, copy_short_inline, encode_string_prefixed, encode_string_prefixed_vec, eq_bytes_swar, is_sensitive_header, is_valid_strict_header_value, is_valid_strict_pchar, should_skip_head_entry, IndexingMode,
        Lru4ArenaSlot, Lru4SectionArena, StageBufN,
    },
    impl_default, prefixed_int, ByteSink, KnownHeader, SecureConfig, SinkOverflow,
};

pub(crate) const ENC_SEC_HDR_MAX: usize = 64;
const ENC_SEC_KV_MAX: usize = 8192;
const ENC_SEC_WIRE_MAX: usize = 4096;
const ENC_POOL_MAX: usize = 12 * 1024;
const ENC_AUX_MAX: usize = CACHE_SLOTS * 8;
const ENC_SHAPE_IDX_LEN: usize = 64;

#[derive(Clone, Copy)]
pub(crate) enum OutboundCacheMatch<'a> {
    Exact(H2OutboundMeta),
    VariedVal { slot: usize, idx: usize, val: &'a [u8], meta: H2OutboundMeta },
}
const TX_STACK_CAP: usize = 8;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);
const EHF_STATIC_NON_INS: u8 = 1;
const EHF_DYN_NON_INS: u8 = 2;
const EHF_PATH_NON_INS: u8 = 4;
const EHF_SENSITIVE: u8 = 8;
const ENC_META_HAS_MODES: u16 = 0x8000;

type HpackStageBuf = StageBufN<512>;
type WireMetaEntry = (u16, u16, u8);
type OutboundPreSigs = (u64, u64, usize);
type OutboundProbeResult<'a> = (Option<(usize, OutboundEncHit<'a>)>, Option<OutboundPreSigs>);
type OutboundSinkEmit = Result<usize, Option<OutboundPreSigs>>;
type VariedFrameOut = (usize, Option<u32>, Option<u32>);

#[inline(always)]
const fn mode_to_u8(m: IndexingMode) -> u8 {
    match m {
        IndexingMode::Indexed => 0,
        IndexingMode::WithoutIndexing => 1,
        IndexingMode::NeverIndexed => 2,
    }
}

#[inline(always)]
fn push_slot_wire_fast(ec: &EncCache, sec: &EncSecSlot, len: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&ec.slot_wire(sec)[..len]);
}

#[inline(never)]
fn encode_str_hpack_vec_fast(input: &[u8], use_huffman: bool, out: &mut Vec<u8>) {
    let len = input.len();
    if len < 127 {
        if use_huffman && len > 2 {
            let base = out.len();
            out.resize(base + len, 0);
            if let Some(hlen) = marbhttp_header_secure::huffman::huffman_encode_into_slice(input, &mut out[base + 1..base + len]) {
                out[base] = 0x80 | (hlen as u8);
                out.truncate(base + 1 + hlen);
                return;
            }
            out[base] = len as u8;
            out.push(0);
            out[base + 1..base + 1 + len].copy_from_slice(input);
            return;
        }
        out.reserve(1 + len);
        out.push(len as u8);
        out.extend_from_slice(input);
    } else {
        encode_string_prefixed_vec(input, 7, 0x80, 0x00, use_huffman, out);
    }
}

#[inline(always)]
const fn tail_val_bloom(he: u64) -> u64 {
    (1u64 << ((he >> 58) as u32)) | (1u64 << (((he >> 52) & 63) as u32))
}

#[inline(always)]
fn tx_name_bit(seed: u64, name: &[u8]) -> u64 {
    1u64 << ((hash_bytes_wy::<false>(name, seed) >> 58) as u32)
}

#[inline(always)]
fn mix_kv_sig(h: u64, k: &[u8], v: &[u8], mb: u64) -> u64 {
    let h = hash_bytes_wy::<false>(k, h ^ ((k.len() as u64) << 32) ^ (v.len() as u64) ^ mb);
    hash_bytes_wy::<false>(v, h)
}

#[inline(always)]
fn mix_name_sig(sh: u64, k: &[u8], mb: u64) -> u64 {
    hash_bytes_wy::<false>(k, sh ^ ((k.len() as u64) << 24) ^ mb)
}

#[inline]
fn headers_sig(headers: &[(&[u8], &[u8])], flags: u8, seed: u64) -> u64 {
    let mut h = seed ^ (((headers.len() as u64) << 8) | (flags as u64));
    for &(k, v) in headers {
        h = mix_kv_sig(h, k, v, 0);
    }
    h | 1
}

#[inline]
fn pairs_sigs(headers: &[(&[u8], &[u8])], flags: u8, seed: u64) -> (u64, u64) {
    let n = headers.len();
    let (mut h, mut sh) = (seed ^ (((n as u64) << 8) | (flags as u64)), seed ^ (((n as u64) << 16) | (flags as u64)));
    for &(k, v) in headers {
        h = mix_kv_sig(h, k, v, 0);
        sh = mix_name_sig(sh, k, 0);
    }
    (h | 1, if n >= 2 { sh | 1 } else { 0 })
}

#[inline(always)]
fn first_custom_upper(name: &[u8], known: Option<KnownHeader>, all_lower: bool) -> Option<usize> {
    if known.is_none() && !all_lower && has_ascii_upper(name) {
        name.iter().position(u8::is_ascii_uppercase)
    } else {
        None
    }
}

#[inline]
fn hash_lower_name(k: &[u8], h: u64) -> u64 {
    if !has_ascii_upper(k) {
        return hash_bytes_wy::<false>(k, h);
    }
    let mut stack = [0u8; 256];
    if k.len() <= stack.len() {
        crate::copy_lower_ascii_outlined(&mut stack[..k.len()], k);
        hash_bytes_wy::<false>(&stack[..k.len()], h)
    } else {
        let mut v = alloc::vec![0u8; k.len()];
        crate::copy_lower_ascii_outlined(&mut v, k);
        hash_bytes_wy::<false>(&v, h)
    }
}

#[inline]
fn head_sigs(prefix: &[(&[u8], &[u8])], hm: &marbhttp_header_secure::HeaderMap, skip_host: bool, skip_protocol: bool, flags: u8, seed: u64) -> (u64, u64, usize) {
    if prefix.len() > ENC_SEC_HDR_MAX {
        return (0, 0, prefix.len());
    }
    let (mut n, mut h, mut sh) = (0usize, seed ^ (flags as u64), seed ^ (flags as u64));
    for &(k, v) in prefix {
        n += 1;
        h = mix_kv_sig(h, k, v, 0);
        sh = mix_name_sig(sh, k, 0);
    }
    let all_lower = hm._all_custom_names_lowercase();
    for (k, v, known, sens) in hm._iter_outbound() {
        if should_skip_head_entry(skip_host, skip_protocol, k, known) {
            continue;
        }
        n += 1;
        if n > ENC_SEC_HDR_MAX {
            return (0, 0, n);
        }
        let mb = if sens { 2u64 << 62 } else { 0 };
        if all_lower || known.is_some() {
            h = mix_kv_sig(h, k, v, mb);
            sh = mix_name_sig(sh, k, mb);
        } else {
            h = hash_bytes_wy::<false>(v, hash_lower_name(k, h ^ ((k.len() as u64) << 32) ^ (v.len() as u64) ^ mb));
            sh = hash_lower_name(k, sh ^ ((k.len() as u64) << 24) ^ mb);
        }
    }
    ((h ^ ((n as u64) << 8)) | 1, if n >= 2 { (sh ^ ((n as u64) << 16)) | 1 } else { 0 }, n)
}

#[inline(always)]
pub(crate) fn outbound_headers_exceeds_cache_max(headers: OutboundHeaders<'_>) -> bool {
    match headers {
        OutboundHeaders::Pairs(h) => h.is_empty() || h.len() > ENC_SEC_HDR_MAX,
        OutboundHeaders::Modes(h) => h.is_empty() || h.len() > ENC_SEC_HDR_MAX,
        OutboundHeaders::Head { prefix, headers: hm, .. } => prefix.len() > ENC_SEC_HDR_MAX || (prefix.is_empty() && hm.is_empty()),
    }
}

#[inline]
fn modes_sigs(headers: &[(&[u8], &[u8], IndexingMode)], flags: u8, seed: u64) -> (u64, u64, usize) {
    let n = headers.len();
    let (mut h, mut sh) = (seed ^ (((n as u64) << 8) | (flags as u64)), seed ^ (((n as u64) << 16) | (flags as u64)));
    for &(k, v, m) in headers {
        let mb = (mode_to_u8(m) as u64) << 62;
        h = mix_kv_sig(h, k, v, mb);
        sh = mix_name_sig(sh, k, mb);
    }
    (h | 1, if n >= 2 { sh | 1 } else { 0 }, n)
}

#[inline]
fn outbound_headers_sigs(headers: OutboundHeaders<'_>, flags: u8, seed: u64) -> (u64, u64, usize) {
    match headers {
        OutboundHeaders::Pairs(h) => {
            let (s, sh) = pairs_sigs(h, flags, seed);
            (s, sh, h.len())
        }
        OutboundHeaders::Head { prefix, headers: hm, skip_host, skip_protocol } => head_sigs(prefix, hm, skip_host, skip_protocol, flags, seed),
        OutboundHeaders::Modes(h) => modes_sigs(h, flags, seed),
    }
}

#[inline]
fn validate_varied_outbound_field(lk: &[u8], old_lv: &[u8], lv: &[u8], sec: &EncSecSlot, max_list: Option<u32>, sec_cfg: &SecureConfig) -> Option<H2OutboundMeta> {
    let new_list = (sec.out_meta.total_list_size as usize).checked_sub(old_lv.len())?.saturating_add(lv.len());
    if max_list.is_some_and(|lim| new_list > lim as usize) || lv.len() > sec_cfg.max_value {
        return None;
    }
    let valid = if lk.first() == Some(&b':') {
        lk == b":path" && old_lv != b"*" && lv.len() <= sec_cfg.max_target && lv.first() == Some(&b'/') && lv.get(1) != Some(&b'/') && is_valid_strict_pchar(lv)
    } else {
        lk != b"content-length" && lk != b"host" && lk != b"te" && lk != b"priority" && is_valid_strict_header_value(lv)
    };
    valid.then_some(H2OutboundMeta { total_list_size: new_list.min(u32::MAX as usize) as u32, ..sec.out_meta })
}

#[inline(always)]
fn emit_indexed<S: ByteSink + ?Sized>(idx: usize, out: &mut S) -> Result<(), SinkOverflow> {
    if idx < 127 {
        out.try_push(0x80 | (idx as u8))
    } else {
        prefixed_int::encode_into(idx as u64, 7, 0x80, out)
    }
}

#[inline(always)]
fn encode_hpack_str<S: ByteSink + ?Sized>(input: &[u8], use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
    encode_string_prefixed(input, 7, 0x80, 0x00, use_huffman, out)
}

#[derive(Clone, Copy, Debug)]
struct EncHdrEntry {
    nl_vl: u32,
    kv_off: u16,
    woff: u16,
    nwlen: u16,
    flags: u8,
    mode: u8,
    name_hash: u64,
}

impl EncHdrEntry {
    #[inline(always)]
    const fn nlen(self) -> usize {
        (self.nl_vl & 0xFFFF) as usize
    }

    #[inline(always)]
    const fn vlen(self) -> usize {
        (self.nl_vl >> 16) as usize
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct EncSecSlot {
    sig: u64,
    dyn_gen: u64,
    dyn_gen_mask: u64,
    tail_name_hash: u64,
    tail_dyn_val_mask: u64,
    buf_off: u32,
    wire_off: u16,
    wire_len: u16,
    meta: u16,
    tail_woff: u16,
    tail_val_start: u16,
    buf_len: u16,
    aux_off: u16,
    tail_hflags: u8,
    out_kind: u8,
    entry_len: u8,
    has_long_kv: u8,
    _cl0_pad: [u8; 2],
    nl_vl_12: [u16; 12],
    shape_sig: u64,
    out_meta: H2OutboundMeta,
}

const _: () = {
    assert!(core::mem::offset_of!(EncSecSlot, buf_off) < 64);
    assert!(core::mem::offset_of!(EncSecSlot, wire_len) < 64);
    assert!(core::mem::size_of::<EncSecSlot>() <= 128);
};

impl EncSecSlot {
    const EMPTY: Self = Self {
        sig: 0,
        dyn_gen: 0,
        dyn_gen_mask: 0,
        tail_name_hash: 0,
        tail_dyn_val_mask: 0,
        buf_off: 0,
        wire_off: 0,
        wire_len: 0,
        meta: 0,
        tail_woff: 0,
        tail_val_start: 0,
        buf_len: 0,
        aux_off: 0,
        tail_hflags: 0,
        out_kind: 0,
        entry_len: 0,
        has_long_kv: 0,
        _cl0_pad: [0; 2],
        nl_vl_12: [0; 12],
        shape_sig: 0,
        out_meta: H2OutboundMeta::EMPTY,
    };
}

super::impl_lru4_arena_slot!(EncSecSlot, is_live: |s| s.meta != 0, invalidate: |s| { s.meta = 0; s.out_kind = 0; }, aux_len: entry_len);

#[derive(Clone, Debug)]
#[repr(C, align(64))]
struct EncCache {
    mru_slot: u8,
    live_count: u8,
    live_gen_count: u8,
    mru4: [u8; 4],
    _pad0: u8,
    live_gen: u64,
    arena: Lru4SectionArena<EncSecSlot, EncHdrEntry, CACHE_SETS, CACHE_SLOTS>,
    shape_idx: [u8; ENC_SHAPE_IDX_LEN],
    recent_exact: [u16; CACHE_RECENT_LEN],
    recent_shape: [u16; CACHE_RECENT_LEN],
}

impl EncCache {
    fn new() -> Self {
        Self {
            mru_slot: 0,
            live_count: 0,
            live_gen_count: 0,
            mru4: [u8::MAX; 4],
            _pad0: 0,
            live_gen: 0,
            arena: Lru4SectionArena::new(),
            shape_idx: [0; ENC_SHAPE_IDX_LEN],
            recent_exact: [0; CACHE_RECENT_LEN],
            recent_shape: [0; CACHE_RECENT_LEN],
        }
    }

    #[inline(always)]
    fn live_count_for(&self, flags: u8, dyn_gen: u64) -> u8 {
        if (flags & 2) != 0 {
            if self.live_gen == dyn_gen {
                self.live_gen_count
            } else {
                0
            }
        } else {
            self.live_count
        }
    }

    #[inline(always)]
    fn single_live(&self, flags: u8, dyn_gen: u64) -> bool {
        self.live_count_for(flags, dyn_gen) <= 1
    }

    #[inline(always)]
    fn touch_mru(&mut self, slot_idx: usize) {
        let s = slot_idx as u8;
        self.mru_slot = s;
        if self.mru4[0] == s {
            return;
        }
        let m = self.mru4;
        if m[1] == s {
            self.mru4 = [s, m[0], m[2], m[3]];
        } else if m[2] == s {
            self.mru4 = [s, m[0], m[1], m[3]];
        } else {
            self.mru4 = [s, m[0], m[1], m[2]];
        }
    }

    #[inline]
    fn evict_mru4(&mut self, slot_idx: usize) {
        let s = slot_idx as u8;
        let mut out = [u8::MAX; 4];
        let mut n = 0usize;
        for &x in &self.mru4 {
            if x != s && x != u8::MAX {
                out[n] = x;
                n += 1;
            }
        }
        self.mru4 = out;
    }

    #[inline(always)]
    const fn shape_bucket(shape_sig: u64) -> usize {
        (((shape_sig >> 16) as usize) & ((ENC_SHAPE_IDX_LEN / 2) - 1)) * 2
    }

    #[inline(always)]
    fn record_shape(&mut self, shape_sig: u64, slot_idx: usize) {
        if shape_sig != 0 {
            let base = Self::shape_bucket(shape_sig);
            let v = (slot_idx + 1) as u8;
            if self.shape_idx[base] != v {
                self.shape_idx[base + 1] = self.shape_idx[base];
                self.shape_idx[base] = v;
            }
        }
    }

    #[inline(always)]
    fn mru(&self) -> &EncSecSlot {
        &self.arena.slots[(self.mru_slot as usize) & (CACHE_SLOTS - 1)]
    }

    #[inline(always)]
    fn mru_wire(&self) -> Option<&[u8]> {
        let sec = self.mru();
        (sec.meta != 0).then(|| self.slot_wire(sec))
    }

    #[inline(always)]
    fn slot_buf(&self, sec: &EncSecSlot) -> &[u8] {
        let off = sec.buf_off as usize;
        &self.arena.buf[off..off + sec.buf_len as usize]
    }

    #[inline(always)]
    fn slot_wire(&self, sec: &EncSecSlot) -> &[u8] {
        let off = (sec.buf_off as usize) + (sec.wire_off as usize);
        &self.arena.buf[off..off + sec.wire_len as usize]
    }

    #[inline(always)]
    fn slot_entries(&self, sec: &EncSecSlot, len: usize) -> &[EncHdrEntry] {
        let off = sec.aux_off as usize;
        &self.arena.aux[off..off + len]
    }

    #[inline]
    fn varied_slot_span(&self, sec: &EncSecSlot, k: usize) -> (usize, usize, u8, usize, usize, u64, Option<u64>) {
        let (n, wlen) = (sec.entry_len as usize, sec.wire_len as usize);
        if k + 1 == n {
            (sec.tail_woff as usize, sec.tail_val_start as usize, sec.tail_hflags, wlen, wlen, sec.tail_name_hash, Some(sec.tail_dyn_val_mask))
        } else {
            let entries = self.slot_entries(sec, n);
            let h = entries[k];
            (h.woff as usize, (h.woff as usize) + (h.nwlen as usize), h.flags, entries[k + 1].woff as usize, wlen, h.name_hash, None)
        }
    }

    #[inline]
    fn find_shape_slot<T>(&self, shape_sig: u64, skip_idx: usize, mut f: impl FnMut(usize, &EncSecSlot) -> Option<T>) -> Option<T> {
        let sbase = Self::shape_bucket(shape_sig);
        for w in 0..2 {
            let s1 = self.shape_idx[sbase + w];
            if s1 == 0 {
                continue;
            }
            let idx = (s1 - 1) as usize;
            if idx == skip_idx {
                continue;
            }
            let sec = &self.arena.slots[idx];
            if sec.shape_sig == shape_sig
                && let Some(hit) = f(idx, sec)
            {
                return Some(hit);
            }
        }
        None
    }

    #[inline]
    fn probe_exact_set(&mut self, sig: u64, mut matches_slot: impl FnMut(&Self, &EncSecSlot) -> bool) -> Option<usize> {
        let set = Lru4SectionArena::<EncSecSlot, EncHdrEntry, CACHE_SETS, CACHE_SLOTS>::set_of(sig);
        let tag = Lru4SectionArena::<EncSecSlot, EncHdrEntry, CACHE_SETS, CACHE_SLOTS>::tag_of(sig);
        if self.arena.has_tag_in_set(set, tag) {
            for ord in 0..CACHE_WAYS {
                let idx = self.arena.slot_idx(set, ord);
                if self.arena.tags[idx] != tag {
                    continue;
                }
                let sec = &self.arena.slots[idx];
                if sec.sig == sig && matches_slot(self, sec) {
                    self.arena.promote(set, ord);
                    self.touch_mru(idx);
                    return Some(idx);
                }
            }
        }
        None
    }

    #[inline]
    fn clear(&mut self, reset_meta: bool) {
        self.arena.clear_all(reset_meta);
        self.shape_idx.fill(0);
        self.live_count = 0;
        self.live_gen_count = 0;
        self.live_gen = 0;
        self.mru4 = [u8::MAX; 4];
        if reset_meta {
            self.mru_slot = 0;
            self.recent_exact.fill(0);
            self.recent_shape.fill(0);
        }
    }
}

#[derive(Clone, Copy)]
enum EncHit {
    Miss,
    Exact,
    VariedVal(u8),
    VariedPair(u8, u8),
    VariedTail,
}

#[derive(Clone, Copy)]
enum OutboundEncHit<'a> {
    Miss,
    Exact,
    VariedVal(usize, &'a [u8]),
}

#[derive(Clone, Copy)]
enum EncSlice<'a> {
    Pairs(&'a [(&'a [u8], &'a [u8])]),
    Modes(&'a [(&'a [u8], &'a [u8], IndexingMode)]),
}

type PendingDynInsert = (Option<usize>, Option<usize>, u8);
type MissFp = (bool, u32);
type EncodeCoreOut = (bool, Option<PendingDynInsert>, Option<MissFp>, usize, u8);
type WarmDirectOut = Result<(usize, Option<u32>, Option<u32>), (usize, usize)>;

#[derive(Clone, Copy)]
struct WarmMiss {
    static_idx: u8,
    hn: u64,
    he: usize,
}

#[derive(Clone, Copy)]
struct TxPending<'a> {
    name: &'a [u8],
    value: &'a [u8],
    owned_off: u32,
    owned_len: u32,
    hn_opt: Option<usize>,
    he_opt: Option<usize>,
    static_idx: u8,
    entry_size: usize,
}

impl<'a> TxPending<'a> {
    #[inline(always)]
    fn name_bytes<'b>(&'b self, owned: &'b [u8]) -> &'b [u8] {
        if self.owned_off == u32::MAX {
            self.name
        } else {
            let off = self.owned_off as usize;
            &owned[off..off + self.owned_len as usize]
        }
    }
}

const EMPTY_TX_PENDING: TxPending<'static> = TxPending { name: b"", value: b"", owned_off: u32::MAX, owned_len: 0, hn_opt: None, he_opt: None, static_idx: 0, entry_size: 0 };

#[inline]
fn insert_hashed_index(index: &mut DynIndex, seed: u64, exact: bool, (tag, dropped, count): (u32, u32, u32), name: &[u8], val: &[u8], meta: u8) -> bool {
    let hn = if meta != 0 { static_name_hash(seed, meta as usize) } else { hash_bytes_wy::<false>(name, seed) };
    let (h, fp) = if exact {
        let he = mix_val_hash(hn, val);
        (he as usize, pack_exact_fp(he, name.len(), val.len()))
    } else {
        (hn as usize, hn as u32)
    };
    index.insert(h, (tag, fp), dropped, count)
}

struct TxSpillIndex {
    exact: DynIndex,
    names: DynIndex,
    seed: u64,
}

impl TxSpillIndex {
    #[cold]
    #[inline(never)]
    fn new(seed: u64) -> Self {
        Self { exact: DynIndex::new(), names: DynIndex::new(), seed: if seed != 0 { seed } else { next_seed64() } }
    }

    #[inline]
    fn clear(&mut self) {
        self.exact.clear();
        self.names.clear();
    }

    #[cold]
    #[inline(never)]
    fn grow_and_rehash(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], owned_names: &[u8], live_start: usize, len: usize, exact: bool) {
        let (seed, dropped, count) = (self.seed, live_start as u32, (len - live_start) as u32);
        let index = if exact { &mut self.exact } else { &mut self.names };
        index.reset(len - live_start);
        for idx in live_start..len {
            let p = if idx < TX_STACK_CAP { log_stack[idx] } else { log_spill[idx - TX_STACK_CAP] };
            insert_hashed_index(index, seed, exact, ((idx + 1) as u32, dropped, count), p.name_bytes(owned_names), p.value, 0);
        }
    }

    #[inline]
    fn insert(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], owned_names: &[u8], idx: usize, p: TxPending<'_>, (live_start, len): (usize, usize)) {
        let (name, meta_args) = (p.name_bytes(owned_names), ((idx + 1) as u32, live_start as u32, (len - live_start) as u32));
        if insert_hashed_index(&mut self.exact, self.seed, true, meta_args, name, p.value, 0) {
            self.grow_and_rehash(log_stack, log_spill, owned_names, live_start, len, true);
        }
        if insert_hashed_index(&mut self.names, self.seed, false, meta_args, name, p.value, 0) {
            self.grow_and_rehash(log_stack, log_spill, owned_names, live_start, len, false);
        }
    }
}

pub(crate) struct TxPendingLog<'a> {
    stack: [TxPending<'a>; TX_STACK_CAP],
    len: usize,
    spill: Vec<TxPending<'a>>,
    owned_names: Vec<u8>,
    spill_index: Option<Box<TxSpillIndex>>,
    live_start: usize,
    virt_size: usize,
    virt_dropped: usize,
    name_bloom: u64,
    hash_seed: u64,
    cleared_real: bool,
    pending_miss_fp: Option<u32>,
    pending_path_miss_fp: Option<u32>,
}

impl<'a> TxPendingLog<'a> {
    #[inline]
    fn new(dyn_size: usize, hash_seed: u64) -> Self {
        Self {
            stack: [EMPTY_TX_PENDING; TX_STACK_CAP],
            len: 0,
            spill: Vec::new(),
            owned_names: Vec::new(),
            spill_index: None,
            live_start: 0,
            virt_size: dyn_size,
            virt_dropped: 0,
            name_bloom: 0,
            hash_seed,
            cleared_real: false,
            pending_miss_fp: None,
            pending_path_miss_fp: None,
        }
    }

    #[inline(always)]
    pub(crate) const fn is_no_mutation(&self) -> bool {
        self.len == 0 && !self.cleared_real && self.pending_miss_fp.is_none() && self.pending_path_miss_fp.is_none()
    }

    #[inline(always)]
    fn live_count(&self) -> usize {
        self.len - self.live_start
    }

    #[inline(always)]
    fn get(&self, i: usize) -> TxPending<'a> {
        if i < TX_STACK_CAP {
            self.stack[i]
        } else {
            self.spill[i - TX_STACK_CAP]
        }
    }

    #[cold]
    #[inline(never)]
    fn materialize_spill_index(&mut self) {
        let mut ix = Box::new(TxSpillIndex::new(self.hash_seed));
        for i in self.live_start..self.len {
            let p = self.get(i);
            ix.insert(&self.stack, &self.spill, &self.owned_names, i, p, (self.live_start, self.len));
        }
        self.spill_index = Some(ix);
    }

    #[inline]
    fn find_entry(&self, name: &[u8], value: Option<&[u8]>) -> Option<usize> {
        if self.len == self.live_start || (self.name_bloom & tx_name_bit(self.hash_seed, name)) == 0 {
            return None;
        }
        let matches = |p: TxPending<'_>| {
            let pn = p.name_bytes(&self.owned_names);
            pn.len() == name.len() && value.is_none_or(|v| p.value.len() == v.len() && eq_bytes_swar(p.value, v)) && eq_bytes_swar(pn, name)
        };
        if let Some(ix) = self.spill_index.as_deref() {
            let hn = hash_bytes_wy::<false>(name, ix.seed);
            let (slots, h, fp) = match value {
                Some(v) => {
                    let he = mix_val_hash(hn, v);
                    (ix.exact.slots.as_slice(), he as usize, pack_exact_fp(he, name.len(), v.len()))
                }
                None => (ix.names.slots.as_slice(), hn as usize, hn as u32),
            };
            if slots.is_empty() {
                return None;
            }
            return probe_find(slots, h, fp, |tag| {
                let idx = (tag - 1) as usize;
                (idx >= self.live_start && matches(self.get(idx))).then(|| STATIC_LEN + 1 + (self.len - 1 - idx))
            });
        }
        for i in (self.live_start..self.len).rev() {
            if matches(self.stack[i]) {
                return Some(STATIC_LEN + 1 + (self.len - 1 - i));
            }
        }
        None
    }

    #[inline]
    fn push(&mut self, dynamic: &DynamicTable, p: TxPending<'a>) {
        let max_sz = dynamic.max_size();
        if max_sz == 0 {
            return;
        }
        if p.entry_size > max_sz {
            (self.cleared_real, self.virt_dropped, self.live_start, self.virt_size, self.name_bloom) = (true, dynamic.len(), self.len, 0, 0);
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.clear();
            }
            return;
        }
        let target = max_sz - p.entry_size;
        while self.virt_size > target && self.virt_dropped < dynamic.len() {
            if let Some(e) = dynamic.arena.get_oldest_meta(self.virt_dropped) {
                self.virt_size = self.virt_size.saturating_sub(e.size());
            }
            self.virt_dropped += 1;
        }
        if self.virt_dropped == dynamic.len() && !dynamic.is_empty() {
            self.cleared_real = true;
        }
        while self.virt_size > target && self.live_start < self.len {
            self.virt_size = self.virt_size.saturating_sub(self.get(self.live_start).entry_size);
            self.live_start += 1;
        }
        self.name_bloom |= tx_name_bit(self.hash_seed, p.name_bytes(&self.owned_names));
        let idx = self.len;
        if idx < TX_STACK_CAP {
            self.stack[idx] = p;
        } else {
            if self.spill_index.is_none() {
                self.materialize_spill_index();
            }
            self.spill.push(p);
        }
        self.len += 1;
        self.virt_size += p.entry_size;
        if let Some(ix) = self.spill_index.as_deref_mut() {
            ix.insert(&self.stack, &self.spill, &self.owned_names, idx, p, (self.live_start, self.len));
        }
    }
}

#[derive(Clone, Debug)]
struct DynValBloom {
    path: u64,
    buckets: [u64; 32],
}
impl DynValBloom {
    const fn empty() -> Self {
        Self { path: 0, buckets: [0u64; 32] }
    }
}

/// RFC 7541 HPACK encoder with compact O(1) seeded bounded open-addressed dynamic-table hash indexing and single-pass Huffman compression.
///
/// ```
/// use marbhttp_h2::hpack::{HeaderBlockScratch, HpackDecoder, HpackEncoder};
/// let mut enc = HpackEncoder::new(4096);
/// let mut wire = Vec::new();
/// enc.encode_into(&[(b":method", b"GET"), (b":path", b"/items"), (b"x-req", b"1")], &mut wire);
/// let (mut dec, mut scratch) = (HpackDecoder::new(4096), HeaderBlockScratch::new());
/// dec.decode_into(&wire, &mut scratch, 8192).unwrap();
/// assert_eq!(scratch.len(), 3);
/// ```
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    dynamic: DynamicTable,
    exact_slots: DynIndex,
    name_slots: DynIndex,
    hash_seed: u64,
    dyn_gen: u64,
    last_enc_sig: u64,
    last_dyn_name_miss_fp: u32,
    last_path_miss_fp: u32,
    use_huffman: bool,
    has_dyn_path: bool,
    fast_flags: u8,
    announced_size: usize,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
    enc_cache: Option<Box<EncCache>>,
    dyn_val_bloom: Option<Box<DynValBloom>>,
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table.";
        #[inline] const use_huffman(&self) -> bool => self.use_huffman, "Returns whether automatic Huffman encoding is enabled for string literals.";
    }

    /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
    #[inline]
    pub const fn new(max_table_size: usize) -> Self {
        Self {
            dynamic: DynamicTable::new(max_table_size),
            exact_slots: DynIndex::new(),
            name_slots: DynIndex::new(),
            hash_seed: 0,
            dyn_gen: 0,
            last_enc_sig: 0,
            last_dyn_name_miss_fp: 0,
            last_path_miss_fp: 0,
            use_huffman: true,
            has_dyn_path: false,
            fast_flags: if max_table_size == 0 { 1 } else { 3 },
            announced_size: max_table_size,
            pending_min_size: None,
            pending_final_size: None,
            enc_cache: None,
            dyn_val_bloom: None,
        }
    }

    /// Creates a new HPACK encoder with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`].
    #[inline]
    pub const fn with_seed(max_table_size: usize, seed: u64) -> Self {
        let mut s = Self::new(max_table_size);
        s.hash_seed = seed | 1;
        s
    }

    #[inline]
    fn sync_fast_flags(&mut self) {
        self.fast_flags = if self.pending_min_size.is_some() {
            3
        } else if self.dynamic.max_size() == 0 {
            u8::from(self.use_huffman)
        } else if !self.dynamic.is_empty() {
            2
        } else {
            3
        };
    }

    #[cold]
    #[inline(never)]
    fn init_seed(&mut self) -> u64 {
        let s = next_seed64();
        self.hash_seed = s;
        s
    }

    #[inline(always)]
    fn seed(&mut self) -> u64 {
        if self.hash_seed != 0 {
            self.hash_seed
        } else {
            self.init_seed()
        }
    }

    /// Enables or disables automatic Huffman encoding of string literals.
    #[inline]
    pub fn set_use_huffman(&mut self, use_huffman: bool) {
        if self.use_huffman != use_huffman {
            self.use_huffman = use_huffman;
            self.last_enc_sig = 0;
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            if let Some(c) = self.enc_cache.as_deref_mut() {
                c.clear(true);
            }
            self.sync_fast_flags();
        }
    }

    /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
    pub fn set_max_table_size(&mut self, new_max: usize) {
        if new_max != self.dynamic.max_size() || new_max < self.announced_size || self.pending_min_size.is_some() {
            self.queue_size_update(new_max);
        }
    }

    #[cold]
    #[inline(never)]
    fn clear_dyn_indices(&mut self) {
        self.exact_slots.clear();
        self.name_slots.clear();
        self.has_dyn_path = false;
        self.last_path_miss_fp = 0;
        self.last_dyn_name_miss_fp = 0;
        self.last_enc_sig = 0;
        if let Some(b) = self.dyn_val_bloom.as_deref_mut() {
            *b = DynValBloom::empty();
        }
        if let Some(c) = self.enc_cache.as_deref_mut() {
            c.clear(true);
        }
    }

    #[inline]
    pub(crate) fn queue_size_update(&mut self, new_max: usize) {
        self.dynamic.set_max_size(new_max);
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        if self.dynamic.is_empty() {
            self.clear_dyn_indices();
        } else {
            self.last_path_miss_fp = 0;
            self.last_dyn_name_miss_fp = 0;
            self.last_enc_sig = 0;
        }
        (self.pending_min_size, self.pending_final_size, self.fast_flags) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max), 3);
    }

    #[inline]
    pub(crate) fn peek_pending_size_updates(&self, out: &mut Vec<u8>) {
        let _ = self.peek_pending_size_updates_into(out);
    }

    #[inline]
    pub(crate) fn has_pending_size_updates(&self) -> bool {
        self.pending_min_size.is_some()
    }

    #[inline]
    pub(crate) fn commit_pending_size_updates(&mut self) {
        if let Some(m) = self.pending_min_size.take() {
            self.announced_size = self.pending_final_size.take().unwrap_or(m);
            self.sync_fast_flags();
        }
    }

    #[inline(never)]
    fn enc_sec_check_mid(buf: &[u8], entries: &[EncHdrEntry], headers: &[(&[u8], &[u8])], diff_idx: usize) -> EncHit {
        let mut second = usize::MAX;
        for (off, (&e, &(k, v))) in entries[diff_idx + 1..].iter().zip(&headers[diff_idx + 1..]).enumerate() {
            if !Self::eq_enc_entry(buf, e, k, v) {
                if second != usize::MAX || e.nwlen == 0 || !Self::eq_enc_name(buf, e, k) {
                    return EncHit::Miss;
                }
                second = diff_idx + 1 + off;
            }
        }
        if second == usize::MAX {
            EncHit::VariedVal(diff_idx as u8)
        } else {
            EncHit::VariedPair(diff_idx as u8, second as u8)
        }
    }

    #[inline(always)]
    fn enc_sec_check_one(ent: EncHdrEntry, k: &[u8], v: &[u8], rest: &mut &[u8]) -> i8 {
        let (nl, vl) = (k.len(), v.len());
        if ((nl as u32) | ((vl as u32) << 16)) != ent.nl_vl {
            return 0;
        }
        let Some((kv, tail)) = rest.split_at_checked(nl + vl) else { return -1 };
        *rest = tail;
        i8::from(eq_same_len_short(&kv[..nl], k) & eq_same_len_short(&kv[nl..], v))
    }

    #[inline(always)]
    fn enc_sec_check_one_le64(nl_vl: u16, k: &[u8], v: &[u8], rest: &mut &[u8]) -> i8 {
        let (nl, vl) = (k.len(), v.len());
        if ((nl as u32) | ((vl as u32) << 8)) != (nl_vl as u32) {
            return 0;
        }
        let Some((kv, tail)) = rest.split_at_checked(nl + vl) else { return -1 };
        *rest = tail;
        i8::from(eq_4_16(&kv[..nl], k) & eq_le64(&kv[nl..], v))
    }

    #[cold]
    #[inline(never)]
    fn enc_sec_check_long(ec: &EncCache, sec: &EncSecSlot, headers: &[(&[u8], &[u8])]) -> EncHit {
        let n = headers.len();
        let entries = ec.slot_entries(sec, n);
        let buf = ec.slot_buf(sec);
        let Some(mut rest) = buf.get(..sec.wire_off as usize) else { return EncHit::Miss };
        let prefix_n = n - 1;
        for i in 0..prefix_n {
            let (k, v) = headers[i];
            let r = Self::enc_sec_check_one(entries[i], k, v, &mut rest);
            if r <= 0 {
                return if r < 0 { EncHit::Miss } else { Self::enc_sec_check_prefix_mismatch(ec, sec, headers, i) };
            }
        }
        let ((lk, lv), lnv) = (headers[prefix_n], entries[prefix_n].nl_vl);
        let (nl, vl) = ((lnv & 0xFFFF) as usize, (lnv >> 16) as usize);
        if nl + vl == rest.len() && lk.len() == nl && eq_same_len_short(&rest[..nl], lk) {
            let val = &rest[nl..];
            if lv.len() == vl && (vl == 0 || lv[vl - 1] == val[vl - 1]) && eq_same_len_short(val, lv) {
                return EncHit::Exact;
            }
            if sec.tail_val_start > sec.tail_woff {
                return EncHit::VariedVal(prefix_n as u8);
            }
        }
        if n >= 2 && sec.tail_woff > 0 {
            EncHit::VariedTail
        } else {
            EncHit::Miss
        }
    }

    #[inline]
    fn enc_sec_check(ec: &EncCache, sec: &EncSecSlot, headers: &[(&[u8], &[u8])], want_meta: u16, dyn_gen: u64) -> EncHit {
        if sec.meta != want_meta || ((sec.dyn_gen ^ dyn_gen) & sec.dyn_gen_mask) != 0 {
            return EncHit::Miss;
        }
        if sec.has_long_kv != 0 {
            return Self::enc_sec_check_long(ec, sec, headers);
        }
        let n = headers.len();
        let buf = ec.slot_buf(sec);
        let Some(mut rest) = buf.get(..sec.wire_off as usize) else { return EncHit::Miss };
        let prefix_n = n - 1;
        if prefix_n == 8 {
            let h8 = &headers[..8];
            let lv8 = &sec.nl_vl_12[..8];
            let mut len_bad = 0usize;
            for i in 0..8 {
                let (enl, evl) = ((lv8[i] & 0xFF) as usize, (lv8[i] >> 8) as usize);
                len_bad |= (h8[i].0.len() ^ enl) | (h8[i].1.len() ^ evl);
            }
            if len_bad != 0 {
                return Self::enc_sec_check_prefix_mismatch(ec, sec, headers, 0);
            }
            let mut diff = 0u64;
            macro_rules! cmp_step {
                ($idx:expr) => {
                    let (k, v) = h8[$idx];
                    let (nl, vl) = (k.len(), v.len());
                    let Some((kv, tail)) = rest.split_at_checked(nl + vl) else { return EncHit::Miss };
                    rest = tail;
                    diff |= eq_4_16_diff(&kv[..nl], k) | eq_le64_diff(&kv[nl..], v);
                };
            }
            cmp_step!(0);
            cmp_step!(1);
            cmp_step!(2);
            cmp_step!(3);
            cmp_step!(4);
            cmp_step!(5);
            cmp_step!(6);
            cmp_step!(7);
            if diff != 0 {
                return Self::enc_sec_check_prefix_mismatch(ec, sec, headers, 0);
            }
        } else {
            for (i, &(k, v)) in headers[..prefix_n].iter().enumerate() {
                let r = Self::enc_sec_check_one_le64(sec.nl_vl_12[i], k, v, &mut rest);
                if r <= 0 {
                    return if r < 0 { EncHit::Miss } else { Self::enc_sec_check_prefix_mismatch(ec, sec, headers, i) };
                }
            }
        }
        let ((lk, lv), lnv) = (headers[prefix_n], sec.nl_vl_12[prefix_n]);
        let (nl, vl) = ((lnv & 0xFF) as usize, (lnv >> 8) as usize);
        if nl + vl == rest.len() && lk.len() == nl && eq_4_16(&rest[..nl], lk) {
            let val = &rest[nl..];
            if lv.len() == vl && (vl == 0 || lv[vl - 1] == val[vl - 1]) && eq_le64(val, lv) {
                return EncHit::Exact;
            }
            if sec.tail_val_start > sec.tail_woff {
                return EncHit::VariedVal(prefix_n as u8);
            }
        }
        if n >= 2 && sec.tail_woff > 0 {
            EncHit::VariedTail
        } else {
            EncHit::Miss
        }
    }

    #[cold]
    #[inline(never)]
    fn enc_sec_check_prefix_mismatch(ec: &EncCache, sec: &EncSecSlot, headers: &[(&[u8], &[u8])], start: usize) -> EncHit {
        let buf = ec.slot_buf(sec);
        let entries = ec.slot_entries(sec, headers.len());
        for i in start..headers.len() - 1 {
            let (e, (k, v)) = (entries[i], headers[i]);
            if !Self::eq_enc_name(buf, e, k) {
                return EncHit::Miss;
            }
            if !Self::eq_enc_val(buf, e, v) {
                return if e.nwlen == 0 { EncHit::Miss } else { Self::enc_sec_check_mid(buf, entries, headers, i) };
            }
        }
        EncHit::Miss
    }

    #[inline(always)]
    fn eq_enc_entry(buf: &[u8], e: EncHdrEntry, k: &[u8], v: &[u8]) -> bool {
        Self::eq_enc_name(buf, e, k) && Self::eq_enc_val(buf, e, v)
    }

    #[inline(always)]
    fn eq_enc_name(buf: &[u8], e: EncHdrEntry, k: &[u8]) -> bool {
        let (off, nl) = (e.kv_off as usize, e.nlen());
        k.len() == nl && eq_same_len_short(&buf[off..off + nl], k)
    }

    #[inline]
    fn eq_enc_name_lower(buf: &[u8], e: EncHdrEntry, k: &[u8]) -> bool {
        let (off, nl) = (e.kv_off as usize, e.nlen());
        if k.len() != nl {
            return false;
        }
        let cached = &buf[off..off + nl];
        if !has_ascii_upper(k) {
            eq_same_len_short(cached, k)
        } else {
            eq_ascii_ci(cached, k)
        }
    }

    #[inline(always)]
    fn eq_enc_val(buf: &[u8], e: EncHdrEntry, v: &[u8]) -> bool {
        let (off, nl, vl) = (e.kv_off as usize, e.nlen(), e.vlen());
        v.len() == vl && eq_same_len_short(&buf[off + nl..off + nl + vl], v)
    }

    #[inline(always)]
    fn check_outbound_val<'a>(buf: &[u8], e: EncHdrEntry, i: usize, v: &'a [u8], diff_idx: &mut usize, diff_val: &mut &'a [u8]) -> bool {
        if Self::eq_enc_val(buf, e, v) {
            return true;
        }
        if *diff_idx != usize::MAX {
            return false;
        }
        (*diff_idx, *diff_val) = (i, v);
        true
    }

    #[inline]
    fn enc_sec_check_outbound<'a>(ec: &EncCache, sec: &EncSecSlot, headers: OutboundHeaders<'a>, flags: u8, dyn_gen: u64) -> OutboundEncHit<'a> {
        if sec.meta == 0 || (((sec.meta >> 8) as u8) & 0x7F) != flags || ((sec.dyn_gen ^ dyn_gen) & sec.dyn_gen_mask) != 0 {
            return OutboundEncHit::Miss;
        }
        let (buf, entries) = (ec.slot_buf(sec), ec.slot_entries(sec, sec.entry_len as usize));
        let (mut diff_idx, mut diff_val): (usize, &'a [u8]) = (usize::MAX, &[]);
        match headers {
            OutboundHeaders::Pairs(h) => {
                if (sec.meta & ENC_META_HAS_MODES) != 0 || h.len() != entries.len() {
                    return OutboundEncHit::Miss;
                }
                for (i, (&e, &(k, v))) in entries.iter().zip(h).enumerate() {
                    if !Self::eq_enc_name(buf, e, k) || !Self::check_outbound_val(buf, e, i, v, &mut diff_idx, &mut diff_val) {
                        return OutboundEncHit::Miss;
                    }
                }
            }
            OutboundHeaders::Modes(h) => {
                if h.len() != entries.len() {
                    return OutboundEncHit::Miss;
                }
                for (i, (&e, &(k, v, m))) in entries.iter().zip(h).enumerate() {
                    if e.mode != mode_to_u8(m) || !Self::eq_enc_name(buf, e, k) || !Self::check_outbound_val(buf, e, i, v, &mut diff_idx, &mut diff_val) {
                        return OutboundEncHit::Miss;
                    }
                }
            }
            OutboundHeaders::Head { prefix, headers: hm, skip_host, skip_protocol } => {
                if (!skip_host && !skip_protocol && prefix.len() + hm.len() != entries.len()) || prefix.len() > entries.len() {
                    return OutboundEncHit::Miss;
                }
                for (i, (&e, &(k, v))) in entries[..prefix.len()].iter().zip(prefix).enumerate() {
                    if e.mode != 0 || !Self::eq_enc_name(buf, e, k) || !Self::check_outbound_val(buf, e, i, v, &mut diff_idx, &mut diff_val) {
                        return OutboundEncHit::Miss;
                    }
                }
                let mut i = prefix.len();
                let all_lower = hm._all_custom_names_lowercase();
                for (k, v, known, sens) in hm._iter_outbound() {
                    if should_skip_head_entry(skip_host, skip_protocol, k, known) {
                        continue;
                    }
                    let Some(&e) = entries.get(i) else { return OutboundEncHit::Miss };
                    let want_mode = if sens { 2u8 } else { 0u8 };
                    let name_eq = if all_lower || known.is_some() { Self::eq_enc_name(buf, e, k) } else { Self::eq_enc_name_lower(buf, e, k) };
                    if e.mode != want_mode || !name_eq || !Self::check_outbound_val(buf, e, i, v, &mut diff_idx, &mut diff_val) {
                        return OutboundEncHit::Miss;
                    }
                    i += 1;
                }
                if i != entries.len() {
                    return OutboundEncHit::Miss;
                }
            }
        }
        if diff_idx == usize::MAX {
            OutboundEncHit::Exact
        } else if entries[diff_idx].nwlen > 0 {
            OutboundEncHit::VariedVal(diff_idx, diff_val)
        } else {
            OutboundEncHit::Miss
        }
    }

    #[inline]
    fn push_sec_entry(ec: &mut EncCache, buf_off: usize, k: &[u8], v: &[u8], (woff, nwlen, hflags, mode): (u16, u16, u8, u8), nh: u64) {
        let kv_off = (ec.arena.buf.len() - buf_off) as u16;
        ec.arena.buf.extend_from_slice(k);
        ec.arena.buf.extend_from_slice(v);
        let nl_vl = (k.len() as u32) | ((v.len() as u32) << 16);
        ec.arena.aux.push(EncHdrEntry { nl_vl, kv_off, woff, nwlen, flags: hflags, mode, name_hash: nh });
    }

    #[inline]
    fn push_sec_entry_lower(ec: &mut EncCache, buf_off: usize, k: &[u8], v: &[u8], (woff, nwlen, hflags, mode): (u16, u16, u8, u8), hash_seed: u64) {
        if !has_ascii_upper(k) {
            Self::push_sec_entry(ec, buf_off, k, v, (woff, nwlen, hflags, mode), Self::enc_entry_name_hash(k, hflags, hash_seed));
            return;
        }
        let kv_off = (ec.arena.buf.len() - buf_off) as u16;
        let start = ec.arena.buf.len();
        ec.arena.buf.resize(start + k.len(), 0);
        crate::copy_lower_ascii_outlined(&mut ec.arena.buf[start..start + k.len()], k);
        let nh = Self::enc_entry_name_hash(&ec.arena.buf[start..start + k.len()], hflags, hash_seed);
        ec.arena.buf.extend_from_slice(v);
        let nl_vl = (k.len() as u32) | ((v.len() as u32) << 16);
        ec.arena.aux.push(EncHdrEntry { nl_vl, kv_off, woff, nwlen, flags: hflags, mode, name_hash: nh });
    }

    #[inline(always)]
    fn compute_tail_dyn_val_mask(dyn_val_bloom: Option<&DynValBloom>, tail_nh: u64, tail_hflags: u8) -> u64 {
        if (tail_hflags & EHF_DYN_NON_INS) == 0 || tail_nh == 0 {
            return 0;
        }
        let Some(b) = dyn_val_bloom else { return 0 };
        if (tail_hflags & EHF_PATH_NON_INS) != 0 {
            b.path
        } else {
            b.buckets[(tail_nh as usize) & 31]
        }
    }

    #[inline(always)]
    fn enc_entry_name_hash(k: &[u8], hflags: u8, hash_seed: u64) -> u64 {
        if (hflags & EHF_DYN_NON_INS) == 0 || hash_seed == 0 {
            0
        } else if (hflags & EHF_PATH_NON_INS) != 0 {
            static_name_hash(hash_seed, 4)
        } else {
            hash_bytes_wy::<false>(k, hash_seed)
        }
    }

    #[cold]
    fn prepare_enc_slot(ec: &mut EncCache, sig: u64, need_bytes: usize, entry_len: usize) -> Option<(usize, usize, usize, usize)> {
        let set = Lru4SectionArena::<EncSecSlot, EncHdrEntry, CACHE_SETS, CACHE_SLOTS>::set_of(sig);
        let victim = ec.arena.victim_idx(set);
        let was_live = ec.arena.slots[victim].is_live();
        let was_cur_gen = was_live && ec.arena.slots[victim].dyn_gen_mask != 0 && ec.arena.slots[victim].dyn_gen == ec.live_gen;
        let will_compact = ec.arena.buf.len().saturating_add(need_bytes) > ENC_POOL_MAX || ec.arena.aux.len().saturating_add(entry_len) > ENC_AUX_MAX;
        let ok = ec.arena.ensure_space(victim, need_bytes, entry_len, ENC_POOL_MAX, ENC_AUX_MAX);
        if will_compact {
            let (mut live, mut gen_live) = (0u8, 0u8);
            for s in ec.arena.slots.iter() {
                if s.is_live() {
                    live = live.saturating_add(1);
                    if s.dyn_gen_mask != 0 && s.dyn_gen == ec.live_gen {
                        gen_live = gen_live.saturating_add(1);
                    }
                }
            }
            ec.live_count = live;
            ec.live_gen_count = gen_live;
            ec.mru4 = [u8::MAX; 4];
        } else if was_live {
            ec.live_count = ec.live_count.saturating_sub(1);
            if was_cur_gen {
                ec.live_gen_count = ec.live_gen_count.saturating_sub(1);
            }
            ec.evict_mru4(victim);
        }
        ok.then_some((set, victim, ec.arena.buf.len(), ec.arena.aux.len()))
    }

    #[cold]
    fn finalize_enc_sec(
        ec: &mut EncCache, dyn_val_bloom: Option<&DynValBloom>, (set, victim, buf_off, aux_off, entry_len): (usize, usize, usize, usize, usize), (sig, shape_sig): (u64, u64), wire: &[u8],
        (dyn_gen, flags, meta): (u64, u8, u16), (out_kind, out_meta): (u8, H2OutboundMeta),
    ) {
        let lh = ec.arena.aux[aux_off + entry_len - 1];
        let tail_nh = lh.name_hash;
        let tail_mask = if (flags & 2) != 0 { Self::compute_tail_dyn_val_mask(dyn_val_bloom, tail_nh, lh.flags) } else { 0 };
        let wire_off = (ec.arena.buf.len() - buf_off) as u16;
        ec.arena.buf.extend_from_slice(wire);
        let buf_len = ec.arena.buf.len() - buf_off;
        let mut nl_vl_12 = [0u16; 12];
        let mut has_long_kv = u8::from(entry_len > 12);
        if has_long_kv == 0 {
            for (i, e) in ec.arena.aux[aux_off..aux_off + entry_len].iter().enumerate() {
                let (nl, vl) = (e.nlen(), e.vlen());
                if !(4..=16).contains(&nl) || vl > 64 {
                    has_long_kv = 1;
                    break;
                }
                nl_vl_12[i] = (nl as u16) | ((vl as u16) << 8);
            }
        }
        ec.arena.slots[victim] = EncSecSlot {
            sig,
            dyn_gen,
            dyn_gen_mask: if (flags & 2) != 0 { u64::MAX } else { 0 },
            tail_name_hash: tail_nh,
            tail_dyn_val_mask: tail_mask,
            buf_off: buf_off as u32,
            wire_off,
            wire_len: wire.len() as u16,
            meta,
            tail_woff: lh.woff,
            tail_val_start: lh.woff.saturating_add(lh.nwlen),
            buf_len: buf_len as u16,
            aux_off: aux_off as u16,
            tail_hflags: lh.flags,
            out_kind,
            entry_len: entry_len as u8,
            has_long_kv,
            _cl0_pad: [0; 2],
            nl_vl_12,
            shape_sig,
            out_meta,
        };
        ec.arena.set_tag(victim, sig);
        ec.arena.promote_victim(set);
        ec.touch_mru(victim);
        ec.live_count = ec.live_count.saturating_add(1).min(CACHE_SLOTS as u8);
        if (flags & 2) != 0 {
            if ec.live_gen == dyn_gen {
                ec.live_gen_count = ec.live_gen_count.saturating_add(1).min(CACHE_SLOTS as u8);
            } else {
                ec.live_gen = dyn_gen;
                ec.live_gen_count = 1;
            }
        }
        ec.record_shape(shape_sig, victim);
    }

    #[cold]
    #[inline(never)]
    fn store_enc_sec_slice(
        cache: &mut Option<Box<EncCache>>, bloom: Option<&DynValBloom>, (hash_seed, flags, dyn_gen, sig, shape_sig): (u64, u8, u64, u64, u64), headers: EncSlice<'_>, wire: &[u8], wmeta: &[(u16, u16, u8)],
        out_info: Option<(u8, H2OutboundMeta)>,
    ) {
        let n = match headers {
            EncSlice::Pairs(h) => h.len(),
            EncSlice::Modes(h) => h.len(),
        };
        if wire.len() > ENC_SEC_WIRE_MAX || n.wrapping_sub(1) >= ENC_SEC_HDR_MAX || wmeta.len() < n {
            return;
        }
        let (mut kv_total, mut any_mode) = (0usize, false);
        let mut count_ok = true;
        let _ = Self::for_each_enc_slice(headers, |k, v, m| {
            if m == IndexingMode::NeverIndexed {
                count_ok = false;
                return Ok(false);
            }
            any_mode |= m != IndexingMode::Indexed;
            kv_total = kv_total.saturating_add(k.len()).saturating_add(v.len());
            if kv_total > ENC_SEC_KV_MAX {
                count_ok = false;
            }
            Ok(true)
        });
        if !count_ok {
            return;
        }
        let meta = (n as u16) | ((flags as u16) << 8) | if any_mode { ENC_META_HAS_MODES } else { 0 };
        let ec = crate::get_or_alloc_boxed(cache, EncCache::new);
        let Some((set, victim, buf_off, aux_off)) = Self::prepare_enc_slot(ec, sig, kv_total + wire.len(), n) else { return };
        let mut i = 0usize;
        let _ = Self::for_each_enc_slice(headers, |k, v, m| {
            let (woff, nwlen, hflags) = wmeta[i];
            Self::push_sec_entry(ec, buf_off, k, v, (woff, nwlen, hflags, mode_to_u8(m)), Self::enc_entry_name_hash(k, hflags, hash_seed));
            i += 1;
            Ok(true)
        });
        Self::finalize_enc_sec(ec, bloom, (set, victim, buf_off, aux_off, n), (sig, shape_sig), wire, (dyn_gen, flags, meta), out_info.unwrap_or((0, H2OutboundMeta::EMPTY)));
    }

    #[cold]
    #[inline(never)]
    fn store_enc_sec_head(
        &mut self, prefix: &[(&[u8], &[u8])], hm: &marbhttp_header_secure::HeaderMap, (skip_host, skip_protocol, hash_seed, flags, dyn_gen, sig, shape_sig): (bool, bool, u64, u8, u64, u64, u64), wire: &[u8],
        wmeta: &[(u16, u16, u8)], out_info: (u8, H2OutboundMeta),
    ) {
        let Self { enc_cache: cache, dyn_val_bloom, .. } = self;
        let bloom = dyn_val_bloom.as_deref();
        if wire.len() > ENC_SEC_WIRE_MAX {
            return;
        }
        let (mut n_check, mut kv_total) = (prefix.len(), 0usize);
        for &(k, v) in prefix {
            kv_total = kv_total.saturating_add(k.len()).saturating_add(v.len());
        }
        if n_check > ENC_SEC_HDR_MAX || kv_total > ENC_SEC_KV_MAX {
            return;
        }
        for (k, v, known, sens) in hm._iter_outbound() {
            if should_skip_head_entry(skip_host, skip_protocol, k, known) {
                continue;
            }
            if sens {
                return;
            }
            n_check += 1;
            kv_total = kv_total.saturating_add(k.len()).saturating_add(v.len());
            if n_check > ENC_SEC_HDR_MAX || kv_total > ENC_SEC_KV_MAX {
                return;
            }
        }
        if n_check == 0 || wmeta.len() < n_check {
            return;
        }
        let ec = crate::get_or_alloc_boxed(cache, EncCache::new);
        let Some((set, victim, buf_off, aux_off)) = Self::prepare_enc_slot(ec, sig, kv_total + wire.len(), n_check) else { return };
        let mut n = 0usize;
        for &(k, v) in prefix {
            let (woff, nwlen, hf) = wmeta[n];
            Self::push_sec_entry(ec, buf_off, k, v, (woff, nwlen, hf, 0), Self::enc_entry_name_hash(k, hf, hash_seed));
            n += 1;
        }
        let all_lower = hm._all_custom_names_lowercase();
        for (k, v, known, _) in hm._iter_outbound() {
            if should_skip_head_entry(skip_host, skip_protocol, k, known) {
                continue;
            }
            let (woff, nwlen, hf) = wmeta[n];
            if all_lower || known.is_some() {
                Self::push_sec_entry(ec, buf_off, k, v, (woff, nwlen, hf, 0), Self::enc_entry_name_hash(k, hf, hash_seed));
            } else {
                Self::push_sec_entry_lower(ec, buf_off, k, v, (woff, nwlen, hf, 0), hash_seed);
            }
            n += 1;
        }
        let meta = (n as u16) | ((flags as u16) << 8);
        Self::finalize_enc_sec(ec, bloom, (set, victim, buf_off, aux_off, n), (sig, shape_sig), wire, (dyn_gen, flags, meta), out_info);
    }

    #[inline]
    fn maybe_cache_entries(&mut self, headers: OutboundHeaders<'_>, flags: u8, wire: &[u8], wmeta: &[(u16, u16, u8)], pre_sigs: Option<(u64, u64, usize)>, out_info: Option<(u8, H2OutboundMeta)>) {
        if wire.len() > ENC_SEC_WIRE_MAX {
            return;
        }
        let hash_seed = self.seed();
        let (sig, shape_sig, n) = match pre_sigs {
            Some(s) => s,
            None => outbound_headers_sigs(headers, flags, hash_seed),
        };
        if n.wrapping_sub(1) >= ENC_SEC_HDR_MAX || wmeta.len() < n {
            return;
        }
        if wmeta[..n].iter().any(|&(_, _, hf)| (hf & EHF_SENSITIVE) != 0) {
            return;
        }
        if admit_or_init_sig(&mut self.enc_cache, &mut self.last_enc_sig, sig, shape_sig, |c| crate::get_or_alloc_boxed(c, EncCache::new), |ec| (&mut ec.recent_exact, &mut ec.recent_shape)) {
            let dyn_gen = if (flags & 2) != 0 { self.dyn_gen } else { 0 };
            let bloom = self.dyn_val_bloom.as_deref();
            match headers {
                OutboundHeaders::Pairs(h) => Self::store_enc_sec_slice(&mut self.enc_cache, bloom, (hash_seed, flags, dyn_gen, sig, shape_sig), EncSlice::Pairs(h), wire, wmeta, out_info),
                OutboundHeaders::Modes(h) => Self::store_enc_sec_slice(&mut self.enc_cache, bloom, (hash_seed, flags, dyn_gen, sig, shape_sig), EncSlice::Modes(h), wire, wmeta, out_info),
                OutboundHeaders::Head { prefix, headers: hm, skip_host, skip_protocol } => {
                    self.store_enc_sec_head(prefix, hm, (skip_host, skip_protocol, hash_seed, flags, dyn_gen, sig, shape_sig), wire, wmeta, out_info.unwrap_or((0, H2OutboundMeta::EMPTY)))
                }
            }
        }
    }

    #[inline]
    fn maybe_cache_slice(&mut self, headers: EncSlice<'_>, flags: u8, wire: &[u8], wmeta: &[(u16, u16, u8)], pre_sigs: Option<(u64, u64, usize)>) {
        let oh = match headers {
            EncSlice::Pairs(h) => OutboundHeaders::Pairs(h),
            EncSlice::Modes(h) => OutboundHeaders::Modes(h),
        };
        self.maybe_cache_entries(oh, flags, wire, wmeta, pre_sigs, None);
    }

    #[inline]
    fn probe_outbound_cache<'a>(ec: &mut EncCache, headers: OutboundHeaders<'a>, kind_tag: u8, flags: u8, dyn_gen: u64, seed: u64) -> OutboundProbeResult<'a> {
        if outbound_headers_exceeds_cache_max(headers) {
            return (None, None);
        }
        let mru_idx = (ec.mru_slot as usize) & (CACHE_SLOTS - 1);
        let mut varied: Option<(usize, OutboundEncHit<'a>)> = None;
        let mru_sec = &ec.arena.slots[mru_idx];
        if (kind_tag == 0 || mru_sec.out_kind == kind_tag) && mru_sec.meta != 0 {
            match Self::enc_sec_check_outbound(ec, mru_sec, headers, flags, dyn_gen) {
                OutboundEncHit::Exact => return (Some((mru_idx, OutboundEncHit::Exact)), None),
                OutboundEncHit::VariedVal(k, lv) => {
                    if ec.single_live(flags, dyn_gen) {
                        return (Some((mru_idx, OutboundEncHit::VariedVal(k, lv))), None);
                    }
                    varied = Some((mru_idx, OutboundEncHit::VariedVal(k, lv)));
                }
                OutboundEncHit::Miss => {}
            }
        }
        if ec.single_live(flags, dyn_gen) {
            return (varied, None);
        }
        let mru4 = ec.mru4;
        for &s in &mru4[1..] {
            if s == u8::MAX {
                break;
            }
            let idx = (s as usize) & (CACHE_SLOTS - 1);
            if idx == mru_idx {
                continue;
            }
            let sec = &ec.arena.slots[idx];
            if (kind_tag == 0 || sec.out_kind == kind_tag) && sec.meta != 0 {
                match Self::enc_sec_check_outbound(ec, sec, headers, flags, dyn_gen) {
                    OutboundEncHit::Exact => {
                        ec.touch_mru(idx);
                        return (Some((idx, OutboundEncHit::Exact)), None);
                    }
                    OutboundEncHit::VariedVal(k, lv) if varied.is_none() => {
                        varied = Some((idx, OutboundEncHit::VariedVal(k, lv)));
                    }
                    _ => {}
                }
            }
        }
        if ec.live_count_for(flags, dyn_gen) <= 4 {
            if let Some((slot, _)) = varied {
                ec.touch_mru(slot);
            }
            return (varied, None);
        }
        let (sig, shape_sig, n) = outbound_headers_sigs(headers, flags, seed);
        if n.wrapping_sub(1) >= ENC_SEC_HDR_MAX {
            return (varied, None);
        }
        let pre_sigs = Some((sig, shape_sig, n));
        if let Some(idx) = ec.probe_exact_set(sig, |ec, sec| (kind_tag == 0 || sec.out_kind == kind_tag) && matches!(Self::enc_sec_check_outbound(ec, sec, headers, flags, dyn_gen), OutboundEncHit::Exact)) {
            return (Some((idx, OutboundEncHit::Exact)), pre_sigs);
        }
        if varied.is_some() {
            return (varied, pre_sigs);
        }
        if shape_sig != 0 {
            let found = ec.find_shape_slot(shape_sig, mru_idx, |idx, sec| {
                if (kind_tag == 0 || sec.out_kind == kind_tag)
                    && let OutboundEncHit::VariedVal(k, lv) = Self::enc_sec_check_outbound(ec, sec, headers, flags, dyn_gen)
                {
                    return Some((idx, OutboundEncHit::VariedVal(k, lv)));
                }
                None
            });
            return (found, pre_sigs);
        }
        (None, pre_sigs)
    }

    #[inline]
    pub(crate) fn try_find_cached_outbound<'a>(&mut self, headers: OutboundHeaders<'a>, kind_tag: u8, max_list: Option<u32>, sec_cfg: &SecureConfig) -> Result<OutboundCacheMatch<'a>, Option<(u64, u64, usize)>> {
        let flags = self.fast_flags;
        if self.pending_min_size.is_some() || flags > 2 || kind_tag == 0 || outbound_headers_exceeds_cache_max(headers) {
            return Err(None);
        }
        let seed = self.hash_seed;
        let Some(ec) = self.enc_cache.as_deref_mut() else {
            return Err(None);
        };
        let (found, pre_sigs) = Self::probe_outbound_cache(ec, headers, kind_tag, flags, self.dyn_gen, seed);
        let Some((slot, hit)) = found else {
            return Err(pre_sigs);
        };
        let sec = &ec.arena.slots[slot];
        match hit {
            OutboundEncHit::Exact => max_list.is_none_or(|lim| sec.out_meta.total_list_size <= lim).then_some(OutboundCacheMatch::Exact(sec.out_meta)).ok_or(pre_sigs),
            OutboundEncHit::VariedVal(idx, lv) => {
                let entries = ec.slot_entries(sec, sec.entry_len as usize);
                let e = entries[idx];
                let buf = ec.slot_buf(sec);
                let off = e.kv_off as usize;
                let cached_lk = &buf[off..off + e.nlen()];
                let cached_lv = &buf[off + e.nlen()..off + e.nlen() + e.vlen()];
                match validate_varied_outbound_field(cached_lk, cached_lv, lv, sec, max_list, sec_cfg) {
                    Some(meta) => Ok(OutboundCacheMatch::VariedVal { slot, idx, val: lv, meta }),
                    None => Err(pre_sigs),
                }
            }
            OutboundEncHit::Miss => Err(pre_sigs),
        }
    }

    #[inline]
    fn resolve_varied_dyn(&self, is_path: bool, nh: u64, val_mask: Option<u64>, (lk, lv): (&[u8], &[u8])) -> Option<(Option<usize>, Option<u32>, Option<u32>)> {
        if is_path && (lv == b"/" || eq_bytes_swar(lv, b"/index.html")) {
            return Some((Some(if lv.len() == 1 { 4 } else { 5 }), None, None));
        }
        let nh = if nh != 0 {
            nh
        } else if is_path {
            static_name_hash(self.hash_seed, 4)
        } else {
            hash_bytes_wy::<false>(lk, self.hash_seed)
        };
        let he64 = mix_val_hash(nh, lv);
        let fp = pack_exact_fp(he64, lk.len(), lv.len());
        let b = tail_val_bloom(he64);
        if val_mask.is_none_or(|m| (m & b) == b)
            && let Some(didx) = Self::probe_dyn_index_in(&self.dynamic, &self.exact_slots.slots, self.dynamic.arena.buffer(), he64 as usize, fp, (if is_path { 4 } else { 0 }, lk, Some(lv)))
        {
            return Some((Some(didx), None, None));
        }
        let cur_fp = if is_path { self.last_path_miss_fp } else { self.last_dyn_name_miss_fp };
        if fp != cur_fp {
            let (dyn_fp, path_fp) = if is_path { (None, Some(fp)) } else { (Some(fp), None) };
            return Some((None, dyn_fp, path_fp));
        }
        None
    }

    #[inline(never)]
    fn splice_varied_slot_into_sink(&mut self, slot: usize, idx: usize, lv: &[u8], out: &mut dyn ByteSink) -> Option<(Option<u32>, Option<u32>)> {
        let flags = self.fast_flags;
        self.enc_cache.as_deref_mut()?.touch_mru(slot);
        let ec = self.enc_cache.as_deref()?;
        let sec = &ec.arena.slots[slot];
        let (woff, val_start, hflags, suf_start, wlen, nh, val_mask) = ec.varied_slot_span(sec, idx);
        let (indexed, dyn_fp, path_fp) = if flags <= 1 || (hflags & EHF_STATIC_NON_INS) != 0 {
            (None, None, None)
        } else if (hflags & EHF_DYN_NON_INS) != 0 && self.hash_seed != 0 {
            let h = ec.slot_entries(sec, sec.entry_len as usize)[idx];
            let off = h.kv_off as usize;
            let cached_lk = &ec.slot_buf(sec)[off..off + h.nlen()];
            self.resolve_varied_dyn((hflags & EHF_PATH_NON_INS) != 0, nh, val_mask, (cached_lk, lv))?
        } else {
            return None;
        };
        let ec = self.enc_cache.as_deref()?;
        let wire = ec.slot_wire(&ec.arena.slots[slot]);
        let start = out.len();
        let res = (|| -> Result<(), SinkOverflow> {
            if let Some(didx) = indexed {
                out.try_extend_from_slice(&wire[..woff])?;
                emit_indexed(didx, out)?;
            } else {
                out.try_extend_from_slice(&wire[..val_start])?;
                encode_hpack_str(lv, self.use_huffman, out)?;
            }
            if suf_start < wlen {
                out.try_extend_from_slice(&wire[suf_start..wlen])?;
            }
            Ok(())
        })();
        if res.is_err() {
            out.truncate(start);
            return None;
        }
        Some((dyn_fp, path_fp))
    }

    #[inline(never)]
    pub(crate) fn try_splice_varied_outbound_frame(&mut self, slot: usize, idx: usize, lv: &[u8], (stream_id, end_stream, max_f): (u32, bool, u32), out: &mut dyn ByteSink) -> Result<Option<VariedFrameOut>, H2Error> {
        let flags = self.fast_flags;
        let Some(ec) = self.enc_cache.as_deref_mut() else { return Ok(None) };
        ec.touch_mru(slot);
        let Some(ec) = self.enc_cache.as_deref() else { return Ok(None) };
        let sec = &ec.arena.slots[slot];
        let (woff, val_start, hflags, suf_start, wlen, nh, val_mask) = ec.varied_slot_span(sec, idx);
        let (indexed, dyn_fp, path_fp) = if flags <= 1 || (hflags & EHF_STATIC_NON_INS) != 0 {
            (None, None, None)
        } else if (hflags & EHF_DYN_NON_INS) != 0 && self.hash_seed != 0 {
            let h = ec.slot_entries(sec, sec.entry_len as usize)[idx];
            let off = h.kv_off as usize;
            let cached_lk = &ec.slot_buf(sec)[off..off + h.nlen()];
            let Some(r) = self.resolve_varied_dyn((hflags & EHF_PATH_NON_INS) != 0, nh, val_mask, (cached_lk, lv)) else { return Ok(None) };
            r
        } else {
            return Ok(None);
        };
        let mut val_buf = [0u8; 136];
        let (prefix_len, val_len) = if let Some(didx) = indexed {
            let mut s = marbhttp_header_secure::SliceSink::new(&mut val_buf);
            if emit_indexed(didx, &mut s).is_err() {
                return Ok(None);
            }
            (woff, s.len())
        } else if lv.len() < 127 {
            let len = lv.len();
            if self.use_huffman
                && len > 2
                && let Some(hlen) = marbhttp_header_secure::huffman::huffman_encode_into_slice(lv, &mut val_buf[1..len])
            {
                val_buf[0] = 0x80 | (hlen as u8);
                (val_start, 1 + hlen)
            } else {
                val_buf[0] = len as u8;
                val_buf[1..1 + len].copy_from_slice(lv);
                (val_start, 1 + len)
            }
        } else {
            return Ok(None);
        };
        let suf_len = wlen.saturating_sub(suf_start);
        let plen = prefix_len + val_len + suf_len;
        if plen > max_f as usize {
            return Ok(None);
        }
        let total = crate::frame::FRAME_HEADER_LEN + plen;
        let Some(dst) = out.try_claim_slice(total) else {
            return Ok(None);
        };
        let Some(ec) = self.enc_cache.as_deref() else { return Ok(None) };
        let wire = ec.slot_wire(&ec.arena.slots[slot]);
        let mut hdr = [0u8; crate::frame::FRAME_HEADER_LEN];
        crate::frame::FrameHeader { length: plen as u32, frame_type: crate::frame::FrameType::Headers, flags: 0x04 | u8::from(end_stream), stream_id }.encode(&mut hdr)?;
        dst[..crate::frame::FRAME_HEADER_LEN].copy_from_slice(&hdr);
        let mut off = crate::frame::FRAME_HEADER_LEN;
        if prefix_len > 0 {
            copy_short_inline(&mut dst[off..off + prefix_len], &wire[..prefix_len]);
            off += prefix_len;
        }
        copy_short_inline(&mut dst[off..off + val_len], &val_buf[..val_len]);
        off += val_len;
        if suf_len > 0 {
            copy_short_inline(&mut dst[off..off + suf_len], &wire[suf_start..wlen]);
        }
        Ok(Some((total, dyn_fp, path_fp)))
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn try_splice_varied_outbound_vec(&mut self, slot: usize, idx: usize, lv: &[u8], out: &mut Vec<u8>) -> Option<(usize, Option<u32>, Option<u32>)> {
        let start = out.len();
        let (dyn_fp, path_fp) = self.splice_varied_slot_into_sink(slot, idx, lv, out)?;
        Some((out.len() - start, dyn_fp, path_fp))
    }

    #[inline(always)]
    pub(crate) fn mru_cached_outbound_wire(&self) -> Option<&[u8]> {
        self.enc_cache.as_deref().and_then(EncCache::mru_wire)
    }

    #[inline]
    pub(crate) fn maybe_cache_outbound(&mut self, headers: OutboundHeaders<'_>, wire: &[u8], kind_tag: u8, meta: H2OutboundMeta, wmeta: &[(u16, u16, u8)], pre_sigs: Option<(u64, u64, usize)>) {
        let flags = self.fast_flags;
        if self.pending_min_size.is_some() || flags > 2 || kind_tag == 0 || outbound_headers_exceeds_cache_max(headers) {
            return;
        }
        self.maybe_cache_entries(headers, flags, wire, wmeta, pre_sigs, Some((kind_tag, meta)));
    }

    #[inline(always)]
    fn find_tx_or_dyn_name(&self, name: &[u8], hn64: Option<u64>, live_real: usize, live_pending: usize, tx: Option<&TxPendingLog<'_>>) -> usize {
        if let Some(pidx) = tx.and_then(|t| t.find_entry(name, None)) {
            pidx
        } else if live_real > 0 && !self.name_slots.slots.is_empty() {
            let hn = hn64.unwrap_or_else(|| hash_bytes_wy::<false>(name, self.hash_seed)) as usize;
            self.find_dyn_name(hn, name).filter(|&i| i - STATIC_LEN - 1 < live_real).map_or(0, |i| i + live_pending)
        } else {
            0
        }
    }

    #[inline]
    fn try_emit_tx_or_dyn_exact(
        &self, (name, value): (&[u8], &[u8]), static_idx: u8, hn64: Option<u64>, (live_real, live_pending): (usize, usize), tx: Option<&TxPendingLog<'_>>, out: &mut dyn ByteSink,
    ) -> Result<(bool, Option<usize>), SinkOverflow> {
        if let Some(t) = tx
            && let Some(pidx) = t.find_entry(name, Some(value))
        {
            emit_indexed(pidx, out)?;
            return Ok((true, None));
        }
        if live_real > 0 && !self.exact_slots.slots.is_empty() {
            let hn = if static_idx != 0 { static_name_hash(self.hash_seed, static_idx as usize) } else { hn64.unwrap_or_else(|| hash_bytes_wy::<false>(name, self.hash_seed)) };
            let he = mix_val_hash(hn, value) as usize;
            let hit = if static_idx != 0 { self.find_dyn_exact_static(self.dynamic.arena.buffer(), he, static_idx, name.len(), value) } else { self.find_dyn_exact(self.dynamic.arena.buffer(), he, name, value) };
            if let Some(didx) = hit
                && didx - STATIC_LEN - 1 < live_real
            {
                emit_indexed(didx + live_pending, out)?;
                return Ok((true, None));
            }
            return Ok((false, Some(he)));
        }
        Ok((false, None))
    }

    #[inline(never)]
    fn encode_indexed_miss_core(
        &self, (name, value): (&[u8], &[u8]), (static_idx, hn64, he_opt, known_sens): (u8, Option<u64>, Option<usize>, Option<bool>), allow_insert: bool, (live_real, live_pending): (usize, usize),
        tx: Option<&TxPendingLog<'_>>, out: &mut dyn ByteSink,
    ) -> Result<EncodeCoreOut, SinkOverflow> {
        let (name_idx, sens, vol, hn_opt, miss_fp) = if static_idx != 0 {
            let (s, mut v, mut miss_fp) = (((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0, ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0, None);
            if !s
                && !v
                && static_idx == 4
                && self.has_dyn_path
                && let Some(he) = he_opt
            {
                let cur_fp = tx.and_then(|t| t.pending_path_miss_fp).unwrap_or(self.last_path_miss_fp);
                let fp = pack_exact_fp(he as u64, name.len(), value.len());
                if fp != cur_fp {
                    v = true;
                    miss_fp = Some((true, fp));
                }
            }
            (static_idx as usize, s, v, Some(0usize), miss_fp)
        } else {
            let s = known_sens.unwrap_or_else(|| is_sensitive_header(name));
            let name_idx = self.find_tx_or_dyn_name(name, hn64, live_real, live_pending, tx);
            let cur_miss_fp = tx.and_then(|t| t.pending_miss_fp).unwrap_or(self.last_dyn_name_miss_fp);
            let miss_fp = if !s
                && name_idx > STATIC_LEN
                && let Some(he) = he_opt
            {
                let fp = pack_exact_fp(he as u64, name.len(), value.len());
                (fp != cur_miss_fp).then_some((false, fp))
            } else {
                None
            };
            (name_idx, s, miss_fp.is_some(), hn64.map(|h| h as usize), miss_fp)
        };
        let max_sz = self.dynamic.max_size();
        let max_entry = if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
        let can_index = allow_insert && max_sz > 0 && !sens && !vol && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= max_entry;
        let (pb, pm) = if sens {
            (4u8, 0x10u8)
        } else if !can_index {
            (4u8, 0x00u8)
        } else {
            (6u8, 0x40u8)
        };
        prefixed_int::encode_into(name_idx as u64, pb, pm, out)?;
        if name_idx == 0 {
            encode_hpack_str(name, self.use_huffman, out)?;
        }
        let (val_pos, hflags) = if !can_index {
            let vp = out.len();
            let hf = if sens {
                EHF_STATIC_NON_INS | EHF_SENSITIVE
            } else if max_sz == 0 || (static_idx != 0 && static_idx != 4) {
                EHF_STATIC_NON_INS
            } else if static_idx == 4 {
                EHF_PATH_NON_INS | EHF_DYN_NON_INS
            } else if name_idx > STATIC_LEN {
                EHF_DYN_NON_INS
            } else {
                0
            };
            (if hf != 0 { vp } else { 0 }, hf)
        } else {
            (0, 0)
        };
        encode_hpack_str(value, self.use_huffman, out)?;
        Ok((false, can_index.then_some((hn_opt, he_opt, static_idx)), miss_fp, val_pos, hflags))
    }

    #[inline(never)]
    fn encode_header_core(&self, name: &[u8], value: &[u8], mode: IndexingMode, allow_insert: bool, tx: Option<&TxPendingLog<'_>>, out: &mut dyn ByteSink) -> Result<EncodeCoreOut, SinkOverflow> {
        let live_pending = tx.map_or(0, TxPendingLog::live_count);
        let live_real = tx.map_or(self.dynamic.len(), |t| if t.cleared_real { 0 } else { self.dynamic.len().saturating_sub(t.virt_dropped) });
        if mode != IndexingMode::Indexed {
            let is_sens = mode == IndexingMode::NeverIndexed || is_sensitive_header(name);
            let prefix_mask = if is_sens { 0x10 } else { 0x00 };
            let nidx = find_static(name, value).map(|(i, _)| i).unwrap_or_else(|| self.find_tx_or_dyn_name(name, None, live_real, live_pending, tx));
            prefixed_int::encode_into(nidx as u64, 4, prefix_mask, out)?;
            if nidx == 0 {
                encode_hpack_str(name, self.use_huffman, out)?;
            }
            let val_pos = out.len();
            encode_hpack_str(value, self.use_huffman, out)?;
            return Ok((false, None, None, val_pos, if is_sens { EHF_STATIC_NON_INS | EHF_SENSITIVE } else { EHF_STATIC_NON_INS }));
        }
        match find_static(name, value) {
            Some((idx, true)) => {
                out.try_push(0x80 | (idx as u8))?;
                Ok((true, None, None, 0, 0))
            }
            Some((idx, false)) => {
                let (s, v) = (((SENSITIVE_STATIC_MASK >> idx) & 1) != 0, ((VOLATILE_STATIC_MASK >> idx) & 1) != 0);
                let he_opt = if !s && !v {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), idx as u8, None, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None, 0, 0));
                    }
                    he
                } else {
                    None
                };
                self.encode_indexed_miss_core((name, value), (idx as u8, None, he_opt, Some(s)), allow_insert, (live_real, live_pending), tx, out)
            }
            None => {
                let s = is_sensitive_header(name);
                let hn64 = (self.hash_seed != 0 && live_real > 0 && (!self.exact_slots.slots.is_empty() || !self.name_slots.slots.is_empty())).then(|| hash_bytes_wy::<false>(name, self.hash_seed));
                let he_opt = if !s {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), 0, hn64, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None, 0, 0));
                    }
                    he
                } else {
                    None
                };
                self.encode_indexed_miss_core((name, value), (0, hn64, he_opt, Some(s)), allow_insert, (live_real, live_pending), tx, out)
            }
        }
    }

    #[inline]
    fn commit_insert(&mut self, name: &[u8], value: &[u8], hn_opt: Option<usize>, he_opt: Option<usize>, static_idx: u8) {
        if static_idx == 0 {
            self.last_dyn_name_miss_fp = 0;
        } else if static_idx == 4 {
            self.last_path_miss_fp = 0;
        }
        let seed = self.seed();
        let (hn, he) = match (hn_opt, he_opt) {
            (Some(hn), Some(he)) => (hn, he),
            (Some(hn), None) if static_idx == 0 => (hn, mix_val_hash(hn as u64, value) as usize),
            (_, Some(he)) => (if static_idx != 0 { 0 } else { hash_bytes_wy::<false>(name, seed) as usize }, he),
            _ if static_idx != 0 => (0, mix_val_hash(static_name_hash(seed, static_idx as usize), value) as usize),
            _ => {
                let hn64 = hash_bytes_wy::<false>(name, seed);
                (hn64 as usize, mix_val_hash(hn64, value) as usize)
            }
        };
        self.insert_dyn(hn, he, static_idx, name, value);
    }

    #[inline(always)]
    pub(crate) fn commit_miss_fps(&mut self, dyn_fp: Option<u32>, path_fp: Option<u32>) {
        if let Some(fp) = dyn_fp {
            self.last_dyn_name_miss_fp = fp;
        }
        if let Some(fp) = path_fp {
            self.last_path_miss_fp = fp;
        }
    }

    #[inline]
    pub(crate) fn commit_tx_log(&mut self, log: &TxPendingLog<'_>) {
        if log.cleared_real {
            self.dynamic.arena.clear();
            self.clear_dyn_indices();
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.sync_fast_flags();
        }
        for i in log.live_start..log.len {
            let p = log.get(i);
            self.commit_insert(p.name_bytes(&log.owned_names), p.value, p.hn_opt, p.he_opt, p.static_idx);
        }
        self.commit_miss_fps(log.pending_miss_fp, log.pending_path_miss_fp);
    }

    #[inline]
    fn record_tx_outcome<'a>(&self, n: Option<&'a [u8]>, owned_n: &[u8], v: &'a [u8], ins: Option<PendingDynInsert>, miss_fp: Option<MissFp>, log: &mut TxPendingLog<'a>) {
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            if static_idx == 0 {
                log.pending_miss_fp = Some(0);
            } else if static_idx == 4 {
                log.pending_path_miss_fp = Some(0);
            }
            let (name, owned_off, owned_len) = match n {
                Some(bn) => (bn, u32::MAX, 0),
                None if static_idx != 0 => (static_name_at(static_idx as usize), u32::MAX, 0),
                None => {
                    let off = log.owned_names.len() as u32;
                    log.owned_names.extend_from_slice(owned_n);
                    (b"".as_slice(), off, owned_n.len() as u32)
                }
            };
            let entry_size = owned_n.len().saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
            log.push(&self.dynamic, TxPending { name, value: v, owned_off, owned_len, hn_opt, he_opt, static_idx, entry_size });
        } else if let Some((is_path, fp)) = miss_fp {
            if is_path {
                log.pending_path_miss_fp = Some(fp);
            } else {
                log.pending_miss_fp = Some(fp);
            }
        }
    }

    #[inline(always)]
    fn encode_one_deferred<'a, S: ByteSink + ?Sized>(&self, n: &'a [u8], v: &'a [u8], mode: IndexingMode, allow_insert: bool, log: &mut TxPendingLog<'a>, out: &mut S) -> Result<(bool, usize, u8), SinkOverflow> {
        let (indexed, ins, miss_fp, val_pos, hflags) = self.encode_header_core(n, v, mode, allow_insert, Some(log), &mut as_dyn_sink(out))?;
        self.record_tx_outcome(Some(n), n, v, ins, miss_fp, log);
        Ok((indexed, val_pos, hflags))
    }

    #[inline]
    fn encode_one_immediate<S: ByteSink + ?Sized>(&mut self, n: &[u8], v: &[u8], mode: IndexingMode, allow_insert: bool, out: &mut S) -> Result<(bool, usize, u8), SinkOverflow> {
        let (indexed, ins, miss_fp, val_pos, hflags) = self.encode_header_core(n, v, mode, allow_insert, None, &mut as_dyn_sink(out))?;
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            self.commit_insert(n, v, hn_opt, he_opt, static_idx);
        } else if let Some((is_path, fp)) = miss_fp {
            if is_path {
                self.last_path_miss_fp = fp;
            } else {
                self.last_dyn_name_miss_fp = fp;
            }
        }
        Ok((indexed, val_pos, hflags))
    }

    #[cold]
    #[inline(never)]
    fn encode_tail_fallback(&mut self, lk: &[u8], lv: &[u8], out: &mut Vec<u8>) {
        let _ = self.encode_one_immediate(lk, lv, IndexingMode::Indexed, self.dynamic.max_size() > 0, out);
    }

    #[inline]
    fn for_each_enc_slice<'a>(headers: EncSlice<'a>, mut f: impl FnMut(&'a [u8], &'a [u8], IndexingMode) -> Result<bool, SinkOverflow>) -> Result<bool, SinkOverflow> {
        let mut all_indexed = true;
        match headers {
            EncSlice::Pairs(h) => {
                for &(n, v) in h {
                    all_indexed &= f(n, v, IndexingMode::Indexed)?;
                }
            }
            EncSlice::Modes(h) => {
                for &(n, v, mode) in h {
                    all_indexed &= f(n, v, mode)?;
                }
            }
        }
        Ok(all_indexed)
    }

    #[cold]
    #[inline(never)]
    fn encode_slice_transactional(&mut self, headers: EncSlice<'_>, allow_insert: bool, staged: &mut HpackStageBuf, out: &mut dyn ByteSink) -> Result<bool, SinkOverflow> {
        let seed = self.seed();
        let mut log = TxPendingLog::new(self.dynamic.size(), seed);
        let all_indexed = Self::for_each_enc_slice(headers, |n, v, mode| self.encode_one_deferred(n, v, mode, allow_insert, &mut log, staged).map(|r| r.0))?;
        out.try_extend_from_slice(staged.payload_from(0))?;
        if !log.is_no_mutation() {
            self.commit_tx_log(&log);
        }
        Ok(all_indexed)
    }

    #[inline(never)]
    fn encode_slice_into(&mut self, headers: EncSlice<'_>, transactional: bool, staged: &mut HpackStageBuf, out: &mut dyn ByteSink) -> Result<bool, SinkOverflow> {
        let allow_insert = self.dynamic.max_size() > 0;
        if transactional {
            self.encode_slice_transactional(headers, allow_insert, staged, out)
        } else {
            let all_indexed = Self::for_each_enc_slice(headers, |n, v, mode| self.encode_one_immediate(n, v, mode, allow_insert, staged).map(|r| r.0))?;
            out.try_extend_from_slice(staged.payload_from(0))?;
            Ok(all_indexed)
        }
    }

    #[inline(always)]
    fn push_and_encode_deferred<'a>(
        &self, (n, v): (&'a [u8], &'a [u8]), mode: IndexingMode, allow_insert: bool, val: &mut crate::outbound::H2OutboundValidator<'a, '_>, log: &mut TxPendingLog<'a>, out: &mut Vec<u8>,
    ) -> Result<(usize, u8), H2Error> {
        val.push(n, v)?;
        let (_, val_pos, hflags) = self.encode_one_deferred(n, v, mode, allow_insert, log, out).unwrap_or((false, 0, 0));
        Ok((val_pos, hflags))
    }

    #[cold]
    #[inline(never)]
    fn with_lowered_name<R>(name: &[u8], first_up: usize, heap: &mut Vec<u8>, f: impl FnOnce(&[u8]) -> R) -> R {
        let mut stack = [0u8; 256];
        if name.len() <= stack.len() {
            stack[..first_up].copy_from_slice(&name[..first_up]);
            crate::copy_lower_ascii_outlined(&mut stack[first_up..name.len()], &name[first_up..]);
            f(&stack[..name.len()])
        } else {
            heap.clear();
            heap.resize(name.len(), 0);
            heap[..first_up].copy_from_slice(&name[..first_up]);
            crate::copy_lower_ascii_outlined(&mut heap[first_up..], &name[first_up..]);
            f(heap)
        }
    }

    #[cold]
    #[inline(never)]
    fn push_and_encode_lowered_deferred<'a>(
        &self, (name, first_up, value): (&[u8], usize, &'a [u8]), (mode, allow_insert): (IndexingMode, bool), val: &mut crate::outbound::H2OutboundValidator<'a, '_>, log: &mut TxPendingLog<'a>, out: &mut Vec<u8>,
    ) -> Result<(usize, u8), H2Error> {
        let mut heap = Vec::new();
        Self::with_lowered_name(name, first_up, &mut heap, |ln| {
            val.push(ln, value)?;
            if let Ok((_, ins, miss_fp, val_pos, hflags)) = self.encode_header_core(ln, value, mode, allow_insert, Some(log), out) {
                self.record_tx_outcome(None, ln, value, ins, miss_fp, log);
                return Ok((val_pos, hflags));
            }
            Ok((0, 0))
        })
    }

    #[inline(never)]
    pub(crate) fn encode_validated_deferred<'a>(
        &mut self, headers: crate::outbound::OutboundHeaders<'a>, skip_prefix: usize, val: &mut crate::outbound::H2OutboundValidator<'a, '_>, mut wmeta: Option<(usize, &mut [WireMetaEntry])>, out: &mut Vec<u8>,
    ) -> Result<TxPendingLog<'a>, H2Error> {
        let base_start = wmeta.as_ref().map_or_else(|| out.len(), |&(b, _)| b);
        self.peek_pending_size_updates(out);
        let seed = self.seed();
        let (allow_insert, mut log) = (self.dynamic.max_size() > 0, TxPendingLog::new(self.dynamic.size(), seed));
        let rec_wm = |wm: &mut Option<(usize, &mut [WireMetaEntry])>, i: usize, woff: usize, val_pos: usize, hflags: u8| {
            if let Some((_, arr)) = wm.as_mut()
                && i < arr.len()
            {
                let nwlen = val_pos.saturating_sub(base_start + woff);
                arr[i] = (woff as u16, nwlen as u16, hflags);
            }
        };
        match headers {
            crate::outbound::OutboundHeaders::Pairs(h) => {
                let tail = h.get(skip_prefix..).unwrap_or(&[]);
                out.reserve(tail.len());
                for (j, &(n, v)) in tail.iter().enumerate() {
                    let woff = out.len() - base_start;
                    let (vp, hf) = self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                    rec_wm(&mut wmeta, skip_prefix + j, woff, vp, hf);
                }
            }
            crate::outbound::OutboundHeaders::Modes(h) => {
                let tail = h.get(skip_prefix..).unwrap_or(&[]);
                out.reserve(tail.len());
                for (j, &(n, v, mode)) in tail.iter().enumerate() {
                    let woff = out.len() - base_start;
                    let (vp, hf) = self.push_and_encode_deferred((n, v), mode, allow_insert, val, &mut log, out)?;
                    rec_wm(&mut wmeta, skip_prefix + j, woff, vp, hf);
                }
            }
            crate::outbound::OutboundHeaders::Head { prefix, headers, skip_host, skip_protocol } => {
                if skip_prefix == usize::MAX {
                    return Ok(log);
                }
                out.reserve((prefix.len() + headers.len()).saturating_sub(skip_prefix));
                let mut idx = 0usize;
                for &(n, v) in prefix {
                    if idx >= skip_prefix {
                        let woff = out.len() - base_start;
                        let (vp, hf) = self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                        rec_wm(&mut wmeta, idx, woff, vp, hf);
                    }
                    idx += 1;
                }
                let all_custom_lower = headers._all_custom_names_lowercase();
                for (name, value, known, sens) in headers._iter_outbound() {
                    if should_skip_head_entry(skip_host, skip_protocol, name, known) {
                        continue;
                    }
                    if idx >= skip_prefix {
                        let mode = if sens { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
                        let woff = out.len() - base_start;
                        let (vp, hf) = if let Some(first_up) = first_custom_upper(name, known, all_custom_lower) {
                            self.push_and_encode_lowered_deferred((name, first_up, value), (mode, allow_insert), val, &mut log, out)?
                        } else {
                            self.push_and_encode_deferred((name, value), mode, allow_insert, val, &mut log, out)?
                        };
                        rec_wm(&mut wmeta, idx, woff, vp, hf);
                    }
                    idx += 1;
                }
            }
        }
        Ok(log)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn encode_validated_crumbled_deferred<'a>(
        &mut self, headers: crate::outbound::OutboundHeaders<'a>, val: &mut crate::outbound::H2OutboundValidator<'a, '_>, out: &mut Vec<u8>,
    ) -> Result<TxPendingLog<'a>, H2Error> {
        self.peek_pending_size_updates(out);
        let seed = self.seed();
        let (allow_insert, mut log) = (self.dynamic.max_size() > 0, TxPendingLog::new(self.dynamic.size(), seed));
        let emit_cookie = |v: &'a [u8], mode: IndexingMode, val: &mut crate::outbound::H2OutboundValidator<'a, '_>, log: &mut TxPendingLog<'a>, out: &mut Vec<u8>| -> Result<(), H2Error> {
            ensure!(crate::conn::is_valid_h2_field_value(v), H2Error::InvalidHeaderValue);
            let mut emitted = false;
            for part in v.split(|&b| b == b';') {
                let (mut s, mut e) = (0usize, part.len());
                while s < e && matches!(part[s], b' ' | b'\t') {
                    s += 1;
                }
                while e > s && matches!(part[e - 1], b' ' | b'\t') {
                    e -= 1;
                }
                if s < e {
                    emitted = true;
                    self.push_and_encode_deferred((b"cookie", &part[s..e]), mode, allow_insert, val, log, out)?;
                }
            }
            if !emitted {
                self.push_and_encode_deferred((b"cookie", b""), mode, allow_insert, val, log, out)?;
            }
            Ok(())
        };
        match headers {
            crate::outbound::OutboundHeaders::Pairs(h) => {
                out.reserve(h.len() + 4);
                for &(n, v) in h {
                    if n == b"cookie" && v.contains(&b';') {
                        emit_cookie(v, IndexingMode::Indexed, val, &mut log, out)?;
                    } else {
                        self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                    }
                }
            }
            crate::outbound::OutboundHeaders::Modes(h) => {
                out.reserve(h.len() + 4);
                for &(n, v, mode) in h {
                    if n == b"cookie" && v.contains(&b';') {
                        emit_cookie(v, mode, val, &mut log, out)?;
                    } else {
                        self.push_and_encode_deferred((n, v), mode, allow_insert, val, &mut log, out)?;
                    }
                }
            }
            crate::outbound::OutboundHeaders::Head { prefix, headers, skip_host, skip_protocol } => {
                out.reserve(prefix.len() + headers.len() + 4);
                for &(n, v) in prefix {
                    self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                }
                let all_custom_lower = headers._all_custom_names_lowercase();
                for (name, value, known, sens) in headers._iter_outbound() {
                    if should_skip_head_entry(skip_host, skip_protocol, name, known) {
                        continue;
                    }
                    let mode = if sens { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
                    if name.eq_ignore_ascii_case(b"cookie") && value.contains(&b';') {
                        emit_cookie(value, mode, val, &mut log, out)?;
                    } else if let Some(first_up) = first_custom_upper(name, known, all_custom_lower) {
                        self.push_and_encode_lowered_deferred((name, first_up, value), (mode, allow_insert), val, &mut log, out)?;
                    } else {
                        self.push_and_encode_deferred((name, value), mode, allow_insert, val, &mut log, out)?;
                    }
                }
            }
        }
        Ok(log)
    }

    #[inline]
    fn for_each_rehash_entry(dynamic: &DynamicTable, rev: bool, mut f: impl FnMut(u32, u32, u32, &[u8], &[u8], u8)) {
        let (count, inserted, dropped) = (dynamic.len(), dynamic.arena.insert_count(), dynamic.arena.dropped_count() as u32);
        for idx in 0..count {
            let rel = if rev { count - 1 - idx } else { idx };
            let tag = (inserted - rel as u64) as u32;
            if tag != 0
                && let Some((name, val)) = dynamic.get(rel)
                && let Some(e) = dynamic.arena.get_newest_meta(rel)
            {
                f(tag, dropped, count as u32, name, val, e.meta);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn rehash_index(&mut self, exact: bool) {
        let seed = self.seed();
        let slots = if exact { &mut self.exact_slots } else { &mut self.name_slots };
        slots.reset(self.dynamic.len());
        Self::for_each_rehash_entry(&self.dynamic, !exact, |tag, dropped, count, name, val, meta| {
            if exact {
                if name.len() <= u16::MAX as usize && val.len() <= u16::MAX as usize {
                    insert_hashed_index(slots, seed, true, (tag, dropped, count), name, val, meta);
                }
            } else if meta == 0 {
                insert_hashed_index(slots, seed, false, (tag, dropped, count), name, val, 0);
            }
        });
    }

    #[inline(always)]
    fn entry_matches_query(buf: &[u8], off: usize, meta: u8, enlen: usize, evlen: usize, (static_idx, name, value): (u8, &[u8], Option<&[u8]>)) -> bool {
        match value {
            Some(val) if static_idx != 0 => meta == static_idx && evlen == val.len() && eq_bytes_swar(&buf[off + enlen..off + enlen + evlen], val),
            Some(val) => {
                enlen == name.len() && evlen == val.len() && {
                    let e = &buf[off..off + enlen + evlen];
                    eq_bytes_swar(&e[enlen..], val) && eq_bytes_swar(&e[..enlen], name)
                }
            }
            None => meta == 0 && enlen == name.len() && eq_bytes_swar(&buf[off..off + enlen], name),
        }
    }

    #[inline(always)]
    fn match_dyn_tag(dynamic: &DynamicTable, buf: &[u8], tag: u32, query: (u8, &[u8], Option<&[u8]>)) -> Option<usize> {
        let (entries, head, count) = dynamic.arena.entry_ring_parts();
        let (emask, dropped, inserted) = (entries.len().wrapping_sub(1), dynamic.arena.dropped_count() as u32, dynamic.arena.insert_count() as u32);
        let rel = tag.wrapping_sub(1).wrapping_sub(dropped) as usize;
        if rel < count {
            let e = entries[head.wrapping_add(rel) & emask];
            if Self::entry_matches_query(buf, e.off as usize, e.meta, e.name_len as usize, e.val_len as usize, query) {
                return Some(STATIC_LEN + 1 + (inserted.wrapping_sub(tag)) as usize);
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn probe_dyn_collisions(dynamic: &DynamicTable, slots: &[(u32, u32)], buf: &[u8], (mask, mut i, want_fp): (usize, usize, u32), query: (u8, &[u8], Option<&[u8]>)) -> Option<usize> {
        for _ in 1..HASH_MAX_PROBE {
            let (tag, fp) = slots[i];
            if tag == 0 {
                return None;
            }
            if fp == want_fp
                && let Some(idx) = Self::match_dyn_tag(dynamic, buf, tag, query)
            {
                return Some(idx);
            }
            i = (i + 1) & mask;
        }
        None
    }

    #[inline]
    fn probe_dyn_index_in(dynamic: &DynamicTable, slots: &[(u32, u32)], buf: &[u8], hash: usize, want_fp: u32, query: (u8, &[u8], Option<&[u8]>)) -> Option<usize> {
        if slots.is_empty() {
            return None;
        }
        let mask = slots.len() - 1;
        let i0 = hash & mask;
        let s0 = slots[i0];
        if s0.0 == 0 {
            return None;
        }
        let i1 = (i0 + 1) & mask;
        if s0.1 != want_fp && slots[i1].0 == 0 {
            return None;
        }
        if s0.1 == want_fp
            && let Some(idx) = Self::match_dyn_tag(dynamic, buf, s0.0, query)
        {
            return Some(idx);
        }
        if slots[i1].0 == 0 {
            return None;
        }
        Self::probe_dyn_collisions(dynamic, slots, buf, (mask, i1, want_fp), query)
    }

    #[inline(always)]
    fn find_dyn_exact_static(&self, buf: &[u8], he: usize, static_idx: u8, nl: usize, value: &[u8]) -> Option<usize> {
        let (slots, vl) = (self.exact_slots.slots.as_slice(), value.len());
        if slots.is_empty() || vl > u16::MAX as usize {
            return None;
        }
        Self::probe_dyn_index_in(&self.dynamic, slots, buf, he, pack_exact_fp(he as u64, nl, vl), (static_idx, b"", Some(value)))
    }

    #[inline(always)]
    fn find_dyn_exact(&self, buf: &[u8], he: usize, name: &[u8], value: &[u8]) -> Option<usize> {
        let (slots, nl, vl) = (self.exact_slots.slots.as_slice(), name.len(), value.len());
        if slots.is_empty() || (nl | vl) > u16::MAX as usize {
            return None;
        }
        Self::probe_dyn_index_in(&self.dynamic, slots, buf, he, pack_exact_fp(he as u64, nl, vl), (0, name, Some(value)))
    }

    #[inline]
    fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
        let slots = self.name_slots.slots.as_slice();
        if slots.is_empty() {
            return None;
        }
        Self::probe_dyn_index_in(&self.dynamic, slots, self.dynamic.arena.buffer(), h_name, h_name as u32, (0, name, None))
    }

    #[inline]
    fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
        if self.dynamic.max_size() == 0 {
            return;
        }
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        let Some(abs) = self.dynamic.insert_with_meta(name, value, static_idx) else {
            if self.dynamic.is_empty() {
                self.clear_dyn_indices();
                self.sync_fast_flags();
            }
            return;
        };
        let vb = tail_val_bloom(h_exact as u64);
        if static_idx == 4 {
            self.has_dyn_path = true;
            self.dyn_val_bloom.get_or_insert_with(|| Box::new(DynValBloom::empty())).path |= vb;
        } else if static_idx == 0 {
            self.dyn_val_bloom.get_or_insert_with(|| Box::new(DynValBloom::empty())).buckets[h_name & 31] |= vb;
        }
        if self.fast_flags != 2 && self.pending_min_size.is_none() {
            self.fast_flags = 2;
        }
        let (tag, dropped, count) = ((abs + 1) as u32, self.dynamic.arena.dropped_count() as u32, self.dynamic.len() as u32);
        if tag == 0 {
            self.exact_slots.clear();
            self.name_slots.clear();
            return;
        }
        if name.len() <= u16::MAX as usize && value.len() <= u16::MAX as usize && self.exact_slots.insert(h_exact, (tag, pack_exact_fp(h_exact as u64, name.len(), value.len())), dropped, count) {
            self.rehash_index(true);
        }
        if static_idx == 0 && self.name_slots.insert(h_name, (tag, h_name as u32), dropped, count) {
            self.rehash_index(false);
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) {
        self.peek_pending_size_updates(out);
        self.commit_pending_size_updates();
    }

    #[inline]
    fn find_warm_exact(&self, buf: &[u8], seed: u64, n: &[u8], v: &[u8]) -> Result<Result<u8, usize>, WarmMiss> {
        let (miss, hit) = match find_static(n, v) {
            Some((idx, true)) => return Ok(Ok(0x80 | (idx as u8))),
            Some((idx, false)) => {
                let he = mix_val_hash(static_name_hash(seed, idx), v) as usize;
                (WarmMiss { static_idx: idx as u8, hn: 0, he }, self.find_dyn_exact_static(buf, he, idx as u8, n.len(), v))
            }
            None => {
                let hn = hash_bytes_wy::<false>(n, seed);
                let he = mix_val_hash(hn, v) as usize;
                (WarmMiss { static_idx: 0, hn, he }, self.find_dyn_exact(buf, he, n, v))
            }
        };
        match hit {
            Some(didx) if didx < 127 => Ok(Ok(0x80 | (didx as u8))),
            Some(didx) => Ok(Err(didx)),
            None => Err(miss),
        }
    }

    #[inline]
    fn try_encode_warm_one<'a, E>(
        &self, (buf, seed, live_real, base): (&[u8], u64, usize, usize), (n, v, mode): (&[u8], &'a [u8], IndexingMode), out: &mut Vec<u8>, (dyn_fp, path_fp): (&mut Option<u32>, &mut Option<u32>),
        validate: &mut impl FnMut(&[u8], &'a [u8]) -> Result<(), E>,
    ) -> Result<Option<(u16, u16, u8)>, E> {
        let before = out.len();
        let woff = before - base;
        if mode != IndexingMode::Indexed {
            match self.encode_header_core(n, v, mode, false, None, out) {
                Ok((_, _, _, val_pos, hflags)) => {
                    validate(n, v)?;
                    let nwlen = val_pos.saturating_sub(before);
                    return Ok(Some((woff as u16, nwlen as u16, hflags)));
                }
                Err(_) => {
                    out.truncate(before);
                    return Ok(None);
                }
            }
        }
        match self.find_warm_exact(buf, seed, n, v) {
            Ok(Ok(b)) => {
                out.push(b);
                validate(n, v)?;
                Ok(Some((woff as u16, 0, 0)))
            }
            Ok(Err(didx)) => {
                let _ = emit_indexed(didx, out);
                validate(n, v)?;
                Ok(Some((woff as u16, 0, 0)))
            }
            Err(miss) => match self.encode_indexed_miss_core((n, v), (miss.static_idx, (miss.static_idx == 0).then_some(miss.hn), Some(miss.he), None), true, (live_real, 0), None, out) {
                Ok((_, None, miss_fp, val_pos, hflags)) => {
                    validate(n, v)?;
                    if let Some((is_path, fp)) = miss_fp {
                        if is_path {
                            *path_fp = Some(fp);
                        } else {
                            *dyn_fp = Some(fp);
                        }
                    }
                    let nwlen = val_pos.saturating_sub(before);
                    Ok(Some((woff as u16, nwlen as u16, hflags)))
                }
                _ => {
                    out.truncate(before);
                    Ok(None)
                }
            },
        }
    }

    #[inline(never)]
    pub(crate) fn try_encode_warm_direct_validated<'a, E>(
        &self, headers: OutboundHeaders<'a>, base: usize, out: &mut Vec<u8>, wmeta: &mut [(u16, u16, u8)], mut validate: impl FnMut(&[u8], &'a [u8]) -> Result<(), E>,
    ) -> Result<WarmDirectOut, E> {
        if self.pending_min_size.is_some() || self.dynamic.is_empty() {
            return Ok(Err((0, 0)));
        }
        let (buf, seed, live_real) = (self.dynamic.arena.buffer(), self.hash_seed, self.dynamic.len());
        let (mut dyn_fp, mut path_fp) = (None, None);
        match headers {
            OutboundHeaders::Pairs(h) => {
                out.reserve(h.len().saturating_mul(2));
                for (i, &(n, v)) in h.iter().enumerate() {
                    let Some(wm) = self.try_encode_warm_one((buf, seed, live_real, base), (n, v, IndexingMode::Indexed), out, (&mut dyn_fp, &mut path_fp), &mut validate)? else {
                        return Ok(Err((i, out.len() - base)));
                    };
                    if i < wmeta.len() {
                        wmeta[i] = wm;
                    }
                }
            }
            OutboundHeaders::Modes(h) => {
                out.reserve(h.len().saturating_mul(2));
                for (i, &(n, v, mode)) in h.iter().enumerate() {
                    let Some(wm) = self.try_encode_warm_one((buf, seed, live_real, base), (n, v, mode), out, (&mut dyn_fp, &mut path_fp), &mut validate)? else {
                        return Ok(Err((i, out.len() - base)));
                    };
                    if i < wmeta.len() {
                        wmeta[i] = wm;
                    }
                }
            }
            OutboundHeaders::Head { prefix, headers: hm, skip_host, skip_protocol } => {
                out.reserve((prefix.len() + hm.len()).saturating_mul(2));
                let mut count = 0usize;
                for &(n, v) in prefix {
                    let Some(wm) = self.try_encode_warm_one((buf, seed, live_real, base), (n, v, IndexingMode::Indexed), out, (&mut dyn_fp, &mut path_fp), &mut validate)? else {
                        return Ok(Err((count, out.len() - base)));
                    };
                    if count < wmeta.len() {
                        wmeta[count] = wm;
                    }
                    count += 1;
                }
                let all_lower = hm._all_custom_names_lowercase();
                let mut lower_buf = [0u8; 256];
                for (n, v, known, sens) in hm._iter_outbound() {
                    if should_skip_head_entry(skip_host, skip_protocol, n, known) {
                        continue;
                    }
                    let mode = if sens { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
                    let wm = if let Some(first_up) = first_custom_upper(n, known, all_lower) {
                        if n.len() > lower_buf.len() {
                            return Ok(Err((count, out.len() - base)));
                        }
                        lower_buf[..first_up].copy_from_slice(&n[..first_up]);
                        crate::copy_lower_ascii_outlined(&mut lower_buf[first_up..n.len()], &n[first_up..]);
                        self.try_encode_warm_one((buf, seed, live_real, base), (&lower_buf[..n.len()], v, mode), out, (&mut dyn_fp, &mut path_fp), &mut validate)?
                    } else {
                        self.try_encode_warm_one((buf, seed, live_real, base), (n, v, mode), out, (&mut dyn_fp, &mut path_fp), &mut validate)?
                    };
                    let Some(wm) = wm else { return Ok(Err((count, out.len() - base))) };
                    if count < wmeta.len() {
                        wmeta[count] = wm;
                    }
                    count += 1;
                }
            }
        }
        Ok(Ok((out.len() - base, dyn_fp, path_fp)))
    }

    #[inline]
    fn find_cached_exact(&mut self, headers: &[(&[u8], &[u8])]) -> Option<&[u8]> {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags > 2 || n.wrapping_sub(1) >= ENC_SEC_HDR_MAX {
            return None;
        }
        let want_meta = (n as u16) | ((flags as u16) << 8);
        let seed = self.hash_seed;
        let ec = self.enc_cache.as_deref_mut()?;
        if ec.live_count == 0 {
            return None;
        }
        let mru = ec.mru();
        if mru.meta == want_meta && matches!(Self::enc_sec_check(ec, mru, headers, want_meta, self.dyn_gen), EncHit::Exact) {
            return ec.mru_wire();
        }
        if ec.live_count <= 1 {
            return None;
        }
        let dyn_gen = self.dyn_gen;
        let sig = headers_sig(headers, flags, seed);
        ec.probe_exact_set(sig, |ec, sec| sec.meta == want_meta && matches!(Self::enc_sec_check(ec, sec, headers, want_meta, dyn_gen), EncHit::Exact))?;
        ec.mru_wire()
    }

    /// Transactionally encodes `headers` directly into `dst`, returning bytes written or `None` without mutating encoder state if `dst` is too small or size updates are pending.
    #[inline(never)]
    pub fn encode_into_slice(&mut self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
        if self.pending_min_size.is_some() {
            return None;
        }
        if let Some(wire) = self.find_cached_exact(headers) {
            return (wire.len() <= dst.len()).then(|| {
                copy_short_inline(&mut dst[..wire.len()], wire);
                wire.len()
            });
        }
        let allow_insert = self.dynamic.max_size() > 0;
        let seed = self.seed();
        let mut log = TxPendingLog::new(self.dynamic.size(), seed);
        let mut staged = HpackStageBuf::new(0);
        let all_indexed = Self::for_each_enc_slice(EncSlice::Pairs(headers), |n, v, mode| self.encode_one_deferred(n, v, mode, allow_insert, &mut log, &mut staged).map(|r| r.0)).ok()?;
        let bytes = staged.payload_from(0);
        if bytes.len() > dst.len() {
            return None;
        }
        let written = bytes.len();
        copy_short_inline(&mut dst[..written], bytes);
        if !log.is_no_mutation() {
            self.commit_tx_log(&log);
        }
        if all_indexed && !self.dynamic.is_empty() && headers.len() <= ENC_SEC_HDR_MAX {
            self.maybe_cache_slice(EncSlice::Pairs(headers), 2, &dst[..written], &[(0, 0, 0); ENC_SEC_HDR_MAX][..headers.len()], None);
        }
        Some(written)
    }

    #[inline(never)]
    fn encode_slice_miss(&mut self, headers: EncSlice<'_>, pre_sigs: Option<(u64, u64)>, out: &mut Vec<u8>) {
        if self.pending_min_size.is_some() {
            self.flush_pending_size_updates(out);
        }
        let n = match headers {
            EncSlice::Pairs(h) => h.len(),
            EncSlice::Modes(h) => h.len(),
        };
        let (flags, start, start_gen, allow_insert) = (self.fast_flags, out.len(), self.dyn_gen, self.dynamic.max_size() > 0);
        out.reserve(n.saturating_mul(2));
        let mut wmeta_small = [(0u16, 0u16, 0u8); 16];
        let mut wmeta_big = if n > 16 && n <= ENC_SEC_HDR_MAX { Some([(0u16, 0u16, 0u8); ENC_SEC_HDR_MAX]) } else { None };
        let wmeta_slice: &mut [(u16, u16, u8)] = match wmeta_big.as_mut() {
            Some(b) => &mut b[..n],
            None => &mut wmeta_small[..n.min(16)],
        };
        let (mut i, mut has_sensitive) = (0usize, false);
        let _ = Self::for_each_enc_slice(headers, |k, v, mode| {
            let woff = out.len() - start;
            if let Ok((_, val_pos, hflags)) = self.encode_one_immediate(k, v, mode, allow_insert, out) {
                has_sensitive |= (hflags & EHF_SENSITIVE) != 0;
                if i < wmeta_slice.len() {
                    wmeta_slice[i] = (woff as u16, val_pos.saturating_sub(start + woff) as u16, hflags);
                }
            }
            i += 1;
            Ok(true)
        });
        if !has_sensitive && n.wrapping_sub(1) < ENC_SEC_HDR_MAX && (flags <= 1 || (flags == 2 && self.dyn_gen == start_gen)) {
            self.maybe_cache_slice(headers, flags, &out[start..], wmeta_slice, pre_sigs.map(|(s, sh)| (s, sh, n)));
        }
    }

    #[inline]
    fn emit_varied_lit_or_idx(ec: &EncCache, sec: &EncSecSlot, (woff, val_start, suf_start, wlen): (usize, usize, usize, usize), indexed: Option<usize>, lv: &[u8], use_huffman: bool, out: &mut Vec<u8>) {
        if let Some(didx) = indexed {
            push_slot_wire_fast(ec, sec, woff, out);
            let _ = emit_indexed(didx, out);
        } else {
            out.reserve(val_start + 1 + lv.len() + wlen.saturating_sub(suf_start));
            push_slot_wire_fast(ec, sec, val_start, out);
            encode_str_hpack_vec_fast(lv, use_huffman, out);
        }
        if suf_start < wlen {
            out.extend_from_slice(&ec.slot_wire(sec)[suf_start..wlen]);
        }
    }

    #[inline(never)]
    fn try_emit_varied_pair(&mut self, slot: usize, headers: &[(&[u8], &[u8])], k1: usize, k2: usize, flags: u8, out: &mut Vec<u8>) -> bool {
        let Some(ec) = self.enc_cache.as_deref() else { return false };
        let sec = &ec.arena.slots[slot];
        let (lk1, lv1) = headers[k1];
        let (lk2, lv2) = headers[k2];
        let (woff1, val1_start, hflags1, suf1_start, wlen, nh1, val_mask1) = ec.varied_slot_span(sec, k1);
        let (woff2, val2_start, hflags2, suf2_start, _, nh2, val_mask2) = ec.varied_slot_span(sec, k2);
        let resolve = |s: &Self, hflags: u8, nh: u64, val_mask: Option<u64>, kv: (&[u8], &[u8])| -> Option<(Option<usize>, Option<u32>, Option<u32>)> {
            if flags <= 1 || (hflags & EHF_STATIC_NON_INS) != 0 {
                Some((None, None, None))
            } else if (hflags & EHF_DYN_NON_INS) != 0 && s.hash_seed != 0 {
                s.resolve_varied_dyn((hflags & EHF_PATH_NON_INS) != 0, nh, val_mask, kv)
            } else {
                None
            }
        };
        let Some((idx1, dyn_fp1, path_fp1)) = resolve(self, hflags1, nh1, val_mask1, (lk1, lv1)) else { return false };
        let Some((idx2, dyn_fp2, path_fp2)) = resolve(self, hflags2, nh2, val_mask2, (lk2, lv2)) else { return false };
        self.commit_miss_fps(dyn_fp1, path_fp1);
        self.commit_miss_fps(dyn_fp2, path_fp2);
        let Some(ec) = self.enc_cache.as_deref() else { return false };
        let sec = &ec.arena.slots[slot];
        let wire = ec.slot_wire(sec);
        let use_huff = self.use_huffman;
        out.reserve(wlen + lv1.len() + lv2.len() + 4);
        if let Some(d1) = idx1 {
            out.extend_from_slice(&wire[..woff1]);
            let _ = emit_indexed(d1, out);
        } else {
            out.extend_from_slice(&wire[..val1_start]);
            encode_str_hpack_vec_fast(lv1, use_huff, out);
        }
        if let Some(d2) = idx2 {
            out.extend_from_slice(&wire[suf1_start..woff2]);
            let _ = emit_indexed(d2, out);
        } else {
            out.extend_from_slice(&wire[suf1_start..val2_start]);
            encode_str_hpack_vec_fast(lv2, use_huff, out);
        }
        if suf2_start < wlen {
            out.extend_from_slice(&wire[suf2_start..wlen]);
        }
        true
    }

    #[inline(never)]
    fn try_emit_varied_dyn(&mut self, is_path: bool, (woff, val_start, suf_start, wlen, nh, val_mask): (usize, usize, usize, usize, u64, Option<u64>), (lk, lv): (&[u8], &[u8]), out: &mut Vec<u8>) -> bool {
        let Some((indexed, dyn_fp, path_fp)) = self.resolve_varied_dyn(is_path, nh, val_mask, (lk, lv)) else { return false };
        self.commit_miss_fps(dyn_fp, path_fp);
        let Some(ec) = self.enc_cache.as_deref() else { return false };
        Self::emit_varied_lit_or_idx(ec, ec.mru(), (woff, val_start, suf_start, wlen), indexed, lv, self.use_huffman, out);
        true
    }

    #[cold]
    #[inline(never)]
    fn emit_varied_lit_mid(&self, val_start: usize, suf_start: usize, wlen: usize, lv: &[u8], out: &mut Vec<u8>) -> bool {
        let Some(ec) = self.enc_cache.as_deref() else { return false };
        Self::emit_varied_lit_or_idx(ec, ec.mru(), (0, val_start, suf_start, wlen), None, lv, self.use_huffman, out);
        true
    }

    #[inline(always)]
    fn emit_varied_val_core(&mut self, (woff, val_start, hflags, suf_start, wlen, nh, val_mask): (usize, usize, u8, usize, usize, u64, Option<u64>), (lk, lv): (&[u8], &[u8]), flags: u8, out: &mut Vec<u8>) -> bool {
        if flags <= 1 || (hflags & EHF_STATIC_NON_INS) != 0 {
            return self.emit_varied_lit_mid(val_start, suf_start, wlen, lv, out);
        }
        (hflags & EHF_DYN_NON_INS) != 0 && self.hash_seed != 0 && self.try_emit_varied_dyn((hflags & EHF_PATH_NON_INS) != 0, (woff, val_start, suf_start, wlen, nh, val_mask), (lk, lv), out)
    }

    #[inline(never)]
    fn encode_into_varied_hit(&mut self, slot: usize, headers: &[(&[u8], &[u8])], hit: EncHit, out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        let Some(ec) = self.enc_cache.as_deref_mut() else {
            self.encode_slice_miss(EncSlice::Pairs(headers), None, out);
            return;
        };
        ec.touch_mru(slot);
        let sec = &ec.arena.slots[slot];
        if let EncHit::VariedPair(k1, k2) = hit {
            if self.try_emit_varied_pair(slot, headers, k1 as usize, k2 as usize, flags, out) {
                return;
            }
            self.encode_slice_miss(EncSlice::Pairs(headers), None, out);
            return;
        }
        if let EncHit::VariedVal(k) = hit {
            let k = k as usize;
            let is_tail = k + 1 == n;
            let (lk, lv) = headers[k];
            let (woff, val_start, hflags, suf_start, wlen, nh, val_mask) = ec.varied_slot_span(sec, k);
            if self.emit_varied_val_core((woff, val_start, hflags, suf_start, wlen, nh, val_mask), (lk, lv), flags, out) {
                return;
            }
            if is_tail && let Some(ec) = self.enc_cache.as_deref() {
                let sec = &ec.arena.slots[slot];
                out.extend_from_slice(&ec.slot_wire(sec)[..woff]);
                self.encode_tail_fallback(lk, lv, out);
                return;
            }
            self.encode_slice_miss(EncSlice::Pairs(headers), None, out);
            return;
        }
        let last_woff = sec.tail_woff as usize;
        out.extend_from_slice(&ec.slot_wire(sec)[..last_woff]);
        let (lk, lv) = headers[n - 1];
        self.encode_tail_fallback(lk, lv, out);
    }

    #[inline(never)]
    fn encode_into_other_slots(&mut self, headers: &[(&[u8], &[u8])], want_meta: u16, mru_hit: EncHit, out: &mut Vec<u8>) {
        let (flags, seed, dyn_gen) = (self.fast_flags, self.hash_seed, self.dyn_gen);
        let mut pre_sigs = None;
        if let Some(ec) = self.enc_cache.as_deref_mut() {
            let mru_idx = (ec.mru_slot as usize) & (CACHE_SLOTS - 1);
            let mut varied = match mru_hit {
                EncHit::Miss | EncHit::Exact => None,
                h => Some((mru_idx, h)),
            };
            let mru4 = ec.mru4;
            for &s in &mru4[1..] {
                if s == u8::MAX {
                    break;
                }
                let idx = (s as usize) & (CACHE_SLOTS - 1);
                if idx == mru_idx {
                    continue;
                }
                let ssec = &ec.arena.slots[idx];
                match Self::enc_sec_check(ec, ssec, headers, want_meta, dyn_gen) {
                    EncHit::Exact => {
                        push_slot_wire_fast(ec, ssec, ssec.wire_len as usize, out);
                        ec.touch_mru(idx);
                        return;
                    }
                    EncHit::Miss => {}
                    h if varied.is_none() => varied = Some((idx, h)),
                    _ => {}
                }
            }
            if ec.live_count_for(flags, dyn_gen) <= 4
                && let Some((slot, hit)) = varied
            {
                self.encode_into_varied_hit(slot, headers, hit, out);
                return;
            }
            let (sig, shape_sig) = pairs_sigs(headers, flags, seed);
            pre_sigs = Some((sig, shape_sig));
            if let Some(idx) = ec.probe_exact_set(sig, |ec, sec| sec.meta == want_meta && matches!(Self::enc_sec_check(ec, sec, headers, want_meta, dyn_gen), EncHit::Exact)) {
                let sec = &ec.arena.slots[idx];
                push_slot_wire_fast(ec, sec, sec.wire_len as usize, out);
                return;
            }
            if varied.is_none()
                && shape_sig != 0
                && let Some((idx, hit)) =
                    ec.find_shape_slot(shape_sig, mru_idx, |idx, sec| (sec.meta == want_meta).then(|| Self::enc_sec_check(ec, sec, headers, want_meta, dyn_gen)).filter(|h| !matches!(h, EncHit::Miss)).map(|h| (idx, h)))
            {
                if matches!(hit, EncHit::Exact) {
                    let sec = &ec.arena.slots[idx];
                    push_slot_wire_fast(ec, sec, sec.wire_len as usize, out);
                    ec.touch_mru(idx);
                    return;
                }
                varied = Some((idx, hit));
            }
            if let Some((slot, hit)) = varied {
                self.encode_into_varied_hit(slot, headers, hit, out);
                return;
            }
        }
        self.encode_slice_miss(EncSlice::Pairs(headers), pre_sigs, out);
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    #[inline]
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2 && n.wrapping_sub(1) < ENC_SEC_HDR_MAX {
            let Self { dyn_gen, enc_cache, use_huffman, last_dyn_name_miss_fp, .. } = self;
            if let Some(ec) = enc_cache.as_deref() {
                let mru_idx = (ec.mru_slot as usize) & (CACHE_SLOTS - 1);
                let sec = &ec.arena.slots[mru_idx];
                let want_meta = (n as u16) | ((flags as u16) << 8);
                let hit = Self::enc_sec_check(ec, sec, headers, want_meta, *dyn_gen);
                match hit {
                    EncHit::Exact => {
                        push_slot_wire_fast(ec, sec, sec.wire_len as usize, out);
                        return;
                    }
                    EncHit::VariedVal(_) | EncHit::VariedPair(_, _) | EncHit::VariedTail if ec.single_live(flags, *dyn_gen) => {
                        if let EncHit::VariedVal(k) = hit
                            && (k as usize) + 1 == n
                        {
                            let (lk, lv) = headers[n - 1];
                            if flags <= 1 || (sec.tail_hflags & EHF_STATIC_NON_INS) != 0 {
                                push_slot_wire_fast(ec, sec, sec.tail_val_start as usize, out);
                                encode_str_hpack_vec_fast(lv, *use_huffman, out);
                                return;
                            }
                            if (sec.tail_hflags & (EHF_DYN_NON_INS | EHF_PATH_NON_INS)) == EHF_DYN_NON_INS && sec.tail_name_hash != 0 {
                                let he64 = mix_val_hash(sec.tail_name_hash, lv);
                                let b = tail_val_bloom(he64);
                                if (sec.tail_dyn_val_mask & b) != b {
                                    let fp = pack_exact_fp(he64, lk.len(), lv.len());
                                    if fp != *last_dyn_name_miss_fp {
                                        *last_dyn_name_miss_fp = fp;
                                        push_slot_wire_fast(ec, sec, sec.tail_val_start as usize, out);
                                        encode_str_hpack_vec_fast(lv, *use_huffman, out);
                                        return;
                                    }
                                }
                            }
                        }
                        self.encode_into_varied_hit(mru_idx, headers, hit, out);
                        return;
                    }
                    _ if !ec.single_live(flags, *dyn_gen) => {
                        self.encode_into_other_slots(headers, want_meta, hit, out);
                        return;
                    }
                    _ => {}
                }
            }
        }
        self.encode_slice_miss(EncSlice::Pairs(headers), None, out);
    }

    /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
    #[inline]
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.encode_headers_with_modes(&[(name, value, mode)], out);
    }

    /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
    #[inline]
    pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        let mut pre_sigs = None;
        if self.pending_min_size.is_none() && self.fast_flags <= 2 && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX {
            match self.try_emit_cached_outbound_sink(OutboundHeaders::Modes(headers), out) {
                Ok(Ok(_)) => return,
                Ok(Err(ps)) => pre_sigs = ps.map(|(s, sh, _)| (s, sh)),
                Err(_) => {}
            }
        }
        self.encode_slice_miss(EncSlice::Modes(headers), pre_sigs, out);
    }

    #[inline]
    fn try_emit_cached_outbound_sink(&mut self, headers: OutboundHeaders<'_>, out: &mut dyn ByteSink) -> Result<OutboundSinkEmit, SinkOverflow> {
        let (flags, seed, dyn_gen) = (self.fast_flags, self.hash_seed, self.dyn_gen);
        let Some((found, pre_sigs)) = self.enc_cache.as_deref_mut().map(|ec| Self::probe_outbound_cache(ec, headers, 0, flags, dyn_gen, seed)) else {
            return Ok(Err(None));
        };
        let Some((slot, hit)) = found else {
            return Ok(Err(pre_sigs));
        };
        match hit {
            OutboundEncHit::Exact => {
                if let Some(ec) = self.enc_cache.as_deref() {
                    let wire = ec.slot_wire(&ec.arena.slots[slot]);
                    out.try_extend_from_slice(wire)?;
                    return Ok(Ok(wire.len()));
                }
                Ok(Err(pre_sigs))
            }
            OutboundEncHit::VariedVal(idx, lv) => {
                let start = out.len();
                if let Some((dyn_fp, path_fp)) = self.splice_varied_slot_into_sink(slot, idx, lv, out) {
                    self.commit_miss_fps(dyn_fp, path_fp);
                    return Ok(Ok(out.len() - start));
                }
                Ok(Err(pre_sigs))
            }
            OutboundEncHit::Miss => Ok(Err(pre_sigs)),
        }
    }

    /// Encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3), flushing any pending RFC 7541 §4.2 dynamic table size updates first.
    #[inline]
    pub fn encode_never_indexed(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        let _ = self.encode_never_indexed_into_sink(name, value, out);
    }

    #[inline]
    fn peek_pending_size_updates_into<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<(), SinkOverflow> {
        if let Some(m) = self.pending_min_size {
            prefixed_int::encode_into(m as u64, 5, 0x20, out)?;
            if let Some(f) = self.pending_final_size
                && f != m
            {
                prefixed_int::encode_into(f as u64, 5, 0x20, out)?;
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn with_tx_sink(&mut self, out: &mut dyn ByteSink, f: impl FnOnce(&mut Self, &mut HpackStageBuf, &mut dyn ByteSink) -> Result<(), SinkOverflow>) -> Result<usize, SinkOverflow> {
        let start = out.len();
        let mut staged = HpackStageBuf::new(0);
        if let Err(e) = self.peek_pending_size_updates_into(&mut staged).and_then(|()| f(self, &mut staged, out)) {
            out.truncate(start);
            return Err(e);
        }
        self.commit_pending_size_updates();
        Ok(out.len() - start)
    }

    /// Transactionally encodes a slice of `(name, value)` header pairs into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    #[inline(always)]
    pub fn encode_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_into_sink_dyn(headers, &mut as_dyn_sink(out))
    }

    #[inline(never)]
    fn encode_into_sink_dyn(&mut self, headers: &[(&[u8], &[u8])], out: &mut dyn ByteSink) -> Result<usize, SinkOverflow> {
        if self.pending_min_size.is_none()
            && let Some(wire) = self.find_cached_exact(headers)
        {
            out.try_extend_from_slice(wire)?;
            return Ok(wire.len());
        }
        self.with_tx_sink(out, |s, staged, out| s.encode_slice_into(EncSlice::Pairs(headers), !out.is_unbounded(), staged, out).map(|_| ()))
    }

    /// Transactionally encodes a single `(name, value)` header into any [`ByteSink`] using an explicit [`IndexingMode`], returning bytes written.
    #[inline(always)]
    pub fn encode_header_with_mode_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_headers_with_modes_into_sink_dyn(&[(name, value, mode)], &mut as_dyn_sink(out))
    }

    /// Transactionally encodes a slice of `(name, value, IndexingMode)` headers into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    #[inline(always)]
    pub fn encode_headers_with_modes_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_headers_with_modes_into_sink_dyn(headers, &mut as_dyn_sink(out))
    }

    #[inline(never)]
    fn encode_headers_with_modes_into_sink_dyn(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut dyn ByteSink) -> Result<usize, SinkOverflow> {
        if self.pending_min_size.is_none()
            && self.fast_flags <= 2
            && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Ok(n) = self.try_emit_cached_outbound_sink(OutboundHeaders::Modes(headers), out)?
        {
            return Ok(n);
        }
        self.with_tx_sink(out, |s, staged, out| {
            out.reserve(headers.len());
            s.encode_slice_into(EncSlice::Modes(headers), !out.is_unbounded(), staged, out).map(|_| ())
        })
    }

    /// Transactionally encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3) into any [`ByteSink`], returning bytes written.
    #[inline(always)]
    pub fn encode_never_indexed_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_headers_with_modes_into_sink_dyn(&[(name, value, IndexingMode::NeverIndexed)], &mut as_dyn_sink(out))
    }

    /// Encodes all entries of a [`marbhttp_header_secure::HeaderMap`] into `out`, lowercasing custom names and encoding sensitive entries as Never-Indexed (`0x10`).
    #[inline]
    pub fn encode_header_map(&mut self, headers: &marbhttp_header_secure::HeaderMap, out: &mut Vec<u8>) {
        let _ = self.encode_header_map_into_sink_dyn(headers, out);
    }

    /// Transactionally encodes all entries of a [`marbhttp_header_secure::HeaderMap`] into any [`ByteSink`], lowercasing custom names and encoding sensitive entries as Never-Indexed (`0x10`).
    #[inline(always)]
    pub fn encode_header_map_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &marbhttp_header_secure::HeaderMap, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_header_map_into_sink_dyn(headers, &mut as_dyn_sink(out))
    }

    #[inline(never)]
    fn encode_header_map_into_sink_dyn(&mut self, headers: &marbhttp_header_secure::HeaderMap, out: &mut dyn ByteSink) -> Result<usize, SinkOverflow> {
        let mut pre_sigs = None;
        if self.pending_min_size.is_none() && self.fast_flags <= 2 && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX {
            match self.try_emit_cached_outbound_sink(OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false }, out)? {
                Ok(n) => return Ok(n),
                Err(ps) => pre_sigs = ps,
            }
        }
        self.with_tx_sink(out, |s, staged, out| {
            let (allow_insert, all_lower, n) = (s.dynamic.max_size() > 0, headers._all_custom_names_lowercase(), headers.len());
            let seed = s.seed();
            let mut log = TxPendingLog::new(s.dynamic.size(), seed);
            let mut wmeta_small = [(0u16, 0u16, 0u8); 16];
            let mut wmeta_big = if n > 16 && n <= ENC_SEC_HDR_MAX { Some([(0u16, 0u16, 0u8); ENC_SEC_HDR_MAX]) } else { None };
            let wmeta: &mut [(u16, u16, u8)] = match wmeta_big.as_mut() {
                Some(b) => &mut b[..n],
                None => &mut wmeta_small[..n.min(16)],
            };
            let mut heap = Vec::new();
            let (base, mut has_sensitive) = (staged.len(), false);
            for (i, (name, value, known, sens)) in headers._iter_outbound().enumerate() {
                let mode = if sens { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
                let woff = staged.len() - base;
                let (val_pos, hflags) = if let Some(first_up) = first_custom_upper(name, known, all_lower) {
                    Self::with_lowered_name(name, first_up, &mut heap, |ln| -> Result<(usize, u8), SinkOverflow> {
                        let (_, ins, miss_fp, vp, hf) = s.encode_header_core(ln, value, mode, allow_insert, Some(&log), staged)?;
                        s.record_tx_outcome(None, ln, value, ins, miss_fp, &mut log);
                        Ok((vp, hf))
                    })?
                } else {
                    let (_, vp, hf) = s.encode_one_deferred(name, value, mode, allow_insert, &mut log, staged)?;
                    (vp, hf)
                };
                has_sensitive |= sens || (hflags & EHF_SENSITIVE) != 0;
                if i < wmeta.len() {
                    wmeta[i] = (woff as u16, val_pos.saturating_sub(base + woff) as u16, hflags);
                }
            }
            let bytes = staged.payload_from(0);
            out.try_extend_from_slice(bytes)?;
            if !log.is_no_mutation() {
                s.commit_tx_log(&log);
            } else if !has_sensitive && staged.is_inline() && s.pending_min_size.is_none() && s.fast_flags <= 2 && n.wrapping_sub(1) < ENC_SEC_HDR_MAX {
                let flags = s.fast_flags;
                s.maybe_cache_entries(OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false }, flags, bytes, wmeta, pre_sigs, None);
            }
            Ok(())
        })
    }
}
