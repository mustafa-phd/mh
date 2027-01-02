//! RFC 7541 HPACK encoder with O(1) seeded dynamic-table indexing, prefix/tail block caching, and single-pass Huffman compression.

use super::{
    check_or_insert_recent, ensure_seed, eq_bounded, eq_bounded_diff, fast_tail_hash, find_static, pack_exact_fp, static_name_at, static_name_hash,
    table::{DynIndex, DynamicTable},
    CACHE_RECENT_LEN, CACHE_SETS, CACHE_SLOTS, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_LEN,
};
use crate::{error::H2Error, outbound::OutboundHeaders};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    _swar::{has_ascii_upper, hash_bytes_wy},
    binary_http::{as_dyn_sink, copy_lower_ascii_swar, encode_string_prefixed, eq_bytes_swar, is_sensitive_header, should_skip_head_entry, IndexingMode, Lru4SectionArena},
    huffman::huffman_encode_into_slice,
    impl_default, prefixed_int,
    proto_shared::{pooled_kv_matches, validate_enc_sec_kv, EncSecArenaExt, EncSecSlot, EncSlotExtra, ValWireTable, ENC_SEC_HDR_MAX, VAL_WIRE_ENC_MAX, VAL_WIRE_MAX},
    trim_ows, ByteSink, SinkOverflow, SliceSink,
};
const ENC_SEC_WIRE_MAX: usize = 4096;
const ENC_POOL_MAX: usize = 12 * 1024;
const ENC_AUX_MAX: usize = CACHE_SLOTS * 8;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);
const EHF_STATIC_NON_INS: u8 = 1;
const EHF_DYN_NON_INS: u8 = 2;
const EHF_PATH_NON_INS: u8 = 4;
const EHF_SENSITIVE: u8 = 8;
const EHF_LONG: u8 = 128;
type PendingDynInsert = (Option<usize>, Option<usize>, u8);
type MissFp = (bool, u32);
type EncodeCoreOut = (bool, Option<PendingDynInsert>, Option<MissFp>, usize, u8);
#[inline]
fn encode_str_hpack_fast<S: ByteSink + ?Sized>(input: &[u8], use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
    let len = input.len();
    if len > 126 {
        return encode_string_prefixed(input, 7, 0x80, 0x00, use_huffman, out);
    }
    if use_huffman && len > 1 {
        let mut stack = [0u8; 128];
        if let Some(hl) = huffman_encode_into_slice(input, &mut stack[1..len]) {
            stack[0] = 0x80 | (hl as u8);
            return out.try_extend_from_slice(&stack[..1 + hl]);
        }
    }
    if !out.claim_is_zero_fill()
        && let Some(dst) = out.try_claim_slice(1 + len)
    {
        dst[0] = len as u8;
        dst[1..].copy_from_slice(input);
        return Ok(());
    }
    if out.is_unbounded() {
        out.reserve(1 + len);
    }
    out.try_push(len as u8)?;
    out.try_extend_from_slice(input)
}
#[inline(always)]
const fn tail_val_bloom(he: u64) -> u64 {
    (1u64 << ((he >> 58) as u32)) | (1u64 << (((he >> 52) & 63) as u32))
}
#[inline(always)]
fn miss_val_fp(fh: u64, value: &[u8]) -> u32 {
    let mut h = fh;
    if value.len() > 16 {
        let mid = (value.len() - 8) >> 1;
        let mw = u64::from_le_bytes([value[mid], value[mid + 1], value[mid + 2], value[mid + 3], value[mid + 4], value[mid + 5], value[mid + 6], value[mid + 7]]);
        h ^= mw.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    (((h >> 32) as u32) ^ (h as u32) ^ ((value.len() as u32) << 16)) | 1
}
#[inline(always)]
fn mix_kv_sig(h: u64, k: &[u8], v: &[u8]) -> u64 {
    hash_bytes_wy::<false>(v, hash_bytes_wy::<false>(k, h ^ ((k.len() as u64) << 32) ^ (v.len() as u64)))
}
#[inline]
fn pairs_sigs(headers: &[(&[u8], &[u8])], flags: u8, seed: u64) -> (u64, u64) {
    let mut h = seed ^ (((headers.len() as u64) << 8) | (flags as u64));
    let Some((&(lk, lv), init)) = headers.split_last() else { return (h | 1, h | 1) };
    for &(k, v) in init {
        h = mix_kv_sig(h, k, v);
    }
    let (admit, exact) = (hash_bytes_wy::<false>(lk, h ^ ((lk.len() as u64) << 32)) | 1, mix_kv_sig(h, lk, lv) | 1);
    (exact, if init.is_empty() { exact } else { admit })
}
#[inline(always)]
fn for_each_outbound_header<'a, E>(headers: OutboundHeaders<'a>, mut f: impl FnMut(&'a [u8], &'a [u8], IndexingMode, bool) -> Result<(), E>) -> Result<(), E> {
    match headers {
        OutboundHeaders::Pairs(hs) => hs.iter().try_for_each(|&(n, v)| f(n, v, IndexingMode::Indexed, false)),
        OutboundHeaders::Modes(hs) => hs.iter().try_for_each(|&(n, v, m)| f(n, v, m, false)),
        OutboundHeaders::Head { prefix, headers: hm, skip_host, skip_protocol } => {
            prefix.iter().try_for_each(|&(n, v)| f(n, v, IndexingMode::Indexed, false))?;
            let all_lower = hm._all_custom_names_lowercase();
            hm._iter_outbound()
                .filter(|&(n, _, known, _)| !should_skip_head_entry(skip_host, skip_protocol, n, known))
                .try_for_each(|(n, v, known, sens)| f(n, v, if sens { IndexingMode::NeverIndexed } else { IndexingMode::Indexed }, known.is_none() && !all_lower && has_ascii_upper(n)))
        }
    }
}
#[inline(always)]
fn lower_name<'a>(name: &'a [u8], needs_lower: bool, stack: &'a mut [u8; 256], heap: &'a mut Vec<u8>) -> &'a [u8] {
    if !needs_lower {
        return name;
    }
    let dst = if name.len() <= stack.len() { &mut stack[..name.len()] } else { (heap.resize(name.len(), 0), &mut heap[..name.len()]).1 };
    copy_lower_ascii_swar(dst, name);
    dst
}
#[inline(always)]
fn emit_indexed<S: ByteSink + ?Sized>(index: usize, out: &mut S) -> Result<(), SinkOverflow> {
    if index < 127 {
        out.try_push(0x80 | (index as u8))
    } else {
        prefixed_int::encode_into(index as u64, 7, 0x80, out)
    }
}
#[derive(Clone, Copy, Debug)]
struct HpackEncExtra {
    tmask: u64,
    dgen: u32,
    mask: u32,
    nl_vl: [u16; 9],
    meta: u16,
    twoff: u16,
    tnwlen: u8,
    tflags: u8,
}
impl EncSlotExtra for HpackEncExtra {
    const EMPTY: Self = Self { tmask: 0, dgen: 0, mask: 0, nl_vl: [0; 9], meta: 0, twoff: 0, tnwlen: 0, tflags: 0 };
}
type HpackEncSlot = EncSecSlot<HpackEncExtra>;
const _: () = assert!(core::mem::size_of::<HpackEncSlot>() == 64);
type EncArena = Lru4SectionArena<HpackEncSlot, u32, CACHE_SETS, CACHE_SLOTS>;
#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct EncCache {
    mru_slot: u8,
    arena: EncArena,
    recent_exact: [u16; CACHE_RECENT_LEN],
}
impl EncCache {
    #[inline(always)]
    fn push_wire(&self, sec: &HpackEncSlot, len: usize, out: &mut Vec<u8>) {
        let w = sec.wire_off as usize;
        out.extend_from_slice(&self.arena.buf[w..w + len]);
    }
    fn clear(&mut self) {
        self.arena.clear_all(true);
        (self.mru_slot, _) = (0, self.recent_exact.fill(0));
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EncHit {
    Miss,
    Exact,
    VariedTailVal,
}
#[derive(Clone, Copy)]
pub(crate) struct SetProbeResult {
    pub(crate) hit: Option<(usize, u64)>,
    pub(crate) sigs: Option<(u64, u64)>,
}
#[derive(Clone, Copy)]
pub(crate) struct VariedTailFastCheck {
    pub(crate) fp_update: Option<(usize, u32)>,
    pub(crate) hash: Option<u64>,
}
#[derive(Clone, Copy)]
struct TxPending<'a> {
    name: &'a [u8],
    value: &'a [u8],
    owned: (u32, u32),
    hn_opt: Option<usize>,
    he_opt: Option<usize>,
    static_idx: u8,
    entry_size: usize,
}
#[derive(Default)]
pub(crate) struct TxPendingLog<'a> {
    entries: Vec<TxPending<'a>>,
    owned_names: Vec<u8>,
    live_start: usize,
    virt_size: usize,
    virt_dropped: usize,
    cleared_real: bool,
    pending_miss_fp: [Option<u32>; 2],
    pub(crate) has_sensitive: bool,
    pub(crate) has_crumbled_cookie: bool,
    pub(crate) tail_meta: (u16, u16, u8),
}
impl<'a> TxPendingLog<'a> {
    fn name_of<'b>(&'b self, p: &TxPending<'b>) -> &'b [u8] {
        if p.owned.0 == u32::MAX {
            p.name
        } else {
            &self.owned_names[p.owned.0 as usize..(p.owned.0 + p.owned.1) as usize]
        }
    }
    fn find_entry(&self, name: &[u8], value: Option<&[u8]>) -> Option<usize> {
        let len = self.entries.len();
        (self.live_start..len).rev().find_map(|i| {
            let (p, pn) = (self.entries[i], self.name_of(&self.entries[i]));
            (pn.len() == name.len() && value.is_none_or(|v| p.value.len() == v.len() && eq_bytes_swar(p.value, v)) && eq_bytes_swar(pn, name)).then(|| STATIC_LEN + 1 + (len - 1 - i))
        })
    }
    fn push(&mut self, dynamic: &DynamicTable, p: TxPending<'a>) {
        let max_sz = dynamic.max_size();
        if max_sz == 0 || p.entry_size > max_sz {
            if max_sz > 0 {
                (self.cleared_real, self.virt_dropped, self.live_start, self.virt_size) = (true, dynamic.len(), self.entries.len(), 0);
            }
            return;
        }
        let target = max_sz - p.entry_size;
        while self.virt_size > target && self.virt_dropped < dynamic.len() {
            (self.virt_size, self.virt_dropped) = (self.virt_size.saturating_sub(dynamic.arena.get_oldest_meta(self.virt_dropped).map_or(0, |e| e.size())), self.virt_dropped + 1);
        }
        self.cleared_real |= self.virt_dropped == dynamic.len() && !dynamic.is_empty();
        while self.virt_size > target && self.live_start < self.entries.len() {
            (self.virt_size, self.live_start) = (self.virt_size.saturating_sub(self.entries[self.live_start].entry_size), self.live_start + 1);
        }
        (self.virt_size, _) = (self.virt_size + p.entry_size, self.entries.push(p));
    }
}
type DynValBloom = [u64; 32];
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
    last_miss_fp: [u32; 2],
    use_huffman: bool,
    has_dyn_path: bool,
    fast_flags: u8,
    announced_size: usize,
    pending_size: Option<(usize, usize)>,
    enc_cache: Option<Box<EncCache>>,
    val_cache: Option<Box<ValWireTable>>,
    dyn_val_bloom: Option<Box<DynValBloom>>,
}
impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));
impl HpackEncoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table.";
        #[inline] const use_huffman(&self) -> bool => self.use_huffman, "Returns whether automatic Huffman encoding is enabled for string literals.";
    }
    /// Creates a new HPACK encoder with the given dynamic table size and Huffman compression enabled.
    pub const fn new(max_table_size: usize) -> Self {
        let dynamic = DynamicTable::new(max_table_size);
        let exact_slots = DynIndex::new();
        let name_slots = DynIndex::new();
        let (hash_seed, dyn_gen, last_miss_fp, use_huffman, has_dyn_path, fast_flags, announced_size, pending_size) = (0, 0, [0; 2], true, false, if max_table_size == 0 { 1 } else { 3 }, max_table_size, None);
        let enc_cache = None;
        let val_cache = None;
        let dyn_val_bloom = None;
        Self { dynamic, exact_slots, name_slots, hash_seed, dyn_gen, last_miss_fp, use_huffman, has_dyn_path, fast_flags, announced_size, pending_size, enc_cache, val_cache, dyn_val_bloom }
    }
    /// Creates a new HPACK encoder with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`].
    pub const fn with_seed(max_table_size: usize, seed: u64) -> Self {
        let mut s = Self::new(max_table_size);
        s.hash_seed = seed | 1;
        s
    }
    fn sync_fast_flags(&mut self) {
        self.fast_flags = if self.pending_size.is_none() && self.dynamic.max_size() == 0 { u8::from(self.use_huffman) } else { 2 + u8::from(self.pending_size.is_some() || self.dynamic.is_empty()) };
    }
    #[inline(always)]
    fn seed(&mut self) -> u64 {
        ensure_seed(&mut self.hash_seed)
    }
    /// Enables or disables automatic Huffman encoding of string literals.
    pub fn set_use_huffman(&mut self, use_huffman: bool) {
        if self.use_huffman != use_huffman {
            (self.use_huffman, self.dyn_gen) = (use_huffman, self.dyn_gen.wrapping_add(1));
            if let Some(ec) = self.enc_cache.as_deref_mut() {
                ec.clear();
            }
            self.sync_fast_flags();
        }
    }
    /// Updates the encoder's dynamic table maximum size and queues RFC 7541 §4.2 size update(s) for the next block.
    pub fn set_max_table_size(&mut self, new_max: usize) {
        if new_max != self.dynamic.max_size() || new_max < self.announced_size || self.pending_size.is_some() {
            self.queue_size_update(new_max);
        }
    }
    #[cold]
    #[inline(never)]
    fn clear_dyn_indices(&mut self) {
        (self.has_dyn_path, self.last_miss_fp) = (false, [0; 2]);
        self.exact_slots.clear();
        self.name_slots.clear();
        if let Some(b) = self.dyn_val_bloom.as_deref_mut() {
            *b = [0; 32];
        }
        if let Some(ec) = self.enc_cache.as_deref_mut() {
            ec.clear();
        }
    }
    pub(crate) fn queue_size_update(&mut self, new_max: usize) {
        (self.dyn_gen, _) = (self.dyn_gen.wrapping_add(1), self.dynamic.set_max_size(new_max));
        if self.dynamic.is_empty() {
            self.clear_dyn_indices()
        } else {
            self.last_miss_fp = [0; 2]
        }
        (self.pending_size, self.fast_flags) = (Some((self.pending_size.map_or(new_max, |(m, _)| m.min(new_max)), new_max)), 3);
    }
    pub(crate) fn commit_pending_size_updates(&mut self) {
        if let Some((_, f)) = self.pending_size.take() {
            (self.announced_size, _) = (f, self.sync_fast_flags());
        }
    }
    #[cold]
    #[inline(never)]
    fn enc_sec_check_long(ec: &EncCache, sec: &HpackEncSlot, headers: &[(&[u8], &[u8])]) -> EncHit {
        [EncHit::Miss, EncHit::Exact][usize::from(ec.arena.kv_matches(sec, headers))]
    }
    #[inline(always)]
    fn step_kv<'a>(rest: &'a [u8], (k, v): (&[u8], &[u8]), lnv: u16, diff: &mut u64) -> Option<&'a [u8]> {
        let (nl, vl) = (k.len(), v.len());
        if ((nl ^ ((lnv & 0xFF) as usize)) | (vl ^ ((lnv >> 8) as usize))) != 0 {
            return None;
        }
        let (kv, tail) = rest.split_at_checked(nl + vl)?;
        *diff |= eq_bounded_diff::<4, 16>(&kv[..nl], k) | eq_bounded_diff::<0, 64>(&kv[nl..], v);
        Some(tail)
    }
    #[inline(always)]
    fn check_prefix_8<'a>(mut rest: &'a [u8], h: &[(&[u8], &[u8]); 8], nl_vl: &[u16; 9]) -> Option<&'a [u8]> {
        let mut diff = 0u64;
        rest = Self::step_kv(rest, h[0], nl_vl[0], &mut diff)?;
        rest = Self::step_kv(rest, h[1], nl_vl[1], &mut diff)?;
        rest = Self::step_kv(rest, h[2], nl_vl[2], &mut diff)?;
        rest = Self::step_kv(rest, h[3], nl_vl[3], &mut diff)?;
        rest = Self::step_kv(rest, h[4], nl_vl[4], &mut diff)?;
        rest = Self::step_kv(rest, h[5], nl_vl[5], &mut diff)?;
        rest = Self::step_kv(rest, h[6], nl_vl[6], &mut diff)?;
        rest = Self::step_kv(rest, h[7], nl_vl[7], &mut diff)?;
        (diff == 0).then_some(rest)
    }
    #[cold]
    #[inline(never)]
    fn check_prefix_n<'a>(mut rest: &'a [u8], headers: &[(&[u8], &[u8])], nl_vl: &[u16; 9]) -> Option<&'a [u8]> {
        let mut diff = 0u64;
        for (&kv, &lnv) in headers.iter().zip(nl_vl) {
            rest = Self::step_kv(rest, kv, lnv, &mut diff)?;
        }
        (diff == 0).then_some(rest)
    }
    #[inline(always)]
    fn enc_sec_check(ec: &EncCache, sec: &HpackEncSlot, headers: &[(&[u8], &[u8])], want_meta: u16, dyn_gen: u32) -> EncHit {
        let (ex, n) = (&sec.extra, headers.len());
        if !sec.valid || (((ex.meta ^ want_meta) as u32) | ((ex.dgen ^ dyn_gen) & ex.mask)) != 0 {
            return EncHit::Miss;
        }
        if (ex.tflags & EHF_LONG) != 0 {
            return Self::enc_sec_check_long(ec, sec, headers);
        }
        if n == 0 || n > 9 {
            return EncHit::Miss;
        }
        let Some(rest) = ec.arena.buf.get(sec.kv_off as usize..sec.wire_off as usize) else { return EncHit::Miss };
        let prefix_n = n - 1;
        let Some(rest) = (if let (Some(h8), 8) = (headers.first_chunk::<8>(), prefix_n) { Self::check_prefix_8(rest, h8, &ex.nl_vl) } else { Self::check_prefix_n(rest, &headers[..prefix_n], &ex.nl_vl) }) else {
            return EncHit::Miss;
        };
        let (lnv, (lk, lv)) = (ex.nl_vl[prefix_n], headers[prefix_n]);
        let (lnl, lvl, kn) = ((lnv & 0xFF) as usize, (lnv >> 8) as usize, lk.len());
        if kn == lnl
            && kn + lvl == rest.len()
            && let Some((rk, val)) = rest.split_at_checked(kn)
            && eq_bounded::<4, 16>(rk, lk)
        {
            let vn = lv.len();
            if vn == val.len() && (vn == 0 || lv[vn - 1] == val[vn - 1]) && eq_bounded::<0, 64>(val, lv) {
                return EncHit::Exact;
            }
            if ex.tnwlen != 0 {
                return EncHit::VariedTailVal;
            }
        }
        EncHit::Miss
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn maybe_cache_pairs_slot(&mut self, headers: &[(&[u8], &[u8])], flags: u8, wire: &[u8], (twoff, tail_nwlen, tflags): (u16, u16, u8), pre_sigs: Option<(u64, u64)>) -> Option<(usize, u64)> {
        let (total_bytes, _, hs) = validate_enc_sec_kv(headers, wire, ENC_SEC_WIRE_MAX)?;
        let hash_seed = self.seed();
        let (sig, admit_sig) = pre_sigs.unwrap_or_else(|| pairs_sigs(headers, flags, hash_seed));
        let ec = crate::get_or_alloc_boxed(&mut self.enc_cache, || EncCache { mru_slot: 0, arena: Lru4SectionArena::new(), recent_exact: [0; CACHE_RECENT_LEN] });
        if !check_or_insert_recent(&mut ec.recent_exact, admit_sig) {
            return None;
        }
        let n = headers.len();
        let tail_nh = match tflags {
            f if (f & EHF_DYN_NON_INS) == 0 => 0,
            f if (f & EHF_PATH_NON_INS) != 0 => static_name_hash(hash_seed, 4),
            _ => hash_bytes_wy::<false>(headers[n - 1].0, hash_seed),
        };
        let tmask = if (flags & 2) != 0 && tail_nh != 0 { self.dyn_val_bloom.as_deref().map_or(0, |b| b[(tail_nh as usize) & 31]) } else { 0 };
        let mut nl_vl = [0u16; 9];
        let long = n > 9
            || headers.iter().enumerate().any(|(i, &(k, v))| {
                !(4..=16).contains(&k.len()) || v.len() > 64 || {
                    nl_vl[i] = (k.len() as u16) | ((v.len() as u16) << 8);
                    false
                }
            });
        let (set, victim) = (EncArena::set_of(sig), ec.arena.victim_idx(EncArena::set_of(sig)));
        let (dgen, mask) = if (flags & 2) != 0 { (self.dyn_gen as u32, u32::MAX) } else { (0, 0) };
        let tnwlen = u8::try_from(tail_nwlen).unwrap_or(0);
        let extra = HpackEncExtra { tmask, dgen, mask, nl_vl, meta: (n as u16) | ((flags as u16) << 8), twoff, tnwlen, tflags: tflags | if long { EHF_LONG } else { 0 } };
        if ec.arena.pack_enc_slot((set, victim, None, sig), headers, (&[0; 3], 0, wire), extra, (total_bytes - hs, ENC_POOL_MAX, ENC_AUX_MAX)) {
            ec.mru_slot = victim as u8;
            return Some((victim, sig));
        }
        None
    }
    #[cold]
    #[inline(never)]
    fn maybe_cache_pairs(&mut self, headers: &[(&[u8], &[u8])], flags: u8, wire: &[u8], tail_meta: (u16, u16, u8), pre_sigs: Option<(u64, u64)>) {
        let _ = self.maybe_cache_pairs_slot(headers, flags, wire, tail_meta, pre_sigs);
    }
    #[inline(always)]
    pub(crate) const fn fast_flags(&self) -> u8 {
        self.fast_flags
    }
    #[inline(always)]
    pub(crate) const fn dyn_gen(&self) -> u64 {
        self.dyn_gen
    }
    #[inline(always)]
    pub(crate) fn probe_cached_pairs_mru(&self, headers: &[(&[u8], &[u8])]) -> Option<(usize, u64, EncHit)> {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2
            && n.wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(ec) = self.enc_cache.as_deref()
        {
            let slot = (ec.mru_slot as usize) & (CACHE_SLOTS - 1);
            let sec = &ec.arena.slots[slot];
            let hit = Self::enc_sec_check(ec, sec, headers, (n as u16) | ((flags as u16) << 8), self.dyn_gen as u32);
            if hit != EncHit::Miss {
                return Some((slot, sec.sig, hit));
            }
        }
        None
    }
    #[inline(never)]
    pub(crate) fn probe_cached_pairs_set(&mut self, headers: &[(&[u8], &[u8])]) -> SetProbeResult {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2 && n.wrapping_sub(1) < ENC_SEC_HDR_MAX && self.enc_cache.is_some() {
            let (seed, dyn_gen) = (self.hash_seed, self.dyn_gen as u32);
            if let Some(ec) = self.enc_cache.as_deref_mut() {
                let sigs = pairs_sigs(headers, flags, seed);
                let want_meta = (n as u16) | ((flags as u16) << 8);
                if let Some(idx) = ec.arena.probe_set_promote(sigs.0, |_, s, buf, aux| {
                    s.valid
                        && s.sig == sigs.0
                        && s.extra.meta == want_meta
                        && ((s.extra.dgen ^ dyn_gen) & s.extra.mask) == 0
                        && pooled_kv_matches(buf, aux, (s.kv_off as usize, s.wire_off as usize, s.meta_off as usize), headers)
                }) {
                    ec.mru_slot = idx as u8;
                    return SetProbeResult { hit: Some((idx, ec.arena.slots[idx].sig)), sigs: Some(sigs) };
                }
                return SetProbeResult { hit: None, sigs: Some(sigs) };
            }
        }
        SetProbeResult { hit: None, sigs: None }
    }
    #[inline(always)]
    pub(crate) fn cached_wire_slice(&self, slot: usize) -> Option<&[u8]> {
        let ec = self.enc_cache.as_deref()?;
        let sec = &ec.arena.slots[slot & (CACHE_SLOTS - 1)];
        let w = sec.wire_off as usize;
        ec.arena.buf.get(w..w + sec.wire_len as usize)
    }
    #[inline(always)]
    pub(crate) fn cached_prefix_wire_slice(&self, slot: usize) -> Option<&[u8]> {
        let ec = self.enc_cache.as_deref()?;
        let sec = &ec.arena.slots[slot & (CACHE_SLOTS - 1)];
        let (w, plen) = (sec.wire_off as usize, (sec.extra.twoff as usize) + (sec.extra.tnwlen as usize));
        ec.arena.buf.get(w..w + plen)
    }
    #[inline]
    pub(crate) fn check_varied_tail_fast(&self, slot: usize, lv: &[u8]) -> Option<VariedTailFastCheck> {
        let ec = self.enc_cache.as_deref()?;
        let sec = &ec.arena.slots[slot & (CACHE_SLOTS - 1)];
        if self.fast_flags <= 1 || (sec.extra.tflags & EHF_STATIC_NON_INS) != 0 {
            return Some(VariedTailFastCheck { fp_update: None, hash: None });
        }
        if (sec.extra.tflags & EHF_DYN_NON_INS) != 0 {
            let fh = fast_tail_hash(lv, self.hash_seed);
            let b = tail_val_bloom(fh);
            if (sec.extra.tmask & b) != b {
                let (fp_slot, fp) = (usize::from((sec.extra.tflags & EHF_PATH_NON_INS) != 0), miss_val_fp(fh, lv));
                if fp != self.last_miss_fp[fp_slot] {
                    return Some(VariedTailFastCheck { fp_update: Some((fp_slot, fp)), hash: Some(fh) });
                }
            }
        }
        None
    }
    #[inline]
    pub(crate) fn encode_varied_tail_val_stack(&mut self, lv: &[u8], fh_opt: Option<u64>, vbuf: &mut [u8; 128]) -> Option<usize> {
        if lv.len().wrapping_sub(1) < VAL_WIRE_MAX {
            let fh = fh_opt.unwrap_or_else(|| fast_tail_hash(lv, self.hash_seed));
            let mut vpos = 0;
            if ValWireTable::push_val_hashed(&mut self.val_cache, fh.rotate_right(32), vbuf, &mut vpos, lv, self.use_huffman) {
                return Some(vpos);
            }
        }
        if lv.len() <= 126 {
            let mut sink = SliceSink::new(vbuf);
            if encode_str_hpack_fast(lv, self.use_huffman, &mut sink).is_ok() {
                return Some(sink.len());
            }
        }
        None
    }
    #[inline(always)]
    pub(crate) fn commit_varied_tail_fp(&mut self, fp_update: Option<(usize, u32)>) {
        if let Some((slot, fp)) = fp_update {
            self.last_miss_fp[slot] = fp;
        }
    }
    #[inline(always)]
    pub(crate) fn encode_tail_str_into(&self, lv: &[u8], out: &mut Vec<u8>) {
        let _ = encode_str_hpack_fast(lv, self.use_huffman, out);
    }
    #[inline(always)]
    fn find_dyn_entry(&self, idx: &DynIndex, hash: usize, want_fp: u32, query: (u8, &[u8], Option<&[u8]>)) -> Option<usize> {
        (!idx.slots.is_empty()).then_some(())?;
        let (buf, (entries, head, count)) = (self.dynamic.arena.buffer(), self.dynamic.arena.entry_ring_parts());
        let (emask, dropped, inserted) = (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32);
        idx.find(hash, want_fp, |tag| {
            let rel = tag.wrapping_sub(1).wrapping_sub(dropped) as usize;
            if rel >= count {
                return None;
            }
            let e = entries[head.wrapping_add(rel) & emask];
            let (off, enlen, evlen) = (e.off as usize, e.name_len as usize, e.val_len as usize);
            let hit = match query.2 {
                Some(val) if query.0 != 0 => e.meta == query.0 && evlen == val.len() && eq_bytes_swar(&buf[off + enlen..off + enlen + evlen], val),
                Some(val) => enlen == query.1.len() && evlen == val.len() && eq_bytes_swar(&buf[off + enlen..off + enlen + evlen], val) && eq_bytes_swar(&buf[off..off + enlen], query.1),
                None => e.meta == 0 && enlen == query.1.len() && eq_bytes_swar(&buf[off..off + enlen], query.1),
            };
            hit.then(|| STATIC_LEN + 1 + (inserted.wrapping_sub(tag)) as usize)
        })
    }
    #[inline(always)]
    fn find_tx_or_dyn_name(&self, name: &[u8], hn64: Option<u64>, live_real: usize, live_pending: usize, tx: Option<&TxPendingLog<'_>>) -> usize {
        tx.and_then(|t| t.find_entry(name, None))
            .or_else(|| {
                (live_real > 0 && !self.name_slots.slots.is_empty()).then(|| {
                    let hn = hn64.unwrap_or_else(|| hash_bytes_wy::<false>(name, self.hash_seed)) as usize;
                    self.find_dyn_entry(&self.name_slots, hn, hn as u32, (0, name, None)).filter(|&i| i - STATIC_LEN - 1 < live_real).map(|i| i + live_pending)
                })?
            })
            .unwrap_or(0)
    }
    #[inline]
    fn try_emit_tx_or_dyn_exact<S: ByteSink + ?Sized>(
        &self, (name, value): (&[u8], &[u8]), static_idx: u8, hn64: Option<u64>, (live_real, live_pending): (usize, usize), tx: Option<&TxPendingLog<'_>>, out: &mut S,
    ) -> Result<(bool, Option<usize>), SinkOverflow> {
        if let Some(pidx) = tx.and_then(|t| t.find_entry(name, Some(value))) {
            return emit_indexed(pidx, out).map(|()| (true, None));
        }
        if live_real == 0 || self.exact_slots.slots.is_empty() || (name.len() | value.len()) > u16::MAX as usize {
            return Ok((false, None));
        }
        let hn = if static_idx != 0 { static_name_hash(self.hash_seed, static_idx as usize) } else { hn64.unwrap_or_else(|| hash_bytes_wy::<false>(name, self.hash_seed)) };
        let he64 = hash_bytes_wy::<false>(value, hn);
        let fp = pack_exact_fp(he64, name.len(), value.len());
        if let Some(didx) = self.find_dyn_entry(&self.exact_slots, he64 as usize, fp, (static_idx, name, Some(value)))
            && didx - STATIC_LEN - 1 < live_real
        {
            return emit_indexed(didx + live_pending, out).map(|()| (true, None));
        }
        Ok((false, Some(he64 as usize)))
    }
    #[inline(never)]
    fn encode_header_core<S: ByteSink + ?Sized>(&self, name: &[u8], value: &[u8], mode: IndexingMode, allow_insert: bool, tx: Option<&TxPendingLog<'_>>, out: &mut S) -> Result<EncodeCoreOut, SinkOverflow> {
        let live_pending = tx.map_or(0, |t| t.entries.len() - t.live_start);
        let live_real = tx.map_or(self.dynamic.len(), |t| if t.cleared_real { 0 } else { self.dynamic.len().saturating_sub(t.virt_dropped) });
        let static_match = find_static(name, value);
        let (name_idx, sens, can_index, ins, miss_fp, hflags) = if mode != IndexingMode::Indexed {
            let sens = mode == IndexingMode::NeverIndexed || is_sensitive_header(name);
            let nidx = static_match.map(|(i, _)| i).unwrap_or_else(|| self.find_tx_or_dyn_name(name, None, live_real, live_pending, tx));
            (nidx, sens, false, None, None, if sens { EHF_STATIC_NON_INS | EHF_SENSITIVE } else { EHF_STATIC_NON_INS })
        } else {
            let static_idx = match static_match {
                Some((idx, true)) => return out.try_push(0x80 | (idx as u8)).map(|()| (true, None, None, 0, 0)),
                Some((idx, false)) => idx as u8,
                None => 0,
            };
            let (sens, mut vol) = if static_idx != 0 { (((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0, ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0) } else { (is_sensitive_header(name), false) };
            let hn64 = (static_idx == 0 && self.hash_seed != 0 && live_real > 0 && (!self.exact_slots.slots.is_empty() || !self.name_slots.slots.is_empty())).then(|| hash_bytes_wy::<false>(name, self.hash_seed));
            let he_opt = match (!sens && !vol).then(|| self.try_emit_tx_or_dyn_exact((name, value), static_idx, hn64, (live_real, live_pending), tx, out)).transpose()? {
                Some((true, _)) => return Ok((true, None, None, 0, 0)),
                Some((false, he)) => he,
                None => None,
            };
            let (name_idx, hn_opt) = if static_idx != 0 { (static_idx as usize, Some(0usize)) } else { (self.find_tx_or_dyn_name(name, hn64, live_real, live_pending, tx), hn64.map(|h| h as usize)) };
            let mut miss_fp = None;
            if !sens && !vol && ((static_idx == 4 && self.has_dyn_path) || (static_idx == 0 && name_idx > STATIC_LEN)) && he_opt.is_some() {
                let (slot, fp) = (usize::from(static_idx == 4), miss_val_fp(fast_tail_hash(value, self.hash_seed), value));
                if fp != tx.and_then(|t| t.pending_miss_fp[slot]).unwrap_or(self.last_miss_fp[slot]) {
                    (vol, miss_fp) = (true, Some((static_idx == 4, fp)));
                }
            }
            let max_sz = self.dynamic.max_size();
            let can_index = allow_insert && max_sz > 0 && !sens && !vol && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
            let hflags = match (can_index, sens) {
                (true, _) => 0,
                (_, true) => EHF_STATIC_NON_INS | EHF_SENSITIVE,
                _ if max_sz == 0 || (static_idx != 0 && static_idx != 4) => EHF_STATIC_NON_INS,
                _ if static_idx == 4 => EHF_PATH_NON_INS | EHF_DYN_NON_INS,
                _ if name_idx > STATIC_LEN => EHF_DYN_NON_INS,
                _ => 0,
            };
            (name_idx, sens, can_index, can_index.then_some((hn_opt, he_opt, static_idx)), miss_fp, hflags)
        };
        let (pb, pm) = if sens {
            (4, 0x10)
        } else if !can_index {
            (4, 0x00)
        } else {
            (6, 0x40)
        };
        prefixed_int::encode_into(name_idx as u64, pb, pm, out)?;
        if name_idx == 0 {
            encode_str_hpack_fast(name, self.use_huffman, out)?;
        }
        let val_pos = if hflags != 0 { out.len() } else { 0 };
        encode_str_hpack_fast(value, self.use_huffman, out)?;
        Ok((false, ins, miss_fp, val_pos, hflags))
    }
    #[inline]
    fn commit_insert(&mut self, name: &[u8], value: &[u8], hn_opt: Option<usize>, he_opt: Option<usize>, static_idx: u8) {
        if static_idx == 0 || static_idx == 4 {
            self.last_miss_fp[usize::from(static_idx == 4)] = 0;
        }
        let seed = self.seed();
        let hn = if static_idx != 0 { 0 } else { hn_opt.unwrap_or_else(|| hash_bytes_wy::<false>(name, seed) as usize) };
        let he = he_opt.unwrap_or_else(|| hash_bytes_wy::<false>(value, if static_idx != 0 { static_name_hash(seed, static_idx as usize) } else { hn as u64 }) as usize);
        self.insert_dyn(hn, he, static_idx, name, value);
    }
    pub(crate) fn commit_tx_log(&mut self, log: &TxPendingLog<'_>) {
        if log.cleared_real {
            self.dynamic.arena.clear();
            self.clear_dyn_indices();
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.sync_fast_flags();
        }
        for p in &log.entries[log.live_start..] {
            self.commit_insert(log.name_of(p), p.value, p.hn_opt, p.he_opt, p.static_idx);
        }
        for (dst, src) in self.last_miss_fp.iter_mut().zip(log.pending_miss_fp) {
            *dst = src.unwrap_or(*dst);
        }
    }
    #[cold]
    #[inline(never)]
    fn encode_field_deferred_lower<'a, S: ByteSink + ?Sized, E: From<SinkOverflow>>(
        &self, (name, value): (&'a [u8], &'a [u8]), (mode, allow_insert): (IndexingMode, bool), log: &mut TxPendingLog<'a>, heap: &mut Vec<u8>, out: &mut S, mut on_name: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(bool, usize, u8), E> {
        let mut stack = [0u8; 256];
        let owned_n = lower_name(name, true, &mut stack, heap);
        self.encode_field_deferred_inner((name, owned_n, value), (mode, true, allow_insert), log, out, &mut on_name)
    }
    #[inline(always)]
    fn encode_field_deferred_inner<'a, S: ByteSink + ?Sized, E: From<SinkOverflow>>(
        &self, (orig_name, owned_n, value): (&'a [u8], &[u8], &'a [u8]), (mode, needs_lower, allow_insert): (IndexingMode, bool, bool), log: &mut TxPendingLog<'a>, out: &mut S,
        on_name: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(bool, usize, u8), E> {
        on_name(owned_n)?;
        let (idx, ins, miss_fp, val_pos, hflags) = self.encode_header_core(owned_n, value, mode, allow_insert, Some(log), out)?;
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            if static_idx == 0 || static_idx == 4 {
                log.pending_miss_fp[usize::from(static_idx == 4)] = Some(0);
            }
            let (name, owned) = if !needs_lower {
                (orig_name, (u32::MAX, 0))
            } else if static_idx != 0 {
                (static_name_at(static_idx as usize), (u32::MAX, 0))
            } else {
                let off = log.owned_names.len() as u32;
                log.owned_names.extend_from_slice(owned_n);
                (b"".as_slice(), (off, owned_n.len() as u32))
            };
            log.push(&self.dynamic, TxPending { name, value, owned, hn_opt, he_opt, static_idx, entry_size: owned_n.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) });
        } else if let Some((is_path, fp)) = miss_fp {
            log.pending_miss_fp[usize::from(is_path)] = Some(fp);
        }
        Ok((idx, val_pos, hflags))
    }
    #[inline]
    fn encode_field_deferred<'a, S: ByteSink + ?Sized, E: From<SinkOverflow>>(
        &self, (name, value): (&'a [u8], &'a [u8]), (mode, needs_lower, allow_insert): (IndexingMode, bool, bool), log: &mut TxPendingLog<'a>, heap: &mut Vec<u8>, out: &mut S,
        mut on_name: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(bool, usize, u8), E> {
        if needs_lower {
            return self.encode_field_deferred_lower((name, value), (mode, allow_insert), log, heap, out, on_name);
        }
        self.encode_field_deferred_inner((name, name, value), (mode, false, allow_insert), log, out, &mut on_name)
    }
    #[inline]
    fn encode_one_immediate<S: ByteSink + ?Sized>(&mut self, n: &[u8], v: &[u8], mode: IndexingMode, allow_insert: bool, out: &mut S) -> Result<(bool, usize, u8), SinkOverflow> {
        let (indexed, ins, miss_fp, val_pos, hflags) = self.encode_header_core(n, v, mode, allow_insert, None, out)?;
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            self.commit_insert(n, v, hn_opt, he_opt, static_idx);
        } else if let Some((is_path, fp)) = miss_fp {
            self.last_miss_fp[usize::from(is_path)] = fp;
        }
        Ok((indexed, val_pos, hflags))
    }
    #[inline(never)]
    pub(crate) fn encode_validated_deferred<'a>(
        &mut self, headers: OutboundHeaders<'a>, val: &mut crate::outbound::H2OutboundValidator<'a, '_>, crumble_cookies: bool, out: &mut Vec<u8>,
    ) -> Result<TxPendingLog<'a>, H2Error> {
        let (_, _) = (self.peek_pending_size_updates_into(out), self.seed());
        let (start, allow_insert, mut log, mut heap) = (out.len(), self.dynamic.max_size() > 0, TxPendingLog { virt_size: self.dynamic.size(), ..Default::default() }, Vec::new());
        let n_est = match headers {
            OutboundHeaders::Pairs(h) => h.len(),
            OutboundHeaders::Modes(h) => h.len(),
            OutboundHeaders::Head { prefix, headers: hm, .. } => prefix.len() + hm.len(),
        };
        let n_pairs = match headers {
            OutboundHeaders::Pairs(h) => h.len(),
            _ => 0,
        };
        let mut idx = 0usize;
        out.reserve(n_est + usize::from(crumble_cookies) * 4);
        for_each_outbound_header(headers, |name, value, mode, needs_lower| -> Result<(), H2Error> {
            let woff = out.len() - start;
            if crumble_cookies && (name == b"cookie" || (needs_lower && name.eq_ignore_ascii_case(b"cookie"))) && value.contains(&b';') {
                ensure!(crate::conn::is_valid_h2_field_value(value), H2Error::InvalidHeaderValue);
                log.has_crumbled_cookie = true;
                log.has_sensitive = true;
                let mut emitted = false;
                for trimmed in value.split(|&b| b == b';').map(trim_ows).filter(|s| !s.is_empty()) {
                    (emitted, _) = (true, self.encode_field_deferred((b"cookie", trimmed), (mode, false, allow_insert), &mut log, &mut heap, out, |n| val.push(n, trimmed))?);
                }
                if !emitted {
                    self.encode_field_deferred((b"cookie", b""), (mode, false, allow_insert), &mut log, &mut heap, out, |n| val.push(n, b""))?;
                }
                idx += 1;
                return Ok(());
            }
            let (_, val_pos, hflags) = self.encode_field_deferred((name, value), (mode, needs_lower, allow_insert), &mut log, &mut heap, out, |n| val.push(n, value))?;
            log.has_sensitive |= (hflags & EHF_SENSITIVE) != 0;
            idx += 1;
            if idx == n_pairs {
                log.tail_meta = (woff as u16, val_pos.saturating_sub(start + woff) as u16, hflags);
            }
            Ok(())
        })?;
        Ok(log)
    }
    #[cold]
    #[inline(never)]
    fn rehash_index(&mut self, exact: bool) {
        let (seed, count, inserted, dropped) = (self.seed(), self.dynamic.len(), self.dynamic.arena.insert_count(), self.dynamic.arena.dropped_count() as u32);
        let slots = if exact { &mut self.exact_slots } else { &mut self.name_slots };
        slots.reset(count);
        for idx in 0..count {
            let rel = count - 1 - idx;
            let tag = (inserted - rel as u64) as u32;
            let (Some((name, val)), Some(e)) = (self.dynamic.get(rel), self.dynamic.arena.get_newest_meta(rel)) else { continue };
            if tag != 0 && exact && (name.len() | val.len()) <= u16::MAX as usize {
                let he = hash_bytes_wy::<false>(val, if e.meta != 0 { static_name_hash(seed, e.meta as usize) } else { hash_bytes_wy::<false>(name, seed) });
                slots.probe_insert(he as usize, (tag, pack_exact_fp(he, name.len(), val.len())), dropped, count as u32);
            } else if tag != 0 && !exact && e.meta == 0 {
                let hn = hash_bytes_wy::<false>(name, seed);
                slots.probe_insert(hn as usize, (tag, hn as u32), dropped, count as u32);
            }
        }
    }
    #[inline]
    fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
        if self.dynamic.max_size() == 0 {
            return;
        }
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        let Some(abs) = self.dynamic.arena.insert(name, value, static_idx, true) else {
            if self.dynamic.is_empty() {
                self.clear_dyn_indices();
                self.sync_fast_flags();
            }
            return;
        };
        if static_idx == 4 || static_idx == 0 {
            let bucket = if static_idx == 4 { (self.has_dyn_path = true, static_name_hash(self.hash_seed, 4) as usize & 31).1 } else { h_name & 31 };
            self.dyn_val_bloom.get_or_insert_with(Box::default)[bucket] |= tail_val_bloom(fast_tail_hash(value, self.hash_seed));
        }
        if self.fast_flags != 2 && self.pending_size.is_none() {
            self.fast_flags = 2;
        }
        let (tag, dropped, count) = ((abs + 1) as u32, self.dynamic.arena.dropped_count() as u32, self.dynamic.len() as u32);
        if tag == 0 {
            return (self.exact_slots.clear(), self.name_slots.clear()).0;
        }
        if (name.len() | value.len()) <= u16::MAX as usize && self.exact_slots.probe_insert(h_exact, (tag, pack_exact_fp(h_exact as u64, name.len(), value.len())), dropped, count) {
            self.rehash_index(true);
        }
        if static_idx == 0 && self.name_slots.probe_insert(h_name, (tag, h_name as u32), dropped, count) {
            self.rehash_index(false);
        }
    }
    #[inline(never)]
    fn encode_pairs_miss(&mut self, headers: &[(&[u8], &[u8])], probe_other: bool, out: &mut Vec<u8>) {
        let mut pre_sigs = None;
        if probe_other
            && let (flags, seed, dyn_gen) = (self.fast_flags, self.hash_seed, self.dyn_gen as u32)
            && let Some(ec) = self.enc_cache.as_deref_mut()
        {
            let sigs = pairs_sigs(headers, flags, seed);
            pre_sigs = Some(sigs);
            let want_meta = (headers.len() as u16) | ((flags as u16) << 8);
            if let Some(idx) = ec.arena.probe_set_promote(sigs.0, |_, s, buf, aux| {
                s.valid
                    && s.sig == sigs.0
                    && s.extra.meta == want_meta
                    && ((s.extra.dgen ^ dyn_gen) & s.extra.mask) == 0
                    && pooled_kv_matches(buf, aux, (s.kv_off as usize, s.wire_off as usize, s.meta_off as usize), headers)
            }) {
                ec.mru_slot = idx as u8;
                return ec.push_wire(&ec.arena.slots[idx], ec.arena.slots[idx].wire_len as usize, out);
            }
        }
        if self.pending_size.is_some() {
            let _ = (self.peek_pending_size_updates_into(out), self.commit_pending_size_updates());
        }
        let (n, flags, start, start_gen, allow_insert) = (headers.len(), self.fast_flags, out.len(), self.dyn_gen, self.dynamic.max_size() > 0);
        out.reserve(n.saturating_mul(2));
        let (mut has_sensitive, mut tail_meta) = (false, (0u16, 0u16, 0u8));
        for (i, &(k, v)) in headers.iter().enumerate() {
            let woff = out.len() - start;
            if let Ok((_, val_pos, hflags)) = self.encode_one_immediate(k, v, IndexingMode::Indexed, allow_insert, out) {
                (has_sensitive, tail_meta) = (has_sensitive | ((hflags & EHF_SENSITIVE) != 0), if i + 1 == n { (woff as u16, val_pos.saturating_sub(start + woff) as u16, hflags) } else { tail_meta });
            }
        }
        if !has_sensitive && n.wrapping_sub(1) < ENC_SEC_HDR_MAX && (flags <= 1 || (flags == 2 && self.dyn_gen == start_gen)) {
            self.maybe_cache_pairs(headers, flags, &out[start..], tail_meta, pre_sigs);
        }
    }
    #[inline]
    fn encode_into_varied_val(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let Self { fast_flags, enc_cache, use_huffman, last_miss_fp, val_cache, hash_seed, .. } = self;
        let Some(ec) = enc_cache.as_deref() else { return };
        let (sec, (lk, lv)) = (&ec.arena.slots[(ec.mru_slot as usize) & (CACHE_SLOTS - 1)], headers[headers.len() - 1]);
        let mut fh_opt = None;
        let fast_ok = *fast_flags <= 1
            || (sec.extra.tflags & EHF_STATIC_NON_INS) != 0
            || ((sec.extra.tflags & EHF_DYN_NON_INS) != 0 && {
                let fh = *fh_opt.get_or_insert_with(|| fast_tail_hash(lv, *hash_seed));
                let b = tail_val_bloom(fh);
                (sec.extra.tmask & b) != b && {
                    let (slot, fp) = (usize::from((sec.extra.tflags & EHF_PATH_NON_INS) != 0), miss_val_fp(fh, lv));
                    (fp != last_miss_fp[slot]).then(|| last_miss_fp[slot] = fp).is_some()
                }
            });
        if fast_ok {
            let (plen, w) = ((sec.extra.twoff as usize) + (sec.extra.tnwlen as usize), sec.wire_off as usize);
            if lv.len().wrapping_sub(1) < VAL_WIRE_MAX {
                let fh = fh_opt.unwrap_or_else(|| fast_tail_hash(lv, *hash_seed));
                let mut vbuf = [0u8; VAL_WIRE_ENC_MAX];
                let mut vpos = 0;
                if ValWireTable::push_val_hashed(val_cache, fh.rotate_right(32), &mut vbuf, &mut vpos, lv, *use_huffman) {
                    out.reserve(plen + vpos);
                    out.extend_from_slice(&ec.arena.buf[w..w + plen]);
                    out.extend_from_slice(&vbuf[..vpos]);
                    return;
                }
            }
            ec.push_wire(sec, plen, out);
            let _ = encode_str_hpack_fast(lv, *use_huffman, out);
            return;
        }
        ec.push_wire(sec, sec.extra.twoff as usize, out);
        let _ = self.encode_one_immediate(lk, lv, IndexingMode::Indexed, self.dynamic.max_size() > 0, out);
    }
    /// Encodes a slice of `(name, value)` header pairs into `out`.
    #[inline(always)]
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2
            && n.wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(ec) = self.enc_cache.as_deref()
        {
            let sec = &ec.arena.slots[(ec.mru_slot as usize) & (CACHE_SLOTS - 1)];
            match Self::enc_sec_check(ec, sec, headers, (n as u16) | ((flags as u16) << 8), self.dyn_gen as u32) {
                EncHit::Exact => ec.push_wire(sec, sec.wire_len as usize, out),
                EncHit::VariedTailVal => self.encode_into_varied_val(headers, out),
                EncHit::Miss => self.encode_pairs_miss(headers, true, out),
            }
            return;
        }
        self.encode_pairs_miss(headers, false, out);
    }
    /// Transactionally encodes `headers` directly into `dst`, returning bytes written or `None` without mutating encoder state if `dst` is too small or size updates are pending.
    #[inline(never)]
    pub fn encode_into_slice(&mut self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
        self.pending_size.is_none().then_some(())?;
        let (written, all_indexed) = self.encode_outbound_into_sink(OutboundHeaders::Pairs(headers), &mut SliceSink::new(dst)).ok()?;
        if all_indexed && !self.dynamic.is_empty() && headers.len() <= ENC_SEC_HDR_MAX {
            self.maybe_cache_pairs(headers, 2, &dst[..written], (0, 0, 0), None);
        }
        Some(written)
    }
    #[inline(never)]
    fn encode_outbound_immediate(&mut self, headers: OutboundHeaders<'_>, out: &mut Vec<u8>) {
        if self.pending_size.is_some() {
            let _ = (self.peek_pending_size_updates_into(out), self.commit_pending_size_updates());
        }
        let (_, allow_insert, mut stack, mut heap) = (self.seed(), self.dynamic.max_size() > 0, [0u8; 256], Vec::new());
        let _ = for_each_outbound_header(headers, |name, value, mode, first_up| self.encode_one_immediate(lower_name(name, first_up, &mut stack, &mut heap), value, mode, allow_insert, out).map(|_| ()));
    }
    /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.encode_outbound_immediate(OutboundHeaders::Modes(&[(name, value, mode)]), out);
    }
    /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
    pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        self.encode_outbound_immediate(OutboundHeaders::Modes(headers), out);
    }
    /// Encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3), flushing any pending RFC 7541 §4.2 dynamic table size updates first.
    pub fn encode_never_indexed(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        self.encode_outbound_immediate(OutboundHeaders::Modes(&[(name, value, IndexingMode::NeverIndexed)]), out);
    }
    fn peek_pending_size_updates_into<S: ByteSink + ?Sized>(&self, out: &mut S) -> Result<(), SinkOverflow> {
        if let Some((m, f)) = self.pending_size {
            prefixed_int::encode_into(m as u64, 5, 0x20, out)?;
            if f != m {
                prefixed_int::encode_into(f as u64, 5, 0x20, out)?;
            }
        }
        Ok(())
    }
    #[inline(never)]
    fn encode_outbound_into_sink(&mut self, headers: OutboundHeaders<'_>, out: &mut dyn ByteSink) -> Result<(usize, bool), SinkOverflow> {
        let (start, _) = (out.len(), self.seed());
        let (allow_insert, mut log, mut heap, mut all_indexed) = (self.dynamic.max_size() > 0, TxPendingLog { virt_size: self.dynamic.size(), ..Default::default() }, Vec::new(), true);
        let res = self.peek_pending_size_updates_into(out).and_then(|()| {
            for_each_outbound_header(headers, |name, value, mode, first_up| {
                self.encode_field_deferred((name, value), (mode, first_up, allow_insert), &mut log, &mut heap, out, |_| Ok(())).map(|(idx, _, _)| all_indexed &= idx)
            })
        });
        if let Err(e) = res {
            return (out.truncate(start), Err(e)).1;
        }
        self.commit_pending_size_updates();
        if !log.entries.is_empty() || log.cleared_real || log.pending_miss_fp.iter().any(Option::is_some) {
            self.commit_tx_log(&log);
        }
        Ok((out.len() - start, all_indexed))
    }
    /// Transactionally encodes a slice of `(name, value)` header pairs into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    pub fn encode_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Pairs(headers), &mut as_dyn_sink(out)).map(|(n, _)| n)
    }
    /// Transactionally encodes a single `(name, value)` header into any [`ByteSink`] using an explicit [`IndexingMode`], returning bytes written.
    pub fn encode_header_with_mode_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Modes(&[(name, value, mode)]), &mut as_dyn_sink(out)).map(|(n, _)| n)
    }
    /// Transactionally encodes a slice of `(name, value, IndexingMode)` headers into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    pub fn encode_headers_with_modes_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Modes(headers), &mut as_dyn_sink(out)).map(|(n, _)| n)
    }
    /// Transactionally encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3) into any [`ByteSink`], returning bytes written.
    pub fn encode_never_indexed_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Modes(&[(name, value, IndexingMode::NeverIndexed)]), &mut as_dyn_sink(out)).map(|(n, _)| n)
    }
    /// Encodes all entries of a [`marbhttp_header_secure::HeaderMap`] into `out`, lowercasing custom names and encoding sensitive entries as Never-Indexed (`0x10`).
    pub fn encode_header_map(&mut self, headers: &marbhttp_header_secure::HeaderMap, out: &mut Vec<u8>) {
        self.encode_outbound_immediate(OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false }, out);
    }
    /// Transactionally encodes all entries of a [`marbhttp_header_secure::HeaderMap`] into any [`ByteSink`], lowercasing custom names and encoding sensitive entries as Never-Indexed (`0x10`).
    pub fn encode_header_map_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &marbhttp_header_secure::HeaderMap, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false }, &mut as_dyn_sink(out)).map(|(n, _)| n)
    }
}
