//! RFC 7541 HPACK encoder with O(1) seeded dynamic-table indexing, prefix/tail block caching, and single-pass Huffman compression.

use super::{
    check_or_insert_recent, eq_bounded, eq_bounded_diff, find_static, mix_val_hash, next_seed64, pack_exact_fp, static_name_at, static_name_hash,
    table::{probe_find, DynIndex, DynamicTable},
    CACHE_RECENT_LEN, CACHE_SETS, CACHE_SLOTS, CACHE_WAYS, DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_LEN,
};
use crate::{error::H2Error, outbound::OutboundHeaders};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    _swar::{has_ascii_upper, hash_bytes_wy},
    binary_http::{as_dyn_sink, copy_short_inline, encode_string_prefixed, encode_string_prefixed_vec, eq_bytes_swar, is_sensitive_header, should_skip_head_entry, IndexingMode, Lru4SectionArena, StageBufN},
    impl_default, prefixed_int, ByteSink, KnownHeader, SinkOverflow, SliceSink,
};

const ENC_SEC_HDR_MAX: usize = 64;
const ENC_SEC_KV_MAX: usize = 8192;
const ENC_SEC_WIRE_MAX: usize = 4096;
const ENC_POOL_MAX: usize = 12 * 1024;
const ENC_AUX_MAX: usize = CACHE_SLOTS * 8;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);
const EHF_STATIC_NON_INS: u8 = 1;
const EHF_DYN_NON_INS: u8 = 2;
const EHF_PATH_NON_INS: u8 = 4;
const EHF_SENSITIVE: u8 = 8;

type HpackStageBuf = StageBufN<512>;
type PendingDynInsert = (Option<usize>, Option<usize>, u8);
type MissFp = (bool, u32);
type EncodeCoreOut = (bool, Option<PendingDynInsert>, Option<MissFp>, usize, u8);

#[inline(always)]
fn push_slot_wire_fast(ec: &EncCache, sec: &EncSecSlot, len: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&ec.slot_wire(sec)[..len]);
}

const ENC_TAIL_CACHE_SLOTS: usize = 256;
const ENC_TAIL_VAL_MAX: usize = 60;
const ENC_TAIL_WIRE_MAX: usize = 64;

#[derive(Clone, Copy, Debug)]
#[repr(C, align(64))]
struct EncTailValEntry {
    val_len: u8,
    wire_len: u8,
    flags: u8,
    _pad: u8,
    val: [u8; ENC_TAIL_VAL_MAX],
    wire: [u8; ENC_TAIL_WIRE_MAX],
}

impl EncTailValEntry {
    const EMPTY: Self = Self { val_len: 0, wire_len: 0, flags: 0, _pad: 0, val: [0; ENC_TAIL_VAL_MAX], wire: [0; ENC_TAIL_WIRE_MAX] };
}

#[inline(always)]
fn enc_tail_val_lookup<'a>(table: &'a [EncTailValEntry], idx0: usize, want_flags: u8, val: &[u8]) -> Option<&'a [u8]> {
    let vl = val.len();
    for p in 0..4 {
        let e = &table[(idx0 + p) & (ENC_TAIL_CACHE_SLOTS - 1)];
        if e.flags == want_flags && (e.val_len as usize) == vl && eq_bounded::<0, ENC_TAIL_VAL_MAX>(&e.val[..vl], val) {
            return Some(&e.wire[..e.wire_len as usize]);
        }
    }
    None
}

#[cold]
#[inline(never)]
fn enc_tail_val_insert(slot: &mut Option<Box<[EncTailValEntry]>>, idx0: usize, flags: u8, val: &[u8], wire: &[u8]) {
    let table = slot.get_or_insert_with(|| alloc::vec![EncTailValEntry::EMPTY; ENC_TAIL_CACHE_SLOTS].into_boxed_slice());
    let mut dst = idx0;
    for p in 0..4 {
        let i = (idx0 + p) & (ENC_TAIL_CACHE_SLOTS - 1);
        if table[i].flags == 0 {
            dst = i;
            break;
        }
    }
    let e = &mut table[dst];
    e.val_len = val.len() as u8;
    e.wire_len = wire.len() as u8;
    e.flags = flags;
    e.val[..val.len()].copy_from_slice(val);
    e.wire[..wire.len()].copy_from_slice(wire);
}

#[inline(never)]
fn encode_str_hpack_vec_fast(input: &[u8], use_huffman: bool, out: &mut Vec<u8>) {
    let len = input.len();
    if len < 127 {
        if use_huffman && len > 2 {
            let start = out.len();
            out.reserve(1 + len);
            out.push(0);
            let base = out.len();
            out.resize(base + len - 1, 0);
            if let Some(hlen) = marbhttp_header_secure::huffman::huffman_encode_into_slice(input, &mut out[base..]) {
                out[start] = 0x80 | (hlen as u8);
                out.truncate(base + hlen);
                return;
            }
            out.truncate(start);
        }
        out.reserve(1 + len);
        out.push(len as u8);
        out.extend_from_slice(input);
    } else {
        encode_string_prefixed_vec(input, 7, 0x80, 0x00, use_huffman, out);
    }
}

#[inline(never)]
fn encode_str_hpack_vec_cached(tail_vals: &mut Option<Box<[EncTailValEntry]>>, input: &[u8], use_huffman: bool, h64: u64, out: &mut Vec<u8>) {
    let want_flags = 2 | u8::from(use_huffman);
    let can_cache = input.len() <= ENC_TAIL_VAL_MAX;
    let h = if h64 != 0 { h64 } else { hash_bytes_wy::<false>(input, 1) };
    let idx0 = ((h >> 32) as usize) & (ENC_TAIL_CACHE_SLOTS - 1);
    if can_cache
        && let Some(tbl) = tail_vals.as_deref()
        && let Some(wire) = enc_tail_val_lookup(tbl, idx0, want_flags, input)
    {
        out.extend_from_slice(wire);
        return;
    }
    let wstart = out.len();
    encode_str_hpack_vec_fast(input, use_huffman, out);
    let wlen = out.len() - wstart;
    if can_cache && wlen <= ENC_TAIL_WIRE_MAX {
        enc_tail_val_insert(tail_vals, idx0, want_flags, input, &out[wstart..]);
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
fn mix_kv_sig(h: u64, k: &[u8], v: &[u8]) -> u64 {
    hash_bytes_wy::<false>(v, hash_bytes_wy::<false>(k, h ^ ((k.len() as u64) << 32) ^ (v.len() as u64)))
}

#[inline]
fn pairs_sigs(headers: &[(&[u8], &[u8])], flags: u8, seed: u64) -> (u64, u64) {
    let n = headers.len();
    let mut h = seed ^ (((n as u64) << 8) | (flags as u64));
    if n == 0 {
        return (h | 1, h | 1);
    }
    for &(k, v) in &headers[..n - 1] {
        h = mix_kv_sig(h, k, v);
    }
    let (lk, lv) = headers[n - 1];
    let admit = hash_bytes_wy::<false>(lk, h ^ ((lk.len() as u64) << 32)) | 1;
    let exact = mix_kv_sig(h, lk, lv) | 1;
    (exact, if n >= 2 { admit } else { exact })
}

#[inline(always)]
fn first_custom_upper(name: &[u8], known: Option<KnownHeader>, all_lower: bool) -> Option<usize> {
    (known.is_none() && !all_lower && has_ascii_upper(name)).then(|| name.iter().position(u8::is_ascii_uppercase)).flatten()
}

#[inline(always)]
fn for_each_outbound_header<'a, E>(headers: OutboundHeaders<'a>, mut f: impl FnMut(&'a [u8], &'a [u8], IndexingMode, Option<usize>) -> Result<(), E>) -> Result<(), E> {
    match headers {
        OutboundHeaders::Pairs(hs) => {
            for &(n, v) in hs {
                f(n, v, IndexingMode::Indexed, None)?;
            }
        }
        OutboundHeaders::Modes(hs) => {
            for &(n, v, mode) in hs {
                f(n, v, mode, None)?;
            }
        }
        OutboundHeaders::Head { prefix, headers: hm, skip_host, skip_protocol } => {
            for &(n, v) in prefix {
                f(n, v, IndexingMode::Indexed, None)?;
            }
            let all_lower = hm._all_custom_names_lowercase();
            for (n, v, known, sens) in hm._iter_outbound() {
                if should_skip_head_entry(skip_host, skip_protocol, n, known) {
                    continue;
                }
                f(n, v, if sens { IndexingMode::NeverIndexed } else { IndexingMode::Indexed }, first_custom_upper(n, known, all_lower))?;
            }
        }
    }
    Ok(())
}

#[inline(always)]
fn emit_indexed<S: ByteSink + ?Sized>(index: usize, out: &mut S) -> Result<(), SinkOverflow> {
    if index < 127 {
        out.try_push(0x80 | (index as u8))
    } else {
        prefixed_int::encode_into(index as u64, 7, 0x80, out)
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct EncSecSlot {
    dyn_gen: u64,
    dyn_gen_mask: u64,
    buf_off: u32,
    wire_off: u16,
    wire_len: u16,
    meta: u16,
    tail_woff: u16,
    tail_val_start: u16,
    buf_len: u16,
    tail_hflags: u8,
    has_long_kv: u8,
    nl_vl_12: [u16; 12],
    sig: u64,
    tail_name_hash: u64,
    tail_dyn_val_mask: u64,
    aux_off: u16,
    entry_len: u8,
}

const _: () = {
    assert!(core::mem::offset_of!(EncSecSlot, nl_vl_12) + 24 <= 64);
    assert!(core::mem::size_of::<EncSecSlot>() <= 128);
};

impl EncSecSlot {
    const EMPTY: Self = Self {
        dyn_gen: 0,
        dyn_gen_mask: 0,
        buf_off: 0,
        wire_off: 0,
        wire_len: 0,
        meta: 0,
        tail_woff: 0,
        tail_val_start: 0,
        buf_len: 0,
        tail_hflags: 0,
        has_long_kv: 0,
        nl_vl_12: [0; 12],
        sig: 0,
        tail_name_hash: 0,
        tail_dyn_val_mask: 0,
        aux_off: 0,
        entry_len: 0,
    };
}

super::impl_lru4_arena_slot!(EncSecSlot, is_live: |s| s.meta != 0, invalidate: |s| s.meta = 0, aux_len: entry_len);

#[derive(Clone, Debug)]
#[repr(C, align(64))]
struct EncCache {
    mru_slot: u8,
    arena: Lru4SectionArena<EncSecSlot, u32, CACHE_SETS, CACHE_SLOTS>,
    recent_exact: [u16; CACHE_RECENT_LEN],
}

impl EncCache {
    fn new() -> Self {
        Self { mru_slot: 0, arena: Lru4SectionArena::new(), recent_exact: [0; CACHE_RECENT_LEN] }
    }
    #[inline(always)]
    fn slot_buf(&self, sec: &EncSecSlot) -> &[u8] {
        &self.arena.buf[sec.buf_off as usize..sec.buf_off as usize + sec.buf_len as usize]
    }
    #[inline(always)]
    fn slot_wire(&self, sec: &EncSecSlot) -> &[u8] {
        let off = sec.buf_off as usize + sec.wire_off as usize;
        &self.arena.buf[off..off + sec.wire_len as usize]
    }

    #[inline]
    fn probe_exact_set(&mut self, sig: u64, headers: &[(&[u8], &[u8])], want_meta: u16, dyn_gen: u64) -> Option<usize> {
        let set = Lru4SectionArena::<EncSecSlot, u32, CACHE_SETS, CACHE_SLOTS>::set_of(sig);
        let tag = Lru4SectionArena::<EncSecSlot, u32, CACHE_SETS, CACHE_SLOTS>::tag_of(sig);
        if self.arena.has_tag_in_set(set, tag) {
            for ord in 0..CACHE_WAYS {
                let idx = self.arena.slot_idx(set, ord);
                let sec = &self.arena.slots[idx];
                if self.arena.tags[idx] == tag && sec.sig == sig && sec.meta == want_meta && matches!(HpackEncoder::enc_sec_check(self, sec, headers, want_meta, dyn_gen), EncHit::Exact) {
                    self.arena.promote(set, ord);
                    self.mru_slot = idx as u8;
                    return Some(idx);
                }
            }
        }
        None
    }

    #[inline]
    fn clear(&mut self, reset_meta: bool) {
        self.arena.clear_all(reset_meta);
        if reset_meta {
            self.mru_slot = 0;
            self.recent_exact.fill(0);
        }
    }
}

#[derive(Clone, Copy)]
enum EncHit {
    Miss,
    Exact,
    VariedTailVal,
    VariedTail,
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
            &owned[self.owned_off as usize..(self.owned_off + self.owned_len) as usize]
        }
    }
}

pub(crate) struct TxPendingLog<'a> {
    entries: Vec<TxPending<'a>>,
    owned_names: Vec<u8>,
    live_start: usize,
    virt_size: usize,
    virt_dropped: usize,
    name_bloom: u64,
    hash_seed: u64,
    cleared_real: bool,
    pending_miss_fp: [Option<u32>; 2],
}

impl<'a> TxPendingLog<'a> {
    #[inline]
    fn new(dyn_size: usize, hash_seed: u64) -> Self {
        Self { entries: Vec::new(), owned_names: Vec::new(), live_start: 0, virt_size: dyn_size, virt_dropped: 0, name_bloom: 0, hash_seed, cleared_real: false, pending_miss_fp: [None; 2] }
    }

    #[inline]
    fn find_entry(&self, name: &[u8], value: Option<&[u8]>) -> Option<usize> {
        let len = self.entries.len();
        if len == self.live_start || (self.name_bloom & tx_name_bit(self.hash_seed, name)) == 0 {
            return None;
        }
        for i in (self.live_start..len).rev() {
            let p = self.entries[i];
            let pn = p.name_bytes(&self.owned_names);
            if pn.len() == name.len() && value.is_none_or(|v| p.value.len() == v.len() && eq_bytes_swar(p.value, v)) && eq_bytes_swar(pn, name) {
                return Some(STATIC_LEN + 1 + (len - 1 - i));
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
            (self.cleared_real, self.virt_dropped, self.live_start, self.virt_size, self.name_bloom) = (true, dynamic.len(), self.entries.len(), 0, 0);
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
        while self.virt_size > target && self.live_start < self.entries.len() {
            self.virt_size = self.virt_size.saturating_sub(self.entries[self.live_start].entry_size);
            self.live_start += 1;
        }
        self.name_bloom |= tx_name_bit(self.hash_seed, p.name_bytes(&self.owned_names));
        self.entries.push(p);
        self.virt_size += p.entry_size;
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
    last_enc_sig: u64,
    last_miss_fp: [u32; 2],
    use_huffman: bool,
    has_dyn_path: bool,
    fast_flags: u8,
    announced_size: usize,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
    enc_cache: Option<Box<EncCache>>,
    tail_vals: Option<Box<[EncTailValEntry]>>,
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
            last_miss_fp: [0; 2],
            use_huffman: true,
            has_dyn_path: false,
            fast_flags: if max_table_size == 0 { 1 } else { 3 },
            announced_size: max_table_size,
            pending_min_size: None,
            pending_final_size: None,
            enc_cache: None,
            tail_vals: None,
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

    #[inline(always)]
    fn seed(&mut self) -> u64 {
        if self.hash_seed == 0 {
            self.hash_seed = next_seed64();
        }
        self.hash_seed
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
        (self.has_dyn_path, self.last_miss_fp, self.last_enc_sig) = (false, [0; 2], 0);
        if let Some(b) = self.dyn_val_bloom.as_deref_mut() {
            *b = [0; 32];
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
            (self.last_miss_fp, self.last_enc_sig) = ([0; 2], 0);
        }
        (self.pending_min_size, self.pending_final_size, self.fast_flags) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max), 3);
    }

    #[inline]
    pub(crate) fn commit_pending_size_updates(&mut self) {
        if let Some(m) = self.pending_min_size.take() {
            self.announced_size = self.pending_final_size.take().unwrap_or(m);
            self.sync_fast_flags();
        }
    }

    #[inline(always)]
    fn enc_sec_check_tail<const NMIN: usize, const NMAX: usize, const VMAX: usize>(sec: &EncSecSlot, rest: &[u8], (lk, lv): (&[u8], &[u8]), (nl, vl, n): (usize, usize, usize)) -> EncHit {
        let kn = lk.len();
        if kn == nl
            && kn + vl == rest.len()
            && let Some((rk, val)) = rest.split_at_checked(kn)
            && eq_bounded::<NMIN, NMAX>(rk, lk)
        {
            let vn = lv.len();
            if vn == val.len() && (vn == 0 || lv[vn - 1] == val[vn - 1]) && eq_bounded::<0, VMAX>(val, lv) {
                return EncHit::Exact;
            }
            if sec.tail_val_start > sec.tail_woff {
                return EncHit::VariedTailVal;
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
    fn enc_sec_check_long(ec: &EncCache, sec: &EncSecSlot, headers: &[(&[u8], &[u8])]) -> EncHit {
        let (n, aoff) = (headers.len(), sec.aux_off as usize);
        let entries = &ec.arena.aux[aoff..aoff + n];
        let Some(mut rest) = ec.slot_buf(sec).get(..sec.wire_off as usize) else { return EncHit::Miss };
        let prefix_n = n - 1;
        for i in 0..prefix_n {
            let ((k, v), ent) = (headers[i], entries[i]);
            let (nl, vl) = (k.len(), v.len());
            if ((nl as u32) | ((vl as u32) << 16)) != ent {
                return EncHit::Miss;
            }
            let Some((kv, tail)) = rest.split_at_checked(nl + vl) else { return EncHit::Miss };
            rest = tail;
            if (eq_bounded_diff::<0, { usize::MAX }>(&kv[..nl], k) | eq_bounded_diff::<0, { usize::MAX }>(&kv[nl..], v)) != 0 {
                return EncHit::Miss;
            }
        }
        let lnv = entries[prefix_n];
        Self::enc_sec_check_tail::<0, { usize::MAX }, { usize::MAX }>(sec, rest, headers[prefix_n], ((lnv & 0xFFFF) as usize, (lnv >> 16) as usize, n))
    }

    #[inline(always)]
    fn enc_sec_check(ec: &EncCache, sec: &EncSecSlot, headers: &[(&[u8], &[u8])], want_meta: u16, dyn_gen: u64) -> EncHit {
        if sec.meta != want_meta || ((sec.dyn_gen ^ dyn_gen) & sec.dyn_gen_mask) != 0 {
            return EncHit::Miss;
        }
        if sec.has_long_kv != 0 {
            return Self::enc_sec_check_long(ec, sec, headers);
        }
        let n = headers.len();
        let Some(mut rest) = ec.slot_buf(sec).get(..sec.wire_off as usize) else { return EncHit::Miss };
        if n == 0 || n > 12 {
            return EncHit::Miss;
        }
        let (prefix_n, mut diff) = (n - 1, 0u64);
        for (&(k, v), &lnv) in headers[..prefix_n].iter().zip(&sec.nl_vl_12) {
            let (nl, vl) = (k.len(), v.len());
            if ((nl ^ ((lnv & 0xFF) as usize)) | (vl ^ ((lnv >> 8) as usize))) != 0 {
                return EncHit::Miss;
            }
            let Some((kv, tail)) = rest.split_at_checked(nl + vl) else { return EncHit::Miss };
            rest = tail;
            diff |= eq_bounded_diff::<4, 16>(&kv[..nl], k) | eq_bounded_diff::<0, 64>(&kv[nl..], v);
        }
        if diff != 0 {
            return EncHit::Miss;
        }
        let lnv = sec.nl_vl_12[prefix_n];
        Self::enc_sec_check_tail::<4, 16, 64>(sec, rest, headers[prefix_n], ((lnv & 0xFF) as usize, (lnv >> 8) as usize, n))
    }

    #[cold]
    #[inline(never)]
    fn store_enc_sec(&mut self, headers: &[(&[u8], &[u8])], (hash_seed, flags, dyn_gen, sig): (u64, u8, u64, u64), wire: &[u8], (tail_woff, tail_nwlen, tail_hflags): (u16, u16, u8)) {
        let n = headers.len();
        if wire.len() > ENC_SEC_WIRE_MAX || n.wrapping_sub(1) >= ENC_SEC_HDR_MAX {
            return;
        }
        let mut kv_total = 0usize;
        for &(k, v) in headers {
            kv_total = kv_total.saturating_add(k.len()).saturating_add(v.len());
            if kv_total > ENC_SEC_KV_MAX {
                return;
            }
        }
        let ec = crate::get_or_alloc_boxed(&mut self.enc_cache, EncCache::new);
        let set = Lru4SectionArena::<EncSecSlot, u32, CACHE_SETS, CACHE_SLOTS>::set_of(sig);
        let victim = ec.arena.victim_idx(set);
        if !ec.arena.ensure_space(victim, kv_total + wire.len(), n, ENC_POOL_MAX, ENC_AUX_MAX) {
            return;
        }
        let (buf_off, aux_off) = (ec.arena.buf.len(), ec.arena.aux.len());
        let (mut nl_vl_12, mut has_long_kv) = ([0u16; 12], u8::from(n > 12));
        for (i, &(k, v)) in headers.iter().enumerate() {
            ec.arena.buf.extend_from_slice(k);
            ec.arena.buf.extend_from_slice(v);
            ec.arena.aux.push((k.len() as u32) | ((v.len() as u32) << 16));
            if has_long_kv == 0 {
                if !(4..=16).contains(&k.len()) || v.len() > 64 {
                    has_long_kv = 1;
                } else {
                    nl_vl_12[i] = (k.len() as u16) | ((v.len() as u16) << 8);
                }
            }
        }
        let wire_off = (ec.arena.buf.len() - buf_off) as u16;
        ec.arena.buf.extend_from_slice(wire);
        let buf_len = (ec.arena.buf.len() - buf_off) as u16;
        let tail_nh = if (tail_hflags & EHF_DYN_NON_INS) == 0 || hash_seed == 0 {
            0
        } else if (tail_hflags & EHF_PATH_NON_INS) != 0 {
            static_name_hash(hash_seed, 4)
        } else {
            hash_bytes_wy::<false>(headers[n - 1].0, hash_seed)
        };
        let tail_mask = if (flags & 2) != 0 && tail_nh != 0 { self.dyn_val_bloom.as_deref().map_or(0, |b| b[(tail_nh as usize) & 31]) } else { 0 };
        ec.arena.slots[victim] = EncSecSlot {
            dyn_gen,
            dyn_gen_mask: if (flags & 2) != 0 { u64::MAX } else { 0 },
            buf_off: buf_off as u32,
            wire_off,
            wire_len: wire.len() as u16,
            meta: (n as u16) | ((flags as u16) << 8),
            tail_woff,
            tail_val_start: tail_woff.saturating_add(tail_nwlen),
            buf_len,
            tail_hflags,
            has_long_kv,
            nl_vl_12,
            sig,
            tail_name_hash: tail_nh,
            tail_dyn_val_mask: tail_mask,
            aux_off: aux_off as u16,
            entry_len: n as u8,
        };
        ec.arena.set_tag(victim, sig);
        ec.arena.promote_victim(set);
        ec.mru_slot = victim as u8;
    }

    #[inline]
    fn maybe_cache_pairs(&mut self, headers: &[(&[u8], &[u8])], flags: u8, wire: &[u8], tail_meta: (u16, u16, u8), pre_sigs: Option<(u64, u64)>) {
        if wire.len() > ENC_SEC_WIRE_MAX || headers.len().wrapping_sub(1) >= ENC_SEC_HDR_MAX {
            return;
        }
        let hash_seed = self.seed();
        let (sig, admit_sig) = pre_sigs.unwrap_or_else(|| pairs_sigs(headers, flags, hash_seed));
        let admitted = if let Some(ec) = self.enc_cache.as_deref_mut() {
            check_or_insert_recent(&mut ec.recent_exact, admit_sig)
        } else if self.last_enc_sig == 0 || self.last_enc_sig == admit_sig {
            let hit = self.last_enc_sig == admit_sig;
            self.last_enc_sig = admit_sig;
            hit
        } else {
            let prev = self.last_enc_sig;
            let ec = crate::get_or_alloc_boxed(&mut self.enc_cache, EncCache::new);
            let _ = (check_or_insert_recent(&mut ec.recent_exact, prev), check_or_insert_recent(&mut ec.recent_exact, admit_sig));
            false
        };
        if admitted {
            self.store_enc_sec(headers, (hash_seed, flags, if (flags & 2) != 0 { self.dyn_gen } else { 0 }, sig), wire, tail_meta);
        }
    }

    #[inline(always)]
    fn find_dyn_entry(&self, slots: &[(u32, u32)], hash: usize, want_fp: u32, query: (u8, &[u8], Option<&[u8]>)) -> Option<usize> {
        if slots.is_empty() {
            return None;
        }
        let (buf, (entries, head, count)) = (self.dynamic.arena.buffer(), self.dynamic.arena.entry_ring_parts());
        let (emask, dropped, inserted) = (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32);
        probe_find(slots, hash, want_fp, |tag| {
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
        if let Some(pidx) = tx.and_then(|t| t.find_entry(name, None)) {
            pidx
        } else if live_real > 0 && !self.name_slots.slots.is_empty() {
            let hn = hn64.unwrap_or_else(|| hash_bytes_wy::<false>(name, self.hash_seed)) as usize;
            self.find_dyn_entry(&self.name_slots.slots, hn, hn as u32, (0, name, None)).filter(|&i| i - STATIC_LEN - 1 < live_real).map_or(0, |i| i + live_pending)
        } else {
            0
        }
    }

    #[inline]
    fn try_emit_tx_or_dyn_exact<S: ByteSink + ?Sized>(
        &self, (name, value): (&[u8], &[u8]), static_idx: u8, hn64: Option<u64>, (live_real, live_pending): (usize, usize), tx: Option<&TxPendingLog<'_>>, out: &mut S,
    ) -> Result<(bool, Option<usize>), SinkOverflow> {
        if let Some(pidx) = tx.and_then(|t| t.find_entry(name, Some(value))) {
            emit_indexed(pidx, out)?;
            return Ok((true, None));
        }
        if live_real > 0 && !self.exact_slots.slots.is_empty() && (name.len() | value.len()) <= u16::MAX as usize {
            let hn = if static_idx != 0 { static_name_hash(self.hash_seed, static_idx as usize) } else { hn64.unwrap_or_else(|| hash_bytes_wy::<false>(name, self.hash_seed)) };
            let he64 = mix_val_hash(hn, value);
            let fp = pack_exact_fp(he64, name.len(), value.len());
            if let Some(didx) = self.find_dyn_entry(&self.exact_slots.slots, he64 as usize, fp, (static_idx, name, Some(value)))
                && didx - STATIC_LEN - 1 < live_real
            {
                emit_indexed(didx + live_pending, out)?;
                return Ok((true, None));
            }
            return Ok((false, Some(he64 as usize)));
        }
        Ok((false, None))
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
                Some((idx, true)) => {
                    out.try_push(0x80 | (idx as u8))?;
                    return Ok((true, None, None, 0, 0));
                }
                Some((idx, false)) => idx as u8,
                None => 0,
            };
            let (sens, mut vol) = if static_idx != 0 { (((SENSITIVE_STATIC_MASK >> static_idx) & 1) != 0, ((VOLATILE_STATIC_MASK >> static_idx) & 1) != 0) } else { (is_sensitive_header(name), false) };
            let hn64 = (static_idx == 0 && self.hash_seed != 0 && live_real > 0 && (!self.exact_slots.slots.is_empty() || !self.name_slots.slots.is_empty())).then(|| hash_bytes_wy::<false>(name, self.hash_seed));
            let he_opt = if !sens && !vol {
                let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), static_idx, hn64, (live_real, live_pending), tx, out)?;
                if emitted {
                    return Ok((true, None, None, 0, 0));
                }
                he
            } else {
                None
            };
            let (name_idx, hn_opt) = if static_idx != 0 { (static_idx as usize, Some(0usize)) } else { (self.find_tx_or_dyn_name(name, hn64, live_real, live_pending, tx), hn64.map(|h| h as usize)) };
            let mut miss_fp = None;
            if !sens
                && !vol
                && ((static_idx == 4 && self.has_dyn_path) || (static_idx == 0 && name_idx > STATIC_LEN))
                && let Some(he) = he_opt
            {
                let is_path = static_idx == 4;
                let slot = usize::from(is_path);
                let cur_fp = tx.and_then(|t| t.pending_miss_fp[slot]).unwrap_or(self.last_miss_fp[slot]);
                let fp = pack_exact_fp(he as u64, name.len(), value.len());
                if fp != cur_fp {
                    (vol, miss_fp) = (true, Some((is_path, fp)));
                }
            }
            let max_sz = self.dynamic.max_size();
            let max_entry = if max_sz >= 64 { max_sz - (max_sz >> 2) } else { max_sz };
            let can_index = allow_insert && max_sz > 0 && !sens && !vol && name.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD) <= max_entry;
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
            (4u8, 0x10u8)
        } else if !can_index {
            (4u8, 0x00u8)
        } else {
            (6u8, 0x40u8)
        };
        prefixed_int::encode_into(name_idx as u64, pb, pm, out)?;
        if name_idx == 0 {
            encode_string_prefixed(name, 7, 0x80, 0x00, self.use_huffman, out)?;
        }
        let val_pos = if hflags != 0 { out.len() } else { 0 };
        encode_string_prefixed(value, 7, 0x80, 0x00, self.use_huffman, out)?;
        Ok((false, ins, miss_fp, val_pos, hflags))
    }

    #[inline]
    fn commit_insert(&mut self, name: &[u8], value: &[u8], hn_opt: Option<usize>, he_opt: Option<usize>, static_idx: u8) {
        if static_idx == 0 || static_idx == 4 {
            self.last_miss_fp[usize::from(static_idx == 4)] = 0;
        }
        let seed = self.seed();
        let hn = if static_idx != 0 { 0 } else { hn_opt.unwrap_or_else(|| hash_bytes_wy::<false>(name, seed) as usize) };
        let he = he_opt.unwrap_or_else(|| mix_val_hash(if static_idx != 0 { static_name_hash(seed, static_idx as usize) } else { hn as u64 }, value) as usize);
        self.insert_dyn(hn, he, static_idx, name, value);
    }

    #[inline]
    pub(crate) fn commit_tx_log(&mut self, log: &TxPendingLog<'_>) {
        if log.cleared_real {
            self.dynamic.arena.clear();
            self.clear_dyn_indices();
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.sync_fast_flags();
        }
        for p in &log.entries[log.live_start..] {
            self.commit_insert(p.name_bytes(&log.owned_names), p.value, p.hn_opt, p.he_opt, p.static_idx);
        }
        for (dst, src) in self.last_miss_fp.iter_mut().zip(log.pending_miss_fp) {
            if let Some(fp) = src {
                *dst = fp;
            }
        }
    }

    #[inline]
    fn record_tx_outcome<'a>(&self, n: Option<&'a [u8]>, owned_n: &[u8], v: &'a [u8], ins: Option<PendingDynInsert>, miss_fp: Option<MissFp>, log: &mut TxPendingLog<'a>) {
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            if static_idx == 0 || static_idx == 4 {
                log.pending_miss_fp[usize::from(static_idx == 4)] = Some(0);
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
            log.push(&self.dynamic, TxPending { name, value: v, owned_off, owned_len, hn_opt, he_opt, static_idx, entry_size: owned_n.len().saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD) });
        } else if let Some((is_path, fp)) = miss_fp {
            log.pending_miss_fp[usize::from(is_path)] = Some(fp);
        }
    }

    #[inline]
    fn encode_field_deferred<'a, S: ByteSink + ?Sized, E: From<SinkOverflow>>(
        &self, (name, value): (&'a [u8], &'a [u8]), (mode, first_up, allow_insert): (IndexingMode, Option<usize>, bool), log: &mut TxPendingLog<'a>, heap: &mut Vec<u8>, out: &mut S,
        mut on_name: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<bool, E> {
        if let Some(up) = first_up {
            Self::with_lowered_name(name, up, heap, |ln| {
                on_name(ln)?;
                let (idx, ins, miss_fp, _, _) = self.encode_header_core(ln, value, mode, allow_insert, Some(log), out)?;
                self.record_tx_outcome(None, ln, value, ins, miss_fp, log);
                Ok(idx)
            })
        } else {
            on_name(name)?;
            let (idx, ins, miss_fp, _, _) = self.encode_header_core(name, value, mode, allow_insert, Some(log), out)?;
            self.record_tx_outcome(Some(name), name, value, ins, miss_fp, log);
            Ok(idx)
        }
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

    #[cold]
    #[inline(never)]
    fn with_lowered_name<R>(name: &[u8], first_up: usize, heap: &mut Vec<u8>, f: impl FnOnce(&[u8]) -> R) -> R {
        let mut stack = [0u8; 256];
        let dst = if name.len() <= stack.len() {
            &mut stack[..name.len()]
        } else {
            heap.resize(name.len(), 0);
            &mut heap[..name.len()]
        };
        dst[..first_up].copy_from_slice(&name[..first_up]);
        crate::copy_lower_ascii_outlined(&mut dst[first_up..], &name[first_up..]);
        f(dst)
    }

    #[inline(never)]
    pub(crate) fn encode_validated_deferred<'a>(
        &mut self, headers: OutboundHeaders<'a>, val: &mut crate::outbound::H2OutboundValidator<'a, '_>, crumble_cookies: bool, out: &mut Vec<u8>,
    ) -> Result<TxPendingLog<'a>, H2Error> {
        let _ = self.peek_pending_size_updates_into(out);
        let seed = self.seed();
        let (allow_insert, mut log, mut heap) = (self.dynamic.max_size() > 0, TxPendingLog::new(self.dynamic.size(), seed), Vec::new());
        out.reserve(
            match headers {
                OutboundHeaders::Pairs(h) => h.len(),
                OutboundHeaders::Modes(h) => h.len(),
                OutboundHeaders::Head { prefix, headers: hm, .. } => prefix.len() + hm.len(),
            } + usize::from(crumble_cookies) * 4,
        );
        for_each_outbound_header(headers, |name, value, mode, first_up| -> Result<(), H2Error> {
            if crumble_cookies && (name == b"cookie" || (first_up.is_some() && name.eq_ignore_ascii_case(b"cookie"))) && value.contains(&b';') {
                ensure!(crate::conn::is_valid_h2_field_value(value), H2Error::InvalidHeaderValue);
                let mut emitted = false;
                for part in value.split(|&b| b == b';') {
                    let s = part.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(part.len());
                    let e = part.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(s, |i| i + 1);
                    if s < e {
                        emitted = true;
                        let _ = self.encode_field_deferred((b"cookie", &part[s..e]), (mode, None, allow_insert), &mut log, &mut heap, out, |n| val.push(n, &part[s..e]))?;
                    }
                }
                if !emitted {
                    let _ = self.encode_field_deferred((b"cookie", b""), (mode, None, allow_insert), &mut log, &mut heap, out, |n| val.push(n, b""))?;
                }
            } else {
                let _ = self.encode_field_deferred((name, value), (mode, first_up, allow_insert), &mut log, &mut heap, out, |n| val.push(n, value))?;
            }
            Ok(())
        })?;
        Ok(log)
    }

    #[cold]
    #[inline(never)]
    fn rehash_index(&mut self, exact: bool) {
        let seed = self.seed();
        let (count, inserted, dropped) = (self.dynamic.len(), self.dynamic.arena.insert_count(), self.dynamic.arena.dropped_count() as u32);
        let slots = if exact { &mut self.exact_slots } else { &mut self.name_slots };
        slots.reset(count);
        for idx in 0..count {
            let rel = if !exact { count - 1 - idx } else { idx };
            let tag = (inserted - rel as u64) as u32;
            if tag != 0
                && let Some((name, val)) = self.dynamic.get(rel)
                && let Some(e) = self.dynamic.arena.get_newest_meta(rel)
            {
                if exact && (name.len() | val.len()) <= u16::MAX as usize {
                    let hn = if e.meta != 0 { static_name_hash(seed, e.meta as usize) } else { hash_bytes_wy::<false>(name, seed) };
                    let he = mix_val_hash(hn, val);
                    slots.insert(he as usize, (tag, pack_exact_fp(he, name.len(), val.len())), dropped, count as u32);
                } else if !exact && e.meta == 0 {
                    let hn = hash_bytes_wy::<false>(name, seed);
                    slots.insert(hn as usize, (tag, hn as u32), dropped, count as u32);
                }
            }
        }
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
        if static_idx == 4 || static_idx == 0 {
            let bucket = if static_idx == 4 {
                self.has_dyn_path = true;
                static_name_hash(self.hash_seed, 4) as usize & 31
            } else {
                h_name & 31
            };
            self.dyn_val_bloom.get_or_insert_with(Box::default)[bucket] |= vb;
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
        if (name.len() | value.len()) <= u16::MAX as usize && self.exact_slots.insert(h_exact, (tag, pack_exact_fp(h_exact as u64, name.len(), value.len())), dropped, count) {
            self.rehash_index(true);
        }
        if static_idx == 0 && self.name_slots.insert(h_name, (tag, h_name as u32), dropped, count) {
            self.rehash_index(false);
        }
    }

    #[inline]
    fn find_cached_exact(&mut self, headers: &[(&[u8], &[u8])]) -> Option<&[u8]> {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags > 2 || n.wrapping_sub(1) >= ENC_SEC_HDR_MAX {
            return None;
        }
        let (want_meta, seed, dyn_gen) = ((n as u16) | ((flags as u16) << 8), self.hash_seed, self.dyn_gen);
        let ec = self.enc_cache.as_deref_mut()?;
        let mru_idx = (ec.mru_slot as usize) & (CACHE_SLOTS - 1);
        let idx = if ec.arena.slots[mru_idx].meta == want_meta && matches!(Self::enc_sec_check(ec, &ec.arena.slots[mru_idx], headers, want_meta, dyn_gen), EncHit::Exact) {
            mru_idx
        } else {
            ec.probe_exact_set(pairs_sigs(headers, flags, seed).0, headers, want_meta, dyn_gen)?
        };
        Some(ec.slot_wire(&ec.arena.slots[idx]))
    }

    #[inline(never)]
    fn encode_pairs_miss(&mut self, headers: &[(&[u8], &[u8])], pre_sigs: Option<(u64, u64)>, out: &mut Vec<u8>) {
        if self.pending_min_size.is_some() {
            let _ = self.peek_pending_size_updates_into(out);
            self.commit_pending_size_updates();
        }
        let (n, flags, start, start_gen, allow_insert) = (headers.len(), self.fast_flags, out.len(), self.dyn_gen, self.dynamic.max_size() > 0);
        out.reserve(n.saturating_mul(2));
        let (mut has_sensitive, mut tail_meta) = (false, (0u16, 0u16, 0u8));
        for (i, &(k, v)) in headers.iter().enumerate() {
            let woff = out.len() - start;
            if let Ok((_, val_pos, hflags)) = self.encode_one_immediate(k, v, IndexingMode::Indexed, allow_insert, out) {
                has_sensitive |= (hflags & EHF_SENSITIVE) != 0;
                if i + 1 == n {
                    tail_meta = (woff as u16, val_pos.saturating_sub(start + woff) as u16, hflags);
                }
            }
        }
        if !has_sensitive && n.wrapping_sub(1) < ENC_SEC_HDR_MAX && (flags <= 1 || (flags == 2 && self.dyn_gen == start_gen)) {
            self.maybe_cache_pairs(headers, flags, &out[start..], tail_meta, pre_sigs);
        }
    }

    #[inline(never)]
    fn encode_into_varied_tail(&mut self, slot: usize, headers: &[(&[u8], &[u8])], is_val: bool, out: &mut Vec<u8>) {
        let (flags, (lk, lv)) = (self.fast_flags, headers[headers.len() - 1]);
        let Some((woff, hflags, nh, val_mask)) = self.enc_cache.as_deref().map(|ec| {
            let s = &ec.arena.slots[slot];
            (s.tail_woff as usize, s.tail_hflags, s.tail_name_hash, s.tail_dyn_val_mask)
        }) else {
            self.encode_pairs_miss(headers, None, out);
            return;
        };
        let mut indexed: Option<usize> = None;
        let mut emit_val_only = is_val && (flags <= 1 || (hflags & EHF_STATIC_NON_INS) != 0);
        if !emit_val_only && is_val && (hflags & EHF_DYN_NON_INS) != 0 && self.hash_seed != 0 {
            let is_path = (hflags & EHF_PATH_NON_INS) != 0;
            if is_path && (lv == b"/" || eq_bytes_swar(lv, b"/index.html")) {
                indexed = Some(if lv.len() == 1 { 4 } else { 5 });
            } else {
                let nh = if nh != 0 {
                    nh
                } else if is_path {
                    static_name_hash(self.hash_seed, 4)
                } else {
                    hash_bytes_wy::<false>(lk, self.hash_seed)
                };
                let he64 = mix_val_hash(nh, lv);
                let (fp, b) = (pack_exact_fp(he64, lk.len(), lv.len()), tail_val_bloom(he64));
                if (val_mask & b) == b
                    && let Some(didx) = self.find_dyn_entry(&self.exact_slots.slots, he64 as usize, fp, (if is_path { 4 } else { 0 }, lk, Some(lv)))
                {
                    indexed = Some(didx);
                } else if fp != self.last_miss_fp[usize::from(is_path)] {
                    self.last_miss_fp[usize::from(is_path)] = fp;
                    emit_val_only = true;
                }
            }
        }
        if let Some(ec) = self.enc_cache.as_deref() {
            if let Some(didx) = indexed {
                push_slot_wire_fast(ec, &ec.arena.slots[slot], woff, out);
                let _ = emit_indexed(didx, out);
                return;
            }
            if emit_val_only {
                push_slot_wire_fast(ec, &ec.arena.slots[slot], ec.arena.slots[slot].tail_val_start as usize, out);
                encode_str_hpack_vec_cached(&mut self.tail_vals, lv, self.use_huffman, 0, out);
                return;
            }
            push_slot_wire_fast(ec, &ec.arena.slots[slot], woff, out);
        }
        let _ = self.encode_one_immediate(lk, lv, IndexingMode::Indexed, self.dynamic.max_size() > 0, out);
    }

    #[inline(never)]
    fn encode_into_other_slots(&mut self, headers: &[(&[u8], &[u8])], want_meta: u16, out: &mut Vec<u8>) {
        let (flags, seed, dyn_gen) = (self.fast_flags, self.hash_seed, self.dyn_gen);
        let mut pre_sigs = None;
        if let Some(ec) = self.enc_cache.as_deref_mut() {
            let sigs = pairs_sigs(headers, flags, seed);
            pre_sigs = Some(sigs);
            if let Some(idx) = ec.probe_exact_set(sigs.0, headers, want_meta, dyn_gen) {
                push_slot_wire_fast(ec, &ec.arena.slots[idx], ec.arena.slots[idx].wire_len as usize, out);
                return;
            }
        }
        self.encode_pairs_miss(headers, pre_sigs, out);
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    #[inline(always)]
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2 && n.wrapping_sub(1) < ENC_SEC_HDR_MAX {
            let Self { dyn_gen, enc_cache, use_huffman, last_miss_fp, tail_vals, .. } = self;
            if let Some(ec) = enc_cache.as_deref() {
                let mru_idx = (ec.mru_slot as usize) & (CACHE_SLOTS - 1);
                let sec = &ec.arena.slots[mru_idx];
                let want_meta = (n as u16) | ((flags as u16) << 8);
                match Self::enc_sec_check(ec, sec, headers, want_meta, *dyn_gen) {
                    EncHit::Exact => push_slot_wire_fast(ec, sec, sec.wire_len as usize, out),
                    EncHit::VariedTailVal => {
                        let (lk, lv) = headers[n - 1];
                        if flags <= 1 || (sec.tail_hflags & EHF_STATIC_NON_INS) != 0 {
                            push_slot_wire_fast(ec, sec, sec.tail_val_start as usize, out);
                            encode_str_hpack_vec_cached(tail_vals, lv, *use_huffman, 0, out);
                            return;
                        }
                        if (sec.tail_hflags & (EHF_DYN_NON_INS | EHF_PATH_NON_INS)) == EHF_DYN_NON_INS && sec.tail_name_hash != 0 {
                            let he64 = mix_val_hash(sec.tail_name_hash, lv);
                            let b = tail_val_bloom(he64);
                            if (sec.tail_dyn_val_mask & b) != b {
                                let fp = pack_exact_fp(he64, lk.len(), lv.len());
                                if fp != last_miss_fp[0] {
                                    last_miss_fp[0] = fp;
                                    push_slot_wire_fast(ec, sec, sec.tail_val_start as usize, out);
                                    encode_str_hpack_vec_cached(tail_vals, lv, *use_huffman, he64, out);
                                    return;
                                }
                            }
                        }
                        self.encode_into_varied_tail(mru_idx, headers, true, out);
                    }
                    EncHit::VariedTail => self.encode_into_varied_tail(mru_idx, headers, false, out),
                    EncHit::Miss => self.encode_into_other_slots(headers, want_meta, out),
                }
                return;
            }
        }
        self.encode_pairs_miss(headers, None, out);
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
        let mut sink = SliceSink::new(dst);
        let (written, all_indexed) = self.encode_outbound_into_sink(OutboundHeaders::Pairs(headers), &mut sink).ok()?;
        if all_indexed && !self.dynamic.is_empty() && headers.len() <= ENC_SEC_HDR_MAX {
            self.maybe_cache_pairs(headers, 2, &dst[..written], (0, 0, 0), None);
        }
        Some(written)
    }

    /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
    #[inline]
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.encode_headers_with_modes(&[(name, value, mode)], out);
    }
    /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
    #[inline]
    pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        let _ = self.encode_outbound_into_sink(OutboundHeaders::Modes(headers), out);
    }
    /// Encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3), flushing any pending RFC 7541 §4.2 dynamic table size updates first.
    #[inline]
    pub fn encode_never_indexed(&mut self, name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        let _ = self.encode_outbound_into_sink(OutboundHeaders::Modes(&[(name, value, IndexingMode::NeverIndexed)]), out);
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

    #[inline(never)]
    fn encode_outbound_into_sink(&mut self, headers: OutboundHeaders<'_>, out: &mut dyn ByteSink) -> Result<(usize, bool), SinkOverflow> {
        let start = out.len();
        let mut staged = HpackStageBuf::new(0);
        let seed = self.seed();
        let (allow_insert, mut log, mut heap, mut all_indexed) = (self.dynamic.max_size() > 0, TxPendingLog::new(self.dynamic.size(), seed), Vec::new(), true);
        let res = self.peek_pending_size_updates_into(&mut staged).and_then(|()| {
            for_each_outbound_header(headers, |name, value, mode, first_up| -> Result<(), SinkOverflow> {
                all_indexed &= self.encode_field_deferred((name, value), (mode, first_up, allow_insert), &mut log, &mut heap, &mut staged, |_| Ok(()))?;
                Ok(())
            })?;
            out.try_extend_from_slice(staged.payload_from(0))
        });
        if let Err(e) = res {
            out.truncate(start);
            return Err(e);
        }
        self.commit_pending_size_updates();
        if !log.entries.is_empty() || log.cleared_real || log.pending_miss_fp[0].is_some() || log.pending_miss_fp[1].is_some() {
            self.commit_tx_log(&log);
        }
        Ok((out.len() - start, all_indexed))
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
        self.encode_outbound_into_sink(OutboundHeaders::Pairs(headers), out).map(|(n, _)| n)
    }

    /// Transactionally encodes a single `(name, value)` header into any [`ByteSink`] using an explicit [`IndexingMode`], returning bytes written.
    #[inline(always)]
    pub fn encode_header_with_mode_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Modes(&[(name, value, mode)]), &mut as_dyn_sink(out)).map(|(n, _)| n)
    }

    /// Transactionally encodes a slice of `(name, value, IndexingMode)` headers into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    #[inline(always)]
    pub fn encode_headers_with_modes_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Modes(headers), &mut as_dyn_sink(out)).map(|(n, _)| n)
    }

    /// Transactionally encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3) into any [`ByteSink`], returning bytes written.
    #[inline(always)]
    pub fn encode_never_indexed_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Modes(&[(name, value, IndexingMode::NeverIndexed)]), &mut as_dyn_sink(out)).map(|(n, _)| n)
    }

    /// Encodes all entries of a [`marbhttp_header_secure::HeaderMap`] into `out`, lowercasing custom names and encoding sensitive entries as Never-Indexed (`0x10`).
    #[inline]
    pub fn encode_header_map(&mut self, headers: &marbhttp_header_secure::HeaderMap, out: &mut Vec<u8>) {
        let _ = self.encode_outbound_into_sink(OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false }, out);
    }

    /// Transactionally encodes all entries of a [`marbhttp_header_secure::HeaderMap`] into any [`ByteSink`], lowercasing custom names and encoding sensitive entries as Never-Indexed (`0x10`).
    #[inline(always)]
    pub fn encode_header_map_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &marbhttp_header_secure::HeaderMap, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_outbound_into_sink(OutboundHeaders::Head { prefix: &[], headers, skip_host: false, skip_protocol: false }, &mut as_dyn_sink(out)).map(|(n, _)| n)
    }
}
