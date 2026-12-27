//! RFC 7541 HPACK encoder with O(1) seeded dynamic-table indexing, prefix/tail block caching, and single-pass Huffman compression.

use super::{
    find_static, mix_val_hash, next_seed64, pack_exact_fp, seeded_hash_slice, static_name_at, static_name_hash,
    table::{probe_find, probe_insert, DynIndex, DynamicTable},
    DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_LEN,
};
use crate::error::H2Error;
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{copy_short_inline, encode_string_prefixed, eq_bytes_swar, is_sensitive_header, read_u32_ne, read_u64_ne, IndexingMode},
    impl_default, prefixed_int, ByteSink, SinkOverflow, SliceSink,
};

const ENC_CACHE_SLOTS: usize = 8;
const ENC_RECENT_SIGS: usize = 8;
const ENC_SEC_HDR_MAX: usize = 12;
const ENC_SEC_KV_MAX: usize = 1024;
const ENC_SEC_WIRE_MAX: usize = 512;
const ENC_VAL_CACHE_MAX: usize = 256;
const TX_STACK_CAP: usize = 16;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);
const EHF_STATIC_NON_INS: u8 = 1;
const EHF_DYN_NON_INS: u8 = 2;
const EHF_PATH_NON_INS: u8 = 4;

#[inline(always)]
fn push_wire_fast(wire: &[u8; ENC_SEC_WIRE_MAX], wlen: usize, out: &mut Vec<u8>) {
    let (start, avail) = (out.len(), out.capacity() - out.len());
    if wlen <= 16 && avail >= 16 {
        out.extend_from_slice(&wire[..16]);
        out.truncate(start + wlen);
    } else if wlen <= 160 && avail >= 160 {
        out.extend_from_slice(&wire[..160]);
        out.truncate(start + wlen);
    } else {
        out.extend_from_slice(&wire[..wlen]);
    }
}

#[inline(always)]
fn tx_name_bit(seed: u64, name: &[u8]) -> u64 {
    1u64 << ((seeded_hash_slice(seed, name) >> 58) as u32)
}

#[inline(always)]
fn quick_headers_sig(headers: &[(&[u8], &[u8])], flags: u8, seed: u64) -> u64 {
    let (n, mut h) = (headers.len(), seed ^ (((headers.len() as u64) << 8) | (flags as u64)));
    for idx in [0, n >> 1, n.saturating_sub(2)] {
        let (k, v) = headers[idx];
        let kb = if k.len() >= 4 { read_u32_ne(&k[k.len() - 4..]) as u64 } else { k.first().copied().unwrap_or(0) as u64 };
        let vb = if v.len() >= 4 { read_u32_ne(&v[v.len() - 4..]) as u64 } else { v.last().copied().unwrap_or(0) as u64 };
        let vm = if v.len() > 8 { read_u32_ne(&v[v.len() >> 1..]) as u64 } else { 0 };
        h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((k.len() as u64) << 32) ^ (v.len() as u64) ^ kb ^ vb.rotate_left(13) ^ vm.rotate_left(29);
    }
    h | 1
}

#[inline(always)]
fn quick_headers_shape_sig(headers: &[(&[u8], &[u8])], flags: u8, seed: u64) -> u64 {
    let (n, mut h) = (headers.len(), seed ^ (((headers.len() as u64) << 16) | (flags as u64)));
    for idx in [0, n - 1] {
        let (k, _) = headers[idx];
        let kb = if k.len() >= 4 { read_u32_ne(&k[k.len() - 4..]) as u64 } else { k.first().copied().unwrap_or(0) as u64 };
        h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ ((k.len() as u64) << 24) ^ kb;
    }
    h | 1
}

#[inline(always)]
fn emit_indexed<S: ByteSink + ?Sized>(idx: usize, out: &mut S) -> Result<(), SinkOverflow> {
    if idx < 127 {
        out.try_push(0x80 | (idx as u8))
    } else {
        prefixed_int::encode_into(idx as u64, 7, 0x80, out)
    }
}

#[cold]
#[inline(never)]
fn encode_hpack_str_long<S: ByteSink + ?Sized>(input: &[u8], use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
    encode_string_prefixed(input, 7, 0x80, 0x00, use_huffman, out)
}

#[inline(always)]
fn encode_hpack_str<S: ByteSink + ?Sized>(input: &[u8], use_huffman: bool, out: &mut S) -> Result<(), SinkOverflow> {
    let len = input.len();
    if len < 127 {
        let start = out.len();
        if let Some(dst) = out.try_claim_slice(1 + len) {
            if use_huffman
                && len > 2
                && let Some(hlen) = marbhttp_header_secure::huffman::huffman_encode_into_slice(input, &mut dst[1..len])
            {
                dst[0] = 0x80 | (hlen as u8);
                out.truncate(start + 1 + hlen);
                return Ok(());
            }
            dst[0] = len as u8;
            if len != 0 {
                copy_short_inline(&mut dst[1..1 + len], input);
            }
            return Ok(());
        }
    }
    encode_hpack_str_long(input, use_huffman, out)
}

#[derive(Clone, Copy, Debug)]
struct EncHdrSpan {
    off: u16,
    woff: u16,
    nl_vl: u32,
    nwlen: u16,
    flags: u8,
    _pad: u8,
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct EncSecSlot {
    dyn_gen: u64,
    dyn_gen_mask: u64,
    wire_len: u16,
    meta: u16,
    _pad: u32,
    name_hashes: [u64; ENC_SEC_HDR_MAX],
    hdrs: [EncHdrSpan; ENC_SEC_HDR_MAX],
    kv: [u8; ENC_SEC_KV_MAX + 48],
    wire: [u8; ENC_SEC_WIRE_MAX],
}

#[derive(Clone, Debug)]
struct EncCache {
    slots: [EncSecSlot; ENC_CACHE_SLOTS],
    metas: [u16; ENC_CACHE_SLOTS],
    mru: u8,
    used: u8,
    next_evict: u8,
    recent_pos: u8,
    recent_sigs: [u64; ENC_RECENT_SIGS],
}

const EMPTY_ENC_HDR: EncHdrSpan = EncHdrSpan { off: 0, woff: 0, nl_vl: 0, nwlen: 0, flags: 0, _pad: 0 };

const EMPTY_ENC_SEC: EncSecSlot =
    EncSecSlot { dyn_gen: 0, dyn_gen_mask: 0, wire_len: 0, meta: 0, _pad: 0, name_hashes: [0; ENC_SEC_HDR_MAX], hdrs: [EMPTY_ENC_HDR; ENC_SEC_HDR_MAX], kv: [0; ENC_SEC_KV_MAX + 48], wire: [0; ENC_SEC_WIRE_MAX] };

#[derive(Clone, Copy)]
enum EncHit {
    Miss,
    Exact,
    VariedVal(usize),
    VariedTail,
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

struct TxSpillIndex {
    exact: Vec<(u32, u32)>,
    names: Vec<(u32, u32)>,
    exact_used: usize,
    names_used: usize,
    seed: u64,
}

impl TxSpillIndex {
    #[cold]
    #[inline(never)]
    fn new(seed: u64) -> Self {
        let s = if seed != 0 { seed } else { next_seed64() };
        Self { exact: alloc::vec![(0, 0); 64], names: alloc::vec![(0, 0); 64], exact_used: 0, names_used: 0, seed: s }
    }

    #[inline]
    fn clear(&mut self) {
        if self.exact_used > 0 {
            self.exact.fill((0, 0));
            self.exact_used = 0;
        }
        if self.names_used > 0 {
            self.names.fill((0, 0));
            self.names_used = 0;
        }
    }

    #[cold]
    #[inline(never)]
    fn grow_and_rehash(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], owned_names: &[u8], live_start: usize, len: usize, exact: bool) {
        let cap = ((len - live_start) * 4).max(64).next_power_of_two();
        if exact {
            self.exact.clear();
            self.exact.resize(cap, (0, 0));
            self.exact_used = 0;
        } else {
            self.names.clear();
            self.names.resize(cap, (0, 0));
            self.names_used = 0;
        }
        let (seed, dropped, count) = (self.seed, live_start as u32, (len - live_start) as u32);
        for idx in live_start..len {
            let p = if idx < TX_STACK_CAP { log_stack[idx] } else { log_spill[idx - TX_STACK_CAP] };
            let name = p.name_bytes(owned_names);
            let hn = seeded_hash_slice(seed, name);
            let tag = (idx + 1) as u32;
            if exact {
                let he = mix_val_hash(hn, p.value);
                probe_insert(&mut self.exact, &mut self.exact_used, he as usize, (tag, pack_exact_fp(he, name.len(), p.value.len())), dropped, count);
            } else {
                probe_insert(&mut self.names, &mut self.names_used, hn as usize, (tag, hn as u32), dropped, count);
            }
        }
    }

    #[inline]
    fn insert(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], owned_names: &[u8], idx: usize, p: TxPending<'_>, (live_start, len): (usize, usize)) {
        let name = p.name_bytes(owned_names);
        let hn = seeded_hash_slice(self.seed, name);
        let he = mix_val_hash(hn, p.value);
        let (tag, dropped, count) = ((idx + 1) as u32, live_start as u32, (len - live_start) as u32);
        if probe_insert(&mut self.exact, &mut self.exact_used, he as usize, (tag, pack_exact_fp(he, name.len(), p.value.len())), dropped, count) {
            self.grow_and_rehash(log_stack, log_spill, owned_names, live_start, len, true);
        }
        if probe_insert(&mut self.names, &mut self.names_used, hn as usize, (tag, hn as u32), dropped, count) {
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
    #[inline(always)]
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
    fn find_exact(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        if self.len == self.live_start || (self.name_bloom & tx_name_bit(self.hash_seed, name)) == 0 {
            return None;
        }
        if let Some(ix) = self.spill_index.as_deref() {
            let he = mix_val_hash(seeded_hash_slice(ix.seed, name), value);
            return probe_find(&ix.exact, he as usize, pack_exact_fp(he, name.len(), value.len()), |tag| {
                let idx = (tag - 1) as usize;
                if idx >= self.live_start {
                    let p = self.get(idx);
                    let pn = p.name_bytes(&self.owned_names);
                    if pn.len() == name.len() && p.value.len() == value.len() && eq_bytes_swar(p.value, value) && eq_bytes_swar(pn, name) {
                        return Some(STATIC_LEN + 1 + (self.len - 1 - idx));
                    }
                }
                None
            });
        }
        let mut i = self.len;
        while i > self.live_start {
            i -= 1;
            let p = self.stack[i];
            let pn = p.name_bytes(&self.owned_names);
            if pn.len() == name.len() && p.value.len() == value.len() && eq_bytes_swar(p.value, value) && eq_bytes_swar(pn, name) {
                return Some(STATIC_LEN + 1 + (self.len - 1 - i));
            }
        }
        None
    }

    #[inline]
    fn find_name(&self, name: &[u8]) -> Option<usize> {
        if self.len == self.live_start || (self.name_bloom & tx_name_bit(self.hash_seed, name)) == 0 {
            return None;
        }
        if let Some(ix) = self.spill_index.as_deref() {
            let hn = seeded_hash_slice(ix.seed, name);
            return probe_find(&ix.names, hn as usize, hn as u32, |tag| {
                let idx = (tag - 1) as usize;
                if idx >= self.live_start {
                    let p = self.get(idx);
                    let pn = p.name_bytes(&self.owned_names);
                    if pn.len() == name.len() && eq_bytes_swar(pn, name) {
                        return Some(STATIC_LEN + 1 + (self.len - 1 - idx));
                    }
                }
                None
            });
        }
        let mut i = self.len;
        while i > self.live_start {
            i -= 1;
            let p = self.stack[i];
            let pn = p.name_bytes(&self.owned_names);
            if pn.len() == name.len() && eq_bytes_swar(pn, name) {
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
            self.len += 1;
            self.virt_size += p.entry_size;
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.insert(&self.stack, &self.spill, &self.owned_names, idx, p, (self.live_start, self.len));
            }
        } else {
            if self.spill_index.is_none() {
                self.materialize_spill_index();
            }
            self.spill.push(p);
            self.len += 1;
            self.virt_size += p.entry_size;
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.insert(&self.stack, &self.spill, &self.owned_names, idx, p, (self.live_start, self.len));
            }
        }
    }
}

/// RFC 7541 HPACK encoder with compact O(1) seeded bounded open-addressed dynamic-table hash indexing and single-pass Huffman compression.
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
}

impl_default!(HpackEncoder => Self::new(DEFAULT_HEADER_TABLE_SIZE));

impl HpackEncoder {
    pub_getters! {
        #[inline] dynamic_table(&self) -> &DynamicTable => &self.dynamic, "Returns a reference to the encoder's dynamic table.";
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
        }
    }

    /// Creates a new HPACK encoder with an explicit `no_std` CSPRNG hash seed for HashDoS resistance parity with [`marbhttp_header_secure::HeaderMap::with_seed`].
    #[inline]
    pub const fn with_seed(max_table_size: usize, seed: u64) -> Self {
        let mut s = Self::new(max_table_size);
        s.hash_seed = seed | 1;
        s
    }

    #[inline(always)]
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
            if let Some(c) = self.enc_cache.as_deref_mut() {
                c.metas = [0; ENC_CACHE_SLOTS];
                c.used = 0;
                c.mru = 0;
                c.next_evict = 0;
                c.recent_sigs = [0; ENC_RECENT_SIGS];
                for s in &mut c.slots {
                    s.meta = 0;
                }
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

    #[inline]
    pub(crate) fn queue_size_update(&mut self, new_max: usize) {
        self.dynamic.set_max_size(new_max);
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        if self.dynamic.is_empty() {
            self.exact_slots.clear();
            self.name_slots.clear();
            self.has_dyn_path = false;
            self.last_path_miss_fp = 0;
        }
        (self.pending_min_size, self.pending_final_size, self.fast_flags) = (Some(self.pending_min_size.map_or(new_max, |m| m.min(new_max))), Some(new_max), 3);
    }

    #[inline]
    pub(crate) fn peek_pending_size_updates(&self, out: &mut Vec<u8>) {
        let _ = self.peek_pending_size_updates_into(out);
    }

    #[inline]
    pub(crate) fn commit_pending_size_updates(&mut self) {
        if let Some(m) = self.pending_min_size.take() {
            self.announced_size = self.pending_final_size.take().unwrap_or(m);
            self.sync_fast_flags();
        }
    }

    #[cold]
    #[inline(never)]
    fn alloc_enc_cache(slot: &mut Option<Box<EncCache>>) -> &mut EncCache {
        slot.insert(Box::new(EncCache { slots: [EMPTY_ENC_SEC; ENC_CACHE_SLOTS], metas: [0; ENC_CACHE_SLOTS], mru: 0, used: 0, next_evict: 0, recent_pos: 0, recent_sigs: [0; ENC_RECENT_SIGS] }))
    }

    #[inline(always)]
    fn diff_kv_fast<const MAX: usize>(kv: &[u8; ENC_SEC_KV_MAX + 48], off: usize, b: &[u8]) -> u64 {
        let n = b.len();
        let off = off & (ENC_SEC_KV_MAX - 1);
        if n <= MAX {
            let a = &kv[off..off + MAX];
            if MAX > 16 && n >= 16 {
                let mut d =
                    (read_u64_ne(a) ^ read_u64_ne(b)) | (read_u64_ne(&a[8..]) ^ read_u64_ne(&b[8..])) | (read_u64_ne(&a[n - 16..]) ^ read_u64_ne(&b[n - 16..])) | (read_u64_ne(&a[n - 8..]) ^ read_u64_ne(&b[n - 8..]));
                if MAX > 32 && n > 32 {
                    d |= (read_u64_ne(&a[16..]) ^ read_u64_ne(&b[16..])) | (read_u64_ne(&a[24..]) ^ read_u64_ne(&b[24..]));
                }
                d
            } else if n >= 8 {
                (read_u64_ne(a) ^ read_u64_ne(b)) | (read_u64_ne(&a[n - 8..]) ^ read_u64_ne(&b[n - 8..]))
            } else if n >= 4 {
                ((read_u32_ne(a) ^ read_u32_ne(b)) | (read_u32_ne(&a[n - 4..]) ^ read_u32_ne(&b[n - 4..]))) as u64
            } else if n == 0 {
                0
            } else {
                ((a[0] ^ b[0]) | (a[n >> 1] ^ b[n >> 1]) | (a[n - 1] ^ b[n - 1])) as u64
            }
        } else {
            u64::from(!eq_bytes_swar(&kv[off..off + n], b))
        }
    }

    #[inline(never)]
    fn enc_sec_check_mid(sec: &EncSecSlot, headers: &[(&[u8], &[u8])]) -> EncHit {
        let mut diff_idx = usize::MAX;
        for (i, (&(k, v), h)) in headers.iter().zip(&sec.hdrs).enumerate() {
            let (off, nl, vl) = (h.off as usize, (h.nl_vl & 0xFFFF) as usize, (h.nl_vl >> 16) as usize);
            if k.len() != nl || Self::diff_kv_fast::<16>(&sec.kv, off, k) != 0 {
                return EncHit::Miss;
            }
            if v.len() != vl || Self::diff_kv_fast::<48>(&sec.kv, off + nl, v) != 0 {
                if diff_idx != usize::MAX {
                    return EncHit::Miss;
                }
                diff_idx = i;
            }
        }
        if diff_idx != usize::MAX && sec.hdrs[diff_idx].nwlen > 0 {
            EncHit::VariedVal(diff_idx)
        } else {
            EncHit::Miss
        }
    }

    #[inline(always)]
    fn enc_sec_check(sec: &EncSecSlot, headers: &[(&[u8], &[u8])], want_meta: u16, dyn_gen: u64) -> EncHit {
        if sec.meta != want_meta || ((sec.dyn_gen ^ dyn_gen) & sec.dyn_gen_mask) != 0 {
            return EncHit::Miss;
        }
        let n = headers.len();
        let mut diff = 0u64;
        for (&(k, v), h) in headers[..n - 1].iter().zip(&sec.hdrs) {
            let (nl, vl) = (k.len(), v.len());
            if ((nl | (vl << 16)) ^ (h.nl_vl as usize)) != 0 {
                return Self::enc_sec_check_mid(sec, headers);
            }
            let off = h.off as usize;
            diff |= Self::diff_kv_fast::<16>(&sec.kv, off, k) | Self::diff_kv_fast::<48>(&sec.kv, off + nl, v);
        }
        if diff != 0 {
            return Self::enc_sec_check_mid(sec, headers);
        }
        let ((lk, lv), lh) = (headers[n - 1], &sec.hdrs[n - 1]);
        let (off, nl, vl) = (lh.off as usize, (lh.nl_vl & 0xFFFF) as usize, (lh.nl_vl >> 16) as usize);
        if lk.len() == nl && Self::diff_kv_fast::<16>(&sec.kv, off, lk) == 0 {
            if lv.len() == vl && Self::diff_kv_fast::<48>(&sec.kv, off + nl, lv) == 0 {
                EncHit::Exact
            } else if lh.nwlen > 0 {
                EncHit::VariedVal(n - 1)
            } else if n >= 2 && lh.woff > 0 {
                EncHit::VariedTail
            } else {
                EncHit::Miss
            }
        } else if n >= 2 && lh.woff > 0 {
            EncHit::VariedTail
        } else {
            EncHit::Miss
        }
    }

    #[cold]
    #[inline(never)]
    fn store_enc_sec(cache: &mut Option<Box<EncCache>>, hash_seed: u64, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64, wire: &[u8], wmeta: &[(u16, u16, u8); ENC_SEC_HDR_MAX]) {
        let n = headers.len();
        if wire.len() > ENC_SEC_WIRE_MAX || n > ENC_SEC_HDR_MAX {
            return;
        }
        let mut kv_total = 0usize;
        for &(k, v) in headers {
            if v.len() > ENC_VAL_CACHE_MAX {
                return;
            }
            kv_total += k.len() + v.len();
        }
        if kv_total > ENC_SEC_KV_MAX {
            return;
        }
        let ec = match cache.as_deref_mut() {
            Some(c) => c,
            None => Self::alloc_enc_cache(cache),
        };
        let idx = if (ec.used as usize) < ENC_CACHE_SLOTS {
            let i = ec.used as usize;
            ec.used += 1;
            i
        } else {
            let mut e = ec.next_evict as usize;
            if e == ec.mru as usize {
                e = (e + 1) & (ENC_CACHE_SLOTS - 1);
            }
            ec.next_evict = ((e + 1) & (ENC_CACHE_SLOTS - 1)) as u8;
            e
        };
        let meta = (n as u16) | ((flags as u16) << 8);
        ec.metas[idx] = meta;
        ec.mru = idx as u8;
        let sec = &mut ec.slots[idx];
        let mut off = 0usize;
        for (i, &(k, v)) in headers.iter().enumerate() {
            let (woff, nwlen, hflags) = wmeta[i];
            sec.hdrs[i] = EncHdrSpan { off: off as u16, woff, nl_vl: (k.len() as u32) | ((v.len() as u32) << 16), nwlen, flags: hflags, _pad: 0 };
            sec.name_hashes[i] = if (hflags & EHF_DYN_NON_INS) != 0 && hash_seed != 0 {
                if (hflags & EHF_PATH_NON_INS) != 0 {
                    static_name_hash(hash_seed, 4)
                } else {
                    seeded_hash_slice(hash_seed, k)
                }
            } else {
                0
            };
            sec.kv[off..off + k.len()].copy_from_slice(k);
            off += k.len();
            sec.kv[off..off + v.len()].copy_from_slice(v);
            off += v.len();
        }
        (sec.dyn_gen, sec.dyn_gen_mask, sec.wire_len, sec.meta) = (dyn_gen, if (flags & 2) != 0 { u64::MAX } else { 0 }, wire.len() as u16, meta);
        sec.wire[..wire.len()].copy_from_slice(wire);
    }

    #[inline]
    fn maybe_cache_enc_sec(&mut self, headers: &[(&[u8], &[u8])], flags: u8, wire: &[u8], wmeta: &[(u16, u16, u8); ENC_SEC_HDR_MAX]) {
        if headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX && wire.len() <= ENC_SEC_WIRE_MAX {
            let hash_seed = self.seed();
            let sig = quick_headers_sig(headers, flags, hash_seed);
            let shape_sig = if headers.len() >= 2 { quick_headers_shape_sig(headers, flags, hash_seed) } else { 0 };
            let admit = if let Some(ec) = self.enc_cache.as_deref_mut() {
                let hit = ec.recent_sigs.iter().any(|&s| s == sig || (shape_sig != 0 && s == shape_sig));
                if !hit {
                    let p = ec.recent_pos as usize;
                    ec.recent_sigs[p] = sig;
                    ec.recent_pos = ((p + 1) & (ENC_RECENT_SIGS - 1)) as u8;
                    if shape_sig != 0 {
                        let p2 = ec.recent_pos as usize;
                        ec.recent_sigs[p2] = shape_sig;
                        ec.recent_pos = ((p2 + 1) & (ENC_RECENT_SIGS - 1)) as u8;
                    }
                }
                hit
            } else if self.last_enc_sig == 0 {
                self.last_enc_sig = sig;
                false
            } else if self.last_enc_sig == sig || (shape_sig != 0 && self.last_enc_sig == shape_sig) {
                true
            } else {
                let prev = self.last_enc_sig;
                let ec = Self::alloc_enc_cache(&mut self.enc_cache);
                ec.recent_sigs[0] = prev;
                ec.recent_sigs[1] = sig;
                ec.recent_pos = 2;
                if shape_sig != 0 {
                    ec.recent_sigs[2] = shape_sig;
                    ec.recent_pos = 3;
                }
                false
            };
            if admit {
                let dyn_gen = if (flags & 2) != 0 { self.dyn_gen } else { 0 };
                Self::store_enc_sec(&mut self.enc_cache, hash_seed, headers, flags, dyn_gen, wire, wmeta);
            }
        }
    }

    #[inline(always)]
    fn find_tx_or_dyn_name(&self, name: &[u8], hn64: Option<u64>, live_real: usize, live_pending: usize, tx: Option<&TxPendingLog<'_>>) -> usize {
        if let Some(pidx) = tx.and_then(|t| t.find_name(name)) {
            pidx
        } else if live_real > 0 && !self.name_slots.slots.is_empty() {
            let hn = hn64.unwrap_or_else(|| seeded_hash_slice(self.hash_seed, name)) as usize;
            self.find_dyn_name(hn, name).filter(|&i| i - STATIC_LEN - 1 < live_real).map_or(0, |i| i + live_pending)
        } else {
            0
        }
    }

    #[inline(always)]
    fn try_emit_tx_or_dyn_exact<S: ByteSink + ?Sized>(
        &self, (name, value): (&[u8], &[u8]), static_idx: u8, hn64: Option<u64>, (live_real, live_pending): (usize, usize), tx: Option<&TxPendingLog<'_>>, out: &mut S,
    ) -> Result<(bool, Option<usize>), SinkOverflow> {
        if let Some(t) = tx
            && let Some(pidx) = t.find_exact(name, value)
        {
            emit_indexed(pidx, out)?;
            return Ok((true, None));
        }
        if live_real > 0 && !self.exact_slots.slots.is_empty() {
            let hn = if static_idx != 0 { static_name_hash(self.hash_seed, static_idx as usize) } else { hn64.unwrap_or_else(|| seeded_hash_slice(self.hash_seed, name)) };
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

    #[inline]
    fn encode_header_core<S: ByteSink + ?Sized>(&self, name: &[u8], value: &[u8], mode: IndexingMode, allow_insert: bool, tx: Option<&TxPendingLog<'_>>, out: &mut S) -> Result<EncodeCoreOut, SinkOverflow> {
        let live_pending = tx.map_or(0, TxPendingLog::live_count);
        let live_real = tx.map_or(self.dynamic.len(), |t| if t.cleared_real { 0 } else { self.dynamic.len().saturating_sub(t.virt_dropped) });
        if mode != IndexingMode::Indexed {
            let prefix_mask = if mode == IndexingMode::NeverIndexed || is_sensitive_header(name) { 0x10 } else { 0x00 };
            let nidx = find_static(name, value).map(|(i, _)| i).unwrap_or_else(|| self.find_tx_or_dyn_name(name, None, live_real, live_pending, tx));
            prefixed_int::encode_into(nidx as u64, 4, prefix_mask, out)?;
            if nidx == 0 {
                encode_hpack_str(name, self.use_huffman, out)?;
            }
            encode_hpack_str(value, self.use_huffman, out)?;
            return Ok((false, None, None, 0, 0));
        }
        let (name_idx, static_idx, sens, vol, hn_opt, he_opt, miss_fp) = match find_static(name, value) {
            Some((idx, true)) => {
                out.try_push(0x80 | (idx as u8))?;
                return Ok((true, None, None, 0, 0));
            }
            Some((idx, false)) => {
                let (s, mut v, mut he_opt, mut miss_fp) = (((SENSITIVE_STATIC_MASK >> idx) & 1) != 0, ((VOLATILE_STATIC_MASK >> idx) & 1) != 0, None, None);
                if !s && !v {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), idx as u8, None, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None, 0, 0));
                    }
                    he_opt = he;
                    if idx == 4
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
                }
                (idx, idx as u8, s, v, Some(0usize), he_opt, miss_fp)
            }
            None => {
                let s = is_sensitive_header(name);
                let hn64 = (self.hash_seed != 0 && live_real > 0 && (!self.exact_slots.slots.is_empty() || !self.name_slots.slots.is_empty())).then(|| seeded_hash_slice(self.hash_seed, name));
                let he_opt = if !s {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), 0, hn64, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None, 0, 0));
                    }
                    he
                } else {
                    None
                };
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
                (name_idx, 0u8, s, miss_fp.is_some(), hn64.map(|h| h as usize), he_opt, miss_fp)
            }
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
            let hf = if max_sz == 0 || sens || (static_idx != 0 && static_idx != 4) {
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

    #[inline(always)]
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
            (_, Some(he)) => (if static_idx != 0 { 0 } else { seeded_hash_slice(seed, name) as usize }, he),
            _ if static_idx != 0 => (0, mix_val_hash(static_name_hash(seed, static_idx as usize), value) as usize),
            _ => {
                let hn64 = seeded_hash_slice(seed, name);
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
            self.exact_slots.clear();
            self.name_slots.clear();
            self.has_dyn_path = false;
            self.last_path_miss_fp = 0;
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.sync_fast_flags();
        }
        for i in log.live_start..log.len {
            let p = log.get(i);
            self.commit_insert(p.name_bytes(&log.owned_names), p.value, p.hn_opt, p.he_opt, p.static_idx);
        }
        self.commit_miss_fps(log.pending_miss_fp, log.pending_path_miss_fp);
    }

    #[inline(always)]
    fn record_tx_outcome<'a>(&self, n: &'a [u8], v: &'a [u8], ins: Option<PendingDynInsert>, miss_fp: Option<MissFp>, log: &mut TxPendingLog<'a>) {
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            if static_idx == 0 {
                log.pending_miss_fp = Some(0);
            } else if static_idx == 4 {
                log.pending_path_miss_fp = Some(0);
            }
            log.push(&self.dynamic, TxPending { name: n, value: v, owned_off: u32::MAX, owned_len: 0, hn_opt, he_opt, static_idx, entry_size: n.len().saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD) });
        } else if let Some((is_path, fp)) = miss_fp {
            if is_path {
                log.pending_path_miss_fp = Some(fp);
            } else {
                log.pending_miss_fp = Some(fp);
            }
        }
    }

    #[inline(always)]
    fn encode_one_deferred<'a, S: ByteSink + ?Sized>(&self, n: &'a [u8], v: &'a [u8], mode: IndexingMode, allow_insert: bool, log: &mut TxPendingLog<'a>, out: &mut S) -> Result<bool, SinkOverflow> {
        let (indexed, ins, miss_fp, _, _) = self.encode_header_core(n, v, mode, allow_insert, Some(log), out)?;
        self.record_tx_outcome(n, v, ins, miss_fp, log);
        Ok(indexed)
    }

    #[inline(always)]
    fn encode_one_immediate<S: ByteSink + ?Sized>(&mut self, n: &[u8], v: &[u8], mode: IndexingMode, allow_insert: bool, out: &mut S) -> Result<(bool, usize, u8), SinkOverflow> {
        let (indexed, ins, miss_fp, val_pos, hflags) = self.encode_header_core(n, v, mode, allow_insert, None, out)?;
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

    #[inline(never)]
    fn encode_slice_dyn(&mut self, headers: EncSlice<'_>, transactional: bool, out: &mut dyn ByteSink) -> Result<bool, SinkOverflow> {
        let (allow_insert, mut all_indexed) = (self.dynamic.max_size() > 0, true);
        if transactional {
            let mut log = TxPendingLog::new(self.dynamic.size(), self.hash_seed);
            match headers {
                EncSlice::Pairs(h) => {
                    for &(n, v) in h {
                        all_indexed &= self.encode_one_deferred(n, v, IndexingMode::Indexed, allow_insert, &mut log, out)?;
                    }
                }
                EncSlice::Modes(h) => {
                    for &(n, v, mode) in h {
                        all_indexed &= self.encode_one_deferred(n, v, mode, allow_insert, &mut log, out)?;
                    }
                }
            }
            if log.len > 0 || log.cleared_real || log.pending_miss_fp.is_some() || log.pending_path_miss_fp.is_some() {
                self.commit_tx_log(&log);
            }
        } else {
            match headers {
                EncSlice::Pairs(h) => {
                    for &(n, v) in h {
                        all_indexed &= self.encode_one_immediate(n, v, IndexingMode::Indexed, allow_insert, out)?.0;
                    }
                }
                EncSlice::Modes(h) => {
                    for &(n, v, mode) in h {
                        all_indexed &= self.encode_one_immediate(n, v, mode, allow_insert, out)?.0;
                    }
                }
            }
        }
        Ok(all_indexed)
    }

    #[inline(always)]
    fn push_and_encode_deferred<'a>(
        &self, (n, v): (&'a [u8], &'a [u8]), mode: IndexingMode, allow_insert: bool, val: &mut crate::outbound::H2OutboundValidator<'a>, log: &mut TxPendingLog<'a>, out: &mut Vec<u8>,
    ) -> Result<(), H2Error> {
        val.push(n, v)?;
        let _ = self.encode_one_deferred(n, v, mode, allow_insert, log, out);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn push_and_encode_lowered_deferred<'a>(
        &self, (name, first_up, value): (&[u8], usize, &'a [u8]), allow_insert: bool, val: &mut crate::outbound::H2OutboundValidator<'a>, log: &mut TxPendingLog<'a>, out: &mut Vec<u8>,
    ) -> Result<(), H2Error> {
        let mut stack = [0u8; 256];
        let mut heap = Vec::new();
        let ln: &[u8] = if name.len() <= stack.len() {
            stack[..first_up].copy_from_slice(&name[..first_up]);
            for (d, &b) in stack[first_up..name.len()].iter_mut().zip(&name[first_up..]) {
                *d = b.to_ascii_lowercase();
            }
            &stack[..name.len()]
        } else {
            heap.reserve_exact(name.len());
            heap.extend_from_slice(&name[..first_up]);
            heap.extend(name[first_up..].iter().map(u8::to_ascii_lowercase));
            &heap
        };
        val.push(ln, value)?;
        if let Ok((_, ins, miss_fp, _, _)) = self.encode_header_core(ln, value, IndexingMode::Indexed, allow_insert, Some(log), out) {
            if let Some((hn_opt, he_opt, static_idx)) = ins {
                let entry_size = ln.len().saturating_add(value.len()).saturating_add(HPACK_ENTRY_OVERHEAD);
                if static_idx != 0 {
                    if static_idx == 4 {
                        log.pending_path_miss_fp = Some(0);
                    }
                    log.push(&self.dynamic, TxPending { name: static_name_at(static_idx as usize), value, owned_off: u32::MAX, owned_len: 0, hn_opt, he_opt, static_idx, entry_size });
                } else {
                    log.pending_miss_fp = Some(0);
                    let off = log.owned_names.len() as u32;
                    log.owned_names.extend_from_slice(ln);
                    log.push(&self.dynamic, TxPending { name: b"", value, owned_off: off, owned_len: ln.len() as u32, hn_opt, he_opt, static_idx: 0, entry_size });
                }
            } else if let Some((is_path, fp)) = miss_fp {
                if is_path {
                    log.pending_path_miss_fp = Some(fp);
                } else {
                    log.pending_miss_fp = Some(fp);
                }
            }
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn encode_validated_deferred<'a>(
        &self, headers: crate::outbound::OutboundHeaders<'a>, skip_prefix: usize, val: &mut crate::outbound::H2OutboundValidator<'a>, out: &mut Vec<u8>,
    ) -> Result<TxPendingLog<'a>, H2Error> {
        self.peek_pending_size_updates(out);
        let (allow_insert, mut log) = (self.dynamic.max_size() > 0, TxPendingLog::new(self.dynamic.size(), self.hash_seed));
        match headers {
            crate::outbound::OutboundHeaders::Pairs(h) => {
                out.reserve(h.len().saturating_sub(skip_prefix));
                for &(n, v) in &h[skip_prefix..] {
                    self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                }
            }
            crate::outbound::OutboundHeaders::Modes(h) => {
                out.reserve(h.len().saturating_sub(skip_prefix));
                for &(n, v, mode) in &h[skip_prefix..] {
                    self.push_and_encode_deferred((n, v), mode, allow_insert, val, &mut log, out)?;
                }
            }
            crate::outbound::OutboundHeaders::Head { prefix, headers, skip_host } => {
                out.reserve(prefix.len() + headers.len());
                for &(n, v) in prefix {
                    self.push_and_encode_deferred((n, v), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                }
                for (name, value) in headers.iter().filter(|&(n, _)| !(skip_host && n.eq_ignore_ascii_case(b"host"))) {
                    if let Some(first_up) = name.iter().position(u8::is_ascii_uppercase) {
                        self.push_and_encode_lowered_deferred((name, first_up, value), allow_insert, val, &mut log, out)?;
                    } else {
                        self.push_and_encode_deferred((name, value), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                    }
                }
            }
        }
        Ok(log)
    }

    #[inline(always)]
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
    fn rehash_exact(&mut self) {
        let seed = self.seed();
        self.exact_slots.reset(self.dynamic.len());
        let slots = &mut self.exact_slots;
        Self::for_each_rehash_entry(&self.dynamic, false, |tag, dropped, count, name, val, meta| {
            if name.len() <= u16::MAX as usize && val.len() <= u16::MAX as usize {
                let h = mix_val_hash(if meta != 0 { static_name_hash(seed, meta as usize) } else { seeded_hash_slice(seed, name) }, val);
                slots.insert(h as usize, (tag, pack_exact_fp(h, name.len(), val.len())), dropped, count);
            }
        });
    }

    #[cold]
    #[inline(never)]
    fn rehash_names(&mut self) {
        let seed = self.seed();
        self.name_slots.reset(self.dynamic.len());
        let slots = &mut self.name_slots;
        Self::for_each_rehash_entry(&self.dynamic, true, |tag, dropped, count, name, _, meta| {
            if meta == 0 {
                let h = seeded_hash_slice(seed, name);
                slots.insert(h as usize, (tag, h as u32), dropped, count);
            }
        });
    }

    #[inline(always)]
    fn probe_dyn_index_in(dynamic: &DynamicTable, slots: &[(u32, u32)], buf: &[u8], hash: usize, want_fp: u32, mut entry_match: impl FnMut(&[u8], usize, u8, usize, usize) -> bool) -> Option<usize> {
        let (entries, head, count) = dynamic.arena.entry_ring_parts();
        let (emask, dropped, inserted) = (entries.len().wrapping_sub(1), dynamic.arena.dropped_count() as u32, dynamic.arena.insert_count() as u32);
        probe_find(slots, hash, want_fp, |tag| {
            let rel = tag.wrapping_sub(1).wrapping_sub(dropped) as usize;
            if rel < count {
                let e = entries[head.wrapping_add(rel) & emask];
                if entry_match(buf, e.off as usize, e.meta, e.name_len as usize, e.val_len as usize) {
                    return Some(STATIC_LEN + 1 + (inserted.wrapping_sub(tag)) as usize);
                }
            }
            None
        })
    }

    #[inline(always)]
    fn probe_dyn_index(&self, slots: &[(u32, u32)], buf: &[u8], hash: usize, want_fp: u32, entry_match: impl FnMut(&[u8], usize, u8, usize, usize) -> bool) -> Option<usize> {
        Self::probe_dyn_index_in(&self.dynamic, slots, buf, hash, want_fp, entry_match)
    }

    #[inline(always)]
    fn find_dyn_exact_static(&self, buf: &[u8], he: usize, static_idx: u8, nl: usize, value: &[u8]) -> Option<usize> {
        let (slots, vl) = (self.exact_slots.slots.as_slice(), value.len());
        if slots.is_empty() || vl > u16::MAX as usize {
            return None;
        }
        self.probe_dyn_index(slots, buf, he, pack_exact_fp(he as u64, nl, vl), |buf, off, meta, enlen, evlen| meta == static_idx && evlen == vl && eq_bytes_swar(&buf[off + enlen..off + enlen + vl], value))
    }

    #[inline(always)]
    fn find_dyn_exact(&self, buf: &[u8], he: usize, name: &[u8], value: &[u8]) -> Option<usize> {
        let (slots, nl, vl) = (self.exact_slots.slots.as_slice(), name.len(), value.len());
        if slots.is_empty() || (nl | vl) > u16::MAX as usize {
            return None;
        }
        self.probe_dyn_index(slots, buf, he, pack_exact_fp(he as u64, nl, vl), |buf, off, _, enlen, evlen| {
            enlen == nl && evlen == vl && {
                let e = &buf[off..off + nl + vl];
                eq_bytes_swar(&e[nl..], value) && eq_bytes_swar(&e[..nl], name)
            }
        })
    }

    #[inline]
    fn find_dyn_name(&self, h_name: usize, name: &[u8]) -> Option<usize> {
        let slots = self.name_slots.slots.as_slice();
        if slots.is_empty() {
            return None;
        }
        self.probe_dyn_index(slots, self.dynamic.arena.buffer(), h_name, h_name as u32, |buf, off, meta, nlen, _| meta == 0 && nlen == name.len() && eq_bytes_swar(&buf[off..off + name.len()], name))
    }

    #[inline]
    fn insert_dyn(&mut self, h_name: usize, h_exact: usize, static_idx: u8, name: &[u8], value: &[u8]) {
        if self.dynamic.max_size() == 0 {
            return;
        }
        self.dyn_gen = self.dyn_gen.wrapping_add(1);
        let Some(abs) = self.dynamic.insert_with_meta(name, value, static_idx) else {
            if self.dynamic.is_empty() {
                self.exact_slots.clear();
                self.name_slots.clear();
                self.has_dyn_path = false;
                self.last_path_miss_fp = 0;
                self.sync_fast_flags();
            }
            return;
        };
        if static_idx == 4 {
            self.has_dyn_path = true;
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
            self.rehash_exact();
        }
        if static_idx == 0 && self.name_slots.insert(h_name, (tag, h_name as u32), dropped, count) {
            self.rehash_names();
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_pending_size_updates(&mut self, out: &mut Vec<u8>) {
        self.peek_pending_size_updates(out);
        self.commit_pending_size_updates();
    }

    #[inline(always)]
    fn find_warm_exact(&self, buf: &[u8], seed: u64, n: &[u8], v: &[u8]) -> Result<Result<u8, usize>, usize> {
        let (he, hit) = match find_static(n, v) {
            Some((idx, true)) => return Ok(Ok(0x80 | (idx as u8))),
            Some((idx, false)) => {
                let he = mix_val_hash(static_name_hash(seed, idx), v) as usize;
                (he, self.find_dyn_exact_static(buf, he, idx as u8, n.len(), v))
            }
            None => {
                let he = mix_val_hash(seeded_hash_slice(seed, n), v) as usize;
                (he, self.find_dyn_exact(buf, he, n, v))
            }
        };
        match hit {
            Some(didx) if didx < 127 => Ok(Ok(0x80 | (didx as u8))),
            Some(didx) => Ok(Err(didx)),
            None => Err(he),
        }
    }

    #[inline]
    pub(crate) fn try_encode_warm_direct_validated<'a, E>(&self, headers: &[(&'a [u8], &'a [u8])], dst: &mut [u8], mut validate: impl FnMut(&'a [u8], &'a [u8]) -> Result<(), E>) -> Result<WarmDirectOut, E> {
        if self.pending_min_size.is_some() || self.dynamic.is_empty() {
            return Ok(Err((0, 0)));
        }
        let (buf, seed) = (self.dynamic.arena.buffer(), self.hash_seed);
        let (mut sink, mut dyn_fp, mut path_fp) = (SliceSink::new(dst), None, None);
        for (i, &(n, v)) in headers.iter().enumerate() {
            let before = sink.len();
            match self.find_warm_exact(buf, seed, n, v) {
                Ok(Ok(b)) => {
                    if sink.try_push(b).is_err() {
                        sink.truncate(before);
                        return Ok(Err((i, before)));
                    }
                    validate(n, v)?;
                }
                Ok(Err(didx)) => {
                    if emit_indexed(didx, &mut sink).is_err() {
                        sink.truncate(before);
                        return Ok(Err((i, before)));
                    }
                    validate(n, v)?;
                }
                Err(_) => match self.encode_header_core(n, v, IndexingMode::Indexed, true, None, &mut sink) {
                    Ok((_, None, miss_fp, _, _)) => {
                        validate(n, v)?;
                        if let Some((is_path, fp)) = miss_fp {
                            if is_path {
                                path_fp = Some(fp);
                            } else {
                                dyn_fp = Some(fp);
                            }
                        }
                    }
                    _ => {
                        sink.truncate(before);
                        return Ok(Err((i, before)));
                    }
                },
            }
        }
        Ok(Ok((sink.len(), dyn_fp, path_fp)))
    }

    #[inline(always)]
    fn find_cached_exact(&mut self, headers: &[(&[u8], &[u8])]) -> Option<usize> {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags > 2 || n.wrapping_sub(1) >= ENC_SEC_HDR_MAX {
            return None;
        }
        let want_meta = (n as u16) | ((flags as u16) << 8);
        let ec = self.enc_cache.as_deref_mut()?;
        let mru = ec.mru as usize;
        if ec.metas[mru] == want_meta && matches!(Self::enc_sec_check(&ec.slots[mru], headers, want_meta, self.dyn_gen), EncHit::Exact) {
            return Some(mru);
        }
        for idx in 0..ENC_CACHE_SLOTS {
            if idx != mru && ec.metas[idx] == want_meta && matches!(Self::enc_sec_check(&ec.slots[idx], headers, want_meta, self.dyn_gen), EncHit::Exact) {
                ec.mru = idx as u8;
                return Some(idx);
            }
        }
        None
    }

    /// Transactionally encodes `headers` directly into `dst`, returning bytes written or `None` without mutating encoder state if `dst` is too small or size updates are pending.
    #[inline(never)]
    pub fn encode_into_slice(&mut self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
        if self.pending_min_size.is_some() {
            return None;
        }
        if let Some(idx) = self.find_cached_exact(headers) {
            let sec = &self.enc_cache.as_deref()?.slots[idx];
            let wlen = sec.wire_len as usize;
            return (wlen <= dst.len()).then(|| {
                copy_short_inline(&mut dst[..wlen], &sec.wire[..wlen]);
                wlen
            });
        }
        let mut sink = SliceSink::new(dst);
        let all_indexed = self.encode_slice_dyn(EncSlice::Pairs(headers), true, &mut sink).ok()?;
        let written = sink.len();
        if all_indexed && self.dynamic.max_size() > 0 {
            self.maybe_cache_enc_sec(headers, 2, &dst[..written], &[(0, 0, 0); ENC_SEC_HDR_MAX]);
        }
        Some(written)
    }

    #[inline(never)]
    fn encode_into_miss(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        if self.pending_min_size.is_some() {
            self.flush_pending_size_updates(out);
        }
        let (flags, n, start, start_gen, allow_insert) = (self.fast_flags, headers.len(), out.len(), self.dyn_gen, self.dynamic.max_size() > 0);
        out.reserve(n.saturating_mul(2));
        let mut wmeta = [(0u16, 0u16, 0u8); ENC_SEC_HDR_MAX];
        for (i, &(k, v)) in headers.iter().enumerate() {
            let woff = out.len() - start;
            if let Ok((_, val_pos, hflags)) = self.encode_one_immediate(k, v, IndexingMode::Indexed, allow_insert, out)
                && i < ENC_SEC_HDR_MAX
            {
                let nwlen = val_pos.saturating_sub(start + woff);
                wmeta[i] = (woff as u16, nwlen as u16, hflags);
            }
        }
        if flags <= 1 || (flags == 2 && self.dyn_gen == start_gen) {
            self.maybe_cache_enc_sec(headers, flags, &out[start..], &wmeta);
        }
    }

    #[inline]
    fn encode_into_varied_hit(&mut self, slot_idx: usize, headers: &[(&[u8], &[u8])], hit: EncHit, out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        let Self { dynamic, exact_slots, hash_seed, last_dyn_name_miss_fp, last_path_miss_fp, use_huffman, enc_cache, .. } = self;
        let Some(ec) = enc_cache.as_deref_mut() else {
            self.encode_into_miss(headers, out);
            return;
        };
        ec.mru = slot_idx as u8;
        let sec = &ec.slots[slot_idx];
        let wlen = sec.wire_len as usize;
        if let EncHit::VariedVal(k) = hit {
            let h = sec.hdrs[k];
            let (woff, nwlen, hflags) = (h.woff as usize, h.nwlen as usize, h.flags);
            let val_start = woff + nwlen;
            let suf_start = if k + 1 < n { sec.hdrs[k + 1].woff as usize } else { wlen };
            let (lk, lv) = headers[k];
            if flags <= 1 || (hflags & EHF_STATIC_NON_INS) != 0 {
                push_wire_fast(&sec.wire, val_start, out);
                let _ = encode_hpack_str(lv, *use_huffman, out);
                if suf_start < wlen {
                    out.extend_from_slice(&sec.wire[suf_start..wlen]);
                }
                return;
            }
            if (hflags & EHF_DYN_NON_INS) != 0 && *hash_seed != 0 {
                let (nh, buf) = (sec.name_hashes[k], dynamic.arena.buffer());
                if (hflags & EHF_PATH_NON_INS) != 0 {
                    if lv == b"/" || eq_bytes_swar(lv, b"/index.html") {
                        push_wire_fast(&sec.wire, woff, out);
                        out.push(if lv.len() == 1 { 0x84 } else { 0x85 });
                        if suf_start < wlen {
                            out.extend_from_slice(&sec.wire[suf_start..wlen]);
                        }
                        return;
                    }
                    let he = mix_val_hash(if nh != 0 { nh } else { static_name_hash(*hash_seed, 4) }, lv) as usize;
                    let fp = pack_exact_fp(he as u64, lk.len(), lv.len());
                    if let Some(didx) = Self::probe_dyn_index_in(dynamic, &exact_slots.slots, buf, he, fp, |b, o, m, nl, vl| m == 4 && vl == lv.len() && eq_bytes_swar(&b[o + nl..o + nl + vl], lv)) {
                        push_wire_fast(&sec.wire, woff, out);
                        let _ = emit_indexed(didx, out);
                        if suf_start < wlen {
                            out.extend_from_slice(&sec.wire[suf_start..wlen]);
                        }
                        return;
                    }
                    if fp != *last_path_miss_fp {
                        *last_path_miss_fp = fp;
                        push_wire_fast(&sec.wire, val_start, out);
                        let _ = encode_hpack_str(lv, *use_huffman, out);
                        if suf_start < wlen {
                            out.extend_from_slice(&sec.wire[suf_start..wlen]);
                        }
                        return;
                    }
                } else {
                    let he = mix_val_hash(if nh != 0 { nh } else { seeded_hash_slice(*hash_seed, lk) }, lv) as usize;
                    let fp = pack_exact_fp(he as u64, lk.len(), lv.len());
                    if let Some(didx) = Self::probe_dyn_index_in(dynamic, &exact_slots.slots, buf, he, fp, |b, o, _, nl, vl| {
                        nl == lk.len() && vl == lv.len() && eq_bytes_swar(&b[o..o + nl], lk) && eq_bytes_swar(&b[o + nl..o + nl + vl], lv)
                    }) {
                        push_wire_fast(&sec.wire, woff, out);
                        let _ = emit_indexed(didx, out);
                        if suf_start < wlen {
                            out.extend_from_slice(&sec.wire[suf_start..wlen]);
                        }
                        return;
                    }
                    if fp != *last_dyn_name_miss_fp {
                        *last_dyn_name_miss_fp = fp;
                        push_wire_fast(&sec.wire, val_start, out);
                        let _ = encode_hpack_str(lv, *use_huffman, out);
                        if suf_start < wlen {
                            out.extend_from_slice(&sec.wire[suf_start..wlen]);
                        }
                        return;
                    }
                }
            }
            if k + 1 == n {
                push_wire_fast(&sec.wire, woff, out);
                self.encode_tail_fallback(lk, lv, out);
                return;
            }
            self.encode_into_miss(headers, out);
            return;
        }
        let last_woff = sec.hdrs[n - 1].woff as usize;
        push_wire_fast(&sec.wire, last_woff, out);
        let (lk, lv) = headers[n - 1];
        self.encode_tail_fallback(lk, lv, out);
    }

    #[inline(never)]
    fn encode_into_other_slots(&mut self, headers: &[(&[u8], &[u8])], want_meta: u16, mru_hit: EncHit, out: &mut Vec<u8>) {
        if let Some(ec) = self.enc_cache.as_deref_mut() {
            let (mru, used) = (ec.mru as usize, ec.used as usize);
            let mut varied = match mru_hit {
                EncHit::Miss | EncHit::Exact => None,
                h => Some((mru, h)),
            };
            for idx in 0..used {
                if idx == mru || ec.metas[idx] != want_meta {
                    continue;
                }
                match Self::enc_sec_check(&ec.slots[idx], headers, want_meta, self.dyn_gen) {
                    EncHit::Exact => {
                        let wlen = ec.slots[idx].wire_len as usize;
                        push_wire_fast(&ec.slots[idx].wire, wlen, out);
                        ec.mru = idx as u8;
                        return;
                    }
                    EncHit::Miss => {}
                    h if varied.is_none() => varied = Some((idx, h)),
                    _ => {}
                }
            }
            if let Some((idx, hit)) = varied {
                self.encode_into_varied_hit(idx, headers, hit, out);
                return;
            }
        }
        self.encode_into_miss(headers, out);
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    #[inline(always)]
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2
            && n.wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(ec) = self.enc_cache.as_deref()
        {
            let want_meta = (n as u16) | ((flags as u16) << 8);
            let mru = ec.mru as usize;
            let hit = Self::enc_sec_check(&ec.slots[mru], headers, want_meta, self.dyn_gen);
            match hit {
                EncHit::Exact => {
                    let wlen = ec.slots[mru].wire_len as usize;
                    push_wire_fast(&ec.slots[mru].wire, wlen, out);
                    return;
                }
                EncHit::VariedVal(_) | EncHit::VariedTail if ec.used <= 1 => {
                    self.encode_into_varied_hit(mru, headers, hit, out);
                    return;
                }
                _ if ec.used > 1 => {
                    self.encode_into_other_slots(headers, want_meta, hit, out);
                    return;
                }
                _ => {}
            }
        }
        self.encode_into_miss(headers, out);
    }

    /// Encodes a single `(name, value)` header into `out` using an explicit [`IndexingMode`].
    #[inline]
    pub fn encode_header_with_mode(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut Vec<u8>) {
        self.encode_headers_with_modes(&[(name, value, mode)], out);
    }

    /// Encodes a slice of `(name, value, IndexingMode)` headers into `out`.
    #[inline]
    pub fn encode_headers_with_modes(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut Vec<u8>) {
        let _ = self.encode_headers_with_modes_into_sink(headers, out);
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
    fn with_tx_sink(&mut self, out: &mut dyn ByteSink, f: impl FnOnce(&mut Self, &mut dyn ByteSink) -> Result<(), SinkOverflow>) -> Result<usize, SinkOverflow> {
        let start = out.len();
        if let Err(e) = self.peek_pending_size_updates_into(out).and_then(|()| f(self, out)) {
            out.truncate(start);
            return Err(e);
        }
        self.commit_pending_size_updates();
        Ok(out.len() - start)
    }

    /// Transactionally encodes a slice of `(name, value)` header pairs into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    pub fn encode_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8])], out: &mut S) -> Result<usize, SinkOverflow> {
        if self.pending_min_size.is_none()
            && let Some(idx) = self.find_cached_exact(headers)
            && let Some(ec) = self.enc_cache.as_deref()
        {
            let sec = &ec.slots[idx];
            let wlen = sec.wire_len as usize;
            out.try_extend_from_slice(&sec.wire[..wlen])?;
            return Ok(wlen);
        }
        let mut sink = DynSink(out);
        self.with_tx_sink(&mut sink, |s, out| s.encode_slice_dyn(EncSlice::Pairs(headers), !out.is_unbounded(), out).map(|_| ()))
    }

    /// Transactionally encodes a single `(name, value)` header into any [`ByteSink`] using an explicit [`IndexingMode`], returning bytes written.
    #[inline]
    pub fn encode_header_with_mode_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_headers_with_modes_into_sink(&[(name, value, mode)], out)
    }

    /// Transactionally encodes a slice of `(name, value, IndexingMode)` headers into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    pub fn encode_headers_with_modes_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S) -> Result<usize, SinkOverflow> {
        let mut sink = DynSink(out);
        self.with_tx_sink(&mut sink, |s, out| {
            out.reserve(headers.len());
            s.encode_slice_dyn(EncSlice::Modes(headers), !out.is_unbounded(), out).map(|_| ())
        })
    }

    /// Transactionally encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3) into any [`ByteSink`], returning bytes written.
    #[inline]
    pub fn encode_never_indexed_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, SinkOverflow> {
        let mut sink = DynSink(out);
        self.with_tx_sink(&mut sink, |s, out| s.encode_header_core(name, value, IndexingMode::NeverIndexed, false, None, out).map(|_| ()))
    }
}

struct DynSink<'a, S: ByteSink + ?Sized>(&'a mut S);

impl<S: ByteSink + ?Sized> ByteSink for DynSink<'_, S> {
    #[inline(always)]
    fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
        self.0.try_push(byte)
    }
    #[inline(always)]
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
        self.0.try_extend_from_slice(bytes)
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.0.len()
    }
    #[inline(always)]
    fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }
    #[inline(always)]
    fn reserve(&mut self, additional: usize) {
        self.0.reserve(additional);
    }
    #[inline(always)]
    fn is_unbounded(&self) -> bool {
        self.0.is_unbounded()
    }
    #[inline(always)]
    fn try_claim_slice(&mut self, len: usize) -> Option<&mut [u8]> {
        self.0.try_claim_slice(len)
    }
    #[inline(always)]
    fn claim_is_zero_fill(&self) -> bool {
        self.0.claim_is_zero_fill()
    }
    #[inline(always)]
    fn try_extend_zeros(&mut self, count: usize) -> Result<(), SinkOverflow> {
        self.0.try_extend_zeros(count)
    }
}
