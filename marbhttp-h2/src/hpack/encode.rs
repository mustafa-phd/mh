//! RFC 7541 HPACK encoder with O(1) seeded dynamic-table indexing, prefix/tail block caching, and single-pass Huffman compression.

use super::{
    find_static, mix_val_hash, pack_exact_fp, seeded_hash_slice, static_name_hash,
    table::{probe_find, probe_insert, DynIndex, DynamicTable},
    DEFAULT_HEADER_TABLE_SIZE, HPACK_ENTRY_OVERHEAD, STATIC_LEN,
};
use crate::{error::H2Error, sched::next_seed32};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{copy_short_inline, encode_string_prefixed, eq_bytes_swar, is_sensitive_header, read_u32_ne, read_u64_ne, IndexingMode},
    impl_default, prefixed_int, ByteSink, SinkOverflow, SliceSink,
};

const ENC_SEC_HDR_MAX: usize = 10;
const ENC_SEC_NAME_MAX: usize = 16;
const ENC_SEC_VAL_MAX: usize = 44;
const ENC_SEC_WIRE_MAX: usize = 256;
const TX_STACK_CAP: usize = 16;
const SENSITIVE_STATIC_MASK: u64 = (1u64 << 23) | (1u64 << 32) | (1u64 << 49) | (1u64 << 55);
const VOLATILE_STATIC_MASK: u64 = (1u64 << 21) | (1u64 << 33) | (1u64 << 34) | (1u64 << 36) | (1u64 << 40) | (1u64 << 41) | (1u64 << 44) | (1u64 << 46) | (1u64 << 53);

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
const fn tx_name_bit(name: &[u8]) -> u64 {
    let len = name.len();
    let h = if len > 0 { (name[0] as u64) ^ ((name[len - 1] as u64) << 8) ^ ((len as u64) << 16) } else { 0 };
    1u64 << ((h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as u32)
}

#[inline(always)]
fn quick_headers_sig(headers: &[(&[u8], &[u8])], flags: u8) -> u64 {
    let (n, mut h) = (headers.len(), ((headers.len() as u64) << 8) | (flags as u64));
    for idx in [0, n >> 1, n.saturating_sub(2)] {
        let (k, v) = headers[idx];
        let kb = if k.len() >= 4 { read_u32_ne(&k[k.len() - 4..]) as u64 } else { k.first().copied().unwrap_or(0) as u64 };
        let vb = if v.len() >= 4 { read_u32_ne(&v[v.len() - 4..]) as u64 } else { v.last().copied().unwrap_or(0) as u64 };
        h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((k.len() as u64) << 32) ^ (v.len() as u64) ^ kb ^ vb.rotate_left(13);
    }
    h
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

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct EncHdr {
    nl_vl: u32,
    name: [u8; ENC_SEC_NAME_MAX],
    val: [u8; ENC_SEC_VAL_MAX],
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct EncSecSlot {
    dyn_gen: u64,
    dyn_gen_mask: u64,
    tail_name_hash: u64,
    wire_len: u16,
    prefix_wire_len: u16,
    tail_wire_end: u16,
    meta: u16,
    hdrs: [EncHdr; ENC_SEC_HDR_MAX],
    wire: [u8; ENC_SEC_WIRE_MAX],
}

const EMPTY_ENC_HDR: EncHdr = EncHdr { nl_vl: 0, name: [0; ENC_SEC_NAME_MAX], val: [0; ENC_SEC_VAL_MAX] };

const EMPTY_ENC_SEC: EncSecSlot =
    EncSecSlot { dyn_gen: 0, dyn_gen_mask: 0, tail_name_hash: 0, wire_len: 0, prefix_wire_len: 0, tail_wire_end: 0, meta: 0, hdrs: [EMPTY_ENC_HDR; ENC_SEC_HDR_MAX], wire: [0; ENC_SEC_WIRE_MAX] };

type PendingDynInsert = (Option<usize>, Option<usize>, u8);

#[derive(Clone, Copy)]
struct TxPending<'a> {
    name: &'a [u8],
    value: &'a [u8],
    hn_opt: Option<usize>,
    he_opt: Option<usize>,
    static_idx: u8,
    entry_size: usize,
}

const EMPTY_TX_PENDING: TxPending<'static> = TxPending { name: b"", value: b"", hn_opt: None, he_opt: None, static_idx: 0, entry_size: 0 };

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
        let s = if seed != 0 { seed } else { ((next_seed32() as u64) << 32) | (next_seed32() as u64) | 1 };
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
    fn grow_and_rehash(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], live_start: usize, len: usize, exact: bool) {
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
            let hn = seeded_hash_slice(seed, p.name);
            let tag = (idx + 1) as u32;
            if exact {
                let he = mix_val_hash(hn, p.value);
                probe_insert(&mut self.exact, &mut self.exact_used, he as usize, (tag, pack_exact_fp(he, p.name.len(), p.value.len())), dropped, count);
            } else {
                probe_insert(&mut self.names, &mut self.names_used, hn as usize, (tag, hn as u32), dropped, count);
            }
        }
    }

    #[inline]
    fn insert(&mut self, log_stack: &[TxPending<'_>; TX_STACK_CAP], log_spill: &[TxPending<'_>], idx: usize, p: TxPending<'_>, live_start: usize, len: usize) {
        let hn = seeded_hash_slice(self.seed, p.name);
        let he = mix_val_hash(hn, p.value);
        let (tag, dropped, count) = ((idx + 1) as u32, live_start as u32, (len - live_start) as u32);
        if probe_insert(&mut self.exact, &mut self.exact_used, he as usize, (tag, pack_exact_fp(he, p.name.len(), p.value.len())), dropped, count) {
            self.grow_and_rehash(log_stack, log_spill, live_start, len, true);
        }
        if probe_insert(&mut self.names, &mut self.names_used, hn as usize, (tag, hn as u32), dropped, count) {
            self.grow_and_rehash(log_stack, log_spill, live_start, len, false);
        }
    }
}

pub(crate) struct TxPendingLog<'a> {
    stack: [TxPending<'a>; TX_STACK_CAP],
    len: usize,
    spill: Vec<TxPending<'a>>,
    spill_index: Option<Box<TxSpillIndex>>,
    live_start: usize,
    virt_size: usize,
    virt_dropped: usize,
    name_bloom: u64,
    hash_seed: u64,
    cleared_real: bool,
    pending_miss_fp: Option<u32>,
}

impl<'a> TxPendingLog<'a> {
    #[inline(always)]
    fn new(dyn_size: usize, hash_seed: u64) -> Self {
        Self {
            stack: [EMPTY_TX_PENDING; TX_STACK_CAP],
            len: 0,
            spill: Vec::new(),
            spill_index: None,
            live_start: 0,
            virt_size: dyn_size,
            virt_dropped: 0,
            name_bloom: 0,
            hash_seed,
            cleared_real: false,
            pending_miss_fp: None,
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
            ix.insert(&self.stack, &self.spill, i, p, self.live_start, self.len);
        }
        self.spill_index = Some(ix);
    }

    #[inline]
    fn find_exact(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        if self.len == self.live_start || (self.name_bloom & tx_name_bit(name)) == 0 {
            return None;
        }
        if let Some(ix) = self.spill_index.as_deref() {
            let he = mix_val_hash(seeded_hash_slice(ix.seed, name), value);
            return probe_find(&ix.exact, he as usize, pack_exact_fp(he, name.len(), value.len()), |tag| {
                let idx = (tag - 1) as usize;
                if idx >= self.live_start {
                    let p = self.get(idx);
                    if p.name.len() == name.len() && p.value.len() == value.len() && eq_bytes_swar(p.value, value) && eq_bytes_swar(p.name, name) {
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
            if p.name.len() == name.len() && p.value.len() == value.len() && eq_bytes_swar(p.value, value) && eq_bytes_swar(p.name, name) {
                return Some(STATIC_LEN + 1 + (self.len - 1 - i));
            }
        }
        None
    }

    #[inline]
    fn find_name(&self, name: &[u8]) -> Option<usize> {
        if self.len == self.live_start || (self.name_bloom & tx_name_bit(name)) == 0 {
            return None;
        }
        if let Some(ix) = self.spill_index.as_deref() {
            let hn = seeded_hash_slice(ix.seed, name);
            return probe_find(&ix.names, hn as usize, hn as u32, |tag| {
                let idx = (tag - 1) as usize;
                if idx >= self.live_start {
                    let p = self.get(idx);
                    if p.name.len() == name.len() && eq_bytes_swar(p.name, name) {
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
            if p.name.len() == name.len() && eq_bytes_swar(p.name, name) {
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
        self.name_bloom |= tx_name_bit(p.name);
        let idx = self.len;
        if idx < TX_STACK_CAP {
            self.stack[idx] = p;
            self.len += 1;
            self.virt_size += p.entry_size;
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.insert(&self.stack, &self.spill, idx, p, self.live_start, self.len);
            }
        } else {
            if self.spill_index.is_none() {
                self.materialize_spill_index();
            }
            self.spill.push(p);
            self.len += 1;
            self.virt_size += p.entry_size;
            if let Some(ix) = self.spill_index.as_deref_mut() {
                ix.insert(&self.stack, &self.spill, idx, p, self.live_start, self.len);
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
    use_huffman: bool,
    fast_flags: u8,
    announced_size: usize,
    pending_min_size: Option<usize>,
    pending_final_size: Option<usize>,
    enc_sec: Option<Box<EncSecSlot>>,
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
            use_huffman: true,
            fast_flags: if max_table_size == 0 { 1 } else { 3 },
            announced_size: max_table_size,
            pending_min_size: None,
            pending_final_size: None,
            enc_sec: None,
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
        let s = ((next_seed32() as u64) << 32) | (next_seed32() as u64) | 1;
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
            if let Some(sec) = self.enc_sec.as_deref_mut() {
                sec.meta = 0;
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
    fn alloc_enc_sec(slot: &mut Option<Box<EncSecSlot>>) -> &mut EncSecSlot {
        slot.insert(Box::new(EMPTY_ENC_SEC))
    }

    #[inline(always)]
    fn diff_short_swar<const MAX: usize>(a: &[u8; MAX], b: &[u8]) -> u64 {
        let n = b.len();
        if MAX > 16 && n >= 16 {
            let mut d = (read_u64_ne(a) ^ read_u64_ne(b)) | (read_u64_ne(&a[8..]) ^ read_u64_ne(&b[8..])) | (read_u64_ne(&a[n - 16..]) ^ read_u64_ne(&b[n - 16..])) | (read_u64_ne(&a[n - 8..]) ^ read_u64_ne(&b[n - 8..]));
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
    }

    #[inline(always)]
    fn enc_sec_check(sec: &EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64) -> u8 {
        let n = headers.len();
        if sec.meta != ((n as u16) | ((flags as u16) << 8)) || ((sec.dyn_gen ^ dyn_gen) & sec.dyn_gen_mask) != 0 {
            return 0;
        }
        let mut diff = 0u64;
        for (&(k, v), h) in headers[..n - 1].iter().zip(&sec.hdrs) {
            let (nl, vl) = (k.len(), v.len());
            if nl > ENC_SEC_NAME_MAX || vl > ENC_SEC_VAL_MAX || ((nl | (vl << 16)) ^ (h.nl_vl as usize)) != 0 {
                return 0;
            }
            diff |= Self::diff_short_swar(&h.name, k) | Self::diff_short_swar(&h.val, v);
        }
        if diff != 0 {
            return 0;
        }
        let ((lk, lv), lh) = (headers[n - 1], &sec.hdrs[n - 1]);
        let (nl, vl) = (lk.len(), lv.len());
        if nl <= ENC_SEC_NAME_MAX && nl == (lh.nl_vl as usize & 0xFFFF) && Self::diff_short_swar(&lh.name, lk) == 0 {
            if vl <= ENC_SEC_VAL_MAX && vl == (lh.nl_vl as usize >> 16) && (vl == 0 || lv[vl - 1] == lh.val[vl - 1]) && Self::diff_short_swar(&lh.val, lv) == 0 {
                2
            } else if sec.prefix_wire_len > 0 {
                3
            } else {
                0
            }
        } else if sec.prefix_wire_len > 0 {
            1
        } else {
            0
        }
    }

    #[cold]
    #[inline(never)]
    fn store_enc_sec(sec: &mut EncSecSlot, headers: &[(&[u8], &[u8])], flags: u8, dyn_gen: u64, hash_seed: u64, wire: &[u8], (prefix_wire_len, tail_wire_end_in): (usize, usize)) {
        if wire.len() > ENC_SEC_WIRE_MAX || headers.len() > ENC_SEC_HDR_MAX {
            return;
        }
        for &(n, v) in headers {
            if n.len() > ENC_SEC_NAME_MAX || v.len() > ENC_SEC_VAL_MAX {
                return;
            }
        }
        for (i, &(n, v)) in headers.iter().enumerate() {
            let h = &mut sec.hdrs[i];
            h.nl_vl = (n.len() as u32) | ((v.len() as u32) << 16);
            h.name[..n.len()].copy_from_slice(n);
            h.val[..v.len()].copy_from_slice(v);
        }
        let (mut tail_wire_end, mut tail_name_hash) = (0u16, 0u64);
        if prefix_wire_len > 0 && tail_wire_end_in > prefix_wire_len && tail_wire_end_in <= wire.len() && (flags <= 1 || (flags == 2 && hash_seed != 0)) {
            tail_wire_end = tail_wire_end_in as u16;
            if flags == 2 {
                tail_name_hash = seeded_hash_slice(hash_seed, headers[headers.len() - 1].0);
            }
        }
        (sec.dyn_gen, sec.dyn_gen_mask, sec.tail_name_hash, sec.wire_len, sec.prefix_wire_len, sec.tail_wire_end, sec.meta) =
            (dyn_gen, if (flags & 2) != 0 { u64::MAX } else { 0 }, tail_name_hash, wire.len() as u16, prefix_wire_len as u16, tail_wire_end, (headers.len() as u16) | ((flags as u16) << 8));
        sec.wire[..wire.len()].copy_from_slice(wire);
    }

    #[inline]
    fn maybe_cache_enc_sec(&mut self, headers: &[(&[u8], &[u8])], flags: u8, wire: &[u8], prefix_wire_len: usize, tail_wire_end: usize) {
        if headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX && wire.len() <= ENC_SEC_WIRE_MAX {
            let sig = quick_headers_sig(headers, flags);
            if sig == self.last_enc_sig {
                let (dyn_gen, hash_seed) = (if (flags & 2) != 0 { self.dyn_gen } else { 0 }, self.hash_seed);
                let sec = match self.enc_sec.as_deref_mut() {
                    Some(s) => s,
                    None => Self::alloc_enc_sec(&mut self.enc_sec),
                };
                Self::store_enc_sec(sec, headers, flags, dyn_gen, hash_seed, wire, (prefix_wire_len, tail_wire_end));
            } else {
                self.last_enc_sig = sig;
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
    fn encode_header_core<S: ByteSink + ?Sized>(
        &self, name: &[u8], value: &[u8], mode: IndexingMode, allow_insert: bool, tx: Option<&TxPendingLog<'_>>, out: &mut S,
    ) -> Result<(bool, Option<PendingDynInsert>, Option<u32>, usize), SinkOverflow> {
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
            return Ok((false, None, None, 0));
        }
        let (name_idx, static_idx, sens, vol, hn_opt, he_opt, miss_fp) = match find_static(name, value) {
            Some((idx, true)) => {
                out.try_push(0x80 | (idx as u8))?;
                return Ok((true, None, None, 0));
            }
            Some((idx, false)) => {
                let (s, v, mut he_opt) = (((SENSITIVE_STATIC_MASK >> idx) & 1) != 0, ((VOLATILE_STATIC_MASK >> idx) & 1) != 0, None);
                if !s && !v {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), idx as u8, None, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None, 0));
                    }
                    he_opt = he;
                }
                (idx, idx as u8, s, v, Some(0usize), he_opt, None)
            }
            None => {
                let s = is_sensitive_header(name);
                let hn64 = (self.hash_seed != 0 && live_real > 0 && (!self.exact_slots.slots.is_empty() || !self.name_slots.slots.is_empty())).then(|| seeded_hash_slice(self.hash_seed, name));
                let he_opt = if !s {
                    let (emitted, he) = self.try_emit_tx_or_dyn_exact((name, value), 0, hn64, (live_real, live_pending), tx, out)?;
                    if emitted {
                        return Ok((true, None, None, 0));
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
                    (fp != cur_miss_fp).then_some(fp)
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
        let tail_val_pos = if static_idx == 0 && !sens && !can_index && (max_sz == 0 || name_idx > STATIC_LEN) { out.len() } else { 0 };
        encode_hpack_str(value, self.use_huffman, out)?;
        Ok((false, can_index.then_some((hn_opt, he_opt, static_idx)), miss_fp, tail_val_pos))
    }

    #[inline(always)]
    fn commit_insert(&mut self, name: &[u8], value: &[u8], hn_opt: Option<usize>, he_opt: Option<usize>, static_idx: u8) {
        if static_idx == 0 {
            self.last_dyn_name_miss_fp = 0;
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

    #[inline]
    pub(crate) fn commit_tx_log(&mut self, log: &TxPendingLog<'_>) {
        if log.cleared_real {
            self.dynamic.arena.clear();
            self.exact_slots.clear();
            self.name_slots.clear();
            self.dyn_gen = self.dyn_gen.wrapping_add(1);
            self.sync_fast_flags();
        }
        for i in log.live_start..log.len {
            let p = log.get(i);
            self.commit_insert(p.name, p.value, p.hn_opt, p.he_opt, p.static_idx);
        }
        if let Some(fp) = log.pending_miss_fp {
            self.last_dyn_name_miss_fp = fp;
        }
    }

    #[inline(always)]
    fn encode_one_deferred<'a, S: ByteSink + ?Sized>(&self, n: &'a [u8], v: &'a [u8], mode: IndexingMode, allow_insert: bool, log: &mut TxPendingLog<'a>, out: &mut S) -> Result<bool, SinkOverflow> {
        let (indexed, ins, miss_fp, _) = self.encode_header_core(n, v, mode, allow_insert, Some(log), out)?;
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            if static_idx == 0 {
                log.pending_miss_fp = Some(0);
            }
            log.push(&self.dynamic, TxPending { name: n, value: v, hn_opt, he_opt, static_idx, entry_size: n.len().saturating_add(v.len()).saturating_add(HPACK_ENTRY_OVERHEAD) });
        } else if let Some(fp) = miss_fp {
            log.pending_miss_fp = Some(fp);
        }
        Ok(indexed)
    }

    #[inline(always)]
    fn encode_one_immediate<S: ByteSink + ?Sized>(&mut self, n: &[u8], v: &[u8], mode: IndexingMode, allow_insert: bool, out: &mut S) -> Result<(bool, usize), SinkOverflow> {
        let (indexed, ins, miss_fp, tail_val_pos) = self.encode_header_core(n, v, mode, allow_insert, None, out)?;
        if let Some((hn_opt, he_opt, static_idx)) = ins {
            self.commit_insert(n, v, hn_opt, he_opt, static_idx);
        } else if let Some(fp) = miss_fp {
            self.last_dyn_name_miss_fp = fp;
        }
        Ok((indexed, tail_val_pos))
    }

    #[cold]
    #[inline(never)]
    fn encode_tail_fallback(&mut self, lk: &[u8], lv: &[u8], out: &mut Vec<u8>) {
        let _ = self.encode_one_immediate(lk, lv, IndexingMode::Indexed, self.dynamic.max_size() > 0, out);
    }

    #[inline(always)]
    fn encode_iter_core<'a, S: ByteSink + ?Sized, const TRANSACTIONAL: bool>(&mut self, iter: impl Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>, out: &mut S) -> Result<bool, SinkOverflow> {
        let (allow_insert, mut all_indexed) = (self.dynamic.max_size() > 0, true);
        if TRANSACTIONAL {
            let mut log = TxPendingLog::new(self.dynamic.size(), self.hash_seed);
            for (n, v, mode) in iter {
                all_indexed &= self.encode_one_deferred(n, v, mode, allow_insert, &mut log, out)?;
            }
            if log.len > 0 || log.cleared_real || log.pending_miss_fp.is_some() {
                self.commit_tx_log(&log);
            }
        } else {
            for (n, v, mode) in iter {
                all_indexed &= self.encode_one_immediate(n, v, mode, allow_insert, out)?.0;
            }
        }
        Ok(all_indexed)
    }

    #[inline(always)]
    fn encode_iter_sink<'a, S: ByteSink + ?Sized>(&mut self, iter: impl Iterator<Item = (&'a [u8], &'a [u8], IndexingMode)>, out: &mut S) -> Result<(), SinkOverflow> {
        if out.is_unbounded() {
            self.encode_iter_core::<_, false>(iter, out).map(|_| ())
        } else {
            self.encode_iter_core::<_, true>(iter, out).map(|_| ())
        }
    }

    #[inline(always)]
    fn encode_pairs_core<S: ByteSink + ?Sized, const TRANSACTIONAL: bool>(&mut self, headers: &[(&[u8], &[u8])], out: &mut S) -> Result<bool, SinkOverflow> {
        self.encode_iter_core::<_, TRANSACTIONAL>(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), out)
    }

    #[inline(always)]
    fn push_and_encode_deferred<'a>(
        &self, (n, v): (&'a [u8], &'a [u8]), mode: IndexingMode, allow_insert: bool, val: &mut crate::outbound::H2OutboundValidator<'a>, log: &mut TxPendingLog<'a>, out: &mut Vec<u8>,
    ) -> Result<(), H2Error> {
        val.push(n, v)?;
        let _ = self.encode_one_deferred(n, v, mode, allow_insert, log, out);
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
                    if !name.iter().any(u8::is_ascii_uppercase) {
                        self.push_and_encode_deferred((name, value), IndexingMode::Indexed, allow_insert, val, &mut log, out)?;
                    } else {
                        crate::outbound::with_lowered_name(name, |ln| -> Result<(), H2Error> {
                            val.push(ln, value)?;
                            let _ = self.encode_header_core(ln, value, IndexingMode::WithoutIndexing, false, Some(&log), out);
                            Ok(())
                        })?;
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
    fn probe_dyn_index(&self, slots: &[(u32, u32)], buf: &[u8], hash: usize, want_fp: u32, mut entry_match: impl FnMut(&[u8], usize, u8, usize, usize) -> bool) -> Option<usize> {
        let (entries, head, count) = self.dynamic.arena.entry_ring_parts();
        let (emask, dropped, inserted) = (entries.len().wrapping_sub(1), self.dynamic.arena.dropped_count() as u32, self.dynamic.arena.insert_count() as u32);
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
                self.sync_fast_flags();
            }
            return;
        };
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
    pub(crate) fn try_encode_warm_indexed_validated<'a, E>(&self, headers: &[(&'a [u8], &'a [u8])], dst: &mut [u8], mut validate: impl FnMut(&'a [u8], &'a [u8]) -> Result<(), E>) -> Result<Result<usize, usize>, E> {
        if self.pending_min_size.is_some() || self.dynamic.is_empty() || headers.len() > dst.len() {
            return Ok(Err(0));
        }
        let (buf, seed) = (self.dynamic.arena.buffer(), self.hash_seed);
        for (i, &(n, v)) in headers.iter().enumerate() {
            let Ok(Ok(b)) = self.find_warm_exact(buf, seed, n, v) else { return Ok(Err(i)) };
            validate(n, v)?;
            dst[i] = b;
        }
        Ok(Ok(headers.len()))
    }

    #[inline(always)]
    fn cached_enc_sec(&self, headers: &[(&[u8], &[u8])]) -> Option<&EncSecSlot> {
        let flags = self.fast_flags;
        if flags <= 2
            && headers.len().wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(sec) = self.enc_sec.as_deref()
            && Self::enc_sec_check(sec, headers, flags, self.dyn_gen) == 2
        {
            return Some(sec);
        }
        None
    }

    /// Transactionally encodes `headers` directly into `dst`, returning bytes written or `None` without mutating encoder state if `dst` is too small or size updates are pending.
    #[inline(never)]
    pub fn encode_into_slice(&mut self, headers: &[(&[u8], &[u8])], dst: &mut [u8]) -> Option<usize> {
        if self.pending_min_size.is_some() {
            return None;
        }
        if let Some(sec) = self.cached_enc_sec(headers) {
            let wlen = sec.wire_len as usize;
            return (wlen <= dst.len()).then(|| {
                copy_short_inline(&mut dst[..wlen], &sec.wire[..wlen]);
                wlen
            });
        }
        let mut sink = SliceSink::new(dst);
        let all_indexed = self.encode_pairs_core::<_, true>(headers, &mut sink).ok()?;
        let written = sink.len();
        if all_indexed && self.dynamic.max_size() > 0 {
            self.maybe_cache_enc_sec(headers, 2, &dst[..written], 0, 0);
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
        let (mut prefix_wlen, mut tail_wire_end) = (0usize, 0usize);
        for (i, &(k, v)) in headers.iter().enumerate() {
            let is_tail = n >= 2 && i + 1 == n;
            if is_tail {
                prefix_wlen = out.len() - start;
            }
            if let Ok((_, val_pos)) = self.encode_one_immediate(k, v, IndexingMode::Indexed, allow_insert, out)
                && is_tail
                && val_pos > start
            {
                tail_wire_end = val_pos - start;
            }
        }
        if flags <= 1 || (flags == 2 && self.dyn_gen == start_gen) {
            self.maybe_cache_enc_sec(headers, flags, &out[start..], prefix_wlen, tail_wire_end);
        }
    }

    #[inline]
    fn encode_into_prefix_hit(&mut self, headers: &[(&[u8], &[u8])], hit: u8, out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        let Some(sec) = self.enc_sec.as_deref() else {
            self.encode_into_miss(headers, out);
            return;
        };
        let (pwl, twe, tnh) = (sec.prefix_wire_len as usize, sec.tail_wire_end as usize, sec.tail_name_hash);
        let (lk, lv) = headers[n - 1];
        if hit == 3 && twe > pwl {
            if flags <= 1 {
                push_wire_fast(&sec.wire, twe, out);
                let _ = encode_hpack_str(lv, self.use_huffman, out);
                return;
            }
            if tnh != 0 {
                let he = mix_val_hash(tnh, lv) as usize;
                if let Some(didx) = self.find_dyn_exact(self.dynamic.arena.buffer(), he, lk, lv) {
                    push_wire_fast(&sec.wire, pwl, out);
                    let _ = emit_indexed(didx, out);
                    return;
                }
                let fp = pack_exact_fp(he as u64, lk.len(), lv.len());
                if fp != self.last_dyn_name_miss_fp {
                    self.last_dyn_name_miss_fp = fp;
                    push_wire_fast(&sec.wire, twe, out);
                    let _ = encode_hpack_str(lv, self.use_huffman, out);
                    return;
                }
            }
        }
        push_wire_fast(&sec.wire, pwl, out);
        self.encode_tail_fallback(lk, lv, out);
    }

    /// Encodes a slice of `(name, value)` header pairs into `out`.
    #[inline(always)]
    pub fn encode_into(&mut self, headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
        let (flags, n) = (self.fast_flags, headers.len());
        if flags <= 2
            && n.wrapping_sub(1) < ENC_SEC_HDR_MAX
            && let Some(sec) = self.enc_sec.as_deref()
        {
            let hit = Self::enc_sec_check(sec, headers, flags, self.dyn_gen);
            if hit == 2 {
                push_wire_fast(&sec.wire, sec.wire_len as usize, out);
                return;
            }
            if hit != 0 {
                self.encode_into_prefix_hit(headers, hit, out);
                return;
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
    fn with_tx_sink<S: ByteSink + ?Sized>(&mut self, out: &mut S, f: impl FnOnce(&mut Self, &mut S) -> Result<(), SinkOverflow>) -> Result<usize, SinkOverflow> {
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
            && let Some(sec) = self.cached_enc_sec(headers)
        {
            let wlen = sec.wire_len as usize;
            out.try_extend_from_slice(&sec.wire[..wlen])?;
            return Ok(wlen);
        }
        self.with_tx_sink(out, |s, out| s.encode_iter_sink(headers.iter().map(|&(n, v)| (n, v, IndexingMode::Indexed)), out))
    }

    /// Transactionally encodes a single `(name, value)` header into any [`ByteSink`] using an explicit [`IndexingMode`], returning bytes written.
    #[inline]
    pub fn encode_header_with_mode_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], mode: IndexingMode, out: &mut S) -> Result<usize, SinkOverflow> {
        self.encode_headers_with_modes_into_sink(&[(name, value, mode)], out)
    }

    /// Transactionally encodes a slice of `(name, value, IndexingMode)` headers into any [`ByteSink`], returning bytes written or rolling back both sink and encoder state on [`SinkOverflow`].
    pub fn encode_headers_with_modes_into_sink<S: ByteSink + ?Sized>(&mut self, headers: &[(&[u8], &[u8], IndexingMode)], out: &mut S) -> Result<usize, SinkOverflow> {
        self.with_tx_sink(out, |s, out| {
            out.reserve(headers.len());
            s.encode_iter_sink(headers.iter().copied(), out)
        })
    }

    /// Transactionally encodes a single sensitive header as Never-Indexed (RFC 7541 §6.2.3) into any [`ByteSink`], returning bytes written.
    #[inline]
    pub fn encode_never_indexed_into_sink<S: ByteSink + ?Sized>(&mut self, name: &[u8], value: &[u8], out: &mut S) -> Result<usize, SinkOverflow> {
        self.with_tx_sink(out, |s, out| s.encode_header_core(name, value, IndexingMode::NeverIndexed, false, None, out).map(|_| ()))
    }
}
