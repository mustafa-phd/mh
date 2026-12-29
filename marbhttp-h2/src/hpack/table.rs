//! HPACK dynamic table, reusable scratch buffer, fast-request metadata cache, and shared open-addressed hash probing.

use super::{BLOCK_HDR_MAX, HASH_INIT_CAP, HASH_MAX_PROBE, SPAN_NONE, STATIC_ARENA_LEN, STATIC_FAST_CAP, STATIC_META_U32, STATIC_PACKED_BUF, ZERO_SPAN};
use crate::error::H2Error;
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::{pack_prov, BinaryRequestHead, DynamicArena, FieldBlock, FieldBlockInlineParts, ValidationProvenance, FIELD_BLOCK_INLINE_BUF, FIELD_BLOCK_INLINE_HDRS},
    host_valid, impl_default, parse_content_length, Header as SpanHeader, SecureConfig, Span,
};

#[inline(always)]
pub(super) fn probe_insert(slots: &mut [(u32, u32)], used: &mut usize, hash: usize, val: (u32, u32), dropped: u32, count: u32) -> bool {
    let (mask, mut i, mut oldest_i, mut oldest_age) = (slots.len() - 1, hash & (slots.len() - 1), 0usize, u32::MAX);
    for _ in 0..HASH_MAX_PROBE {
        let (cur, fp) = slots[i];
        if cur == 0 {
            slots[i] = val;
            *used += 1;
            return *used * 4 >= slots.len() * 3;
        }
        let age = cur.wrapping_sub(1).wrapping_sub(dropped);
        if age >= count || fp == val.1 {
            slots[i] = val;
            return false;
        }
        if age < oldest_age {
            (oldest_age, oldest_i) = (age, i);
        }
        i = (i + 1) & mask;
    }
    slots[oldest_i] = val;
    *used * 4 >= slots.len() * 3 || (count as usize) * 4 >= slots.len() * 3
}

#[inline(always)]
pub(super) fn probe_find(slots: &[(u32, u32)], hash: usize, want_fp: u32, mut on_match: impl FnMut(u32) -> Option<usize>) -> Option<usize> {
    let mask = slots.len() - 1;
    let mut i = hash & mask;
    for _ in 0..HASH_MAX_PROBE {
        let (tag, fp) = slots[i];
        if tag == 0 {
            return None;
        }
        if fp == want_fp
            && let Some(found) = on_match(tag)
        {
            return Some(found);
        }
        i = (i + 1) & mask;
    }
    None
}

#[derive(Clone, Copy, Debug)]
pub(super) struct FastReqCache {
    pub(super) method: Span,
    pub(super) scheme: Span,
    pub(super) authority: Span,
    pub(super) path: Span,
    pub(super) cl_val: u64,
    pub(super) dec_len: u16,
    pub(super) hdr_len: u8,
    pub(super) has_cl: bool,
}

pub(super) const EMPTY_FAST_REQ: FastReqCache = FastReqCache { method: ZERO_SPAN, scheme: ZERO_SPAN, authority: ZERO_SPAN, path: ZERO_SPAN, cl_val: 0, dec_len: 0, hdr_len: 0, has_cl: false };

#[inline(never)]
pub(super) fn compute_fast_req(hdrs: &[SpanHeader], buf: &[u8], prov: u64, rk_p: u64, hi_ok: bool, hi_cl: Option<usize>) -> Option<FastReqCache> {
    let n = hdrs.len();
    if !(4..=BLOCK_HDR_MAX).contains(&n) || !hi_ok || buf.len() > u16::MAX as usize {
        return None;
    }
    let (m_sp, s_sp, a_sp, p_sp, a_i, p_i) = if (rk_p & 0xFFFF) == 0x4321 {
        (hdrs[0].value, hdrs[1].value, hdrs[2].value, hdrs[3].value, 2usize, 3usize)
    } else {
        let (mut idx, mut seen, mut p4) = ([0usize; 4], 0u8, (rk_p & 0xFFFF) as u16);
        for i in 0..4 {
            let r = (p4 & 0xF) as u8;
            p4 >>= 4;
            if r == 0 || r > 4 {
                return None;
            }
            let b = 1u8 << (r - 1);
            if (seen & b) != 0 {
                return None;
            }
            seen |= b;
            idx[(r - 1) as usize] = i;
        }
        (hdrs[idx[0]].value, hdrs[idx[1]].value, hdrs[idx[2]].value, hdrs[idx[3]].value, idx[2], idx[3])
    };
    let rest = rk_p >> 16;
    let lo_cl = if rest == 0 {
        None
    } else {
        let tz = rest.trailing_zeros() & !3;
        if (rest >> tz) != 5 {
            return None;
        }
        Some(4 + ((tz >> 2) as usize))
    };
    let cl_idx = match (lo_cl, hi_cl) {
        (Some(_), Some(_)) => return None,
        (Some(c), None) | (None, Some(c)) => Some(c),
        (None, None) => None,
    };
    let mut reg_mask = ((1u64 << n.min(16)) - 1) & !0xFu64;
    if let Some(ci) = lo_cl {
        reg_mask &= !(1u64 << ci);
    }
    let (valid_value, valid_pchar) = ((prov >> 16) & 0xFFFF, prov >> 48);
    if (valid_value & reg_mask) != reg_mask || ((valid_pchar >> p_i) & 1) == 0 {
        return None;
    }
    let path = p_sp.as_slice(buf);
    if path.first() != Some(&b'/') || path.get(1) == Some(&b'/') || (((valid_pchar >> a_i) & 1) == 0 && !host_valid(a_sp.as_slice(buf))) {
        return None;
    }
    let (has_cl, cl_val) = if let Some(ci) = cl_idx { (true, parse_content_length(hdrs.get(ci)?.value.as_slice(buf))?) } else { (false, 0) };
    Some(FastReqCache { method: m_sp, scheme: s_sp, authority: a_sp, path: p_sp, cl_val, dec_len: buf.len() as u16, hdr_len: n as u8, has_cl })
}

#[derive(Clone, Debug)]
pub(super) struct DynIndex {
    pub(super) slots: Vec<(u32, u32)>,
    used: usize,
}

impl DynIndex {
    #[inline]
    pub(super) const fn new() -> Self {
        Self { slots: Vec::new(), used: 0 }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if self.used > 0 {
            self.slots.fill((0, 0));
            self.used = 0;
        }
    }

    #[cold]
    #[inline(never)]
    fn init(&mut self, cap: usize) {
        self.slots.resize(cap.max(HASH_INIT_CAP).next_power_of_two(), (0, 0));
        self.used = 0;
    }

    #[cold]
    #[inline(never)]
    pub(super) fn reset(&mut self, count: usize) {
        self.slots.clear();
        self.init((count * 4).max(HASH_INIT_CAP).next_power_of_two());
    }

    #[inline(always)]
    pub(super) fn insert(&mut self, hash: usize, val: (u32, u32), dropped: u32, count: u32) -> bool {
        if self.slots.is_empty() {
            self.init(HASH_INIT_CAP);
        }
        probe_insert(&mut self.slots, &mut self.used, hash, val, dropped, count)
    }
}

/// Flat-arena FIFO dynamic table enforcing RFC 7541 §4 size accounting and eviction.
#[derive(Clone, Debug)]
pub struct DynamicTable {
    pub(super) arena: DynamicArena<u8>,
}

impl DynamicTable {
    pub_getters! {
        #[inline] const size(&self) -> usize => self.arena.size(), "Current byte size of all entries (including 32-byte RFC 7541 §4.1 overhead each).";
        #[inline] const max_size(&self) -> usize => self.arena.capacity(), "Current maximum byte capacity.";
        #[inline] const len(&self) -> usize => self.arena.len(), "Number of entries currently stored.";
        #[inline] const is_empty(&self) -> bool => self.arena.is_empty(), "Returns `true` if the dynamic table contains no entries.";
    }

    /// Creates an empty dynamic table with `max_size` bytes.
    #[inline]
    pub const fn new(max_size: usize) -> Self {
        Self { arena: DynamicArena::new(max_size) }
    }

    /// Updates `max_size` and evicts oldest entries until `size <= max_size`.
    #[inline]
    pub fn set_max_size(&mut self, new_max: usize) {
        self.arena.set_capacity(new_max);
    }

    /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
    #[inline]
    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        self.arena.insert(name, value, 0, true);
    }

    #[inline]
    pub(super) fn insert_with_meta(&mut self, name: &[u8], value: &[u8], meta: u8) -> Option<u64> {
        self.arena.insert(name, value, meta, true)
    }

    /// Looks up a 0-based dynamic entry (`0` is most recently inserted).
    #[inline]
    pub fn get(&self, dyn_index: usize) -> Option<(&[u8], &[u8])> {
        self.arena.get_newest(dyn_index)
    }

    #[inline(always)]
    pub(super) fn get_entry_padded(&self, dyn_index: usize) -> Option<(&[u8], usize, usize, usize, u8)> {
        let e = self.arena.get_newest_meta(dyn_index)?;
        Some((self.arena.padded_buffer(), e.off as usize, (e.name_len + e.val_len) as usize, e.name_len as usize, e.meta))
    }
}

/// Reusable inline-first scratch buffer holding HPACK-decoded header bytes and [`SpanHeader`] offsets.
#[derive(Clone, Debug)]
pub struct HeaderBlockScratch {
    pub(super) block: FieldBlock,
    pub(super) block_stamp: u64,
    pub(super) static_indices: [u8; STATIC_FAST_CAP],
    pub(super) static_len: u8,
    pub(super) priority_val: Span,
    pub(super) fast_req: FastReqCache,
    pub(super) lazy_rk_packed: u64,
    pub(super) lazy_prov: u64,
    pub(super) lazy_hi_cl: u8,
    pub(super) lazy_flags: u8,
    pub(super) max_name_len: u16,
    pub(super) never_indexed_mask: u32,
    pub(super) fast_req_valid: bool,
    pub(super) slow_dirty: bool,
}

impl_default!(HeaderBlockScratch => Self::new());

impl HeaderBlockScratch {
    pub_getters! {
        #[inline(always)] buffer(&self) -> &[u8] => if self.static_len != 0 { &STATIC_PACKED_BUF[..STATIC_ARENA_LEN] } else { self.block.buffer() }, "Returns the raw byte arena containing all decoded header names and values.";
        #[inline(always)] headers(&self) -> &[SpanHeader] => self.block.headers(), "Returns the decoded header name/value spans indexing into [`Self::buffer`].";
        #[inline(always)] len(&self) -> usize => self.block.len(), "Returns the number of decoded headers.";
        #[inline(always)] is_empty(&self) -> bool => self.block.is_empty(), "Returns `true` when no headers are stored.";
    }

    /// Creates an empty scratch buffer backed purely by inline storage.
    #[inline]
    pub const fn new() -> Self {
        Self {
            block: FieldBlock::new(),
            block_stamp: 0,
            static_indices: [0; STATIC_FAST_CAP],
            static_len: 0,
            priority_val: SPAN_NONE,
            fast_req: EMPTY_FAST_REQ,
            lazy_rk_packed: 0,
            lazy_prov: 0,
            lazy_hi_cl: u8::MAX,
            lazy_flags: 0,
            max_name_len: 0,
            never_indexed_mask: 0,
            fast_req_valid: false,
            slow_dirty: false,
        }
    }

    #[inline(always)]
    pub(super) fn reset_fast_meta(&mut self) {
        (self.fast_req_valid, self.lazy_flags, self.lazy_rk_packed, self.lazy_prov, self.lazy_hi_cl, self.max_name_len) = (false, 0, 0, 0, u8::MAX, 0);
    }

    /// Clears decoded headers while preserving allocated capacity.
    #[inline(always)]
    pub fn clear(&mut self) {
        (self.block_stamp, self.static_len, self.priority_val, self.never_indexed_mask, self.slow_dirty) = (0, 0, SPAN_NONE, 0, false);
        self.reset_fast_meta();
        self.block.clear();
    }

    #[cold]
    #[inline(never)]
    fn materialize_static(&mut self) {
        let n = self.static_len as usize;
        if n == 0 {
            return;
        }
        (self.block_stamp, self.static_len, self.never_indexed_mask, self.slow_dirty) = (0, 0, 0, false);
        self.reset_fast_meta();
        self.block.clear();
        for i in 0..n {
            let m = STATIC_META_U32[(self.static_indices[i] & 0x7F) as usize];
            self.block.push_packed_pair_padded(&STATIC_PACKED_BUF, (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, ((m >> 24) as u8) & 0x0F);
        }
    }

    /// Returns `(name, value)` byte slices for header index `idx`.
    #[inline]
    pub fn get(&self, idx: usize) -> Option<(&[u8], &[u8])> {
        let (h, buf) = (self.headers().get(idx)?, self.buffer());
        Some((h.name.as_slice(buf), h.value.as_slice(buf)))
    }

    /// Iterates over decoded `(name, value)` byte slices.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let buf = self.buffer();
        self.headers().iter().map(move |h| (h.name.as_slice(buf), h.value.as_slice(buf)))
    }

    /// Iterates over decoded `(name, value, never_indexed)` tuples.
    #[inline]
    pub fn iter_with_never_indexed(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> {
        let buf = self.buffer();
        self.headers().iter().enumerate().map(move |(i, h)| (h.name.as_slice(buf), h.value.as_slice(buf), self.is_never_indexed(i)))
    }

    /// Returns `true` if the decoded header at `idx` was encoded as HPACK Never Indexed (`0001xxxx`).
    #[inline]
    pub fn is_never_indexed(&self, idx: usize) -> bool {
        self.static_len == 0 && ((idx < BLOCK_HDR_MAX && ((self.never_indexed_mask >> idx) & 1) != 0) || self.block.is_never_indexed(idx))
    }

    /// Appends a `(name, value)` pair directly into the scratch buffer.
    #[inline(always)]
    pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
        self.push_raw_prefixed(name, &[], value).map(|_| ())
    }

    #[inline(always)]
    pub(crate) fn validation_provenance(&self) -> ValidationProvenance {
        if self.static_len == 0 {
            return self.block.validation_provenance();
        }
        let mut p = 0u64;
        for (i, &raw) in self.static_indices[..self.static_len as usize].iter().enumerate() {
            p |= pack_prov((STATIC_META_U32[(raw & 63) as usize] >> 24) as u8) << i;
        }
        ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 }
    }

    /// Populates a [`marbhttp_header_secure::HeaderMap`] with all non-pseudo regular headers in this scratch buffer, preserving HPACK Never-Indexed flags as sensitive entries.
    #[inline]
    pub fn populate_header_map(&self, map: &mut marbhttp_header_secure::HeaderMap) -> Result<(), H2Error> {
        for (n, v, never_indexed) in self.iter_with_never_indexed() {
            if !n.starts_with(b":") {
                if never_indexed {
                    map.append_sensitive(n, v)?;
                } else {
                    map.append(n, v)?;
                }
            }
        }
        Ok(())
    }

    /// Converts all non-pseudo regular headers in this scratch buffer into a new [`marbhttp_header_secure::HeaderMap`].
    #[inline]
    pub fn to_header_map(&self) -> Result<marbhttp_header_secure::HeaderMap, H2Error> {
        let mut m = marbhttp_header_secure::HeaderMap::new();
        self.populate_header_map(&mut m)?;
        Ok(m)
    }

    /// Converts all non-pseudo regular headers in this scratch buffer into a new [`marbhttp_header_secure::HeaderMap`] seeded with `seed`.
    #[inline]
    pub fn to_header_map_with_seed(&self, seed: u64) -> Result<marbhttp_header_secure::HeaderMap, H2Error> {
        let mut m = marbhttp_header_secure::HeaderMap::with_seed(seed);
        self.populate_header_map(&mut m)?;
        Ok(m)
    }

    #[inline(always)]
    pub(crate) fn try_fast_request(&self, cfg: &SecureConfig) -> Option<BinaryRequestHead> {
        let f = if self.fast_req_valid {
            self.fast_req
        } else if self.lazy_flags != 0 && self.static_len == 0 {
            compute_fast_req(self.block.headers(), self.block.buffer(), self.lazy_prov, self.lazy_rk_packed, (self.lazy_flags & 2) != 0, (self.lazy_hi_cl != u8::MAX).then_some(self.lazy_hi_cl as usize))?
        } else {
            return None;
        };
        let n = f.hdr_len as usize;
        if n > cfg.max_headers || (self.max_name_len as usize) > cfg.max_name || (f.dec_len as usize) > cfg.max_value || (f.path.len as usize) > cfg.max_target || (f.has_cl && f.cl_val > cfg.max_content_length) {
            return None;
        }
        Some(BinaryRequestHead {
            method: f.method,
            scheme: Some(f.scheme),
            authority: Some(f.authority),
            path: Some(f.path),
            protocol: None,
            host: None,
            priority: self.priority_value(),
            content_length: f.has_cl.then_some(f.cl_val),
            regular_start: 4,
            header_count: n,
        })
    }

    #[inline(always)]
    pub(crate) const fn priority_value(&self) -> Option<Span> {
        if self.priority_val.off == u32::MAX {
            None
        } else {
            Some(self.priority_val)
        }
    }

    #[inline(always)]
    fn prep_push_raw(&mut self, add_len: usize) -> Result<(), H2Error> {
        if self.static_len != 0 {
            self.materialize_static();
        }
        self.block_stamp = 0;
        self.reset_fast_meta();
        ensure!(self.block.buffer().len().saturating_add(add_len) <= u32::MAX as usize, H2Error::HeaderListTooLarge);
        Ok(())
    }

    #[inline]
    pub(crate) fn push_raw_prefixed(&mut self, name: &[u8], val_prefix: &[u8], value: &[u8]) -> Result<SpanHeader, H2Error> {
        self.prep_push_raw(name.len().saturating_add(val_prefix.len()).saturating_add(value.len()))?;
        Ok(self.block.push_prefixed(name, val_prefix, value))
    }

    #[cold]
    #[inline(never)]
    fn clear_cold(&mut self) {
        self.clear();
    }

    #[inline(always)]
    pub(super) fn prepare_inline(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        if self.slow_dirty || self.block.len() > 16 || self.block.inline_parts_mut().is_none() {
            self.clear_cold();
        }
        self.block.inline_parts_mut()
    }

    #[inline(always)]
    fn reset_for_fresh_write(&mut self) {
        (self.block_stamp, self.static_len, self.priority_val, self.never_indexed_mask, self.slow_dirty) = (0, 0, SPAN_NONE, 0, false);
        self.reset_fast_meta();
    }

    #[inline(always)]
    pub(crate) fn begin_h2c_inline(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        self.reset_for_fresh_write();
        if self.block.inline_parts_mut().is_none() {
            self.clear_cold();
        }
        self.block.inline_parts_mut()
    }

    #[inline(always)]
    pub(crate) fn h2c_inline_parts_mut(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        self.block.inline_parts_mut()
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn spill_h2c_inline_to_heap(&mut self, bp: usize, hi: usize, add_bytes: usize) {
        let mut tmp_buf = [0u8; FIELD_BLOCK_INLINE_BUF];
        let mut tmp_hdrs = [SpanHeader { name: super::ZERO_SPAN, value: super::ZERO_SPAN }; FIELD_BLOCK_INLINE_HDRS];
        if let Some(parts) = self.block.inline_parts_mut() {
            tmp_buf[..bp].copy_from_slice(&parts.buf[..bp]);
            tmp_hdrs[..hi].copy_from_slice(&parts.headers[..hi]);
        }
        self.block.prepare_heap_with_reserved(bp.saturating_add(add_bytes).max(512), hi.saturating_add(8).max(32), 4);
        let (hbuf, hhdrs) = self.block.heap_parts_mut();
        hbuf.extend_from_slice(&tmp_buf[..bp]);
        hhdrs.extend_from_slice(&tmp_hdrs[4..hi]);
        self.slow_dirty = true;
    }

    #[inline(always)]
    pub(crate) fn h2c_heap_parts_mut(&mut self) -> (&mut alloc::vec::Vec<u8>, &mut alloc::vec::Vec<SpanHeader>) {
        self.block.heap_parts_mut()
    }
}
