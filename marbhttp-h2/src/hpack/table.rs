//! HPACK dynamic table, reusable scratch buffer, fast-request metadata cache, and shared open-addressed hash probing.

use super::{BLOCK_HDR_MAX, HASH_INIT_CAP, HASH_MAX_PROBE, SPAN_NONE, STATIC_ARENA_LEN, STATIC_META_U32, STATIC_PACKED_BUF};
use crate::error::H2Error;
use alloc::vec::Vec;
use marbhttp_header_secure::{
    binary_http::{pack_prov, write_atomic, BinaryRequestHead, DynamicArena, FastReqCache, FieldBlock, FieldBlockInlineParts, ValidationProvenance, FIELD_BLOCK_INLINE_HDRS},
    impl_default, ByteSink, Header as SpanHeader, SecureConfig, Span,
};

#[inline]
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

#[inline]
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

pub(super) const EMPTY_FAST_REQ: FastReqCache = FastReqCache::empty_with_val_bound(0);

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
    pub(super) static_key: u64,
    pub(super) fast_req: FastReqCache,
    pub(super) never_indexed_mask: u64,
    pub(super) priority_off: u32,
    pub(super) priority_len: u16,
    pub(super) priority_multi: bool,
    pub(super) fast_req_valid: bool,
    pub(super) slow_dirty: bool,
}

impl_default!(HeaderBlockScratch => Self::new());

impl HeaderBlockScratch {
    pub_getters! {
        #[inline(always)] buffer(&self) -> &[u8] => if self.static_key != 0 { &STATIC_PACKED_BUF[..STATIC_ARENA_LEN] } else { self.block.buffer() }, "Returns the raw byte arena containing all decoded header names and values.";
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
            static_key: 0,
            fast_req: EMPTY_FAST_REQ,
            never_indexed_mask: 0,
            priority_off: u32::MAX,
            priority_len: 0,
            priority_multi: false,
            fast_req_valid: false,
            slow_dirty: false,
        }
    }

    #[inline(always)]
    pub(super) const fn priority_span(&self) -> Span {
        Span { off: self.priority_off, len: self.priority_len as u32 }
    }

    #[inline(always)]
    pub(super) fn set_priority_span(&mut self, sp: Span, multi: bool) {
        self.priority_multi = multi;
        if sp.off == u32::MAX || sp.len > u16::MAX as u32 {
            self.priority_off = u32::MAX;
            self.priority_len = 0;
        } else {
            self.priority_off = sp.off;
            self.priority_len = sp.len as u16;
        }
    }

    #[inline(always)]
    pub(super) fn record_priority_span(&mut self, sp: Span) {
        if self.priority_off == u32::MAX && sp.len <= u16::MAX as u32 {
            self.priority_off = sp.off;
            self.priority_len = sp.len as u16;
        } else {
            self.priority_multi = true;
        }
    }

    #[inline(always)]
    pub(super) fn reset_fast_meta(&mut self) {
        self.fast_req_valid = false;
    }

    /// Clears decoded headers while preserving allocated capacity.
    #[inline(always)]
    pub fn clear(&mut self) {
        (self.block_stamp, self.static_key, self.priority_off, self.priority_len, self.priority_multi, self.never_indexed_mask, self.slow_dirty) = (0, 0, u32::MAX, 0, false, 0, false);
        self.reset_fast_meta();
        self.block.clear();
    }

    #[cold]
    #[inline(never)]
    fn materialize_static(&mut self) {
        let key = self.static_key;
        let n = (key >> 56) as usize;
        if n == 0 {
            return;
        }
        (self.block_stamp, self.static_key, self.never_indexed_mask, self.slow_dirty) = (0, 0, 0, false);
        self.reset_fast_meta();
        self.block.clear();
        let raw = key.to_le_bytes();
        for &b in &raw[..n] {
            let m = STATIC_META_U32[(b & 0x7F) as usize];
            self.block.push_packed_pair_padded(&STATIC_PACKED_BUF[..], (m & 0xFFF) as usize, ((m >> 18) & 0x3F) as usize, ((m >> 12) & 0x3F) as usize, ((m >> 24) as u8) & 0x0F);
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
        self.static_key == 0 && ((idx < BLOCK_HDR_MAX && ((self.never_indexed_mask >> idx) & 1) != 0) || self.block.is_never_indexed(idx))
    }

    /// Appends a `(name, value)` pair directly into the scratch buffer.
    #[inline(always)]
    pub fn push_raw(&mut self, name: &[u8], value: &[u8]) -> Result<(), H2Error> {
        self.push_raw_prefixed(name, &[], value).map(|_| ())
    }

    #[inline(always)]
    pub(crate) fn validation_provenance(&self) -> ValidationProvenance {
        if self.static_key == 0 {
            return self.block.validation_provenance();
        }
        let n = (self.static_key >> 56) as usize;
        let raw = self.static_key.to_le_bytes();
        let mut p = 0u64;
        for (i, &b) in raw[..n].iter().enumerate() {
            p |= pack_prov((STATIC_META_U32[(b & 63) as usize] >> 24) as u8) << i;
        }
        ValidationProvenance { valid_name: p & 0xFFFF, valid_value: (p >> 16) & 0xFFFF, non_forbidden: (p >> 32) & 0xFFFF, valid_pchar: p >> 48 }
    }

    /// Populates a [`marbhttp_header_secure::HeaderMap`] with all non-pseudo regular headers in this scratch buffer, preserving HPACK Never-Indexed flags as sensitive entries.
    #[inline]
    pub fn populate_header_map(&self, map: &mut marbhttp_header_secure::HeaderMap) -> Result<(), H2Error> {
        let prov = self.validation_provenance();
        map._populate_from_decoded_spans(self.buffer(), self.headers(), prov.valid_name & prov.valid_value, |idx| self.is_never_indexed(idx))?;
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

    /// Writes all RFC 9113 §8.2.3 `cookie` header values in this scratch buffer joined by `"; "` into `out`, returning `Ok(None)` if no `cookie` header is present.
    pub fn write_recombined_cookie(&self, out: &mut (impl ByteSink + ?Sized)) -> Result<Option<usize>, H2Error> {
        let mut found = false;
        let w = write_atomic(out, |out| -> Result<(), H2Error> {
            for (name, value) in self.iter() {
                if name == b"cookie" {
                    if found {
                        out.try_extend_from_slice(b"; ")?;
                    }
                    out.try_extend_from_slice(value)?;
                    found = true;
                }
            }
            Ok(())
        })?;
        Ok(found.then_some(w))
    }

    #[cold]
    #[inline(never)]
    fn recombine_cookies_inner(&mut self, max_headers: Option<usize>, validator: Option<fn(&[u8]) -> bool>) -> Result<bool, H2Error> {
        let mut cookie_count = 0usize;
        let mut combined_len = 0usize;
        let mut cookie_ni = false;
        for (i, (name, value)) in self.iter().enumerate() {
            if name == b"cookie" {
                cookie_count += 1;
                cookie_ni |= self.is_never_indexed(i);
                combined_len = combined_len.saturating_add(value.len());
            }
        }
        if cookie_count < 2 {
            return Ok(false);
        }
        if let Some(max_h) = max_headers
            && self.len() > max_h
        {
            return Err(H2Error::HeaderSecurity(marbhttp_header_secure::SecureError::TooLarge));
        }
        combined_len = combined_len.saturating_add((cookie_count - 1) * 2);
        let mut combined = Vec::with_capacity(combined_len);
        let mut seen_cookie = false;
        for (name, value) in self.iter() {
            if name == b"cookie" {
                if let Some(check) = validator
                    && !check(value)
                {
                    return Err(H2Error::InvalidHeaderValue);
                }
                if seen_cookie {
                    combined.extend_from_slice(b"; ");
                }
                seen_cookie = true;
                combined.extend_from_slice(value);
            }
        }
        if self.static_key != 0 {
            self.materialize_static();
        }
        let mut new_block = FieldBlock::new();
        let (mut new_ni_mask, mut new_prio, mut new_prio_multi, mut out_idx, mut emitted_cookie) = (0u64, SPAN_NONE, false, 0usize, false);
        let old_buf = self.buffer();
        for (i, h) in self.headers().iter().enumerate() {
            let (name, val) = (h.name.as_slice(old_buf), h.value.as_slice(old_buf));
            if name == b"cookie" {
                if !emitted_cookie {
                    emitted_cookie = true;
                    new_block.push_with_flags(b"cookie", &combined, false, false, cookie_ni);
                    if cookie_ni && out_idx < BLOCK_HDR_MAX {
                        new_ni_mask |= 1u64 << out_idx;
                    }
                    out_idx += 1;
                }
                continue;
            }
            let ni = self.is_never_indexed(i);
            let ns = new_block.append_bytes(name);
            let vs = new_block.append_bytes(val);
            new_block.push_span_header(SpanHeader { name: ns, value: vs }, false, false, ni);
            if ni && out_idx < BLOCK_HDR_MAX {
                new_ni_mask |= 1u64 << out_idx;
            }
            if name == b"priority" {
                if new_prio.off == u32::MAX {
                    new_prio = vs;
                } else {
                    new_prio_multi = true;
                }
            }
            out_idx += 1;
        }
        self.block = new_block;
        (self.block_stamp, self.static_key, self.never_indexed_mask, self.slow_dirty) = (0, 0, new_ni_mask, true);
        self.set_priority_span(new_prio, new_prio_multi);
        self.reset_fast_meta();
        Ok(true)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn recombine_cookies_validated(&mut self, max_headers: usize, is_valid_val: fn(&[u8]) -> bool) -> Result<bool, H2Error> {
        self.recombine_cookies_inner(Some(max_headers), Some(is_valid_val))
    }

    /// Recombines multiple RFC 9113 §8.2.3 `cookie` field lines in-place into a single `"; "`-delimited `cookie` header at the first `cookie` position, returning `true` if recombination occurred.
    #[cold]
    #[inline(never)]
    pub fn recombine_cookies(&mut self) -> bool {
        self.recombine_cookies_inner(None, None).unwrap_or(false)
    }

    #[inline]
    pub(crate) fn try_fast_request(&self, cfg: &SecureConfig) -> Option<BinaryRequestHead> {
        if !self.fast_req_valid {
            return None;
        }
        let mut head = self.fast_req.to_head(self.block.len(), cfg)?;
        head.priority = self.priority_value();
        Some(head)
    }

    #[inline(always)]
    pub(crate) const fn priority_value(&self) -> Option<Span> {
        if self.priority_off == u32::MAX {
            None
        } else {
            Some(Span { off: self.priority_off, len: self.priority_len as u32 })
        }
    }

    #[inline(always)]
    pub(crate) const fn has_priority(&self) -> bool {
        self.priority_off != u32::MAX || self.priority_multi
    }

    #[inline]
    pub(crate) fn resolve_priority(&self) -> Option<crate::StreamPriority> {
        if !self.has_priority() {
            return None;
        }
        if !self.priority_multi {
            return Some(crate::StreamPriority::parse_or_default(self.priority_span().as_slice(self.buffer())));
        }
        Some(self.resolve_priority_multi())
    }

    #[cold]
    #[inline(never)]
    fn resolve_priority_multi(&self) -> crate::StreamPriority {
        let mut out = crate::outbound::OutboundPriority::EMPTY;
        let buf = self.buffer();
        for h in self.headers() {
            if h.name.as_slice(buf) == b"priority" {
                out.merge_field(h.value.as_slice(buf));
            }
        }
        out.apply(crate::StreamPriority::DEFAULT)
    }

    #[inline(always)]
    fn prep_push_raw(&mut self, add_len: usize) -> Result<(), H2Error> {
        if self.static_key != 0 {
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
    pub(super) fn clear_cold(&mut self) {
        self.clear();
    }

    #[inline(always)]
    pub(super) fn prepare_inline(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        if self.slow_dirty || self.block.len() > FIELD_BLOCK_INLINE_HDRS || self.block.inline_parts_mut().is_none() {
            self.clear_cold();
        }
        self.block.inline_parts_mut()
    }

    #[inline(always)]
    pub(crate) fn begin_h2c_inline(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        if self.slow_dirty || self.static_key != 0 || self.block.inline_parts_mut().is_none() {
            self.clear_cold();
        }
        let parts = self.block.inline_parts_mut()?;
        (*parts.buf_len, *parts.hdr_len, *parts.prov_packed) = (0, 0, 0);
        (self.block_stamp, self.priority_off, self.priority_len, self.priority_multi, self.never_indexed_mask, self.fast_req_valid) = (0, u32::MAX, 0, false, 0, false);
        Some(parts)
    }

    #[inline(always)]
    pub(crate) fn h2c_try_inline_parts_mut(&mut self) -> Option<FieldBlockInlineParts<'_>> {
        self.block.try_inline_parts_mut()
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn promote_h2c_to_heap(&mut self, buf_len: usize, hdr_len: usize, extra_buf: usize, extra_hdrs: usize) {
        self.slow_dirty = true;
        self.block.promote_inline_to_heap(buf_len, hdr_len, extra_buf, extra_hdrs);
    }

    #[inline(always)]
    pub(crate) fn h2c_heap_parts_mut(&mut self) -> (&mut alloc::vec::Vec<u8>, &mut alloc::vec::Vec<SpanHeader>) {
        self.block.heap_parts_mut()
    }
}
