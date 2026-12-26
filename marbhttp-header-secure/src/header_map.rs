//! Alloc-backed mutable HTTP [`HeaderMap`] with O(1) [`KnownHeader`] indexing and keyed custom-header hashing.
//!
//! # Examples
//! ```
//! use marbhttp_header_secure::{HeaderMap, KnownHeader};
//! let mut map = HeaderMap::new();
//! map.insert(KnownHeader::Host, b"example.com").unwrap();
//! map.append(b"X-Trace", b"a").unwrap();
//! assert_eq!((map.get(KnownHeader::Host), map.get(b"x-trace")), (Some(b"example.com".as_slice()), Some(b"a".as_slice())));
//! ```

use crate::{
    arena::{find_empty_slot, IntrusiveLink, IntrusiveList, KeyTable, INTMAP_EMPTY},
    classify_known_header, compact_items, ensure, impl_default, read_le_u32, read_le_u64, tchar_name_valid_no_us, value_control_free, Header, KnownHeader, ParseError, SecureError, Span,
};
use alloc::{boxed::Box, vec, vec::Vec};
compact_items! {
    const NONE: u32 = u32::MAX;
    const KNOWN_NONE: u8 = 0xFF;
    #[doc = "Key accepted by [`HeaderMap`] lookup and mutation methods ([`KnownHeader`] or ASCII byte/string slices)."]
    pub trait HeaderKey { #[doc = "Returns the raw header name bytes (preserving caller casing)."] fn as_bytes(&self) -> &[u8]; #[doc = "Returns the matching [`KnownHeader`] if this key is one of the 65 standard headers."] fn known(&self) -> Option<KnownHeader> { classify_known_header(self.as_bytes()) } }
    impl HeaderKey for KnownHeader { #[inline(always)] fn as_bytes(&self) -> &[u8] { KnownHeader::as_bytes(*self) } #[inline(always)] fn known(&self) -> Option<KnownHeader> { Some(*self) } }
    impl HeaderKey for &KnownHeader { #[inline(always)] fn as_bytes(&self) -> &[u8] { KnownHeader::as_bytes(**self) } #[inline(always)] fn known(&self) -> Option<KnownHeader> { Some(**self) } }
    impl HeaderKey for &[u8] { #[inline(always)] fn as_bytes(&self) -> &[u8] { self } } impl HeaderKey for &str { #[inline(always)] fn as_bytes(&self) -> &[u8] { str::as_bytes(self) } } impl<const N: usize> HeaderKey for &[u8; N] { #[inline(always)] fn as_bytes(&self) -> &[u8] { self.as_slice() } }
    #[inline(always)] const fn wymix(a: u64, b: u64) -> u64 { let r = (a as u128).wrapping_mul(b as u128); (r as u64) ^ ((r >> 64) as u64) }
    #[inline(always)] fn hash_name_ci(name: &[u8], seed: u64) -> u64 {
        const K0: u64 = 0xa076_1d64_78bd_642f; const K1: u64 = 0xe703_7ed1_a0b4_28db; const LOWER: u64 = 0x2020_2020_2020_2020; let (len, mut h) = (name.len(), seed ^ K0);
        let (a, b) = if len >= 8 { if len <= 16 { (read_le_u64(name, 0) | LOWER, read_le_u64(name, len - 8) | LOWER) } else { let mut i = 0; while i + 16 <= len { h = wymix((read_le_u64(name, i) | LOWER) ^ h, (read_le_u64(name, i + 8) | LOWER) ^ K1); i += 16; } (read_le_u64(name, len - 16) | LOWER, read_le_u64(name, len - 8) | LOWER) } } else if len >= 4 { ((read_le_u32(name, 0) | 0x2020_2020) as u64, (read_le_u32(name, len - 4) | 0x2020_2020) as u64) } else if len > 0 { ((((name[0] | 0x20) as u64) << 16) | (((name[len >> 1] | 0x20) as u64) << 8) | ((name[len - 1] | 0x20) as u64), 0) } else { (0, 0) };
        h = wymix(wymix(a ^ h, b ^ K1) ^ (len as u64).wrapping_mul(K0), K0 ^ seed); if h == INTMAP_EMPTY { 0 } else { h } }
    #[derive(Clone, Copy, Debug)] struct Slot { name: Span, value: Span, order: IntrusiveLink<u32>, next_same: u32, is_head: bool, known_id: u8 }
    #[derive(Clone, Copy, Debug)] enum EntryLoc { Known(KnownHeader), Custom(usize) }
    #[doc = "Mutable, alloc-backed HTTP header container with O(1) [`KnownHeader`] slot indexing and DoS-resistant custom-key hashing.\n\nPreserves original header name casing and insertion order while performing ASCII case-insensitive key matching. All mutations validate names (`tchar`) and values (`value_control_free`) before modifying the map."]
    #[derive(Clone, Debug)] pub struct HeaderMap {
        buf: Vec<u8>, entries: Vec<Slot>, order: IntrusiveList<u32>, free_head: u32, len: usize, wire_bytes: usize,
        known: Option<Box<[(u32, u32); KnownHeader::COUNT]>>, known_mask: [u64; 2], custom_table: KeyTable, custom_chains: Vec<(u32, u32)>,
        may_have_underscore: bool, contiguous: bool, sec_mask: u8, max_name_len: u32, max_val_len: u32, }
    const _: () = { assert!(KnownHeader::COUNT <= 128); assert!(core::mem::size_of::<HeaderMap>() <= 200); };
    impl_default!(HeaderMap => Self::new());
    #[doc = "Insertion-order iterator yielding `(name, value)` byte slices from a [`HeaderMap`]."] #[derive(Clone, Debug)] pub struct HeaderMapIter<'a> { map: &'a HeaderMap, cur: u32, rem: usize }
    #[doc = "Insertion-order iterator yielding all value byte slices for a header key in a [`HeaderMap`]."] #[derive(Clone, Debug)] pub struct HeaderMapValues<'a> { map: &'a HeaderMap, cur: u32 }
    #[doc = "First-insertion-order iterator yielding distinct header name slices from a [`HeaderMap`]."] #[derive(Clone, Debug)] pub struct HeaderMapKeys<'a> { map: &'a HeaderMap, cur: u32 }
    #[doc = "Insertion-order iterator yielding all value byte slices from a [`HeaderMap`]."] #[derive(Clone, Debug)] pub struct HeaderMapAllValues<'a> { map: &'a HeaderMap, cur: u32, rem: usize }
    #[doc = "A view into a single entry in a [`HeaderMap`], which may be either occupied or vacant."] #[derive(Debug)] pub enum Entry<'a, K> { #[doc = "An occupied entry."] Occupied(OccupiedEntry<'a>), #[doc = "A vacant entry."] Vacant(VacantEntry<'a, K>) }
    #[doc = "A view into an occupied entry in a [`HeaderMap`]."] #[derive(Debug)] pub struct OccupiedEntry<'a> { map: &'a mut HeaderMap, loc: EntryLoc }
    #[doc = "A view into a vacant entry in a [`HeaderMap`]."] #[derive(Debug)] pub struct VacantEntry<'a, K> { map: &'a mut HeaderMap, key: K }
    type ValidatedHdr<'a> = (&'a [u8], &'a [u8], Option<KnownHeader>, bool);
    impl HeaderMap {
        #[doc = "Creates an empty [`HeaderMap`] without allocating on the heap."] #[inline] pub const fn new() -> Self { Self { buf: Vec::new(), entries: Vec::new(), order: IntrusiveList::EMPTY, free_head: NONE, len: 0, wire_bytes: 0, known: None, known_mask: [0; 2], custom_table: KeyTable::new(), custom_chains: Vec::new(), may_have_underscore: false, contiguous: true, sec_mask: 0, max_name_len: 0, max_val_len: 0 } }
        #[doc = "Creates an empty [`HeaderMap`] pre-allocated for at least `capacity` header entries."] #[inline] pub fn with_capacity(capacity: usize) -> Self { let mut m = Self::new(); m.entries.reserve(capacity); m.buf.reserve(capacity.saturating_mul(32)); m }
        #[inline(always)] const fn known_has(&self, idx: usize) -> bool { (self.known_mask[idx >> 6] & (1u64 << (idx & 63))) != 0 }
        #[inline(always)] fn known_set(&mut self, idx: usize) { self.known_mask[idx >> 6] |= 1u64 << (idx & 63); }
        #[inline(always)] fn known_clear(&mut self, idx: usize) { self.known_mask[idx >> 6] &= !(1u64 << (idx & 63)); }
        #[inline(always)] fn known_head(&self, idx: usize) -> u32 { if self.known_has(idx) { self.known.as_ref().map_or(NONE, |k| k[idx].0) } else { NONE } }
        #[inline(always)] fn ensure_known(&mut self) -> &mut [(u32, u32); KnownHeader::COUNT] { self.known.get_or_insert_with(|| Box::new([(NONE, NONE); KnownHeader::COUNT])) }
        #[inline] fn clear_known_bits(&mut self) {
            if let Some(ref mut k) = self.known {
                for word_idx in 0..2 { let mut m = self.known_mask[word_idx]; while m != 0 { let b = m.trailing_zeros() as usize; k[(word_idx << 6) | b] = (NONE, NONE); m &= m - 1; } }
            } self.known_mask = [0; 2]; }
        #[doc = "Ingests parsed [`Header`] spans referencing `buf`, validating every name and value."] #[inline] pub fn from_headers(buf: &[u8], headers: &[Header]) -> Result<Self, SecureError> { let mut map = Self::with_capacity(headers.len()); map.extend_from_headers(buf, headers)?; Ok(map) }
        #[inline(always)] fn validate_hdr_span<'a>(buf: &'a [u8], h: &Header) -> Result<ValidatedHdr<'a>, SecureError> {
            let (n, v) = (h.name.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?, h.value.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?);
            let known = classify_known_header(n); let us = if known.is_none() { ensure!(!n.is_empty(), SecureError::MalformedHeaderName); tchar_name_valid_no_us(n)? } else { false };
            ensure!(value_control_free(v), SecureError::MalformedHeaderValue); Ok((n, v, known, us)) }
        #[doc = "Validates and appends parsed [`Header`] spans referencing `buf` atomically (no mutation on error)."] pub fn extend_from_headers(&mut self, buf: &[u8], headers: &[Header]) -> Result<(), SecureError> {
            if self.len == 0 {
                ensure!(headers.len() < NONE as usize, SecureError::TooLarge); self.entries.reserve(headers.len());
                let res: Result<(), SecureError> = headers.iter().try_for_each(|h| {
                    let (n, v, known, us) = Self::validate_hdr_span(buf, h)?; self.may_have_underscore |= us;
                    ensure!(self.buf.len().checked_add(n.len()).and_then(|s| s.checked_add(v.len())).is_some_and(|s| s <= u32::MAX as usize), SecureError::TooLarge);
                    self.push_validated(known, n, v, false); Ok(()) });
                if res.is_err() { self.clear(); } return res;
            }
            let (mut add_bytes, mut has_us) = (0usize, false);
            let mut stack_cache = [KNOWN_NONE; 64];
            let mut heap_cache = if headers.len() > 64 { Vec::with_capacity(headers.len()) } else { Vec::new() };
            for (i, h) in headers.iter().enumerate() {
                let (n, v, kn, us) = Self::validate_hdr_span(buf, h)?; has_us |= us;
                let kid = kn.map_or(KNOWN_NONE, |k| k.index() as u8);
                if headers.len() <= 64 { stack_cache[i] = kid; } else { heap_cache.push(kid); }
                add_bytes = add_bytes.checked_add(n.len()).and_then(|s| s.checked_add(v.len())).ok_or(SecureError::TooLarge)?; }
            ensure!(self.buf.len().checked_add(add_bytes).is_some_and(|n| n <= u32::MAX as usize) && self.entries.len().checked_add(headers.len()).is_some_and(|n| n < NONE as usize), SecureError::TooLarge);
            self.buf.reserve(add_bytes); self.entries.reserve(headers.len()); self.may_have_underscore |= has_us;
            let cache = if headers.len() <= 64 { &stack_cache[..headers.len()] } else { &heap_cache[..] };
            for (h, &kid) in headers.iter().zip(cache.iter()) {
                let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf));
                let kn = (kid != KNOWN_NONE).then(|| KnownHeader::ALL[kid as usize]);
                self.push_validated(kn, n, v, false);
            } Ok(()) }
        #[doc = "Returns the total number of header entries (including multi-value occurrences)."] #[inline(always)] pub const fn len(&self) -> usize { self.len }
        #[doc = "Returns `true` if this map contains no header entries."] #[inline(always)] pub const fn is_empty(&self) -> bool { self.len == 0 }
        #[inline(always)] pub(crate) const fn may_have_underscore(&self) -> bool { self.may_have_underscore }
        #[inline(always)] pub(crate) const fn wire_bytes(&self) -> usize { self.wire_bytes }
        #[inline(always)] pub(crate) const fn sec_mask(&self) -> u8 { self.sec_mask }
        #[inline(always)] pub(crate) const fn max_name_len(&self) -> usize { self.max_name_len as usize }
        #[inline(always)] pub(crate) const fn max_val_len(&self) -> usize { self.max_val_len as usize }
        #[inline(always)] pub(crate) fn for_each_known_entry<'a>(&'a self, kh: KnownHeader, mut f: impl FnMut(&'a [u8], &'a [u8]) -> bool) -> bool {
            let mut cur = self.known_head(kh.index());
            while cur != NONE { let e = self.entries[cur as usize]; if !f(e.name.as_slice(&self.buf), e.value.as_slice(&self.buf)) { return false; } cur = e.next_same; } true }
        #[inline(always)] pub(crate) fn write_all_headers(&self, dst: &mut [u8], p: &mut usize) {
            if self.contiguous { for e in &self.entries { crate::http1_encode::write_hdr_to(dst, p, e.name.as_slice(&self.buf), e.value.as_slice(&self.buf)); } }
            else { for (n, v) in self.iter() { crate::http1_encode::write_hdr_to(dst, p, n, v); } } }
        #[doc = "Removes all header entries while retaining allocated buffer capacity."] #[inline] pub fn clear(&mut self) {
            if self.len == 0 { return; } self.clear_known_bits();
            if self.custom_table.len > 0 { self.custom_table.keys.fill(INTMAP_EMPTY); self.custom_chains.fill((NONE, NONE)); self.custom_table.len = 0; }
            (self.order, self.free_head, self.len, self.wire_bytes, self.may_have_underscore, self.contiguous, self.sec_mask, self.max_name_len, self.max_val_len) = (IntrusiveList::EMPTY, NONE, 0, 0, false, true, 0, 0, 0); self.entries.clear(); self.buf.clear(); }
        #[inline(always)] fn find_custom_slot(&self, name: &[u8]) -> Option<usize> {
            if self.custom_table.len == 0 { return None; }
            self.custom_table.find_by(hash_name_ci(name, self.custom_table.seed), |slot| self.entries[self.custom_chains[slot].0 as usize].name.as_slice(&self.buf).eq_ignore_ascii_case(name)) }
        #[inline(always)] fn head_for<K: HeaderKey>(&self, key: K) -> u32 { if let Some(kh) = key.known() { self.known_head(kh.index()) } else { self.find_custom_slot(key.as_bytes()).map_or(NONE, |s| self.custom_chains[s].0) } }
        #[doc = "Returns `true` if at least one entry exists for `key` (ASCII case-insensitive)."] #[inline] pub fn contains_key<K: HeaderKey>(&self, key: K) -> bool { self.head_for(key) != NONE }
        #[doc = "Returns the first value associated with `key` in insertion order, if present."] #[inline] pub fn get<K: HeaderKey>(&self, key: K) -> Option<&[u8]> { let head = self.head_for(key); (head != NONE).then(|| self.entries[head as usize].value.as_slice(&self.buf)) }
        #[doc = "Returns an iterator over all values associated with `key` in insertion order."] #[inline] pub fn get_all<K: HeaderKey>(&self, key: K) -> HeaderMapValues<'_> { HeaderMapValues { map: self, cur: self.head_for(key) } }
        #[doc = "Returns an iterator over all `(name, value)` pairs in insertion order, preserving original name casing."] #[inline] pub fn iter(&self) -> HeaderMapIter<'_> { HeaderMapIter { map: self, cur: self.order.head().unwrap_or(NONE), rem: self.len } }
        #[doc = "Returns an iterator over distinct header names in first-insertion order."] #[inline] pub fn keys(&self) -> HeaderMapKeys<'_> { HeaderMapKeys { map: self, cur: self.order.head().unwrap_or(NONE) } }
        #[doc = "Returns an iterator over all header values in insertion order."] #[inline] pub fn values(&self) -> HeaderMapAllValues<'_> { HeaderMapAllValues { map: self, cur: self.order.head().unwrap_or(NONE), rem: self.len } }
        #[doc = "Gets the given key's corresponding entry in the map for in-place manipulation."] #[inline] pub fn entry<K: HeaderKey>(&mut self, key: K) -> Entry<'_, K> {
            if let Some(kh) = key.known() { if self.known_head(kh.index()) != NONE { return Entry::Occupied(OccupiedEntry { map: self, loc: EntryLoc::Known(kh) }); } }
            else if let Some(slot) = self.find_custom_slot(key.as_bytes()) { return Entry::Occupied(OccupiedEntry { map: self, loc: EntryLoc::Custom(slot) }); }
            Entry::Vacant(VacantEntry { map: self, key }) }
        #[cold] #[inline(never)] fn grow_custom(&mut self) {
            let mut next_chains = vec![(NONE, NONE); (self.custom_table.keys.len() * 2).max(16)]; let old_chains = &self.custom_chains;
            self.custom_table.rehash_keys(|old_i, new_i| next_chains[new_i] = old_chains[old_i]); self.custom_chains = next_chains; }
        #[inline] fn unlink_chain(&mut self, mut cur: u32) {
            self.contiguous = false;
            while cur != NONE {
                let e = self.entries[cur as usize]; self.order.unlink_links(e.order, &mut self.entries, |es, k| es.get_mut(k as usize).map(|x| &mut x.order));
                (self.entries[cur as usize].order, self.entries[cur as usize].next_same, self.entries[cur as usize].is_head) = (IntrusiveLink::EMPTY, self.free_head, false);
                self.wire_bytes -= e.name.len as usize + e.value.len as usize + 4; (self.free_head, self.len, cur) = (cur, self.len - 1, e.next_same); } }
        #[inline] fn alloc_slot(&mut self, name_span: Span, value: &[u8], is_head: bool, known_id: u8) -> u32 {
            let (voff, vlen) = (self.buf.len() as u32, value.len() as u32); self.buf.extend_from_slice(value); let value_span = Span { off: voff, len: vlen };
            if name_span.len > self.max_name_len { self.max_name_len = name_span.len; }
            if vlen > self.max_val_len { self.max_val_len = vlen; }
            let idx = if self.free_head != NONE { let i = self.free_head; self.free_head = self.entries[i as usize].next_same; let link = self.order.link_tail(i, &mut self.entries, |es, k| es.get_mut(k as usize).map(|x| &mut x.order)); self.entries[i as usize] = Slot { name: name_span, value: value_span, order: link, next_same: NONE, is_head, known_id }; i }
            else { let i = self.entries.len() as u32; let link = self.order.link_tail(i, &mut self.entries, |es, k| es.get_mut(k as usize).map(|x| &mut x.order)); self.entries.push(Slot { name: name_span, value: value_span, order: link, next_same: NONE, is_head, known_id }); i };
            self.len += 1; self.wire_bytes += name_span.len as usize + value.len() + 4; idx }
        #[inline] fn alloc_entry(&mut self, name: &[u8], value: &[u8], is_head: bool, known_id: u8) -> u32 { self.buf.reserve(name.len() + value.len()); let noff = self.buf.len() as u32; self.buf.extend_from_slice(name); self.alloc_slot(Span { off: noff, len: name.len() as u32 }, value, is_head, known_id) }
        #[inline] fn chain_mut(&mut self, loc: EntryLoc) -> &mut (u32, u32) { match loc { EntryLoc::Known(kh) => &mut self.ensure_known()[kh.index()], EntryLoc::Custom(s) => &mut self.custom_chains[s] } }
        #[inline] fn link_into_chain(&mut self, loc: EntryLoc, idx: u32, tail: u32, replace: bool) { if replace { *self.chain_mut(loc) = (idx, idx); } else { (self.entries[tail as usize].next_same, self.chain_mut(loc).1) = (idx, idx); } }
        fn push_validated(&mut self, known: Option<KnownHeader>, name: &[u8], value: &[u8], replace: bool) -> (bool, u32) {
            let (loc, existed, known_id) = if let Some(kh) = known {
                let ki = kh.index(); if ki < 7 { self.sec_mask |= 1u8 << ki; }
                let ex = self.known_has(ki); self.known_set(ki);
                (EntryLoc::Known(kh), ex, ki as u8)
            } else {
                let h = hash_name_ci(name, self.custom_table.ensure_seed());
                let (slot, ex) = match self.custom_table.probe_insert_by(h, |s| self.entries[self.custom_chains[s].0 as usize].name.as_slice(&self.buf).eq_ignore_ascii_case(name)) {
                    Some(found) => found, None => { self.grow_custom(); (find_empty_slot(&self.custom_table.keys, self.custom_table.seed, h), false) } };
                if !ex { (self.custom_table.keys[slot], self.custom_table.len) = (h, self.custom_table.len + 1); } (EntryLoc::Custom(slot), ex, KNOWN_NONE)
            }; let (head, tail) = *self.chain_mut(loc); if replace && existed { self.unlink_chain(head); }
            let is_head = replace || !existed; let idx = self.alloc_entry(name, value, is_head, known_id); self.link_into_chain(loc, idx, tail, is_head); (existed, idx) }
        #[cold] #[inline(never)] fn compact_tracking(&mut self, track_custom_head: Option<u32>) -> Option<usize> {
            let live = self.wire_bytes.saturating_sub(self.len * 4);
            let (mut new_buf, mut new_entries) = (Vec::with_capacity(live), Vec::<Slot>::with_capacity(self.len));
            self.clear_known_bits();
            if self.custom_table.len > 0 { self.custom_table.keys.fill(INTMAP_EMPTY); self.custom_chains.fill((NONE, NONE)); self.custom_table.len = 0; }
            let (mut cur, mut max_n, mut max_v, mut has_us, mut sec_mask, mut tracked) = (self.order.head().unwrap_or(NONE), 0u32, 0u32, false, 0u8, None);
            while cur != NONE {
                let e = self.entries[cur as usize];
                let (n, v) = (e.name.as_slice(&self.buf), e.value.as_slice(&self.buf));
                let noff = new_buf.len() as u32; new_buf.extend_from_slice(n);
                let voff = new_buf.len() as u32; new_buf.extend_from_slice(v);
                let (ns, vs) = (Span { off: noff, len: n.len() as u32 }, Span { off: voff, len: v.len() as u32 });
                if ns.len > max_n { max_n = ns.len; }
                if vs.len > max_v { max_v = vs.len; }
                let idx = new_entries.len() as u32;
                let prev = if idx == 0 { NONE } else { idx - 1 };
                let next = if (idx as usize) + 1 < self.len { idx + 1 } else { NONE };
                let (loc, existed) = if e.known_id != KNOWN_NONE {
                    let kid = e.known_id as usize;
                    if kid < 7 { sec_mask |= 1u8 << kid; }
                    let ex = self.known_has(kid); self.known_set(kid);
                    (EntryLoc::Known(KnownHeader::ALL[kid]), ex)
                } else {
                    has_us |= n.contains(&b'_');
                    let h = hash_name_ci(n, self.custom_table.ensure_seed());
                    let (slot, ex) = match self.custom_table.probe_insert_by(h, |s| new_entries[self.custom_chains[s].0 as usize].name.as_slice(&new_buf).eq_ignore_ascii_case(n)) {
                        Some(found) => found, None => { self.grow_custom(); (find_empty_slot(&self.custom_table.keys, self.custom_table.seed, h), false) } };
                    if !ex { (self.custom_table.keys[slot], self.custom_table.len) = (h, self.custom_table.len + 1); }
                    if track_custom_head == Some(cur) { tracked = Some(slot); }
                    (EntryLoc::Custom(slot), ex)
                };
                new_entries.push(Slot { name: ns, value: vs, order: IntrusiveLink { prev, next }, next_same: NONE, is_head: !existed, known_id: e.known_id });
                let tail = self.chain_mut(loc).1;
                if !existed { *self.chain_mut(loc) = (idx, idx); } else { (new_entries[tail as usize].next_same, self.chain_mut(loc).1) = (idx, idx); }
                cur = e.order.next;
            }
            let new_order = if new_entries.is_empty() { IntrusiveList::EMPTY } else { IntrusiveList::from_raw(0, (new_entries.len() - 1) as u32) };
            (self.buf, self.entries, self.order, self.free_head, self.contiguous, self.may_have_underscore, self.sec_mask, self.max_name_len, self.max_val_len) = (new_buf, new_entries, new_order, NONE, true, has_us, sec_mask, max_n, max_v);
            tracked }
        #[cold] #[inline(never)] fn compact(&mut self) { let _ = self.compact_tracking(None); }
        #[inline(always)] fn should_compact(&self) -> bool {
            let live = self.wire_bytes.saturating_sub(self.len * 4);
            (self.buf.len() >= 1024 && self.buf.len() > live.saturating_mul(2)) || (self.entries.len() >= 256 && self.entries.len() > self.len.saturating_mul(2)) }
        #[inline(always)] fn maybe_compact(&mut self) { if self.len > 0 && self.should_compact() { self.compact(); } }
        #[inline] fn mutate<K: HeaderKey>(&mut self, name: K, value: &[u8], replace: bool) -> Result<(bool, u32), SecureError> {
            let (known, raw_name) = (name.known(), name.as_bytes()); let mut has_us = false;
            if known.is_none() { ensure!(!raw_name.is_empty(), SecureError::MalformedHeaderName); has_us = tchar_name_valid_no_us(raw_name)?; }
            ensure!(value_control_free(value), SecureError::MalformedHeaderValue);
            if self.buf.len().checked_add(raw_name.len()).and_then(|n| n.checked_add(value.len())).is_none_or(|n| n > u32::MAX as usize) { self.compact(); }
            ensure!(self.buf.len().checked_add(raw_name.len()).and_then(|n| n.checked_add(value.len())).is_some_and(|n| n <= u32::MAX as usize), SecureError::TooLarge);
            ensure!(self.free_head != NONE || self.entries.len() < NONE as usize, SecureError::TooLarge); self.may_have_underscore |= has_us;
            let res = self.push_validated(known, raw_name, value, replace);
            if replace && res.0 { self.maybe_compact(); }
            Ok(res) }
        #[doc = "Inserts `(name, value)`, replacing any existing entries for `name`.\n\nReturns `Ok(true)` if one or more previous entries were replaced, `Ok(false)` if newly inserted, or `Err` without mutating the map on invalid input."] #[inline] pub fn insert<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<bool, SecureError> { Ok(self.mutate(name, value.as_ref(), true)?.0) }
        #[doc = "Appends `(name, value)` without removing existing entries for `name`.\n\nReturns `Err` without mutating the map on invalid input."] #[inline] pub fn append<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<(), SecureError> { self.mutate(name, value.as_ref(), false)?; Ok(()) }
        #[inline] fn remove_loc(&mut self, loc: EntryLoc) -> bool {
            let head = match loc {
                EntryLoc::Known(kh) => {
                    let ki = kh.index(); if !self.known_has(ki) { return false; }
                    self.known_clear(ki); if ki < 7 { self.sec_mask &= !(1u8 << ki); }
                    self.known.as_mut().map_or(NONE, |k| core::mem::replace(&mut k[ki], (NONE, NONE)).0)
                }
                EntryLoc::Custom(slot) => { let (head, chains) = (self.custom_chains[slot].0, &mut self.custom_chains); self.custom_table.delete_at(slot, |dst, src| chains[dst] = chains[src]); head }
            };
            if head == NONE { return false; } self.unlink_chain(head);
            if self.len == 0 { self.entries.clear(); self.buf.clear(); (self.free_head, self.may_have_underscore, self.contiguous, self.sec_mask, self.max_name_len, self.max_val_len) = (NONE, false, true, 0, 0, 0); }
            else { self.maybe_compact(); } true }
        #[doc = "Removes all entries matching `key` (ASCII case-insensitive), returning `true` if any were removed."] #[inline] pub fn remove<K: HeaderKey>(&mut self, key: K) -> bool { let loc = if let Some(kh) = key.known() { EntryLoc::Known(kh) } else { let Some(s) = self.find_custom_slot(key.as_bytes()) else { return false }; EntryLoc::Custom(s) }; self.remove_loc(loc) }
        #[doc = "Strips RFC 9110 §7.6.1 hop-by-hop headers from this map in place."] #[inline] pub fn sanitize_hop_by_hop(&mut self, keep_te_trailers: bool) { crate::head::sanitize_hop_by_hop(self, keep_te_trailers); } }
    impl<'a, K: HeaderKey> Entry<'a, K> {
        #[doc = "Ensures a value is in the entry by inserting `value` if empty, returning a reference to the first value."] #[inline] pub fn or_insert(self, value: impl AsRef<[u8]>) -> Result<&'a [u8], SecureError> { self.or_insert_with(|| value) }
        #[doc = "Ensures a value is in the entry by inserting the result of `f` if empty, returning a reference to the first value."] #[inline] pub fn or_insert_with<V: AsRef<[u8]>>(self, f: impl FnOnce() -> V) -> Result<&'a [u8], SecureError> { match self { Self::Occupied(e) => Ok(e.into_value()), Self::Vacant(v) => v.insert_and_get(f().as_ref()) } } }
    impl<'a> OccupiedEntry<'a> {
        #[inline(always)] fn chain(&self) -> (u32, u32) { match self.loc { EntryLoc::Known(kh) => self.map.known.as_ref().map_or((NONE, NONE), |k| k[kh.index()]), EntryLoc::Custom(s) => self.map.custom_chains[s] } }
        #[inline(always)] fn into_value(self) -> &'a [u8] { let h = self.chain().0; self.map.entries[h as usize].value.as_slice(&self.map.buf) }
        #[doc = "Returns the original header name bytes stored for this entry."] #[inline] pub fn key(&self) -> &[u8] { self.map.entries[self.chain().0 as usize].name.as_slice(&self.map.buf) }
        #[doc = "Returns the first value associated with this entry."] #[inline] pub fn get(&self) -> &[u8] { self.map.entries[self.chain().0 as usize].value.as_slice(&self.map.buf) }
        #[doc = "Returns an iterator over all values associated with this entry."] #[inline] pub fn get_all(&self) -> HeaderMapValues<'_> { HeaderMapValues { map: self.map, cur: self.chain().0 } }
        #[inline] fn mutate_val(&mut self, value: &[u8], replace: bool) -> Result<(), SecureError> {
            ensure!(value_control_free(value), SecureError::MalformedHeaderValue); ensure!(self.map.buf.len().checked_add(value.len()).is_some_and(|n| n <= u32::MAX as usize), SecureError::TooLarge); ensure!(self.map.free_head != NONE || self.map.entries.len() < NONE as usize, SecureError::TooLarge);
            let (head, tail) = self.chain(); let (name_span, known_id) = (self.map.entries[head as usize].name, self.map.entries[head as usize].known_id); if replace { self.map.unlink_chain(head); }
            let idx = self.map.alloc_slot(name_span, value, replace, known_id); self.map.link_into_chain(self.loc, idx, tail, replace);
            if replace && self.map.should_compact() {
                if let EntryLoc::Custom(_) = self.loc {
                    if let Some(slot) = self.map.compact_tracking(Some(idx)) { self.loc = EntryLoc::Custom(slot); }
                } else { self.map.compact(); }
            } Ok(()) }
        #[doc = "Replaces all values for this entry with `value`, preserving the original header name."] #[inline] pub fn insert(&mut self, value: impl AsRef<[u8]>) -> Result<(), SecureError> { self.mutate_val(value.as_ref(), true) }
        #[doc = "Appends `value` to this entry's values."] #[inline] pub fn append(&mut self, value: impl AsRef<[u8]>) -> Result<(), SecureError> { self.mutate_val(value.as_ref(), false) }
        #[doc = "Removes all values associated with this entry from the map."] #[inline] pub fn remove(self) -> bool { self.map.remove_loc(self.loc) } }
    impl<'a, K: HeaderKey> VacantEntry<'a, K> {
        #[doc = "Returns a reference to the key that would be inserted."] #[inline] pub const fn key(&self) -> &K { &self.key }
        #[inline] fn insert_and_get(self, value: &[u8]) -> Result<&'a [u8], SecureError> { let (_, idx) = self.map.mutate(self.key, value, false)?; Ok(self.map.entries[idx as usize].value.as_slice(&self.map.buf)) }
        #[doc = "Inserts `(key, value)` into the map, validating both name and value."] #[inline] pub fn insert(self, value: impl AsRef<[u8]>) -> Result<(), SecureError> { self.map.mutate(self.key, value.as_ref(), false)?; Ok(()) } }
    macro_rules! impl_order_iter { ($ty:ident, $item:ty, |$e:ident, $buf:ident| $proj:expr) => {
        impl<'a> Iterator for $ty<'a> { type Item = $item; #[inline] fn next(&mut self) -> Option<Self::Item> { if self.cur == NONE { return None; } let ($e, $buf) = (self.map.entries[self.cur as usize], &self.map.buf); (self.cur, self.rem) = ($e.order.next, self.rem - 1); Some($proj) } #[inline(always)] fn size_hint(&self) -> (usize, Option<usize>) { (self.rem, Some(self.rem)) } }
        impl ExactSizeIterator for $ty<'_> { #[inline(always)] fn len(&self) -> usize { self.rem } } impl core::iter::FusedIterator for $ty<'_> {}
    }; }
    impl<'a> IntoIterator for &'a HeaderMap { type Item = (&'a [u8], &'a [u8]); type IntoIter = HeaderMapIter<'a>; #[inline] fn into_iter(self) -> Self::IntoIter { self.iter() } }
    impl_order_iter!(HeaderMapIter, (&'a [u8], &'a [u8]), |e, buf| (e.name.as_slice(buf), e.value.as_slice(buf)));
    impl_order_iter!(HeaderMapAllValues, &'a [u8], |e, buf| e.value.as_slice(buf));
    impl<'a> Iterator for HeaderMapValues<'a> { type Item = &'a [u8]; #[inline] fn next(&mut self) -> Option<Self::Item> { if self.cur == NONE { return None; } let e = self.map.entries[self.cur as usize]; self.cur = e.next_same; Some(e.value.as_slice(&self.map.buf)) } } impl core::iter::FusedIterator for HeaderMapValues<'_> {}
    impl<'a> Iterator for HeaderMapKeys<'a> { type Item = &'a [u8]; #[inline] fn next(&mut self) -> Option<Self::Item> { while self.cur != NONE { let e = self.map.entries[self.cur as usize]; self.cur = e.order.next; if e.is_head { return Some(e.name.as_slice(&self.map.buf)); } } None } } impl core::iter::FusedIterator for HeaderMapKeys<'_> {}
}
