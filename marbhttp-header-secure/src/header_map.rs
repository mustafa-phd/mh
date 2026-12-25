//! Alloc-backed mutable HTTP [`HeaderMap`] with O(1) [`KnownHeader`] indexing and keyed custom-header hashing.

use alloc::{vec, vec::Vec};

use crate::{
    arena::{find_empty_slot, IntrusiveLink, IntrusiveList, KeyTable, INTMAP_EMPTY},
    classify_known_header, compact_items, ensure, impl_default, tchar_name_valid, value_control_free, Header, KnownHeader, ParseError, SecureError, Span,
};

const NONE: u32 = u32::MAX;

/// Key accepted by [`HeaderMap`] lookup and mutation methods ([`KnownHeader`] or ASCII byte/string slices).
pub trait HeaderKey {
    /// Returns the raw header name bytes (preserving caller casing).
    fn as_bytes(&self) -> &[u8];
    /// Returns the matching [`KnownHeader`] if this key is one of the 65 standard headers.
    fn known(&self) -> Option<KnownHeader> {
        classify_known_header(self.as_bytes())
    }
}

compact_items! {
    impl HeaderKey for KnownHeader {
        #[inline(always)] fn as_bytes(&self) -> &[u8] { KnownHeader::as_bytes(*self) }
        #[inline(always)] fn known(&self) -> Option<KnownHeader> { Some(*self) }
    }
    impl HeaderKey for &KnownHeader {
        #[inline(always)] fn as_bytes(&self) -> &[u8] { KnownHeader::as_bytes(**self) }
        #[inline(always)] fn known(&self) -> Option<KnownHeader> { Some(**self) }
    }
    impl HeaderKey for &[u8] { #[inline(always)] fn as_bytes(&self) -> &[u8] { self } }
    impl HeaderKey for &str { #[inline(always)] fn as_bytes(&self) -> &[u8] { str::as_bytes(self) } }
    impl<const N: usize> HeaderKey for &[u8; N] { #[inline(always)] fn as_bytes(&self) -> &[u8] { self.as_slice() } }

    #[inline(always)] fn hash_name_ci(name: &[u8], seed: u64) -> u64 {
        let mut h = seed ^ (name.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for &b in name {
            h ^= (b | 0x20) as u64;
            h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            h ^= h >> 31;
        }
        if h == INTMAP_EMPTY { 0 } else { h }
    }

    #[derive(Clone, Copy, Debug)]
    struct Entry { name: Span, value: Span, order: IntrusiveLink<u32>, next_same: u32 }

    /// Mutable, alloc-backed HTTP header container with O(1) [`KnownHeader`] slot indexing and DoS-resistant custom-key hashing.
    ///
    /// Preserves original header name casing and insertion order while performing ASCII case-insensitive key matching.
    /// All mutations validate names (`tchar`) and values (`value_control_free`) before modifying the map.
    #[derive(Clone, Debug)]
    pub struct HeaderMap {
        buf: Vec<u8>,
        entries: Vec<Entry>,
        order: IntrusiveList<u32>,
        free_head: u32,
        len: usize,
        known: [(u32, u32); KnownHeader::COUNT],
        custom_table: KeyTable,
        custom_chains: Vec<(u32, u32)>,
    }
    impl_default!(HeaderMap => Self::new());

    /// Insertion-order iterator yielding `(name, value)` byte slices from a [`HeaderMap`].
    #[derive(Clone, Debug)]
    pub struct HeaderMapIter<'a> { map: &'a HeaderMap, cur: u32, rem: usize }

    /// Insertion-order iterator yielding all value byte slices for a header key in a [`HeaderMap`].
    #[derive(Clone, Debug)]
    pub struct HeaderMapValues<'a> { map: &'a HeaderMap, cur: u32 }

    impl HeaderMap {
        /// Creates an empty [`HeaderMap`] without allocating on the heap.
        #[inline]
        pub const fn new() -> Self {
            Self {
                buf: Vec::new(), entries: Vec::new(), order: IntrusiveList::EMPTY, free_head: NONE, len: 0,
                known: [(NONE, NONE); KnownHeader::COUNT], custom_table: KeyTable::new(), custom_chains: Vec::new(),
            }
        }
        /// Creates an empty [`HeaderMap`] pre-allocated for at least `capacity` header entries.
        #[inline]
        pub fn with_capacity(capacity: usize) -> Self {
            let mut m = Self::new();
            m.entries.reserve(capacity);
            m.buf.reserve(capacity.saturating_mul(32));
            m
        }
        /// Ingests parsed [`Header`] spans referencing `buf`, validating every name and value.
        #[inline]
        pub fn from_headers(buf: &[u8], headers: &[Header]) -> Result<Self, SecureError> {
            let mut map = Self::with_capacity(headers.len());
            map.extend_from_headers(buf, headers)?;
            Ok(map)
        }
        /// Validates and appends parsed [`Header`] spans referencing `buf` atomically (no mutation on error).
        pub fn extend_from_headers(&mut self, buf: &[u8], headers: &[Header]) -> Result<(), SecureError> {
            let mut add_bytes = 0usize;
            for h in headers {
                let n = h.name.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?;
                let v = h.value.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?;
                ensure!(!n.is_empty() && tchar_name_valid(n), SecureError::MalformedHeaderName);
                ensure!(value_control_free(v), SecureError::MalformedHeaderValue);
                add_bytes = add_bytes.checked_add(n.len()).and_then(|s| s.checked_add(v.len())).ok_or(SecureError::TooLarge)?;
            }
            ensure!(self.buf.len().checked_add(add_bytes).is_some_and(|n| n <= u32::MAX as usize), SecureError::TooLarge);
            ensure!(self.entries.len().checked_add(headers.len()).is_some_and(|n| n < NONE as usize), SecureError::TooLarge);
            for h in headers {
                let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf));
                self.push_validated(classify_known_header(n), n, v, false);
            }
            Ok(())
        }
        /// Returns the total number of header entries (including multi-value occurrences).
        #[inline(always)] pub const fn len(&self) -> usize { self.len }
        /// Returns `true` if this map contains no header entries.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.len == 0 }
        /// Removes all header entries while retaining allocated buffer capacity.
        #[inline]
        pub fn clear(&mut self) {
            if self.len == 0 { return; }
            self.known.fill((NONE, NONE));
            if self.custom_table.len > 0 {
                self.custom_table.keys.fill(INTMAP_EMPTY);
                self.custom_chains.fill((NONE, NONE));
                self.custom_table.len = 0;
            }
            (self.order, self.free_head, self.len) = (IntrusiveList::EMPTY, NONE, 0);
            self.entries.clear();
            self.buf.clear();
        }
        #[inline(always)] fn find_custom_slot(&self, name: &[u8]) -> Option<usize> {
            if self.custom_table.len == 0 { return None; }
            let h = hash_name_ci(name, self.custom_table.seed);
            self.custom_table.find_by(h, |slot| self.entries[self.custom_chains[slot].0 as usize].name.as_slice(&self.buf).eq_ignore_ascii_case(name))
        }
        #[inline(always)] fn head_for<K: HeaderKey>(&self, key: K) -> u32 {
            if let Some(kh) = key.known() { self.known[kh.index()].0 } else { self.find_custom_slot(key.as_bytes()).map_or(NONE, |s| self.custom_chains[s].0) }
        }
        /// Returns `true` if at least one entry exists for `key` (ASCII case-insensitive).
        #[inline] pub fn contains_key<K: HeaderKey>(&self, key: K) -> bool { self.head_for(key) != NONE }
        /// Returns the first value associated with `key` in insertion order, if present.
        #[inline]
        pub fn get<K: HeaderKey>(&self, key: K) -> Option<&[u8]> {
            let head = self.head_for(key);
            (head != NONE).then(|| self.entries[head as usize].value.as_slice(&self.buf))
        }
        /// Returns an iterator over all values associated with `key` in insertion order.
        #[inline] pub fn get_all<K: HeaderKey>(&self, key: K) -> HeaderMapValues<'_> { HeaderMapValues { map: self, cur: self.head_for(key) } }
        /// Returns an iterator over all `(name, value)` pairs in insertion order, preserving original name casing.
        #[inline] pub fn iter(&self) -> HeaderMapIter<'_> { HeaderMapIter { map: self, cur: self.order.head().unwrap_or(NONE), rem: self.len } }
        #[cold] #[inline(never)] fn grow_custom(&mut self) {
            let new_cap = (self.custom_table.keys.len() * 2).max(16);
            let mut next_chains = vec![(NONE, NONE); new_cap];
            let old_chains = &self.custom_chains;
            self.custom_table.rehash_keys(|old_i, new_i| next_chains[new_i] = old_chains[old_i]);
            self.custom_chains = next_chains;
        }
        #[inline] fn unlink_chain(&mut self, mut cur: u32) {
            while cur != NONE {
                let e = self.entries[cur as usize];
                self.order.unlink_links(e.order, &mut self.entries, |es, k| es.get_mut(k as usize).map(|x| &mut x.order));
                (self.entries[cur as usize].order, self.entries[cur as usize].next_same) = (IntrusiveLink::EMPTY, self.free_head);
                (self.free_head, self.len, cur) = (cur, self.len - 1, e.next_same);
            }
        }
        #[inline] fn alloc_entry(&mut self, name: &[u8], value: &[u8]) -> u32 {
            let noff = self.buf.len() as u32;
            self.buf.extend_from_slice(name);
            let voff = self.buf.len() as u32;
            self.buf.extend_from_slice(value);
            let idx = if self.free_head != NONE {
                let i = self.free_head;
                self.free_head = self.entries[i as usize].next_same;
                i
            } else {
                let i = self.entries.len() as u32;
                self.entries.push(Entry { name: Span::default(), value: Span::default(), order: IntrusiveLink::EMPTY, next_same: NONE });
                i
            };
            let link = self.order.link_tail(idx, &mut self.entries, |es, k| es.get_mut(k as usize).map(|x| &mut x.order));
            self.entries[idx as usize] = Entry { name: Span { off: noff, len: name.len() as u32 }, value: Span { off: voff, len: value.len() as u32 }, order: link, next_same: NONE };
            self.len += 1;
            idx
        }
        #[inline] fn validate_pair(&self, known: Option<KnownHeader>, name: &[u8], value: &[u8]) -> Result<(), SecureError> {
            if known.is_none() { ensure!(!name.is_empty() && tchar_name_valid(name), SecureError::MalformedHeaderName); }
            ensure!(value_control_free(value), SecureError::MalformedHeaderValue);
            ensure!(self.buf.len().checked_add(name.len()).and_then(|n| n.checked_add(value.len())).is_some_and(|n| n <= u32::MAX as usize), SecureError::TooLarge);
            ensure!(self.free_head != NONE || self.entries.len() < NONE as usize, SecureError::TooLarge);
            Ok(())
        }
        fn push_validated(&mut self, known: Option<KnownHeader>, name: &[u8], value: &[u8], replace: bool) -> bool {
            if let Some(kh) = known {
                let k = kh.index();
                let (head, tail) = self.known[k];
                let existed = head != NONE;
                if replace && existed { self.unlink_chain(head); }
                let idx = self.alloc_entry(name, value);
                if !replace && existed { self.entries[tail as usize].next_same = idx; self.known[k].1 = idx; } else { self.known[k] = (idx, idx); }
                return existed;
            }
            let seed = self.custom_table.ensure_seed();
            let h = hash_name_ci(name, seed);
            let (slot, existed) = match self.custom_table.probe_insert_by(h, |s| self.entries[self.custom_chains[s].0 as usize].name.as_slice(&self.buf).eq_ignore_ascii_case(name)) {
                Some(found) => found,
                None => { self.grow_custom(); (find_empty_slot(&self.custom_table.keys, self.custom_table.seed, h), false) }
            };
            if replace && existed { self.unlink_chain(self.custom_chains[slot].0); }
            let idx = self.alloc_entry(name, value);
            if !existed {
                (self.custom_table.keys[slot], self.custom_chains[slot], self.custom_table.len) = (h, (idx, idx), self.custom_table.len + 1);
            } else if replace {
                self.custom_chains[slot] = (idx, idx);
            } else {
                let tail = self.custom_chains[slot].1;
                (self.entries[tail as usize].next_same, self.custom_chains[slot].1) = (idx, idx);
            }
            existed
        }
        /// Inserts `(name, value)`, replacing any existing entries for `name`.
        ///
        /// Returns `Ok(true)` if one or more previous entries were replaced, `Ok(false)` if newly inserted, or `Err` without mutating the map on invalid input.
        #[inline]
        pub fn insert<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<bool, SecureError> {
            let (known, raw_name, raw_val) = (name.known(), name.as_bytes(), value.as_ref());
            self.validate_pair(known, raw_name, raw_val)?;
            Ok(self.push_validated(known, raw_name, raw_val, true))
        }
        /// Appends `(name, value)` without removing existing entries for `name`.
        ///
        /// Returns `Err` without mutating the map on invalid input.
        #[inline]
        pub fn append<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<(), SecureError> {
            let (known, raw_name, raw_val) = (name.known(), name.as_bytes(), value.as_ref());
            self.validate_pair(known, raw_name, raw_val)?;
            self.push_validated(known, raw_name, raw_val, false);
            Ok(())
        }
        /// Removes all entries matching `key` (ASCII case-insensitive), returning `true` if any were removed.
        #[inline]
        pub fn remove<K: HeaderKey>(&mut self, key: K) -> bool {
            let head = if let Some(kh) = key.known() {
                core::mem::replace(&mut self.known[kh.index()], (NONE, NONE)).0
            } else {
                let Some(slot) = self.find_custom_slot(key.as_bytes()) else { return false };
                let head = self.custom_chains[slot].0;
                let chains = &mut self.custom_chains;
                self.custom_table.delete_at(slot, |dst, src| chains[dst] = chains[src]);
                head
            };
            if head == NONE { return false; }
            self.unlink_chain(head);
            if self.len == 0 { self.entries.clear(); self.buf.clear(); self.free_head = NONE; }
            true
        }
    }

    impl<'a> Iterator for HeaderMapIter<'a> {
        type Item = (&'a [u8], &'a [u8]);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.cur == NONE { return None; }
            let e = self.map.entries[self.cur as usize];
            (self.cur, self.rem) = (e.order.next, self.rem - 1);
            Some((e.name.as_slice(&self.map.buf), e.value.as_slice(&self.map.buf)))
        }
        #[inline(always)] fn size_hint(&self) -> (usize, Option<usize>) { (self.rem, Some(self.rem)) }
    }
    impl ExactSizeIterator for HeaderMapIter<'_> { #[inline(always)] fn len(&self) -> usize { self.rem } }
    impl core::iter::FusedIterator for HeaderMapIter<'_> {}

    impl<'a> Iterator for HeaderMapValues<'a> {
        type Item = &'a [u8];
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            if self.cur == NONE { return None; }
            let e = self.map.entries[self.cur as usize];
            self.cur = e.next_same;
            Some(e.value.as_slice(&self.map.buf))
        }
    }
    impl core::iter::FusedIterator for HeaderMapValues<'_> {}
}
