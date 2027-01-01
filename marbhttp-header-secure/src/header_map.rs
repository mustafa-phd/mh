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
    _swar::has_ascii_upper,
    arena::{find_empty_slot, IntrusiveLink, IntrusiveList, KeyValTable, INTMAP_EMPTY},
    classify_known_header, ensure, eq_ascii_ci_fast, impl_default, tchar_name_valid_flags, value_control_free, Header, KnownHeader, ParseError, SecureError, Span,
};
use alloc::{boxed::Box, vec::Vec};

const ORDER_NONE: u32 = u32::MAX;
const SEC_MASK_KNOWN_BITS: u8 = 0x7f;
const SEC_MASK_CUSTOM_HOP: u8 = 1u8 << 7;
#[inline(always)]
fn is_custom_hop_by_hop_name(name: &[u8]) -> bool {
    (name.len() == 10 && eq_ascii_ci_fast(name, b"keep-alive")) || (name.len() == 16 && eq_ascii_ci_fast(name, b"proxy-connection"))
}
const SLOT_NONE: u32 = 0x007F_FFFF;
const SENSITIVE_BIT: u32 = 1 << 23;
const HEAD_BIT: u32 = 1 << 31;
const KNOWN_SHIFT: u32 = 24;
const KNOWN_MASK: u32 = 0x7F;
const KNOWN_NONE: u8 = 0x7F;
const KNOWN_LAZY_THRESHOLD: usize = 16;
#[doc = "Key accepted by [`HeaderMap`] lookup and mutation methods ([`KnownHeader`] or ASCII byte/string slices)."]
pub trait HeaderKey {
    #[doc = "Returns the raw header name bytes (preserving caller casing)."]
    fn as_bytes(&self) -> &[u8];
    #[doc = "Returns the matching [`KnownHeader`] if this key is one of the 70 standard headers."]
    fn known(&self) -> Option<KnownHeader> {
        classify_known_header(self.as_bytes())
    }
}
impl HeaderKey for KnownHeader {
    #[inline(always)]
    fn as_bytes(&self) -> &[u8] {
        KnownHeader::as_bytes(*self)
    }
    #[inline(always)]
    fn known(&self) -> Option<KnownHeader> {
        Some(*self)
    }
}
impl HeaderKey for &KnownHeader {
    #[inline(always)]
    fn as_bytes(&self) -> &[u8] {
        KnownHeader::as_bytes(**self)
    }
    #[inline(always)]
    fn known(&self) -> Option<KnownHeader> {
        Some(**self)
    }
}
impl HeaderKey for &[u8] {
    #[inline(always)]
    fn as_bytes(&self) -> &[u8] {
        self
    }
}
impl HeaderKey for &str {
    #[inline(always)]
    fn as_bytes(&self) -> &[u8] {
        str::as_bytes(self)
    }
}
impl<const N: usize> HeaderKey for &[u8; N] {
    #[inline(always)]
    fn as_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}
impl HeaderKey for crate::TypedHeaderName {
    #[inline(always)]
    fn as_bytes(&self) -> &[u8] {
        crate::TypedHeaderName::as_bytes(self)
    }
    #[inline(always)]
    fn known(&self) -> Option<KnownHeader> {
        self.as_known()
    }
}
#[inline(always)]
fn hash_name_ci(name: &[u8], seed: u64) -> u64 {
    let h = crate::hash_bytes_wy::<true>(name, seed);
    if h == INTMAP_EMPTY {
        0
    } else {
        h
    }
}
#[derive(Clone, Copy, Debug)]
struct Slot {
    name: Span,
    value: Span,
    order: IntrusiveLink<u32>,
    next_same: u32,
}
impl Slot {
    #[inline(always)]
    const fn pack_next(next: u32, is_head: bool, known_id: u8, sensitive: bool) -> u32 {
        next | ((known_id as u32) << KNOWN_SHIFT) | if is_head { HEAD_BIT } else { 0 } | if sensitive { SENSITIVE_BIT } else { 0 }
    }
    #[inline(always)]
    const fn next_same(self) -> u32 {
        self.next_same & SLOT_NONE
    }
    #[inline(always)]
    const fn is_head(self) -> bool {
        (self.next_same & HEAD_BIT) != 0
    }
    #[inline(always)]
    const fn is_sensitive(self) -> bool {
        (self.next_same & SENSITIVE_BIT) != 0
    }
    #[inline(always)]
    const fn known_id(self) -> u8 {
        ((self.next_same >> KNOWN_SHIFT) & KNOWN_MASK) as u8
    }
    #[inline(always)]
    fn set_next_same(&mut self, next: u32) {
        self.next_same = (self.next_same & !SLOT_NONE) | next;
    }
    #[inline(always)]
    fn set_bit(&mut self, bit: u32, on: bool) {
        if on {
            self.next_same |= bit;
        } else {
            self.next_same &= !bit;
        }
    }
    #[inline(always)]
    fn set_head(&mut self, is_head: bool) {
        self.set_bit(HEAD_BIT, is_head);
    }
    #[inline(always)]
    fn set_sensitive(&mut self, sensitive: bool) {
        self.set_bit(SENSITIVE_BIT, sensitive);
    }
}
const _: () = {
    assert!(KnownHeader::COUNT < KNOWN_NONE as usize);
    assert!(core::mem::size_of::<Slot>() == 28);
};
#[derive(Clone, Copy, Debug)]
enum EntryLoc {
    Known(KnownHeader),
    Custom(usize),
}
#[derive(Clone, Copy, Debug)]
enum VacantLoc {
    Known(KnownHeader),
    Custom(u64, Option<usize>),
}
#[derive(Clone, Copy)]
struct ExtendSnap {
    buf_len: usize,
    entries_len: usize,
    order: IntrusiveList<u32>,
    free_head: u32,
    len: usize,
    wire_bytes: usize,
    may_have_underscore: bool,
    may_have_custom_uppercase: bool,
    contiguous: bool,
    sec_mask: u8,
    max_name_len: u32,
    max_val_len: u32,
}
#[inline]
fn insert_custom_key(custom: &mut KeyValTable<(u32, u32)>, name: &[u8], entries: &[Slot], buf: &[u8]) -> (usize, bool) {
    let h = hash_name_ci(name, custom.ensure_seed());
    let (slot, ex) = custom.probe_or_grow_fill(h, (SLOT_NONE, SLOT_NONE), |c| eq_ascii_ci_fast(entries[c.0 as usize].name.as_slice(buf), name));
    if !ex {
        (custom.keys[slot], custom.len) = (h, custom.len + 1);
    }
    (slot, ex)
}
/// Mutable, alloc-backed HTTP header container with O(1) [`KnownHeader`] slot indexing and DoS-resistant custom-key hashing.
///
/// Preserves original header name casing and insertion order while performing ASCII case-insensitive key matching.
/// All mutations validate names (`tchar`) and values (`value_control_free`) before modifying the map.
/// Entries marked sensitive are redacted as `"Sensitive"` in [`core::fmt::Debug`] output.
///
/// # `no_std` Seeding
///
/// Under `std`, custom-header hashing is seeded automatically from `std::collections::hash_map::RandomState`.
/// In `no_std` builds without ASLR handling untrusted input, construct the map with [`HeaderMap::with_seed`]
/// using a CSPRNG-derived seed to prevent hash-flooding DoS.
#[derive(Clone)]
pub struct HeaderMap {
    buf: Vec<u8>,
    entries: Vec<Slot>,
    order: IntrusiveList<u32>,
    free_head: u32,
    len: usize,
    wire_bytes: usize,
    known: Option<Box<[(u32, u32); KnownHeader::COUNT]>>,
    known_mask: [u64; 2],
    custom: KeyValTable<(u32, u32)>,
    may_have_underscore: bool,
    may_have_custom_uppercase: bool,
    contiguous: bool,
    sec_mask: u8,
    max_name_len: u32,
    max_val_len: u32,
}
const _: () = {
    assert!(KnownHeader::COUNT <= 128);
    assert!(core::mem::size_of::<HeaderMap>() <= 200);
};
impl_default!(HeaderMap => Self::new());
impl core::fmt::Debug for HeaderMap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut dm = f.debug_map();
        for (name, value, sensitive) in self.iter_with_flags() {
            let k = core::str::from_utf8(name).unwrap_or("<non-utf8>");
            if sensitive {
                dm.entry(&k, &"Sensitive");
            } else if let Ok(v) = core::str::from_utf8(value) {
                dm.entry(&k, &v);
            } else {
                dm.entry(&k, &value);
            }
        }
        dm.finish()
    }
}
#[derive(Clone, Debug)]
enum OrderIterInner<'a> {
    Contiguous { buf: &'a [u8], slots: core::slice::Iter<'a, Slot> },
    Linked { map: &'a HeaderMap, cur: u32, rem: usize },
}
impl<'a> OrderIterInner<'a> {
    #[inline(always)]
    fn new(map: &'a HeaderMap) -> Self {
        if map.contiguous && map.entries.len() == map.len {
            Self::Contiguous { buf: &map.buf, slots: map.entries.iter() }
        } else {
            Self::Linked { map, cur: map.order.head().unwrap_or(ORDER_NONE), rem: map.len }
        }
    }
    #[inline(always)]
    fn len(&self) -> usize {
        match self {
            Self::Contiguous { slots, .. } => slots.len(),
            Self::Linked { rem, .. } => *rem,
        }
    }
}
#[doc = "Insertion-order iterator yielding `(name, value)` byte slices from a [`HeaderMap`]."]
#[derive(Clone, Debug)]
pub struct HeaderMapIter<'a> {
    inner: OrderIterInner<'a>,
}
#[doc = "Insertion-order iterator yielding `(name, value, sensitive)` tuples from a [`HeaderMap`]."]
#[derive(Clone, Debug)]
pub struct HeaderMapFlagsIter<'a> {
    inner: OrderIterInner<'a>,
}
#[doc = "Insertion-order iterator yielding `(name, value, IndexingMode)` tuples from a [`HeaderMap`]."]
#[derive(Clone, Debug)]
pub struct HeaderMapIndexingIter<'a> {
    inner: OrderIterInner<'a>,
}
#[doc = "Insertion-order outbound iterator yielding `(name, value, Option<KnownHeader>, sensitive)` tuples where known header names are canonical lowercase."]
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct HeaderMapOutboundIter<'a> {
    inner: OrderIterInner<'a>,
}
#[doc = "Draining insertion-order iterator yielding owned `(name, value)` byte vectors from a [`HeaderMap`] and clearing the map on drop while retaining allocated capacity."]
#[derive(Debug)]
pub struct HeaderMapDrain<'a> {
    map: &'a mut HeaderMap,
    cur: u32,
    rem: usize,
}
#[doc = "Owning insertion-order iterator yielding `(name, value)` byte vectors from a consumed [`HeaderMap`]."]
#[derive(Debug)]
pub struct HeaderMapIntoIter {
    map: HeaderMap,
    cur: u32,
    rem: usize,
}
#[doc = "Insertion-order iterator yielding all value byte slices from a [`HeaderMap`]."]
#[derive(Clone, Debug)]
pub struct HeaderMapAllValues<'a> {
    inner: OrderIterInner<'a>,
}
#[doc = "Insertion-order iterator yielding all value byte slices for a header key in a [`HeaderMap`]."]
#[derive(Clone, Debug)]
pub struct HeaderMapValues<'a> {
    map: &'a HeaderMap,
    cur: u32,
}
#[doc = "First-insertion-order iterator yielding distinct header name slices from a [`HeaderMap`]."]
#[derive(Clone, Debug)]
pub struct HeaderMapKeys<'a> {
    map: &'a HeaderMap,
    cur: u32,
}
#[doc = "A view into a single entry in a [`HeaderMap`], which may be either occupied or vacant."]
#[derive(Debug)]
pub enum Entry<'a, K> {
    #[doc = "An occupied entry."]
    Occupied(OccupiedEntry<'a>),
    #[doc = "A vacant entry."]
    Vacant(VacantEntry<'a, K>),
}
#[doc = "A view into an occupied entry in a [`HeaderMap`]."]
#[derive(Debug)]
pub struct OccupiedEntry<'a> {
    map: &'a mut HeaderMap,
    loc: EntryLoc,
}
#[doc = "A view into a vacant entry in a [`HeaderMap`]."]
#[derive(Debug)]
pub struct VacantEntry<'a, K> {
    map: &'a mut HeaderMap,
    key: K,
    loc: VacantLoc,
}
type ValidatedHdr<'a> = (&'a [u8], &'a [u8], Option<KnownHeader>, bool, bool);
impl HeaderMap {
    #[inline]
    const fn from_table(custom: KeyValTable<(u32, u32)>) -> Self {
        Self {
            buf: Vec::new(),
            entries: Vec::new(),
            order: IntrusiveList::EMPTY,
            free_head: SLOT_NONE,
            len: 0,
            wire_bytes: 0,
            known: None,
            known_mask: [0; 2],
            custom,
            may_have_underscore: false,
            may_have_custom_uppercase: false,
            contiguous: true,
            sec_mask: 0,
            max_name_len: 0,
            max_val_len: 0,
        }
    }
    #[doc = "Creates an empty [`HeaderMap`] without allocating on the heap."]
    #[inline]
    pub const fn new() -> Self {
        Self::from_table(KeyValTable::new())
    }
    /// Creates an empty [`HeaderMap`] without allocating on the heap, seeded explicitly with `seed` for custom-header hashing.
    ///
    /// In `no_std` deployments without ASLR handling untrusted input, pass a CSPRNG-derived `seed` to prevent hash-flooding DoS on custom header names.
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self::from_table(KeyValTable::with_seed(seed))
    }
    #[inline]
    fn with_cap_inner(mut self, capacity: usize) -> Self {
        self.entries.reserve(capacity);
        self.buf.reserve(capacity.saturating_mul(32));
        self
    }
    #[doc = "Creates an empty [`HeaderMap`] pre-allocated for at least `capacity` header entries."]
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self::new().with_cap_inner(capacity)
    }
    #[doc = "Creates an empty [`HeaderMap`] pre-allocated for at least `capacity` header entries and seeded explicitly with `seed` for custom-header hashing."]
    #[inline]
    pub fn with_capacity_and_seed(capacity: usize, seed: u64) -> Self {
        Self::with_seed(seed).with_cap_inner(capacity)
    }
    #[inline(always)]
    const fn known_has(&self, idx: usize) -> bool {
        (self.known_mask[idx >> 6] & (1u64 << (idx & 63))) != 0
    }
    #[inline(always)]
    fn known_set(&mut self, idx: usize) {
        self.known_mask[idx >> 6] |= 1u64 << (idx & 63);
    }
    #[inline(always)]
    fn known_clear(&mut self, idx: usize) {
        self.known_mask[idx >> 6] &= !(1u64 << (idx & 63));
    }
    #[inline(always)]
    fn scan_known_head(entries: &[Slot], idx: usize) -> u32 {
        let kid = idx as u8;
        for (i, e) in entries.iter().enumerate() {
            if e.known_id() == kid && e.is_head() {
                return i as u32;
            }
        }
        SLOT_NONE
    }
    #[inline(always)]
    fn known_head(&self, idx: usize) -> u32 {
        if !self.known_has(idx) {
            return SLOT_NONE;
        }
        if let Some(k) = self.known.as_deref() {
            k[idx].0
        } else {
            Self::scan_known_head(&self.entries, idx)
        }
    }
    #[inline]
    fn known_chain(&self, idx: usize) -> (u32, u32) {
        if !self.known_has(idx) {
            return (SLOT_NONE, SLOT_NONE);
        }
        if let Some(k) = self.known.as_deref() {
            return k[idx];
        }
        let head = Self::scan_known_head(&self.entries, idx);
        if head == SLOT_NONE {
            return (SLOT_NONE, SLOT_NONE);
        }
        let mut tail = head;
        loop {
            let next = self.entries[tail as usize].next_same();
            if next == SLOT_NONE {
                return (head, tail);
            }
            tail = next;
        }
    }
    #[cold]
    #[inline(never)]
    fn alloc_known_table() -> Box<[(u32, u32); KnownHeader::COUNT]> {
        Box::new([(SLOT_NONE, SLOT_NONE); KnownHeader::COUNT])
    }
    #[cold]
    #[inline(never)]
    fn materialize_known(&mut self) -> &mut [(u32, u32); KnownHeader::COUNT] {
        let mut tab = Self::alloc_known_table();
        let mut cur = self.order.head().unwrap_or(ORDER_NONE);
        while cur != ORDER_NONE {
            let e = self.entries[cur as usize];
            let kid = e.known_id() as usize;
            if kid < KnownHeader::COUNT {
                let slot = &mut tab[kid];
                if slot.0 == SLOT_NONE {
                    *slot = (cur, cur);
                } else {
                    slot.1 = cur;
                }
            }
            cur = e.order.next;
        }
        self.known.insert(tab)
    }
    #[inline]
    fn clear_tables(&mut self) {
        self.known_mask = [0; 2];
        if let Some(k) = self.known.as_deref_mut() {
            k.fill((SLOT_NONE, SLOT_NONE));
        }
        if self.custom.len() > 0 {
            self.custom.keys.fill(INTMAP_EMPTY);
            self.custom.len = 0;
        }
    }
    #[inline(always)]
    fn register_known(&mut self, ki: usize, sec_mask: &mut u8) -> (EntryLoc, bool) {
        if ki < 7 {
            *sec_mask |= 1u8 << ki;
        }
        let ex = self.known_has(ki);
        self.known_set(ki);
        (EntryLoc::Known(KnownHeader::ALL[ki]), ex)
    }
    #[doc = "Ingests parsed [`Header`] spans referencing `buf`, validating every name and value."]
    #[inline]
    pub fn from_headers(buf: &[u8], headers: &[Header]) -> Result<Self, SecureError> {
        let mut map = Self::new();
        map.extend_from_headers(buf, headers)?;
        Ok(map)
    }
    #[doc = "Ingests parsed [`Header`] spans referencing `buf` in a single pass, marking entries sensitive where `is_sensitive(index)` returns `true`."]
    #[inline]
    pub fn from_headers_with_flags(buf: &[u8], headers: &[Header], is_sensitive: impl FnMut(usize) -> bool) -> Result<Self, SecureError> {
        let mut map = Self::new();
        map.extend_from_headers_with_flags(buf, headers, is_sensitive)?;
        Ok(map)
    }
    #[inline(always)]
    fn validate_hdr_span<'a>(buf: &'a [u8], h: &Header) -> Result<ValidatedHdr<'a>, SecureError> {
        let (n, v) = (h.name.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?, h.value.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?);
        let known = classify_known_header(n);
        let (us, up) = if known.is_none() {
            ensure!(!n.is_empty(), SecureError::MalformedHeaderName);
            tchar_name_valid_flags(n)?
        } else {
            (false, false)
        };
        ensure!(value_control_free(v), SecureError::MalformedHeaderValue);
        Ok((n, v, known, us, up))
    }
    #[cold]
    #[inline(never)]
    fn rebuild_tables_from_order(&mut self) {
        self.clear_tables();
        let (mut cur, mut sec_mask, mut has_us, mut has_up, mut max_n, mut max_v) = (self.order.head().unwrap_or(ORDER_NONE), 0u8, false, false, 0u32, 0u32);
        while cur != ORDER_NONE {
            let e = self.entries[cur as usize];
            (max_n, max_v) = (max_n.max(e.name.len), max_v.max(e.value.len));
            let kid = e.known_id();
            let (loc, existed) = if (kid as usize) < KnownHeader::COUNT {
                self.register_known(kid as usize, &mut sec_mask)
            } else {
                let n = e.name.as_slice(&self.buf);
                has_us |= n.contains(&b'_');
                has_up |= has_ascii_upper(n);
                if is_custom_hop_by_hop_name(n) {
                    sec_mask |= SEC_MASK_CUSTOM_HOP;
                }
                let (slot, ex) = insert_custom_key(&mut self.custom, n, &self.entries, &self.buf);
                (EntryLoc::Custom(slot), ex)
            };
            let tail = if existed {
                match loc {
                    EntryLoc::Known(kh) => self.known_chain(kh.index()).1,
                    EntryLoc::Custom(s) => self.custom.vals[s].1,
                }
            } else {
                SLOT_NONE
            };
            self.entries[cur as usize].next_same = Slot::pack_next(SLOT_NONE, !existed, kid, e.is_sensitive());
            self.link_into_chain(loc, cur, tail, !existed);
            cur = e.order.next;
        }
        (self.sec_mask, self.may_have_underscore, self.may_have_custom_uppercase, self.max_name_len, self.max_val_len) = (sec_mask, has_us, has_up, max_n, max_v);
    }
    #[cold]
    #[inline(never)]
    fn rollback_extend(&mut self, snap: ExtendSnap) {
        if snap.len == 0 {
            self.clear();
            return;
        }
        if self.len == snap.len {
            return;
        }
        let (Some(old_tail), Some(mut cur)) = (snap.order.tail(), self.order.tail()) else {
            self.clear();
            return;
        };
        while cur != old_tail {
            let prev = self.entries[cur as usize].order.prev;
            if (cur as usize) < snap.entries_len {
                (self.entries[cur as usize].order, self.entries[cur as usize].next_same, self.free_head) = (IntrusiveLink::EMPTY, self.free_head, cur);
            }
            cur = prev;
        }
        self.entries.truncate(snap.entries_len);
        self.entries[old_tail as usize].order.next = ORDER_NONE;
        self.buf.truncate(snap.buf_len);
        (self.order, self.free_head, self.len, self.wire_bytes, self.may_have_underscore, self.may_have_custom_uppercase, self.contiguous, self.sec_mask, self.max_name_len, self.max_val_len) =
            (snap.order, snap.free_head, snap.len, snap.wire_bytes, snap.may_have_underscore, snap.may_have_custom_uppercase, snap.contiguous, snap.sec_mask, snap.max_name_len, snap.max_val_len);
        self.rebuild_tables_from_order();
    }
    #[doc = "Validates and appends parsed [`Header`] spans referencing `buf` atomically (no mutation on error)."]
    #[inline]
    pub fn extend_from_headers(&mut self, buf: &[u8], headers: &[Header]) -> Result<(), SecureError> {
        self.extend_from_headers_with_flags(buf, headers, |_| false)
    }
}
struct RollbackGuard<'a> {
    map: &'a mut HeaderMap,
    snap: ExtendSnap,
    armed: bool,
}
impl Drop for RollbackGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.map.rollback_extend(self.snap);
        }
    }
}
impl HeaderMap {
    #[inline]
    fn extend_guard(&mut self) -> RollbackGuard<'_> {
        let snap = self.capture_snap();
        RollbackGuard { map: self, snap, armed: true }
    }
}
impl HeaderMap {
    #[inline]
    fn extend_spans_inner<'a, const CHECK_BOUNDS_UPFRONT: bool, const ABORT_ON_PSEUDO: bool>(
        &mut self, buf: &'a [u8], headers: &[Header], mut resolve: impl FnMut(usize, &Header) -> Result<(&'a [u8], &'a [u8], Option<KnownHeader>, bool, bool, bool), SecureError>,
    ) -> Result<bool, SecureError> {
        if headers.is_empty() {
            return Ok(true);
        }
        let (mut total_bytes, mut max_n, mut max_v, mut packed_contig) = (0u64, 0u32, 0u32, true);
        let first_off = headers[0].name.off as u64;
        let mut expected_off = first_off;
        for h in headers {
            if CHECK_BOUNDS_UPFRONT {
                let n_end = (h.name.off as u64) + (h.name.len as u64);
                ensure!(n_end <= buf.len() as u64, SecureError::Parse(ParseError::Invalid));
                if ABORT_ON_PSEUDO && h.name.len > 0 && buf[h.name.off as usize] == b':' {
                    return Ok(false);
                }
                let v_end = (h.value.off as u64) + (h.value.len as u64);
                ensure!(v_end <= buf.len() as u64, SecureError::Parse(ParseError::Invalid));
            }
            if packed_contig {
                if (h.name.off as u64) == expected_off && (h.value.off as u64) == expected_off + (h.name.len as u64) {
                    expected_off += h.name.len as u64 + h.value.len as u64;
                } else {
                    packed_contig = false;
                }
            }
            total_bytes += h.name.len as u64 + h.value.len as u64;
            max_n = max_n.max(h.name.len);
            max_v = max_v.max(h.value.len);
        }
        if self.len == 0 {
            ensure!(headers.len() < SLOT_NONE as usize && total_bytes <= u32::MAX as u64, SecureError::TooLarge);
            self.buf.reserve(total_bytes as usize);
            self.entries.reserve(headers.len());
            let use_known_tab = self.known.is_some() || headers.len() > KNOWN_LAZY_THRESHOLD;
            if use_known_tab && self.known.is_none() {
                self.known = Some(Self::alloc_known_table());
            }
            let mut guard = self.extend_guard();
            let (mut has_us, mut has_up, mut sec_mask) = (false, false, 0u8);
            let packed = packed_contig && (expected_off <= buf.len() as u64);
            if packed {
                guard.map.buf.extend_from_slice(&buf[first_off as usize..expected_off as usize]);
            }
            let mut cur_off = 0u32;
            headers.iter().enumerate().try_for_each(|(i, h)| {
                let (n, v, known, us, up, sens) = resolve(i, h)?;
                has_us |= us;
                has_up |= up;
                let map = &mut *guard.map;
                let (noff, voff) = if packed {
                    let noff = cur_off;
                    let voff = cur_off + n.len() as u32;
                    cur_off = voff + v.len() as u32;
                    (noff, voff)
                } else {
                    let noff = map.buf.len() as u32;
                    let voff = noff + n.len() as u32;
                    if (h.name.off as u64) + (h.name.len as u64) == (h.value.off as u64) {
                        map.buf.extend_from_slice(&buf[h.name.off as usize..(h.value.off as usize + v.len())]);
                    } else {
                        map.buf.extend_from_slice(n);
                        map.buf.extend_from_slice(v);
                    }
                    (noff, voff)
                };
                let (loc, existed, known_id) = if let Some(kh) = known {
                    let ki = kh.index();
                    let (l, ex) = map.register_known(ki, &mut sec_mask);
                    (l, ex, ki as u8)
                } else {
                    if is_custom_hop_by_hop_name(n) {
                        sec_mask |= SEC_MASK_CUSTOM_HOP;
                    }
                    let (slot, ex) = insert_custom_key(&mut map.custom, n, &map.entries, &map.buf);
                    (EntryLoc::Custom(slot), ex, KNOWN_NONE)
                };
                Self::push_contiguous_slot(
                    &mut map.entries,
                    &mut map.known,
                    &mut map.custom.vals,
                    loc,
                    (Span { off: noff, len: n.len() as u32 }, Span { off: voff, len: v.len() as u32 }),
                    (headers.len(), existed, known_id, sens),
                );
                map.len += 1;
                Ok(())
            })?;
            guard.map.order = IntrusiveList::from_raw(0, (headers.len() - 1) as u32);
            (guard.map.wire_bytes, guard.map.may_have_underscore, guard.map.may_have_custom_uppercase, guard.map.contiguous, guard.map.sec_mask, guard.map.max_name_len, guard.map.max_val_len) =
                (total_bytes as usize + headers.len() * 4, has_us, has_up, true, sec_mask, max_n, max_v);
            guard.armed = false;
            return Ok(true);
        }
        ensure!((self.buf.len() as u64).checked_add(total_bytes).is_some_and(|s| s <= u32::MAX as u64), SecureError::TooLarge);
        let fits_without_free_list = self.entries.len().checked_add(headers.len()).is_some_and(|n| n <= SLOT_NONE as usize);
        self.buf.reserve(total_bytes as usize);
        self.entries.reserve(headers.len());
        let mut guard = self.extend_guard();
        headers.iter().enumerate().try_for_each(|(i, h)| {
            let (n, v, known, us, up, sens) = resolve(i, h)?;
            let map = &mut *guard.map;
            if !fits_without_free_list {
                ensure!(map.free_head != SLOT_NONE || map.entries.len() < SLOT_NONE as usize, SecureError::TooLarge);
            }
            map.may_have_underscore |= us;
            map.may_have_custom_uppercase |= up;
            map.push_validated(known, n, v, false, sens);
            Ok(())
        })?;
        guard.armed = false;
        Ok(true)
    }
    #[doc = "Validates and appends parsed [`Header`] spans referencing `buf` atomically in a single pass, marking entries sensitive where `is_sensitive(index)` returns `true`."]
    pub fn extend_from_headers_with_flags(&mut self, buf: &[u8], headers: &[Header], mut is_sensitive: impl FnMut(usize) -> bool) -> Result<(), SecureError> {
        self.extend_spans_inner::<false, false>(buf, headers, |i, h| {
            let (n, v, known, us, up) = Self::validate_hdr_span(buf, h)?;
            Ok((n, v, known, us, up, is_sensitive(i)))
        })?;
        Ok(())
    }
    #[inline(always)]
    fn fits_bytes(&self, extra_a: usize, extra_b: usize) -> bool {
        self.buf.len().checked_add(extra_a).and_then(|s| s.checked_add(extra_b)).is_some_and(|s| s <= u32::MAX as usize)
    }
    #[inline(always)]
    fn has_slot_capacity(&self) -> bool {
        self.free_head != SLOT_NONE || self.entries.len() < SLOT_NONE as usize
    }
    #[inline(always)]
    fn register_known_self(&mut self, known_index: usize) -> (EntryLoc, bool) {
        let mut sec_mask = self.sec_mask;
        let res = self.register_known(known_index, &mut sec_mask);
        self.sec_mask = sec_mask;
        res
    }
    #[doc = "Appends a single pre-validated `(name, value)` entry carrying its [`KnownHeader`] classification, underscore flag, and sensitivity bit without re-running header syntax validation."]
    #[doc(hidden)]
    #[inline]
    pub fn _push_prevalidated(&mut self, name: &[u8], value: &[u8], known: Option<KnownHeader>, has_underscore: bool, sensitive: bool) -> Result<(), SecureError> {
        if !self.fits_bytes(name.len(), value.len()) || !self.has_slot_capacity() {
            self.compact();
            ensure!(self.fits_bytes(name.len(), value.len()) && self.has_slot_capacity(), SecureError::TooLarge);
        }
        self.may_have_underscore |= has_underscore;
        if known.is_none() {
            self.may_have_custom_uppercase |= has_ascii_upper(name);
        }
        self.push_validated(known, name, value, false, sensitive);
        Ok(())
    }
    #[doc = "Atomically appends pre-validated `(name, value, known, has_underscore, sensitive)` entries without re-running header syntax validation."]
    #[doc(hidden)]
    pub fn _extend_prevalidated<'a>(&mut self, iter: impl IntoIterator<Item = (&'a [u8], &'a [u8], Option<KnownHeader>, bool, bool)>) -> Result<(), SecureError> {
        let it = iter.into_iter();
        let (lower, _) = it.size_hint();
        if lower > 0 {
            self.entries.reserve(lower);
        }
        let mut guard = self.extend_guard();
        for (n, v, known, us, sens) in it {
            let map = &mut *guard.map;
            ensure!(map.fits_bytes(n.len(), v.len()) && map.has_slot_capacity(), SecureError::TooLarge);
            map.may_have_underscore |= us;
            if known.is_none() {
                map.may_have_custom_uppercase |= has_ascii_upper(n);
            }
            map.push_validated(known, n, v, false, sens);
        }
        guard.armed = false;
        Ok(())
    }
    #[doc = "Atomically appends pre-validated [`Header`] spans referencing `buf` in a single pass using `meta(index) -> (known, has_underscore, sensitive)` without calling `validate_hdr_span`."]
    #[doc(hidden)]
    pub fn _extend_from_prevalidated_spans(&mut self, buf: &[u8], headers: &[Header], mut meta: impl FnMut(usize) -> (Option<KnownHeader>, bool, bool)) -> Result<(), SecureError> {
        self.extend_spans_inner::<true, false>(buf, headers, |i, h| {
            let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf));
            let (known, us, sens) = meta(i);
            let up = known.is_none() && has_ascii_upper(n);
            Ok((n, v, known, us, up, sens))
        })?;
        Ok(())
    }
    #[inline]
    pub(crate) fn from_prevalidated_headers(buf: &[u8], headers: &[Header]) -> Result<Self, SecureError> {
        let mut map = Self::new();
        map.extend_spans_inner::<true, false>(buf, headers, |_, h| {
            let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf));
            let known = classify_known_header(n);
            let (us, up) = if known.is_none() { (crate::_swar::find_byte_swar(n, b'_').is_some(), has_ascii_upper(n)) } else { (false, false) };
            Ok((n, v, known, us, up, false))
        })?;
        Ok(map)
    }
    /// Populates this map with all non-pseudo regular headers from decoded HTTP/2 or HTTP/3 [`Header`] spans referencing `buf`,
    /// using `prevalidated_mask` (bit `i` = header `i` has pre-validated name and value) and `is_sensitive(index)`.
    #[doc(hidden)]
    #[inline]
    pub fn _populate_from_decoded_spans(&mut self, buf: &[u8], headers: &[Header], prevalidated_mask: u64, mut is_sensitive: impl FnMut(usize) -> bool) -> Result<(), SecureError> {
        let mut reg_start = 0usize;
        while reg_start < headers.len() && headers[reg_start].name.get(buf).is_some_and(|n| n.starts_with(b":")) {
            reg_start += 1;
        }
        let reg = &headers[reg_start..];
        if reg.is_empty() {
            return Ok(());
        }
        if self.extend_spans_inner::<true, true>(buf, reg, |j, h| {
            let idx = reg_start + j;
            if idx < 64 && ((prevalidated_mask >> idx) & 1) != 0 {
                let (n, v) = (h.name.as_slice(buf), h.value.as_slice(buf));
                Ok((n, v, classify_known_header(n), false, false, is_sensitive(idx)))
            } else {
                let (n, v, known, us, up) = Self::validate_hdr_span(buf, h)?;
                Ok((n, v, known, us, up, is_sensitive(idx)))
            }
        })? {
            return Ok(());
        }
        for (i, h) in reg.iter().enumerate() {
            let idx = reg_start + i;
            let n = h.name.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?;
            if n.starts_with(b":") {
                continue;
            }
            let v = h.value.get(buf).ok_or(SecureError::Parse(ParseError::Invalid))?;
            let sens = is_sensitive(idx);
            if idx < 64 && ((prevalidated_mask >> idx) & 1) != 0 {
                self._push_prevalidated(n, v, classify_known_header(n), false, sens)?;
            } else if sens {
                self.append_sensitive(n, v)?;
            } else {
                self.append(n, v)?;
            }
        }
        Ok(())
    }
}
impl HeaderMap {
    #[doc = "Returns the total number of header entries (including multi-value occurrences)."]
    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len
    }
    #[doc = "Returns `true` if this map contains no header entries."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[doc = "Returns the number of header entries this map can hold without reallocating its slot table."]
    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }
    #[doc = "Reserves capacity for at least `additional` more header entries."]
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        let free = self.entries.len().saturating_sub(self.len);
        let needed = additional.saturating_sub(free);
        if needed > 0 {
            self.entries.reserve(needed);
        }
        self.buf.reserve(additional.saturating_mul(32));
    }
    #[doc = "Compacts dead slots/bytes if any and shrinks internal buffers as much as possible."]
    pub fn shrink_to_fit(&mut self) {
        if self.len == 0 {
            self.reset_empty(true);
        } else {
            let live = self.wire_bytes.saturating_sub(self.len * 4);
            if !self.contiguous || self.entries.len() > self.len || self.buf.len() > live {
                self.compact();
            }
        }
        self.buf.shrink_to_fit();
        self.entries.shrink_to_fit();
        if self.len == 0 || self.known_mask == [0, 0] {
            self.known = None;
        }
        if self.len == 0 || self.custom.len() == 0 {
            self.custom.keys.clear();
            self.custom.vals.clear();
        }
        self.custom.keys.shrink_to_fit();
        self.custom.vals.shrink_to_fit();
    }
    #[inline(always)]
    pub(crate) const fn may_have_underscore(&self) -> bool {
        self.may_have_underscore
    }
    #[inline(always)]
    pub(crate) const fn wire_bytes(&self) -> usize {
        self.wire_bytes
    }
    #[inline(always)]
    pub(crate) const fn sec_mask(&self) -> u8 {
        self.sec_mask & SEC_MASK_KNOWN_BITS
    }
    #[inline(always)]
    pub(crate) const fn may_have_custom_hop(&self) -> bool {
        (self.sec_mask & SEC_MASK_CUSTOM_HOP) != 0
    }
    #[inline(always)]
    pub(crate) fn clear_custom_hop_flag(&mut self) {
        self.sec_mask &= !SEC_MASK_CUSTOM_HOP;
    }
    #[inline(always)]
    pub(crate) const fn known_mask(&self) -> [u64; 2] {
        self.known_mask
    }
    #[inline(always)]
    pub(crate) const fn has_custom(&self) -> bool {
        self.custom.len() != 0
    }
    #[inline(always)]
    pub(crate) const fn max_name_len(&self) -> usize {
        self.max_name_len as usize
    }
    #[inline(always)]
    pub(crate) const fn max_val_len(&self) -> usize {
        self.max_val_len as usize
    }
    #[doc = "Returns the tracked upper bound on stored header name lengths for outbound fast paths."]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _max_name_len(&self) -> usize {
        self.max_name_len as usize
    }
    #[doc = "Returns the tracked upper bound on stored header value lengths for outbound fast paths."]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _max_value_len(&self) -> usize {
        self.max_val_len as usize
    }
    #[doc = "Returns `true` if any custom header name in this map may contain an underscore (`_`)."]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _may_have_underscore(&self) -> bool {
        self.may_have_underscore
    }
    #[doc = "Returns `true` if all custom (non-[`KnownHeader`]) header names in this map are guaranteed lowercase ASCII."]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _all_custom_names_lowercase(&self) -> bool {
        !self.may_have_custom_uppercase
    }
    #[doc = "Returns `true` in O(1) if this map is guaranteed free of HTTP/1.1 connection-specific headers (`connection`, `transfer-encoding`, `upgrade`, `te`, `keep-alive`, `proxy-connection`)."]
    #[doc(hidden)]
    #[inline(always)]
    pub const fn _is_h2_h3_connection_clean(&self) -> bool {
        const fn mask_for(hs: &[KnownHeader]) -> [u64; 2] {
            let (mut m, mut i) = ([0u64; 2], 0);
            while i < hs.len() {
                let idx = hs[i].index();
                m[idx >> 6] |= 1u64 << (idx & 63);
                i += 1;
            }
            m
        }
        const FORBIDDEN: [u64; 2] = mask_for(&[KnownHeader::Connection, KnownHeader::TransferEncoding, KnownHeader::Upgrade, KnownHeader::Te]);
        ((self.known_mask[0] & FORBIDDEN[0]) | (self.known_mask[1] & FORBIDDEN[1])) == 0 && (self.sec_mask & SEC_MASK_CUSTOM_HOP) == 0
    }
    #[doc = "Returns an insertion-order iterator yielding `(name, value, Option<KnownHeader>, sensitive)` where known header names are pre-lowercased."]
    #[doc(hidden)]
    #[inline]
    pub fn _iter_outbound(&self) -> HeaderMapOutboundIter<'_> {
        HeaderMapOutboundIter { inner: OrderIterInner::new(self) }
    }
    #[inline(always)]
    pub(crate) fn for_each_known_entry<'a>(&'a self, kh: KnownHeader, mut f: impl FnMut(&'a [u8], &'a [u8]) -> bool) -> bool {
        let mut cur = self.known_head(kh.index());
        while cur != SLOT_NONE {
            let e = self.entries[cur as usize];
            if !f(e.name.as_slice(&self.buf), e.value.as_slice(&self.buf)) {
                return false;
            }
            cur = e.next_same();
        }
        true
    }
    #[inline(always)]
    pub(crate) fn write_all_headers(&self, dst: &mut [u8], p: &mut usize) {
        if self.contiguous {
            for e in &self.entries {
                crate::http1_encode::write_hdr_to(dst, p, e.name.as_slice(&self.buf), e.value.as_slice(&self.buf));
            }
        } else {
            for (n, v) in self.iter() {
                crate::http1_encode::write_hdr_to(dst, p, n, v);
            }
        }
    }
    #[inline]
    fn reset_empty(&mut self, clear_tables: bool) {
        if clear_tables {
            self.clear_tables();
        }
        (self.order, self.free_head, self.len, self.wire_bytes, self.may_have_underscore, self.may_have_custom_uppercase, self.contiguous, self.sec_mask, self.max_name_len, self.max_val_len) =
            (IntrusiveList::EMPTY, SLOT_NONE, 0, 0, false, false, true, 0, 0, 0);
        self.entries.clear();
        self.buf.clear();
    }
    #[doc = "Removes all header entries while retaining allocated buffer capacity."]
    #[inline]
    pub fn clear(&mut self) {
        if self.len != 0 {
            self.reset_empty(true);
        }
    }
    #[inline(always)]
    fn find_custom_slot(&self, name: &[u8]) -> Option<usize> {
        if self.custom.len() == 0 {
            return None;
        }
        self.custom.find_by(hash_name_ci(name, self.custom.seed()), |c| eq_ascii_ci_fast(self.entries[c.0 as usize].name.as_slice(&self.buf), name))
    }
    #[inline(always)]
    fn head_for<K: HeaderKey>(&self, key: K) -> u32 {
        if let Some(kh) = key.known() {
            self.known_head(kh.index())
        } else {
            self.find_custom_slot(key.as_bytes()).map_or(SLOT_NONE, |s| self.custom.vals[s].0)
        }
    }
    #[doc = "Returns `true` if at least one entry exists for `key` (ASCII case-insensitive)."]
    #[inline]
    pub fn contains_key<K: HeaderKey>(&self, key: K) -> bool {
        if let Some(kh) = key.known() {
            self.known_has(kh.index())
        } else {
            self.find_custom_slot(key.as_bytes()).is_some()
        }
    }
    #[doc = "Returns the first value associated with `key` in insertion order, if present."]
    #[inline]
    pub fn get<K: HeaderKey>(&self, key: K) -> Option<&[u8]> {
        let head = self.head_for(key);
        (head != SLOT_NONE).then(|| self.entries[head as usize].value.as_slice(&self.buf))
    }
    #[doc = "Returns the first value associated with `key` decoded as UTF-8, or `None` if `key` is absent."]
    #[inline]
    pub fn get_str<K: HeaderKey>(&self, key: K) -> Option<Result<&str, core::str::Utf8Error>> {
        self.get(key).map(core::str::from_utf8)
    }
    #[doc = "Returns an iterator over all values associated with `key` in insertion order."]
    #[inline]
    pub fn get_all<K: HeaderKey>(&self, key: K) -> HeaderMapValues<'_> {
        HeaderMapValues { map: self, cur: self.head_for(key) }
    }
    #[doc = "Returns an iterator over all values associated with `key` decoded as UTF-8 in insertion order."]
    #[inline]
    pub fn get_all_str<K: HeaderKey>(&self, key: K) -> HeaderMapStrValues<'_> {
        HeaderMapStrValues(self.get_all(key))
    }
    #[doc = "Returns the number of distinct header names (ASCII case-insensitively) currently stored in this map in O(1) time."]
    #[inline(always)]
    pub const fn keys_len(&self) -> usize {
        (self.known_mask[0].count_ones() + self.known_mask[1].count_ones()) as usize + self.custom.len()
    }
    #[doc = "Returns an iterator over all `(name, value)` pairs in insertion order, preserving original name casing."]
    #[inline]
    pub fn iter(&self) -> HeaderMapIter<'_> {
        HeaderMapIter { inner: OrderIterInner::new(self) }
    }
    #[doc = "Returns an iterator over all `(name, value, sensitive)` tuples in insertion order."]
    #[inline]
    pub fn iter_with_flags(&self) -> HeaderMapFlagsIter<'_> {
        HeaderMapFlagsIter { inner: OrderIterInner::new(self) }
    }
    #[doc = "Returns an iterator over all `(name, value, IndexingMode)` tuples in insertion order, mapping sensitive entries to [`crate::IndexingMode::NeverIndexed`]."]
    #[inline]
    pub fn iter_with_indexing_modes(&self) -> HeaderMapIndexingIter<'_> {
        HeaderMapIndexingIter { inner: OrderIterInner::new(self) }
    }
    #[inline]
    fn chain_is_sensitive(&self, mut cur: u32) -> bool {
        while cur != SLOT_NONE {
            let e = self.entries[cur as usize];
            if e.is_sensitive() {
                return true;
            }
            cur = e.next_same();
        }
        false
    }
    #[inline]
    fn chain_set_sensitive(&mut self, mut cur: u32, sensitive: bool) {
        while cur != SLOT_NONE {
            let e = &mut self.entries[cur as usize];
            e.set_sensitive(sensitive);
            cur = e.next_same();
        }
    }
    #[doc = "Returns `true` if any entry for `key` is marked sensitive (ASCII case-insensitive)."]
    #[inline]
    pub fn is_sensitive<K: HeaderKey>(&self, key: K) -> bool {
        self.chain_is_sensitive(self.head_for(key))
    }
    #[doc = "Marks all existing entries for `key` as sensitive (`true`) or non-sensitive (`false`), returning `true` if `key` existed."]
    #[inline]
    pub fn set_sensitive<K: HeaderKey>(&mut self, key: K, sensitive: bool) -> bool {
        let head = self.head_for(key);
        if head == SLOT_NONE {
            return false;
        }
        self.chain_set_sensitive(head, sensitive);
        true
    }
    #[inline]
    fn capture_snap(&self) -> ExtendSnap {
        ExtendSnap {
            buf_len: self.buf.len(),
            entries_len: self.entries.len(),
            order: self.order,
            free_head: self.free_head,
            len: self.len,
            wire_bytes: self.wire_bytes,
            may_have_underscore: self.may_have_underscore,
            may_have_custom_uppercase: self.may_have_custom_uppercase,
            contiguous: self.contiguous,
            sec_mask: self.sec_mask,
            max_name_len: self.max_name_len,
            max_val_len: self.max_val_len,
        }
    }
    #[inline(always)]
    fn order_link<S: AsMut<[Slot]>>(es: &mut S, k: u32) -> Option<&mut IntrusiveLink<u32>> {
        es.as_mut().get_mut(k as usize).map(|x| &mut x.order)
    }
    #[inline(always)]
    fn free_slot(&mut self, cur: u32, e: Slot) {
        self.order.unlink_links(e.order, &mut self.entries, Self::order_link);
        (self.entries[cur as usize].order, self.entries[cur as usize].next_same) = (IntrusiveLink::EMPTY, self.free_head);
        self.wire_bytes -= e.name.len as usize + e.value.len as usize + 4;
        self.free_head = cur;
        self.len -= 1;
        self.contiguous = false;
    }
    #[inline(always)]
    fn chain_head(&self, loc: EntryLoc) -> u32 {
        match loc {
            EntryLoc::Known(kh) => self.known_head(kh.index()),
            EntryLoc::Custom(s) => self.custom.vals[s].0,
        }
    }
    #[inline]
    fn prune_chain(entries: &mut [Slot], free_head: &mut u32, order_head: u32, chain: &mut (u32, u32)) -> bool {
        let head = chain.0;
        if head != SLOT_NONE && entries[head as usize].next_same() == SLOT_NONE && (entries[head as usize].order != IntrusiveLink::EMPTY || head == order_head) {
            return false;
        }
        let (mut new_head, mut new_tail, mut cur) = (SLOT_NONE, SLOT_NONE, head);
        while cur != SLOT_NONE {
            let next = entries[cur as usize].next_same();
            if entries[cur as usize].order != IntrusiveLink::EMPTY || cur == order_head {
                if new_head == SLOT_NONE {
                    new_head = cur;
                    entries[cur as usize].set_head(true);
                } else {
                    entries[cur as usize].set_head(false);
                    entries[new_tail as usize].set_next_same(cur);
                }
                new_tail = cur;
            } else {
                entries[cur as usize].next_same = *free_head;
                *free_head = cur;
            }
            cur = next;
        }
        if new_tail != SLOT_NONE {
            entries[new_tail as usize].set_next_same(SLOT_NONE);
            *chain = (new_head, new_tail);
            false
        } else {
            *chain = (SLOT_NONE, SLOT_NONE);
            true
        }
    }
    #[inline]
    fn rebuild_chains_after_retain(&mut self) {
        let order_head = self.order.head().unwrap_or(ORDER_NONE);
        if let Some(known) = self.known.as_deref_mut() {
            for word_idx in 0..2 {
                let mut bits = self.known_mask[word_idx];
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let ki = (word_idx << 6) | tz;
                    if Self::prune_chain(&mut self.entries, &mut self.free_head, order_head, &mut known[ki]) {
                        self.known_mask[word_idx] &= !(1u64 << tz);
                        if ki < 7 {
                            self.sec_mask &= !(1u8 << ki);
                        }
                    }
                }
            }
        } else if (self.known_mask[0] | self.known_mask[1]) != 0 {
            let mut tails = [SLOT_NONE; KnownHeader::COUNT];
            let (mut new_mask, mut new_sec, mut cur) = ([0u64; 2], 0u8, order_head);
            while cur != ORDER_NONE {
                let e = self.entries[cur as usize];
                let kid = e.known_id() as usize;
                if kid < KnownHeader::COUNT {
                    new_mask[kid >> 6] |= 1u64 << (kid & 63);
                    if kid < 7 {
                        new_sec |= 1u8 << kid;
                    }
                    let prev = tails[kid];
                    if prev == SLOT_NONE {
                        self.entries[cur as usize].set_head(true);
                    } else {
                        self.entries[cur as usize].set_head(false);
                        self.entries[prev as usize].set_next_same(cur);
                    }
                    self.entries[cur as usize].set_next_same(SLOT_NONE);
                    tails[kid] = cur;
                }
                cur = e.order.next;
            }
            (self.known_mask, self.sec_mask) = (new_mask, new_sec | (self.sec_mask & SEC_MASK_CUSTOM_HOP));
        }
        let mut i = 0;
        while i < self.custom.keys.len() && self.custom.len() > 0 {
            if self.custom.keys[i] == INTMAP_EMPTY {
                i += 1;
                continue;
            }
            if Self::prune_chain(&mut self.entries, &mut self.free_head, order_head, &mut self.custom.vals[i]) {
                self.custom.delete_at_copy(i);
            } else {
                i += 1;
            }
        }
        if self.custom.len() == 0 {
            self.sec_mask &= !SEC_MASK_CUSTOM_HOP;
        }
    }
    #[doc = "Retains only entries for which `f(name, value)` returns `true`, preserving insertion order."]
    #[inline]
    pub fn retain(&mut self, mut f: impl FnMut(&[u8], &[u8]) -> bool) {
        self.retain_with_flags(|name, value, _| f(name, value));
    }
    #[doc = "Retains only entries for which `f(name, value, is_sensitive)` returns `true`, preserving insertion order."]
    pub fn retain_with_flags(&mut self, mut f: impl FnMut(&[u8], &[u8], bool) -> bool) {
        struct RetainGuard<'a> {
            map: &'a mut HeaderMap,
            any_removed: bool,
        }
        impl Drop for RetainGuard<'_> {
            fn drop(&mut self) {
                if !self.any_removed {
                    return;
                }
                if self.map.len == 0 {
                    self.map.reset_empty(true);
                } else if self.map.should_compact() {
                    self.map.compact();
                } else {
                    self.map.rebuild_chains_after_retain();
                }
            }
        }
        if self.len == 0 {
            return;
        }
        let mut guard = RetainGuard { map: self, any_removed: false };
        let mut cur = guard.map.order.head().unwrap_or(ORDER_NONE);
        while cur != ORDER_NONE {
            let e = guard.map.entries[cur as usize];
            let next_order = e.order.next;
            if !f(e.name.as_slice(&guard.map.buf), e.value.as_slice(&guard.map.buf), e.is_sensitive()) {
                guard.map.order.unlink_links(e.order, &mut guard.map.entries, Self::order_link);
                guard.map.entries[cur as usize].order = IntrusiveLink::EMPTY;
                if guard.map.known.is_none() && (e.known_id() as usize) < KnownHeader::COUNT {
                    guard.map.entries[cur as usize].next_same = guard.map.free_head;
                    guard.map.free_head = cur;
                }
                guard.map.wire_bytes -= e.name.len as usize + e.value.len as usize + 4;
                guard.map.len -= 1;
                guard.map.contiguous = false;
                guard.any_removed = true;
            }
            cur = next_order;
        }
    }
    #[doc = "Returns a draining iterator yielding all `(name, value)` entries in insertion order and clearing the map on drop while retaining allocated capacity."]
    #[inline]
    pub fn drain(&mut self) -> HeaderMapDrain<'_> {
        let (cur, rem) = (self.order.head().unwrap_or(ORDER_NONE), self.len);
        HeaderMapDrain { map: self, cur, rem }
    }
    #[doc = "Returns an iterator over distinct header names in first-insertion order."]
    #[inline]
    pub fn keys(&self) -> HeaderMapKeys<'_> {
        HeaderMapKeys { map: self, cur: self.order.head().unwrap_or(ORDER_NONE) }
    }
    #[doc = "Returns an iterator over all header values in insertion order."]
    #[inline]
    pub fn values(&self) -> HeaderMapAllValues<'_> {
        HeaderMapAllValues { inner: OrderIterInner::new(self) }
    }
    #[doc = "Gets the given key's corresponding entry in the map for in-place manipulation."]
    #[inline]
    pub fn entry<K: HeaderKey>(&mut self, key: K) -> Entry<'_, K> {
        if let Some(kh) = key.known() {
            if self.known_has(kh.index()) {
                return Entry::Occupied(OccupiedEntry { map: self, loc: EntryLoc::Known(kh) });
            }
            return Entry::Vacant(VacantEntry { map: self, key, loc: VacantLoc::Known(kh) });
        }
        let name = key.as_bytes();
        if self.custom.len() == 0 {
            let h = if self.custom.seed() != 0 { hash_name_ci(name, self.custom.seed()) } else { 0 };
            let slot = (!self.custom.is_unallocated()).then(|| find_empty_slot::<false>(&self.custom.keys, self.custom.seed(), h));
            return Entry::Vacant(VacantEntry { map: self, key, loc: VacantLoc::Custom(h, slot) });
        }
        let h = hash_name_ci(name, self.custom.seed());
        match self.custom.probe_insert_slot(h, |s| eq_ascii_ci_fast(self.entries[self.custom.vals[s].0 as usize].name.as_slice(&self.buf), name)) {
            Some((slot, true)) => Entry::Occupied(OccupiedEntry { map: self, loc: EntryLoc::Custom(slot) }),
            Some((slot, false)) => Entry::Vacant(VacantEntry { map: self, key, loc: VacantLoc::Custom(h, Some(slot)) }),
            None => Entry::Vacant(VacantEntry { map: self, key, loc: VacantLoc::Custom(h, None) }),
        }
    }
    #[inline]
    fn unlink_chain(&mut self, mut cur: u32) {
        while cur != SLOT_NONE {
            let e = self.entries[cur as usize];
            self.free_slot(cur, e);
            cur = e.next_same();
        }
    }
    #[inline]
    fn alloc_slot_spans(&mut self, name_span: Span, value_span: Span, is_head: bool, known_id: u8, sensitive: bool) -> u32 {
        if name_span.len > self.max_name_len {
            self.max_name_len = name_span.len;
        }
        if value_span.len > self.max_val_len {
            self.max_val_len = value_span.len;
        }
        let next_same = Slot::pack_next(SLOT_NONE, is_head, known_id, sensitive);
        let idx = if self.free_head != SLOT_NONE {
            let i = self.free_head;
            self.free_head = self.entries[i as usize].next_same();
            let link = self.order.link_tail(i, &mut self.entries, |es, k| es.get_mut(k as usize).map(|x| &mut x.order));
            self.entries[i as usize] = Slot { name: name_span, value: value_span, order: link, next_same };
            i
        } else {
            let i = self.entries.len() as u32;
            let link = self.order.link_tail(i, &mut self.entries, |es, k| es.get_mut(k as usize).map(|x| &mut x.order));
            self.entries.push(Slot { name: name_span, value: value_span, order: link, next_same });
            i
        };
        self.len += 1;
        self.wire_bytes += name_span.len as usize + value_span.len as usize + 4;
        idx
    }
    #[inline]
    fn alloc_slot(&mut self, name_span: Span, value: &[u8], is_head: bool, known_id: u8, sensitive: bool) -> u32 {
        let (voff, vlen) = (self.buf.len() as u32, value.len() as u32);
        self.buf.extend_from_slice(value);
        self.alloc_slot_spans(name_span, Span { off: voff, len: vlen }, is_head, known_id, sensitive)
    }
    #[inline]
    fn alloc_entry(&mut self, name: &[u8], value: &[u8], is_head: bool, known_id: u8, sensitive: bool) -> u32 {
        self.buf.reserve(name.len() + value.len());
        let noff = self.buf.len() as u32;
        self.buf.extend_from_slice(name);
        self.alloc_slot(Span { off: noff, len: name.len() as u32 }, value, is_head, known_id, sensitive)
    }
    #[inline]
    fn link_into_chain(&mut self, loc: EntryLoc, idx: u32, tail: u32, replace: bool) {
        let chain = match loc {
            EntryLoc::Known(kh) => {
                if self.known.is_none() && self.entries.len() > KNOWN_LAZY_THRESHOLD {
                    self.materialize_known();
                }
                self.known.as_deref_mut().map(|k| &mut k[kh.index()])
            }
            EntryLoc::Custom(s) => Some(&mut self.custom.vals[s]),
        };
        if !replace {
            self.entries[tail as usize].set_next_same(idx);
        }
        if let Some(chain) = chain {
            if replace {
                *chain = (idx, idx);
            } else {
                chain.1 = idx;
            }
        }
    }
    fn prepare_chain(&mut self, known: Option<KnownHeader>, name: &[u8], replace: bool) -> (EntryLoc, bool, u8, u32) {
        let (loc, existed, known_id) = if let Some(kh) = known {
            let ki = kh.index();
            let (l, ex) = self.register_known_self(ki);
            (l, ex, ki as u8)
        } else {
            if is_custom_hop_by_hop_name(name) {
                self.sec_mask |= SEC_MASK_CUSTOM_HOP;
            }
            let (slot, ex) = insert_custom_key(&mut self.custom, name, &self.entries, &self.buf);
            (EntryLoc::Custom(slot), ex, KNOWN_NONE)
        };
        let tail = if existed {
            let (head, tail) = match loc {
                EntryLoc::Known(kh) => self.known_chain(kh.index()),
                EntryLoc::Custom(s) => self.custom.vals[s],
            };
            if replace {
                self.unlink_chain(head);
            }
            tail
        } else {
            SLOT_NONE
        };
        (loc, existed, known_id, tail)
    }
    fn push_validated(&mut self, known: Option<KnownHeader>, name: &[u8], value: &[u8], replace: bool, sensitive: bool) -> (bool, u32) {
        let (loc, existed, known_id, tail) = self.prepare_chain(known, name, replace);
        let is_head = replace || !existed;
        let idx = self.alloc_entry(name, value, is_head, known_id, sensitive);
        self.link_into_chain(loc, idx, tail, is_head);
        (existed, idx)
    }
    #[inline]
    fn push_contiguous_slot(
        entries: &mut Vec<Slot>, known: &mut Option<Box<[(u32, u32); KnownHeader::COUNT]>>, custom_chains: &mut [(u32, u32)], loc: EntryLoc, (name, value): (Span, Span),
        (total_len, existed, known_id, sensitive): (usize, bool, u8, bool),
    ) {
        let idx = entries.len() as u32;
        let prev = if idx == 0 { ORDER_NONE } else { idx - 1 };
        let next = if (idx as usize) + 1 < total_len { idx + 1 } else { ORDER_NONE };
        entries.push(Slot { name, value, order: IntrusiveLink { prev, next }, next_same: Slot::pack_next(SLOT_NONE, !existed, known_id, sensitive) });
        let chain = match loc {
            EntryLoc::Known(kh) => known.as_deref_mut().map(|k| &mut k[kh.index()]),
            EntryLoc::Custom(s) => Some(&mut custom_chains[s]),
        };
        if let Some(chain) = chain {
            if !existed {
                *chain = (idx, idx);
            } else {
                entries[chain.1 as usize].set_next_same(idx);
                chain.1 = idx;
            }
        } else if existed && let EntryLoc::Known(kh) = loc {
            let mut tail = Self::scan_known_head(&entries[..idx as usize], kh.index());
            if tail != SLOT_NONE {
                while entries[tail as usize].next_same() != SLOT_NONE {
                    tail = entries[tail as usize].next_same();
                }
                entries[tail as usize].set_next_same(idx);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn compact_tracking(&mut self, track_custom_head: Option<u32>) -> Option<usize> {
        let (mut new_buf, mut new_entries) = (Vec::with_capacity(self.wire_bytes.saturating_sub(self.len * 4)), Vec::<Slot>::with_capacity(self.len));
        self.clear_tables();
        let (mut cur, mut max_n, mut max_v, mut has_us, mut has_up, mut sec_mask, mut tracked) = (self.order.head().unwrap_or(ORDER_NONE), 0u32, 0u32, false, false, 0u8, None);
        while cur != ORDER_NONE {
            let e = self.entries[cur as usize];
            let (n, v) = (e.name.as_slice(&self.buf), e.value.as_slice(&self.buf));
            let noff = new_buf.len() as u32;
            new_buf.extend_from_slice(n);
            let voff = new_buf.len() as u32;
            new_buf.extend_from_slice(v);
            let (ns, vs) = (Span { off: noff, len: n.len() as u32 }, Span { off: voff, len: v.len() as u32 });
            (max_n, max_v) = (max_n.max(ns.len), max_v.max(vs.len));
            let kid_u8 = e.known_id();
            let (loc, existed) = if (kid_u8 as usize) < KnownHeader::COUNT {
                self.register_known(kid_u8 as usize, &mut sec_mask)
            } else {
                has_us |= n.contains(&b'_');
                has_up |= has_ascii_upper(n);
                if is_custom_hop_by_hop_name(n) {
                    sec_mask |= SEC_MASK_CUSTOM_HOP;
                }
                let (slot, ex) = insert_custom_key(&mut self.custom, n, &new_entries, &new_buf);
                if track_custom_head == Some(cur) {
                    tracked = Some(slot);
                }
                (EntryLoc::Custom(slot), ex)
            };
            Self::push_contiguous_slot(&mut new_entries, &mut self.known, &mut self.custom.vals, loc, (ns, vs), (self.len, existed, kid_u8, e.is_sensitive()));
            cur = e.order.next;
        }
        let new_order = if new_entries.is_empty() { IntrusiveList::EMPTY } else { IntrusiveList::from_raw(0, (new_entries.len() - 1) as u32) };
        (self.buf, self.entries, self.order, self.free_head, self.contiguous, self.may_have_underscore, self.may_have_custom_uppercase, self.sec_mask, self.max_name_len, self.max_val_len) =
            (new_buf, new_entries, new_order, SLOT_NONE, true, has_us, has_up, sec_mask, max_n, max_v);
        tracked
    }
    #[cold]
    #[inline(never)]
    fn compact(&mut self) {
        let _ = self.compact_tracking(None);
    }
    #[inline(always)]
    fn should_compact(&self) -> bool {
        let live = self.wire_bytes.saturating_sub(self.len * 4);
        (self.buf.len() >= 1024 && self.buf.len() > live.saturating_mul(2)) || (self.entries.len() >= 256 && self.entries.len() > self.len.saturating_mul(2))
    }
    #[inline(always)]
    pub(crate) fn maybe_compact(&mut self) {
        if self.len > 0 && self.should_compact() {
            self.compact();
        }
    }
    #[inline(always)]
    pub(crate) fn buf_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
    #[inline]
    pub(crate) fn insert_known_prevalidated_no_compact(&mut self, key: KnownHeader, value: &[u8], replace: bool) -> Result<(), SecureError> {
        let name = key.as_bytes();
        ensure!(self.fits_bytes(name.len(), value.len()) && self.has_slot_capacity(), SecureError::TooLarge);
        self.push_validated(Some(key), name, value, replace, false);
        Ok(())
    }
    #[inline]
    pub(crate) fn insert_custom_lower_prevalidated_no_compact(&mut self, name: &[u8], value: &[u8], replace: bool) -> Result<bool, SecureError> {
        if !self.fits_bytes(name.len(), value.len()) {
            self.compact();
            ensure!(self.fits_bytes(name.len(), value.len()), SecureError::TooLarge);
        }
        ensure!(self.has_slot_capacity(), SecureError::TooLarge);
        Ok(self.push_validated(None, name, value, replace, false).0)
    }
    #[inline]
    pub(crate) fn insert_known_staged_no_compact(&mut self, key: KnownHeader, value_span: Span, replace: bool) -> Result<(), SecureError> {
        let name = key.as_bytes();
        ensure!(self.fits_bytes(name.len(), 0) && self.has_slot_capacity(), SecureError::TooLarge);
        let (loc, existed, known_id, tail) = self.prepare_chain(Some(key), name, replace);
        let is_head = replace || !existed;
        let noff = self.buf.len() as u32;
        self.buf.extend_from_slice(name);
        let idx = self.alloc_slot_spans(Span { off: noff, len: name.len() as u32 }, value_span, is_head, known_id, false);
        self.link_into_chain(loc, idx, tail, is_head);
        Ok(())
    }
    #[inline]
    fn validate_and_reserve(&mut self, is_custom: bool, raw_name: &[u8], value: &[u8]) -> Result<bool, SecureError> {
        let (has_us, has_up) = if is_custom {
            ensure!(!raw_name.is_empty(), SecureError::MalformedHeaderName);
            tchar_name_valid_flags(raw_name)?
        } else {
            (false, false)
        };
        ensure!(value_control_free(value), SecureError::MalformedHeaderValue);
        let mut compacted = false;
        if !self.fits_bytes(raw_name.len(), value.len()) {
            self.compact();
            compacted = true;
            ensure!(self.fits_bytes(raw_name.len(), value.len()), SecureError::TooLarge);
        }
        ensure!(self.has_slot_capacity(), SecureError::TooLarge);
        self.may_have_underscore |= has_us;
        self.may_have_custom_uppercase |= has_up;
        if is_custom && is_custom_hop_by_hop_name(raw_name) {
            self.sec_mask |= SEC_MASK_CUSTOM_HOP;
        }
        Ok(compacted)
    }
    #[inline]
    fn mutate<K: HeaderKey>(&mut self, name: K, value: &[u8], replace: bool, sensitive: bool) -> Result<(bool, u32), SecureError> {
        let (known, raw_name) = (name.known(), name.as_bytes());
        self.validate_and_reserve(known.is_none(), raw_name, value)?;
        let res = self.push_validated(known, raw_name, value, replace, sensitive);
        if replace && res.0 {
            self.maybe_compact();
        }
        Ok(res)
    }
    /// Inserts `(name, value)`, replacing any existing entries for `name`.
    ///
    /// Returns `Ok(true)` if one or more previous entries were replaced, `Ok(false)` if newly inserted, or `Err` without mutating the map on invalid input.
    #[inline]
    pub fn insert<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<bool, SecureError> {
        Ok(self.mutate(name, value.as_ref(), true, false)?.0)
    }
    #[doc = "Appends `(name, value)` without removing existing entries for `name`.\n\nReturns `Err` without mutating the map on invalid input."]
    #[inline]
    pub fn append<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<(), SecureError> {
        self.mutate(name, value.as_ref(), false, false)?;
        Ok(())
    }
    #[doc = "Inserts `(name, value)` marked sensitive (redacted in `Debug` and mapped to `IndexingMode::NeverIndexed`), replacing any existing entries for `name`."]
    #[inline]
    pub fn insert_sensitive<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<bool, SecureError> {
        Ok(self.mutate(name, value.as_ref(), true, true)?.0)
    }
    #[doc = "Appends `(name, value)` marked sensitive without removing existing entries for `name`."]
    #[inline]
    pub fn append_sensitive<K: HeaderKey>(&mut self, name: K, value: impl AsRef<[u8]>) -> Result<(), SecureError> {
        self.mutate(name, value.as_ref(), false, true)?;
        Ok(())
    }
    #[doc = "Looks up and decodes the first [`crate::TypedHeader`] value stored in this map."]
    #[inline]
    pub fn typed_get<'a, H: crate::TypedHeader<'a>>(&'a self) -> Option<Result<H, H::DecodeError>> {
        self.get(H::NAME).map(H::decode)
    }
    #[doc = "Looks up and decodes the first [`crate::TypedHeader`] value, returning `Ok(None)` if absent."]
    #[inline]
    pub fn typed_try_get<'a, H: crate::TypedHeader<'a>>(&'a self) -> Result<Option<H>, H::DecodeError> {
        self.typed_get().transpose()
    }
    #[doc = "Returns an iterator decoding all values for [`crate::TypedHeader`] `H` in insertion order."]
    #[inline]
    pub fn typed_get_all<'a, H: crate::TypedHeader<'a> + 'a>(&'a self) -> impl Iterator<Item = Result<H, H::DecodeError>> + 'a {
        self.get_all(H::NAME).map(H::decode)
    }
    #[doc = "Decodes and combines all values for [`crate::CombinableTypedHeader`] `H` in insertion order."]
    #[inline]
    pub fn typed_get_combined<'a, H: crate::CombinableTypedHeader<'a>>(&'a self) -> Option<Result<H, H::DecodeError>> {
        crate::decode_combined(self.get_all(H::NAME))
    }
    #[doc = "Decodes and combines all values for [`crate::CombinableTypedHeader`] `H`, returning `Ok(None)` if absent."]
    #[inline]
    pub fn typed_try_get_combined<'a, H: crate::CombinableTypedHeader<'a>>(&'a self) -> Result<Option<H>, H::DecodeError> {
        self.typed_get_combined().transpose()
    }
    #[inline]
    fn mutate_typed<'a, H: crate::TypedHeader<'a>>(&mut self, value: &H, replace: bool) -> Result<bool, crate::TypedInsertError<H::EncodeError>> {
        let (known, raw_name, mut has_us, mut has_up) = (H::NAME.known(), H::NAME.as_bytes(), false, false);
        if known.is_none() {
            ensure!(!raw_name.is_empty(), crate::TypedInsertError::Header(SecureError::MalformedHeaderName));
            (has_us, has_up) = tchar_name_valid_flags(raw_name).map_err(crate::TypedInsertError::Header)?;
        }
        let buf_start = self.buf.len();
        self.buf.extend_from_slice(raw_name);
        let val_start = self.buf.len();
        if let Err(e) = value.encode(&mut crate::sink::OffsetVecSink { buf: &mut self.buf, base: val_start }) {
            self.buf.truncate(buf_start);
            return Err(crate::TypedInsertError::Encode(e));
        }
        if !value_control_free(&self.buf[val_start..]) {
            self.buf.truncate(buf_start);
            return Err(crate::TypedInsertError::Header(SecureError::MalformedHeaderValue));
        }
        let existed = if self.buf.len() > u32::MAX as usize {
            let tail = self.buf.split_off(val_start);
            self.buf.truncate(buf_start);
            self.compact();
            ensure!(
                self.buf.len().checked_add(raw_name.len()).and_then(|n| n.checked_add(tail.len())).is_some_and(|n| n <= u32::MAX as usize) && (self.free_head != SLOT_NONE || self.entries.len() < SLOT_NONE as usize),
                crate::TypedInsertError::Header(SecureError::TooLarge)
            );
            self.may_have_underscore |= has_us;
            self.may_have_custom_uppercase |= has_up;
            self.push_validated(known, raw_name, &tail, replace, false).0
        } else {
            if self.free_head == SLOT_NONE && self.entries.len() >= SLOT_NONE as usize {
                self.buf.truncate(buf_start);
                return Err(crate::TypedInsertError::Header(SecureError::TooLarge));
            }
            self.may_have_underscore |= has_us;
            self.may_have_custom_uppercase |= has_up;
            let (loc, existed, known_id, tail) = self.prepare_chain(known, raw_name, replace);
            let is_head = replace || !existed;
            let idx = self.alloc_slot_spans(Span { off: buf_start as u32, len: raw_name.len() as u32 }, Span { off: val_start as u32, len: (self.buf.len() - val_start) as u32 }, is_head, known_id, false);
            self.link_into_chain(loc, idx, tail, is_head);
            existed
        };
        if replace && existed {
            self.maybe_compact();
        }
        Ok(existed)
    }
    #[doc = "Encodes `value` and inserts it under `H::NAME`, replacing any existing values."]
    #[inline]
    pub fn typed_insert<'a, H: crate::TypedHeader<'a>>(&mut self, value: &H) -> Result<bool, crate::TypedInsertError<H::EncodeError>> {
        self.mutate_typed(value, true)
    }
    #[doc = "Encodes `value` and appends it under `H::NAME` without removing existing values."]
    #[inline]
    pub fn typed_append<'a, H: crate::TypedHeader<'a>>(&mut self, value: &H) -> Result<(), crate::TypedInsertError<H::EncodeError>> {
        self.mutate_typed(value, false)?;
        Ok(())
    }
    #[inline]
    fn remove_loc_inner<const COMPACT: bool>(&mut self, loc: EntryLoc) -> bool {
        let head = match loc {
            EntryLoc::Known(kh) => {
                let ki = kh.index();
                if !self.known_has(ki) {
                    return false;
                }
                let head = self.known_head(ki);
                self.known_clear(ki);
                if ki < 7 {
                    self.sec_mask &= !(1u8 << ki);
                }
                head
            }
            EntryLoc::Custom(slot) => {
                let head = self.custom.vals[slot].0;
                self.custom.delete_at_copy(slot);
                if self.custom.len() == 0 {
                    self.sec_mask &= !SEC_MASK_CUSTOM_HOP;
                }
                head
            }
        };
        if head == SLOT_NONE {
            return false;
        }
        self.unlink_chain(head);
        if self.len == 0 {
            self.reset_empty(false);
        } else if COMPACT {
            self.maybe_compact();
        }
        true
    }
    #[inline]
    fn remove_loc(&mut self, loc: EntryLoc) -> bool {
        self.remove_loc_inner::<true>(loc)
    }
    #[inline]
    pub(crate) fn remove_known_no_compact(&mut self, kh: KnownHeader) -> bool {
        self.remove_loc_inner::<false>(EntryLoc::Known(kh))
    }
    #[inline]
    pub(crate) fn remove_custom_no_compact(&mut self, name: &[u8]) -> bool {
        let Some(s) = self.find_custom_slot(name) else { return false };
        self.remove_loc_inner::<false>(EntryLoc::Custom(s))
    }
    #[doc = "Removes all entries matching `key` (ASCII case-insensitive), returning `true` if any were removed."]
    #[inline]
    pub fn remove<K: HeaderKey>(&mut self, key: K) -> bool {
        let Some(loc) = self.find_loc(key) else { return false };
        self.remove_loc(loc)
    }
    #[inline]
    fn find_loc<K: HeaderKey>(&self, key: K) -> Option<EntryLoc> {
        if let Some(kh) = key.known() {
            self.known_has(kh.index()).then_some(EntryLoc::Known(kh))
        } else {
            self.find_custom_slot(key.as_bytes()).map(EntryLoc::Custom)
        }
    }
    #[inline]
    fn remove_value_loc(&mut self, loc: EntryLoc) -> Option<Vec<u8>> {
        let head = self.chain_head(loc);
        if head == SLOT_NONE {
            return None;
        }
        let val = self.entries[head as usize].value.as_slice(&self.buf).to_vec();
        self.remove_loc(loc);
        Some(val)
    }
    #[inline]
    fn remove_all_loc(&mut self, loc: EntryLoc) -> Vec<Vec<u8>> {
        let mut cur = self.chain_head(loc);
        if cur == SLOT_NONE {
            return Vec::new();
        }
        let mut out = Vec::new();
        while cur != SLOT_NONE {
            let e = self.entries[cur as usize];
            out.push(e.value.as_slice(&self.buf).to_vec());
            cur = e.next_same();
        }
        self.remove_loc(loc);
        out
    }
    #[doc = "Removes all entries matching `key` (ASCII case-insensitive), returning the first removed value if present."]
    #[inline]
    pub fn remove_value<K: HeaderKey>(&mut self, key: K) -> Option<Vec<u8>> {
        let loc = self.find_loc(key)?;
        self.remove_value_loc(loc)
    }
    #[doc = "Removes all entries matching `key` (ASCII case-insensitive), returning all removed values in insertion order."]
    #[inline]
    pub fn remove_all<K: HeaderKey>(&mut self, key: K) -> Vec<Vec<u8>> {
        match self.find_loc(key) {
            Some(loc) => self.remove_all_loc(loc),
            None => Vec::new(),
        }
    }
    #[doc = "Removes only the first entry matching `key` (ASCII case-insensitive) in insertion order and returns its value, leaving any subsequent values for `key` intact."]
    pub fn take_first<K: HeaderKey>(&mut self, key: K) -> Option<Vec<u8>> {
        let loc = self.find_loc(key)?;
        let head = self.chain_head(loc);
        if head == SLOT_NONE {
            return None;
        }
        let e = self.entries[head as usize];
        let next = e.next_same();
        let val = e.value.as_slice(&self.buf).to_vec();
        if next == SLOT_NONE {
            self.remove_loc(loc);
            return Some(val);
        }
        self.free_slot(head, e);
        self.entries[next as usize].set_head(true);
        match loc {
            EntryLoc::Known(kh) => {
                if let Some(known) = self.known.as_deref_mut() {
                    known[kh.index()].0 = next;
                }
            }
            EntryLoc::Custom(s) => self.custom.vals[s].0 = next,
        }
        self.maybe_compact();
        Some(val)
    }
    #[doc = "Validates and appends all `(name, value)` pairs from `iter` atomically (no mutation on error)."]
    pub fn try_extend<K: HeaderKey, V: AsRef<[u8]>>(&mut self, iter: impl IntoIterator<Item = (K, V)>) -> Result<(), SecureError> {
        let it = iter.into_iter();
        let (lower, _) = it.size_hint();
        if lower > 0 {
            self.reserve(lower);
        }
        let mut guard = self.extend_guard();
        for (k, v) in it {
            guard.map.append(k, v)?;
        }
        guard.armed = false;
        Ok(())
    }
    #[doc = "Constructs a [`HeaderMap`] from an iterator of `(name, value)` pairs, validating every entry."]
    #[inline]
    pub fn try_from_iter<K: HeaderKey, V: AsRef<[u8]>>(iter: impl IntoIterator<Item = (K, V)>) -> Result<Self, SecureError> {
        let mut map = Self::new();
        map.try_extend(iter)?;
        Ok(map)
    }
    #[doc = "Strips RFC 9110 §7.6.1 hop-by-hop headers from this map in place."]
    #[inline]
    pub fn sanitize_hop_by_hop(&mut self, keep_te_trailers: bool) {
        crate::head::sanitize_hop_by_hop(self, keep_te_trailers);
    }
}
impl<'a, K: HeaderKey> Entry<'a, K> {
    #[doc = "Ensures a value is in the entry by inserting `value` if empty, returning a reference to the first value."]
    #[inline]
    pub fn or_insert(self, value: impl AsRef<[u8]>) -> Result<&'a [u8], SecureError> {
        self.or_insert_with(|| value)
    }
    #[doc = "Ensures a value is in the entry by inserting the result of `f` if empty, returning a reference to the first value."]
    #[inline]
    pub fn or_insert_with<V: AsRef<[u8]>>(self, f: impl FnOnce() -> V) -> Result<&'a [u8], SecureError> {
        match self {
            Self::Occupied(e) => Ok(e.into_value()),
            Self::Vacant(v) => v.insert_and_get(f().as_ref()),
        }
    }
    #[doc = "Provides in-place mutable access to an occupied entry before any potential inserts into the map."]
    #[inline]
    pub fn and_modify(mut self, f: impl FnOnce(&mut OccupiedEntry<'a>)) -> Self {
        if let Self::Occupied(ref mut e) = self {
            f(e);
        }
        self
    }
}
impl<'a> OccupiedEntry<'a> {
    #[inline(always)]
    fn chain(&self) -> (u32, u32) {
        match self.loc {
            EntryLoc::Known(kh) => self.map.known_chain(kh.index()),
            EntryLoc::Custom(s) => self.map.custom.vals[s],
        }
    }
    #[inline(always)]
    fn into_value(self) -> &'a [u8] {
        let h = self.chain().0;
        self.map.entries[h as usize].value.as_slice(&self.map.buf)
    }
    #[doc = "Returns the original header name bytes stored for this entry."]
    #[inline]
    pub fn key(&self) -> &[u8] {
        self.map.entries[self.chain().0 as usize].name.as_slice(&self.map.buf)
    }
    #[doc = "Returns the first value associated with this entry."]
    #[inline]
    pub fn get(&self) -> &[u8] {
        self.map.entries[self.chain().0 as usize].value.as_slice(&self.map.buf)
    }
    #[doc = "Returns an iterator over all values associated with this entry."]
    #[inline]
    pub fn get_all(&self) -> HeaderMapValues<'_> {
        HeaderMapValues { map: self.map, cur: self.chain().0 }
    }
    #[cold]
    #[inline(never)]
    fn compact_preserving_loc(&mut self, track_head: u32) {
        if let EntryLoc::Custom(_) = self.loc {
            if let Some(slot) = self.map.compact_tracking(Some(track_head)) {
                self.loc = EntryLoc::Custom(slot);
            }
        } else {
            self.map.compact();
        }
    }
    #[inline]
    fn mutate_val(&mut self, value: &[u8], replace: bool, sensitive: bool) -> Result<(), SecureError> {
        ensure!(value_control_free(value), SecureError::MalformedHeaderValue);
        if !self.map.fits_bytes(value.len(), 0) || !self.map.has_slot_capacity() {
            let head = self.chain().0;
            self.compact_preserving_loc(head);
            ensure!(self.map.fits_bytes(value.len(), 0) && self.map.has_slot_capacity(), SecureError::TooLarge);
        }
        let (head, tail) = self.chain();
        let name_span = self.map.entries[head as usize].name;
        let known_id = match self.loc {
            EntryLoc::Known(kh) => kh.index() as u8,
            EntryLoc::Custom(_) => KNOWN_NONE,
        };
        if replace {
            self.map.unlink_chain(head);
        }
        let idx = self.map.alloc_slot(name_span, value, replace, known_id, sensitive);
        self.map.link_into_chain(self.loc, idx, tail, replace);
        if replace && self.map.should_compact() {
            self.compact_preserving_loc(idx);
        }
        Ok(())
    }
    #[doc = "Replaces all values for this entry with `value`, preserving the original header name."]
    #[inline]
    pub fn insert(&mut self, value: impl AsRef<[u8]>) -> Result<(), SecureError> {
        self.mutate_val(value.as_ref(), true, false)
    }
    #[doc = "Appends `value` to this entry's values."]
    #[inline]
    pub fn append(&mut self, value: impl AsRef<[u8]>) -> Result<(), SecureError> {
        self.mutate_val(value.as_ref(), false, false)
    }
    #[doc = "Returns `true` if any value in this entry is marked sensitive."]
    #[inline]
    pub fn is_sensitive(&self) -> bool {
        self.map.chain_is_sensitive(self.chain().0)
    }
    #[doc = "Marks all values in this entry as sensitive (`true`) or non-sensitive (`false`)."]
    #[inline]
    pub fn set_sensitive(&mut self, sensitive: bool) {
        let head = self.chain().0;
        self.map.chain_set_sensitive(head, sensitive);
    }
    #[doc = "Removes all values associated with this entry from the map."]
    #[inline]
    pub fn remove(self) -> bool {
        self.map.remove_loc(self.loc)
    }
    #[doc = "Removes all values associated with this entry from the map, returning the first value."]
    #[inline]
    pub fn remove_value(self) -> Vec<u8> {
        self.map.remove_value_loc(self.loc).unwrap_or_default()
    }
    #[doc = "Removes all values associated with this entry from the map, returning all of them in insertion order."]
    #[inline]
    pub fn remove_all(self) -> Vec<Vec<u8>> {
        self.map.remove_all_loc(self.loc)
    }
}
impl<'a, K: HeaderKey> VacantEntry<'a, K> {
    #[doc = "Returns a reference to the key that would be inserted."]
    #[inline]
    pub const fn key(&self) -> &K {
        &self.key
    }
    #[inline]
    fn insert_inner(self, value: &[u8], sensitive: bool) -> Result<(&'a HeaderMap, u32), SecureError> {
        let raw_name = self.key.as_bytes();
        let compacted = self.map.validate_and_reserve(matches!(self.loc, VacantLoc::Custom(..)), raw_name, value)?;
        let (loc, known_id) = match self.loc {
            VacantLoc::Known(kh) => {
                let ki = kh.index();
                (self.map.register_known_self(ki).0, ki as u8)
            }
            VacantLoc::Custom(h, Some(slot)) if !compacted => {
                (self.map.custom.keys[slot], self.map.custom.len) = (h, self.map.custom.len + 1);
                (EntryLoc::Custom(slot), KNOWN_NONE)
            }
            VacantLoc::Custom(h, _) => {
                let h = if self.map.custom.seed() != 0 && h != 0 { h } else { hash_name_ci(raw_name, self.map.custom.ensure_seed()) };
                let slot = if !compacted && !self.map.custom.is_unallocated() && (self.map.custom.len() + 1) * 4 <= self.map.custom.keys.len() * 3 {
                    find_empty_slot::<false>(&self.map.custom.keys, self.map.custom.seed(), h)
                } else {
                    self.map.custom.grow_fill((SLOT_NONE, SLOT_NONE));
                    find_empty_slot::<false>(&self.map.custom.keys, self.map.custom.seed(), h)
                };
                (self.map.custom.keys[slot], self.map.custom.len) = (h, self.map.custom.len + 1);
                (EntryLoc::Custom(slot), KNOWN_NONE)
            }
        };
        let idx = self.map.alloc_entry(raw_name, value, true, known_id, sensitive);
        self.map.link_into_chain(loc, idx, SLOT_NONE, true);
        Ok((&*self.map, idx))
    }
    #[inline]
    fn insert_and_get(self, value: &[u8]) -> Result<&'a [u8], SecureError> {
        let (map, idx) = self.insert_inner(value, false)?;
        Ok(map.entries[idx as usize].value.as_slice(&map.buf))
    }
    #[doc = "Inserts `(key, value)` into the map, validating both name and value."]
    #[inline]
    pub fn insert(self, value: impl AsRef<[u8]>) -> Result<(), SecureError> {
        self.insert_inner(value.as_ref(), false)?;
        Ok(())
    }
    #[doc = "Inserts `(key, value)` marked sensitive into the map, validating both name and value."]
    #[inline]
    pub fn insert_sensitive(self, value: impl AsRef<[u8]>) -> Result<(), SecureError> {
        self.insert_inner(value.as_ref(), true)?;
        Ok(())
    }
}
macro_rules! impl_borrowed_order_iter {
    ($ty:ident <$lt:lifetime>, $item:ty, |$e:ident, $buf:ident| $proj:expr) => {
        impl<$lt> Iterator for $ty<$lt> {
            type Item = $item;
            #[inline]
            fn next(&mut self) -> Option<Self::Item> {
                match &mut self.inner {
                    OrderIterInner::Contiguous { buf, slots } => {
                        let ($e, $buf) = (*slots.next()?, *buf);
                        Some($proj)
                    }
                    OrderIterInner::Linked { map, cur, rem } => {
                        if *cur == ORDER_NONE {
                            return None;
                        }
                        let ($e, $buf) = (map.entries[*cur as usize], &map.buf);
                        (*cur, *rem) = ($e.order.next, *rem - 1);
                        Some($proj)
                    }
                }
            }
            #[inline]
            fn fold<B, F>(self, mut accum: B, mut f: F) -> B
            where
                F: FnMut(B, Self::Item) -> B,
            {
                match self.inner {
                    OrderIterInner::Contiguous { buf, slots } => {
                        let $buf = buf;
                        for &$e in slots {
                            accum = f(accum, $proj);
                        }
                        accum
                    }
                    OrderIterInner::Linked { map, mut cur, .. } => {
                        let ($buf, entries) = (&map.buf, &map.entries);
                        while cur != ORDER_NONE {
                            let $e = entries[cur as usize];
                            cur = $e.order.next;
                            accum = f(accum, $proj);
                        }
                        accum
                    }
                }
            }
            #[inline(always)]
            fn size_hint(&self) -> (usize, Option<usize>) {
                let n = self.inner.len();
                (n, Some(n))
            }
        }
        impl<$lt> ExactSizeIterator for $ty<$lt> {
            #[inline(always)]
            fn len(&self) -> usize {
                self.inner.len()
            }
        }
        impl<$lt> core::iter::FusedIterator for $ty<$lt> {}
    };
}
macro_rules! impl_order_iter {
    ($ty:ident $(<$lt:lifetime>)?, $item:ty, |$e:ident, $buf:ident| $proj:expr) => {
        impl $(<$lt>)? Iterator for $ty $(<$lt>)? {
            type Item = $item;
            #[inline]
            fn next(&mut self) -> Option<Self::Item> {
                if self.cur == ORDER_NONE {
                    return None;
                }
                let ($e, $buf) = (self.map.entries[self.cur as usize], &self.map.buf);
                (self.cur, self.rem) = ($e.order.next, self.rem - 1);
                Some($proj)
            }
            #[inline(always)]
            fn size_hint(&self) -> (usize, Option<usize>) {
                (self.rem, Some(self.rem))
            }
        }
        impl $(<$lt>)? ExactSizeIterator for $ty $(<$lt>)? {
            #[inline(always)]
            fn len(&self) -> usize {
                self.rem
            }
        }
        impl $(<$lt>)? core::iter::FusedIterator for $ty $(<$lt>)? {}
    };
}
impl<'a> IntoIterator for &'a HeaderMap {
    type Item = (&'a [u8], &'a [u8]);
    type IntoIter = HeaderMapIter<'a>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl IntoIterator for HeaderMap {
    type Item = (Vec<u8>, Vec<u8>);
    type IntoIter = HeaderMapIntoIter;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        let (cur, rem) = (self.order.head().unwrap_or(ORDER_NONE), self.len);
        HeaderMapIntoIter { map: self, cur, rem }
    }
}
impl_order_iter!(HeaderMapIntoIter, (Vec<u8>, Vec<u8>), |e, buf| (e.name.as_slice(buf).to_vec(), e.value.as_slice(buf).to_vec()));
impl<K: HeaderKey, V: AsRef<[u8]>> core::iter::Extend<(K, V)> for HeaderMap {
    /// Appends all valid `(name, value)` pairs from `iter` in order, skipping any entry that fails header validation.
    ///
    /// Use [`HeaderMap::try_extend`] when you need fallible, atomic error reporting on invalid entries.
    fn extend<T: IntoIterator<Item = (K, V)>>(&mut self, iter: T) {
        let it = iter.into_iter();
        let (lower, _) = it.size_hint();
        if lower > 0 {
            self.reserve(lower);
        }
        for (k, v) in it {
            let _ = self.append(k, v);
        }
    }
}
impl<K: HeaderKey, V: AsRef<[u8]>> core::iter::FromIterator<(K, V)> for HeaderMap {
    /// Collects all valid `(name, value)` pairs from `iter` into a [`HeaderMap`], skipping any entry that fails header validation.
    ///
    /// Use [`HeaderMap::try_from_iter`] when you need fallible error reporting on invalid entries.
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut map = Self::new();
        map.extend(iter);
        map
    }
}
impl_borrowed_order_iter!(HeaderMapIter<'a>, (&'a [u8], &'a [u8]), |e, buf| (e.name.as_slice(buf), e.value.as_slice(buf)));
impl_borrowed_order_iter!(HeaderMapFlagsIter<'a>, (&'a [u8], &'a [u8], bool), |e, buf| (e.name.as_slice(buf), e.value.as_slice(buf), e.is_sensitive()));
impl_borrowed_order_iter!(HeaderMapIndexingIter<'a>, (&'a [u8], &'a [u8], crate::codec::IndexingMode), |e, buf| (
    e.name.as_slice(buf),
    e.value.as_slice(buf),
    if e.is_sensitive() { crate::codec::IndexingMode::NeverIndexed } else { crate::codec::IndexingMode::Indexed }
));
impl_borrowed_order_iter!(HeaderMapOutboundIter<'a>, (&'a [u8], &'a [u8], Option<KnownHeader>, bool), |e, buf| {
    let kid = e.known_id() as usize;
    let (name, known) = if kid < KnownHeader::COUNT {
        let kh = KnownHeader::ALL[kid];
        (kh.as_bytes(), Some(kh))
    } else {
        (e.name.as_slice(buf), None)
    };
    (name, e.value.as_slice(buf), known, e.is_sensitive())
});
impl_borrowed_order_iter!(HeaderMapAllValues<'a>, &'a [u8], |e, buf| e.value.as_slice(buf));
impl_order_iter!(HeaderMapDrain<'a>, (Vec<u8>, Vec<u8>), |e, buf| (e.name.as_slice(buf).to_vec(), e.value.as_slice(buf).to_vec()));
impl Drop for HeaderMapDrain<'_> {
    #[inline]
    fn drop(&mut self) {
        self.map.clear();
    }
}
impl<'a> Iterator for HeaderMapValues<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == SLOT_NONE {
            return None;
        }
        let e = self.map.entries[self.cur as usize];
        self.cur = e.next_same();
        Some(e.value.as_slice(&self.map.buf))
    }
}
impl core::iter::FusedIterator for HeaderMapValues<'_> {}
#[doc = "Iterator over all UTF-8 decoded values associated with a header key in a [`HeaderMap`]."]
#[derive(Clone, Debug)]
pub struct HeaderMapStrValues<'a>(HeaderMapValues<'a>);
impl<'a> Iterator for HeaderMapStrValues<'a> {
    type Item = Result<&'a str, core::str::Utf8Error>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(core::str::from_utf8)
    }
}
impl core::iter::FusedIterator for HeaderMapStrValues<'_> {}
impl PartialEq for HeaderMap {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len || self.wire_bytes != other.wire_bytes || self.keys_len() != other.keys_len() || self.known_mask != other.known_mask {
            return false;
        }
        if self.len == 0 {
            return true;
        }
        if self.contiguous
            && other.contiguous
            && self.entries.len() == self.len
            && other.entries.len() == other.len
            && self.entries.iter().zip(other.entries.iter()).all(|(a, b)| {
                a.known_id() == b.known_id()
                    && a.value.as_slice(&self.buf) == b.value.as_slice(&other.buf)
                    && (a.known_id() < KnownHeader::COUNT as u8 || eq_ascii_ci_fast(a.name.as_slice(&self.buf), b.name.as_slice(&other.buf)))
            })
        {
            return true;
        }
        if (self.known_mask[0] | self.known_mask[1]) != 0 {
            if let (Some(sk), Some(ok)) = (self.known.as_deref(), other.known.as_deref()) {
                for (word_idx, &word) in self.known_mask.iter().enumerate() {
                    let mut m = word;
                    while m != 0 {
                        let ki = (word_idx << 6) + m.trailing_zeros() as usize;
                        m &= m - 1;
                        if !(HeaderMapValues { map: self, cur: sk[ki].0 }).eq(HeaderMapValues { map: other, cur: ok[ki].0 }) {
                            return false;
                        }
                    }
                }
            } else {
                let mut other_heads = [SLOT_NONE; KnownHeader::COUNT];
                if let Some(ok) = other.known.as_deref() {
                    for (dst, &(head, _)) in other_heads.iter_mut().zip(ok.iter()) {
                        *dst = head;
                    }
                } else {
                    let mut cur = other.order.head().unwrap_or(ORDER_NONE);
                    while cur != ORDER_NONE {
                        let e = other.entries[cur as usize];
                        if (e.known_id() as usize) < KnownHeader::COUNT && e.is_head() {
                            other_heads[e.known_id() as usize] = cur;
                        }
                        cur = e.order.next;
                    }
                }
                let mut cur = self.order.head().unwrap_or(ORDER_NONE);
                while cur != ORDER_NONE {
                    let e = self.entries[cur as usize];
                    let kid = e.known_id() as usize;
                    if kid < KnownHeader::COUNT && e.is_head() && !(HeaderMapValues { map: self, cur }).eq(HeaderMapValues { map: other, cur: other_heads[kid] }) {
                        return false;
                    }
                    cur = e.order.next;
                }
            }
        }
        if self.custom.len() != 0 {
            let mut remaining = self.custom.len();
            let same_seed = self.custom.seed() == other.custom.seed();
            for (&k, &ch) in self.custom.keys.iter().zip(self.custom.vals.iter()) {
                if k == INTMAP_EMPTY {
                    continue;
                }
                let name = self.entries[ch.0 as usize].name.as_slice(&self.buf);
                let Some(oslot) = (if same_seed { other.custom.find_by(k, |c| eq_ascii_ci_fast(other.entries[c.0 as usize].name.as_slice(&other.buf), name)) } else { other.find_custom_slot(name) }) else {
                    return false;
                };
                if !(HeaderMapValues { map: self, cur: ch.0 }).eq(HeaderMapValues { map: other, cur: other.custom.vals[oslot].0 }) {
                    return false;
                }
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        true
    }
}
impl Eq for HeaderMap {}
impl<'a> Iterator for HeaderMapKeys<'a> {
    type Item = &'a [u8];
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while self.cur != ORDER_NONE {
            let e = self.map.entries[self.cur as usize];
            self.cur = e.order.next;
            if e.is_head() {
                return Some(e.name.as_slice(&self.map.buf));
            }
        }
        None
    }
}
impl core::iter::FusedIterator for HeaderMapKeys<'_> {}
