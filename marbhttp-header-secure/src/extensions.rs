//! Lazily boxed, `no_std` + `alloc` typed [`Extensions`] map for HTTP request and response heads.
//!
//! An empty [`Extensions`] container occupies a single pointer word (`Option<Box<...>>`) and performs
//! zero heap allocations until the first extension value is inserted.

use alloc::{boxed::Box, vec::Vec};
use core::{
    any::{Any, TypeId},
    fmt,
    hash::{Hash, Hasher},
};

use crate::arena::{find_empty_slot, KeyTable, INTMAP_EMPTY};

trait AnyClone: Any + Send + Sync {
    fn clone_box(&self) -> Box<dyn AnyClone>;
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}
impl<T: Clone + Send + Sync + 'static> AnyClone for T {
    fn clone_box(&self) -> Box<dyn AnyClone> {
        Box::new(self.clone())
    }
    #[inline(always)]
    fn as_any(&self) -> &dyn Any {
        self
    }
    #[inline(always)]
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    #[inline(always)]
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
struct TypeIdHasher(u64);
impl Hasher for TypeIdHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        self.0 = crate::hash_bytes_wy::<false>(bytes, self.0);
    }
    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.0 = crate::wymix(self.0 ^ i, 0xa076_1d64_78bd_642f);
    }
    #[inline(always)]
    fn write_u128(&mut self, i: u128) {
        self.0 = crate::wymix(self.0 ^ (i as u64), ((i >> 64) as u64) ^ 0xa076_1d64_78bd_642f);
    }
}
#[inline(always)]
fn hash_type_id(tid: TypeId, seed: u64) -> u64 {
    let mut h = TypeIdHasher(seed);
    tid.hash(&mut h);
    let v = h.finish();
    if v == INTMAP_EMPTY {
        0
    } else {
        v
    }
}
const SMALL_CAP: usize = 4;
type ExtSlot = Option<(TypeId, Box<dyn AnyClone>)>;

enum ExtensionsInner {
    Small { entries: [ExtSlot; SMALL_CAP], len: u8, seed: u64 },
    Map { table: KeyTable<false>, entries: Vec<ExtSlot> },
}
impl Clone for ExtensionsInner {
    fn clone(&self) -> Self {
        match self {
            Self::Small { entries, len, seed } => Self::Small { entries: core::array::from_fn(|i| entries[i].as_ref().map(|(tid, val)| (*tid, val.as_ref().clone_box()))), len: *len, seed: *seed },
            Self::Map { table, entries } => Self::Map { table: table.clone(), entries: entries.iter().map(|s| s.as_ref().map(|(tid, val)| (*tid, val.as_ref().clone_box()))).collect() },
        }
    }
}
impl ExtensionsInner {
    #[inline]
    const fn new() -> Self {
        Self::Small { entries: [None, None, None, None], len: 0, seed: 0 }
    }
    #[inline]
    const fn with_seed(seed: u64) -> Self {
        Self::Small { entries: [None, None, None, None], len: 0, seed }
    }
    #[inline(always)]
    fn len(&self) -> usize {
        match self {
            Self::Small { len, .. } => *len as usize,
            Self::Map { table, .. } => table.len,
        }
    }
    #[cold]
    #[inline(never)]
    fn build_promoted_map(taken: &mut [ExtSlot; SMALL_CAP], seed: u64) -> (KeyTable<false>, Vec<ExtSlot>) {
        let mut table = if seed != 0 { KeyTable::<false>::with_seed(seed) } else { KeyTable::<false>::new() };
        let cap = 16usize;
        let actual_seed = table.ensure_seed();
        table.keys.resize(cap, INTMAP_EMPTY);
        let mut map_entries: Vec<ExtSlot> = Vec::with_capacity(cap);
        map_entries.resize_with(cap, || None);
        for item in taken.iter_mut() {
            if let Some((tid, val)) = item.take() {
                let h = hash_type_id(tid, actual_seed);
                let slot = find_empty_slot::<false>(&table.keys, actual_seed, h);
                table.keys[slot] = h;
                table.len += 1;
                map_entries[slot] = Some((tid, val));
            }
        }
        (table, map_entries)
    }
    #[inline]
    fn map_insert(table: &mut KeyTable<false>, entries: &mut Vec<ExtSlot>, tid: TypeId, val: Box<dyn AnyClone>) -> Option<Box<dyn AnyClone>> {
        let (h, slot, existed) = Self::map_probe_or_grow(table, entries, tid);
        if existed {
            entries[slot].replace((tid, val)).map(|(_, prev)| prev)
        } else {
            table.keys[slot] = h;
            table.len += 1;
            entries[slot] = Some((tid, val));
            None
        }
    }
    #[cold]
    #[inline(never)]
    fn grow_map(table: &mut KeyTable<false>, entries: &mut Vec<Option<(TypeId, Box<dyn AnyClone>)>>) {
        let new_cap = (table.keys.len() * 2).max(16);
        let mut next_entries = Vec::with_capacity(new_cap);
        next_entries.resize_with(new_cap, || None);
        table.rehash_keys(|old_i, new_i| next_entries[new_i] = entries[old_i].take());
        *entries = next_entries;
    }
    #[inline(always)]
    fn map_find(table: &KeyTable<false>, entries: &[Option<(TypeId, Box<dyn AnyClone>)>], tid: TypeId) -> Option<usize> {
        if table.len == 0 {
            return None;
        }
        table.find_by(hash_type_id(tid, table.seed), |i| entries[i].as_ref().is_some_and(|e| e.0 == tid))
    }
    #[inline(always)]
    fn map_probe_or_grow(table: &mut KeyTable<false>, entries: &mut Vec<Option<(TypeId, Box<dyn AnyClone>)>>, tid: TypeId) -> (u64, usize, bool) {
        let h = hash_type_id(tid, table.ensure_seed());
        let (slot, existed) = match table.probe_insert_by(h, |i| entries[i].as_ref().is_some_and(|e| e.0 == tid)) {
            Some(found) => found,
            None => {
                Self::grow_map(table, entries);
                (find_empty_slot::<false>(&table.keys, table.seed, h), false)
            }
        };
        (h, slot, existed)
    }
    #[inline]
    fn get_any(&self, tid: TypeId) -> Option<&dyn Any> {
        match self {
            Self::Small { entries, len, .. } => entries[..*len as usize].iter().find_map(|s| s.as_ref().filter(|(id, _)| *id == tid).map(|(_, v)| v.as_ref().as_any())),
            Self::Map { table, entries } => {
                let i = Self::map_find(table, entries, tid)?;
                entries[i].as_ref().map(|(_, v)| v.as_ref().as_any())
            }
        }
    }
    #[inline]
    fn get_any_mut(&mut self, tid: TypeId) -> Option<&mut dyn Any> {
        match self {
            Self::Small { entries, len, .. } => entries[..*len as usize].iter_mut().find_map(|s| s.as_mut().filter(|(id, _)| *id == tid).map(|(_, v)| v.as_mut().as_any_mut())),
            Self::Map { table, entries } => {
                let i = Self::map_find(table, entries, tid)?;
                entries[i].as_mut().map(|(_, v)| v.as_mut().as_any_mut())
            }
        }
    }
    #[inline]
    fn contains(&self, tid: TypeId) -> bool {
        match self {
            Self::Small { entries, len, .. } => entries[..*len as usize].iter().any(|s| s.as_ref().is_some_and(|(id, _)| *id == tid)),
            Self::Map { table, entries } => Self::map_find(table, entries, tid).is_some(),
        }
    }
    #[inline]
    fn insert_boxed(&mut self, tid: TypeId, val: Box<dyn AnyClone>) -> Option<Box<dyn AnyClone>> {
        match self {
            Self::Small { entries, len, seed } => {
                let n = *len as usize;
                for slot in &mut entries[..n] {
                    if let Some((id, existing)) = slot
                        && *id == tid
                    {
                        return Some(core::mem::replace(existing, val));
                    }
                }
                if n < SMALL_CAP {
                    entries[n] = Some((tid, val));
                    *len = (n + 1) as u8;
                    return None;
                }
                let s = *seed;
                *len = 0;
                let mut taken = core::mem::take(entries);
                let (mut table, mut map_entries) = Self::build_promoted_map(&mut taken, s);
                let prev = Self::map_insert(&mut table, &mut map_entries, tid, val);
                *self = Self::Map { table, entries: map_entries };
                prev
            }
            Self::Map { table, entries } => Self::map_insert(table, entries, tid, val),
        }
    }
    #[inline]
    fn get_or_insert_slot(&mut self, tid: TypeId, make: impl FnOnce() -> Box<dyn AnyClone>) -> &mut dyn Any {
        if let Self::Small { entries, len, seed } = self {
            let n = (*len as usize).min(SMALL_CAP);
            if n >= SMALL_CAP && !entries[..n].iter().any(|slot| slot.as_ref().is_some_and(|(id, _)| *id == tid)) {
                let s = *seed;
                *len = 0;
                let mut taken = core::mem::take(entries);
                let (table, map_entries) = Self::build_promoted_map(&mut taken, s);
                *self = Self::Map { table, entries: map_entries };
            }
        }
        match self {
            Self::Small { entries, len, .. } => {
                let n = (*len as usize).min(SMALL_CAP);
                if let Some(idx) = entries[..n].iter().position(|slot| slot.as_ref().is_some_and(|(id, _)| *id == tid)) {
                    let (_, val) = entries[idx].get_or_insert_with(|| (tid, make()));
                    val.as_mut().as_any_mut()
                } else {
                    let val = make();
                    let slot_idx = n.min(SMALL_CAP - 1);
                    let (_, val) = entries[slot_idx].insert((tid, val));
                    *len = (slot_idx + 1) as u8;
                    val.as_mut().as_any_mut()
                }
            }
            Self::Map { table, entries } => {
                let (h, slot, existed) = Self::map_probe_or_grow(table, entries, tid);
                if existed {
                    let (_, val) = entries[slot].get_or_insert_with(|| (tid, make()));
                    val.as_mut().as_any_mut()
                } else {
                    let val = make();
                    let (_, val) = entries[slot].insert((tid, val));
                    table.keys[slot] = h;
                    table.len += 1;
                    val.as_mut().as_any_mut()
                }
            }
        }
    }
    #[inline]
    fn get_or_insert_with<T: Clone + Send + Sync + 'static, F: FnOnce() -> T>(&mut self, tid: TypeId, f: F) -> &mut T {
        self.get_or_insert_slot(tid, || Box::new(f())).downcast_mut::<T>().expect("Extensions slot matched TypeId::of::<T>()")
    }
    #[inline]
    fn remove_boxed(&mut self, tid: TypeId) -> Option<Box<dyn AnyClone>> {
        match self {
            Self::Small { entries, len, .. } => {
                let n = *len as usize;
                for i in 0..n {
                    if entries[i].as_ref().is_some_and(|(id, _)| *id == tid) {
                        let removed = entries[i].take().map(|(_, v)| v);
                        let last = n - 1;
                        if i != last {
                            entries[i] = entries[last].take();
                        }
                        *len = last as u8;
                        return removed;
                    }
                }
                None
            }
            Self::Map { table, entries } => {
                let i = Self::map_find(table, entries, tid)?;
                let removed = entries[i].take().map(|(_, v)| v);
                table.delete_at(i, |dst, src| entries[dst] = entries[src].take());
                removed
            }
        }
    }
    #[inline]
    fn clear(&mut self) {
        match self {
            Self::Small { entries, len, .. } => {
                if *len > 0 {
                    *len = 0;
                    let taken = core::mem::take(entries);
                    drop(taken);
                }
            }
            Self::Map { table, entries } => {
                if table.len > 0 {
                    table.keys.fill(INTMAP_EMPTY);
                    table.len = 0;
                    for slot in entries.iter_mut() {
                        let _ = slot.take();
                    }
                }
            }
        }
    }
}

/// Lazily allocated type map for attaching arbitrary `Clone + Send + Sync + 'static` state to [`crate::RequestHead`] and [`crate::ResponseHead`].
///
/// Empty instances occupy a single pointer word and perform zero heap allocations.
///
/// # Examples
/// ```
/// use marbhttp_header_secure::Extensions;
///
/// #[derive(Clone, Debug, PartialEq, Eq)]
/// struct RequestId(u64);
///
/// let mut ext = Extensions::new();
/// assert!(ext.is_empty());
/// assert_eq!(ext.insert(RequestId(42)), None);
/// assert_eq!(ext.get::<RequestId>(), Some(&RequestId(42)));
/// assert_eq!(ext.remove::<RequestId>(), Some(RequestId(42)));
/// assert!(ext.is_empty());
/// ```
#[derive(Clone, Default)]
pub struct Extensions {
    map: Option<Box<ExtensionsInner>>,
}
const _: () = assert!(core::mem::size_of::<Extensions>() == core::mem::size_of::<usize>());
impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extensions").field("len", &self.len()).finish()
    }
}
impl Extensions {
    #[doc = "Creates an empty [`Extensions`] container with zero heap allocations."]
    #[inline(always)]
    pub const fn new() -> Self {
        Self { map: None }
    }
    #[doc = "Creates an empty [`Extensions`] container seeded explicitly for `TypeId` hashing."]
    #[inline]
    pub fn with_seed(seed: u64) -> Self {
        Self { map: Some(Box::new(ExtensionsInner::with_seed(seed))) }
    }
    #[doc = "Inserts a typed value into this map, returning the previous value of the same type if present."]
    #[inline]
    pub fn insert<T: Clone + Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
        self.map.get_or_insert_with(|| Box::new(ExtensionsInner::new())).insert_boxed(TypeId::of::<T>(), Box::new(val)).and_then(|b| b.into_any().downcast::<T>().ok()).map(|b| *b)
    }
    #[doc = "Returns a shared reference to the stored value of type `T`, if present."]
    #[inline]
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.map.as_deref()?.get_any(TypeId::of::<T>())?.downcast_ref::<T>()
    }
    #[doc = "Returns a mutable reference to the stored value of type `T`, if present."]
    #[inline]
    pub fn get_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
        self.map.as_deref_mut()?.get_any_mut(TypeId::of::<T>())?.downcast_mut::<T>()
    }
    #[doc = "Returns a mutable reference to the stored value of type `T`, inserting `value` if absent."]
    #[inline]
    pub fn get_or_insert<T: Clone + Send + Sync + 'static>(&mut self, value: T) -> &mut T {
        self.get_or_insert_with(|| value)
    }
    #[doc = "Returns a mutable reference to the stored value of type `T`, inserting `f()` if absent."]
    #[inline]
    pub fn get_or_insert_with<T: Clone + Send + Sync + 'static, F: FnOnce() -> T>(&mut self, f: F) -> &mut T {
        self.map.get_or_insert_with(|| Box::new(ExtensionsInner::new())).get_or_insert_with(TypeId::of::<T>(), f)
    }
    #[doc = "Returns a mutable reference to the stored value of type `T`, inserting `T::default()` if absent."]
    #[inline]
    pub fn get_or_insert_default<T: Default + Clone + Send + Sync + 'static>(&mut self) -> &mut T {
        self.get_or_insert_with(T::default)
    }
    #[doc = "Returns `true` if a value of type `T` is stored in this container."]
    #[inline]
    pub fn contains<T: Send + Sync + 'static>(&self) -> bool {
        self.map.as_deref().is_some_and(|inner| inner.contains(TypeId::of::<T>()))
    }
    #[doc = "Removes and returns the stored value of type `T`, if present."]
    #[inline]
    pub fn remove<T: Send + Sync + 'static>(&mut self) -> Option<T> {
        self.map.as_deref_mut()?.remove_boxed(TypeId::of::<T>()).and_then(|b| b.into_any().downcast::<T>().ok()).map(|b| *b)
    }
    #[doc = "Removes all stored extensions while retaining backing table capacity."]
    #[inline]
    pub fn clear(&mut self) {
        if let Some(inner) = self.map.as_deref_mut() {
            inner.clear();
        }
    }
    #[doc = "Returns `true` if no extension values are stored."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[doc = "Returns the number of stored extension values."]
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.map.as_deref().map_or(0, |inner| inner.len())
    }
    #[doc = "Moves all extensions from `other` into `self`, overwriting any colliding types."]
    pub fn extend(&mut self, other: Self) {
        let Some(other_inner) = other.map else { return };
        if other_inner.len() == 0 {
            return;
        }
        if self.is_empty() {
            self.map = Some(other_inner);
            return;
        }
        let inner = self.map.get_or_insert_with(|| Box::new(ExtensionsInner::new()));
        match *other_inner {
            ExtensionsInner::Small { entries, .. } => {
                for entry in entries.into_iter().flatten() {
                    let _ = inner.insert_boxed(entry.0, entry.1);
                }
            }
            ExtensionsInner::Map { entries, .. } => {
                for entry in entries.into_iter().flatten() {
                    let _ = inner.insert_boxed(entry.0, entry.1);
                }
            }
        }
    }
}
