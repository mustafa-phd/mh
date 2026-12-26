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

struct ExtensionsInner {
    table: KeyTable,
    entries: Vec<Option<(TypeId, Box<dyn AnyClone>)>>,
}

impl Clone for ExtensionsInner {
    fn clone(&self) -> Self {
        let entries = self.entries.iter().map(|slot| slot.as_ref().map(|(tid, val)| (*tid, val.as_ref().clone_box()))).collect();
        Self { table: self.table.clone(), entries }
    }
}

impl ExtensionsInner {
    #[inline]
    const fn new() -> Self {
        Self { table: KeyTable::new(), entries: Vec::new() }
    }
    #[inline]
    const fn with_seed(seed: u64) -> Self {
        Self { table: KeyTable::with_seed(seed), entries: Vec::new() }
    }
    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = (self.table.keys.len() * 2).max(16);
        let mut next_entries = Vec::with_capacity(new_cap);
        next_entries.resize_with(new_cap, || None);
        let old_entries = &mut self.entries;
        self.table.rehash_keys(|old_i, new_i| next_entries[new_i] = old_entries[old_i].take());
        self.entries = next_entries;
    }
    #[inline]
    fn find(&self, tid: TypeId) -> Option<usize> {
        if self.table.len == 0 {
            return None;
        }
        let h = hash_type_id(tid, self.table.seed);
        self.table.find_by(h, |i| self.entries[i].as_ref().is_some_and(|e| e.0 == tid))
    }
    #[inline]
    fn insert_boxed(&mut self, tid: TypeId, val: Box<dyn AnyClone>) -> Option<Box<dyn AnyClone>> {
        let seed = self.table.ensure_seed();
        let h = hash_type_id(tid, seed);
        let (slot, existed) = match self.table.probe_insert_by(h, |i| self.entries[i].as_ref().is_some_and(|e| e.0 == tid)) {
            Some(found) => found,
            None => {
                self.grow();
                (find_empty_slot::<true>(&self.table.keys, self.table.seed, h), false)
            }
        };
        if existed {
            self.entries[slot].replace((tid, val)).map(|(_, prev)| prev)
        } else {
            self.table.keys[slot] = h;
            self.table.len += 1;
            self.entries[slot] = Some((tid, val));
            None
        }
    }
    #[inline]
    fn prepare_slot(&mut self, tid: TypeId) -> (usize, bool) {
        let seed = self.table.ensure_seed();
        let h = hash_type_id(tid, seed);
        match self.table.probe_insert_by(h, |i| self.entries[i].as_ref().is_some_and(|e| e.0 == tid)) {
            Some(found) => found,
            None => {
                self.grow();
                (find_empty_slot::<true>(&self.table.keys, self.table.seed, h), false)
            }
        }
    }
    #[inline]
    fn remove_boxed(&mut self, tid: TypeId) -> Option<Box<dyn AnyClone>> {
        let i = self.find(tid)?;
        let removed = self.entries[i].take().map(|(_, v)| v);
        let entries = &mut self.entries;
        self.table.delete_at(i, |dst, src| entries[dst] = entries[src].take());
        removed
    }
    #[inline]
    fn clear(&mut self) {
        if self.table.len > 0 {
            for (k, e) in self.table.keys.iter_mut().zip(&mut self.entries) {
                if *k != INTMAP_EMPTY {
                    *k = INTMAP_EMPTY;
                    *e = None;
                }
            }
            self.table.len = 0;
        }
    }
}

/// Lazily allocated type map for attaching arbitrary `Clone + Send + Sync + 'static` state to
/// [`crate::RequestHead`] and [`crate::ResponseHead`].
///
/// Empty instances occupy a single pointer word and perform zero heap allocations.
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
    /// Creates an empty [`Extensions`] container with zero heap allocations.
    #[inline(always)]
    pub const fn new() -> Self {
        Self { map: None }
    }
    /// Creates an empty [`Extensions`] container seeded explicitly for `TypeId` hashing.
    #[inline]
    pub fn with_seed(seed: u64) -> Self {
        Self { map: Some(Box::new(ExtensionsInner::with_seed(seed))) }
    }
    /// Inserts a typed value into this map, returning the previous value of the same type if present.
    #[inline]
    pub fn insert<T: Clone + Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
        let inner = self.map.get_or_insert_with(|| Box::new(ExtensionsInner::new()));
        inner.insert_boxed(TypeId::of::<T>(), Box::new(val)).and_then(|b| b.into_any().downcast::<T>().ok()).map(|b| *b)
    }
    /// Returns a shared reference to the stored value of type `T`, if present.
    #[inline]
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        let inner = self.map.as_deref()?;
        let i = inner.find(TypeId::of::<T>())?;
        inner.entries[i].as_ref()?.1.as_any().downcast_ref::<T>()
    }
    /// Returns a mutable reference to the stored value of type `T`, if present.
    #[inline]
    pub fn get_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
        let inner = self.map.as_deref_mut()?;
        let i = inner.find(TypeId::of::<T>())?;
        inner.entries[i].as_mut()?.1.as_any_mut().downcast_mut::<T>()
    }
    /// Returns a mutable reference to the stored value of type `T`, inserting `value` if absent.
    #[inline]
    pub fn get_or_insert<T: Clone + Send + Sync + 'static>(&mut self, value: T) -> &mut T {
        self.get_or_insert_with(|| value)
    }
    /// Returns a mutable reference to the stored value of type `T`, inserting `f()` if absent.
    #[inline]
    pub fn get_or_insert_with<T: Clone + Send + Sync + 'static, F: FnOnce() -> T>(&mut self, f: F) -> &mut T {
        let inner = self.map.get_or_insert_with(|| Box::new(ExtensionsInner::new()));
        let tid = TypeId::of::<T>();
        let (slot, existed) = inner.prepare_slot(tid);
        if !existed {
            let h = hash_type_id(tid, inner.table.seed);
            inner.table.keys[slot] = h;
            inner.table.len += 1;
            inner.entries[slot] = Some((tid, Box::new(f())));
        }
        // Invariant: `slot` was just matched by exact `TypeId::of::<T>()` or freshly populated with `Box<T>`.
        inner.entries[slot].as_mut().and_then(|(_, v)| v.as_any_mut().downcast_mut::<T>()).expect("Extensions slot matched TypeId::of::<T>()")
    }
    /// Returns a mutable reference to the stored value of type `T`, inserting `T::default()` if absent.
    #[inline]
    pub fn get_or_insert_default<T: Default + Clone + Send + Sync + 'static>(&mut self) -> &mut T {
        self.get_or_insert_with(T::default)
    }
    /// Returns `true` if a value of type `T` is stored in this container.
    #[inline]
    pub fn contains<T: Send + Sync + 'static>(&self) -> bool {
        self.map.as_deref().is_some_and(|inner| inner.find(TypeId::of::<T>()).is_some())
    }
    /// Removes and returns the stored value of type `T`, if present.
    #[inline]
    pub fn remove<T: Send + Sync + 'static>(&mut self) -> Option<T> {
        let inner = self.map.as_deref_mut()?;
        inner.remove_boxed(TypeId::of::<T>()).and_then(|b| b.into_any().downcast::<T>().ok()).map(|b| *b)
    }
    /// Removes all stored extensions while retaining backing table capacity.
    #[inline]
    pub fn clear(&mut self) {
        if let Some(inner) = self.map.as_deref_mut() {
            inner.clear();
        }
    }
    /// Returns `true` if no extension values are stored.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Returns the number of stored extension values.
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.map.as_deref().map_or(0, |inner| inner.table.len)
    }
    /// Moves all extensions from `other` into `self`, overwriting any colliding types.
    pub fn extend(&mut self, other: Self) {
        let Some(other_inner) = other.map else { return };
        if other_inner.table.len == 0 {
            return;
        }
        if self.is_empty() {
            self.map = Some(other_inner);
            return;
        }
        let inner = self.map.get_or_insert_with(|| Box::new(ExtensionsInner::new()));
        for entry in other_inner.entries.into_iter().flatten() {
            let _ = inner.insert_boxed(entry.0, entry.1);
        }
    }
}
