//! Shared internal HTTP/2 and HTTP/3 protocol primitives separated from header/arena storage.
//!
//! Houses RFC 9218 stream priority scheduling (`UrgencyBuckets`, `SlabPriorityScheduler`),
//! stream-table directories and LRU state (`SeededDirectDir`, `BlockedQueue`, `InactiveLruTable`),
//! HPACK/QPACK section/template/tail-value caches (`Lru4`, `Lru4SectionArena`, `TailCacheEntry`,
//! `SecKv`, `EncSecSlot`, `TplBase`, `TemplateSet`, `ValWireTable`), and zero-copy single-pass
//! `HeaderMap` outbound bridging helpers.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};

use crate::{
    _swar::{copy_lower_ascii_swar, has_ascii_upper, hash_bytes_wy},
    arena::{IntMap, IntrusiveKey, IntrusiveLink, IntrusiveList},
    binary_http::should_skip_head_entry,
    codec::{copy_short_inline, eq_bytes_eqlen, push_str_slice, IndexingMode},
    HeaderMap,
};

// ---------------------------------------------------------------------------
// RFC 9218 O(1) Priority Scheduling
// ---------------------------------------------------------------------------

/// 8-bucket (`0..=7`) O(1) RFC 9218 intrusive urgency queue with a non-empty bitmask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UrgencyBuckets<K: IntrusiveKey> {
    buckets: [IntrusiveList<K>; 8],
    mask: u8,
}

impl<K: IntrusiveKey> Default for UrgencyBuckets<K> {
    #[inline(always)]
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<K: IntrusiveKey> UrgencyBuckets<K> {
    /// Empty 8-bucket urgency queue constant.
    pub const EMPTY: Self = Self { buckets: [IntrusiveList::EMPTY; 8], mask: 0 };
    /// Returns the 8-bit non-empty bucket bitmask.
    #[inline(always)]
    pub const fn mask(&self) -> u8 {
        self.mask
    }
    /// Returns the lowest-numbered (highest-priority) non-empty urgency bucket, if any.
    #[inline(always)]
    pub fn highest_urgency(&self) -> Option<usize> {
        (self.mask != 0).then(|| self.mask.trailing_zeros() as usize)
    }
    /// Returns the head key of bucket `u`, if non-empty.
    #[inline(always)]
    pub fn head(&self, u: usize) -> Option<K> {
        self.buckets[u].head()
    }
    /// Returns the tail key of bucket `u`, if non-empty.
    #[inline(always)]
    pub fn tail(&self, u: usize) -> Option<K> {
        self.buckets[u].tail()
    }
    /// Returns the raw tail link handle of bucket `u`.
    #[inline(always)]
    pub const fn tail_link(&self, u: usize) -> K::Link {
        self.buckets[u].tail_link()
    }
    /// Returns the head key of the highest-priority non-empty bucket, if any.
    #[inline(always)]
    pub fn peek_highest(&self) -> Option<K> {
        self.buckets[self.highest_urgency()?].head()
    }
    /// Appends `key` to bucket `u` updating previous tail, sets bit `u`, and returns `key`'s new link.
    #[inline(always)]
    pub fn link_tail<S: ?Sized>(&mut self, u: usize, key: K, store: &mut S, link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) -> IntrusiveLink<K> {
        self.mask |= 1u8 << u;
        self.buckets[u].link_tail(key, store, link_of)
    }
    /// Appends `key` to bucket `u` updating both `key` and previous tail, and sets bit `u`.
    #[inline(always)]
    pub fn push_back<S: ?Sized>(&mut self, u: usize, key: K, store: &mut S, link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
        self.buckets[u].push_back(key, store, link_of);
        self.mask |= 1u8 << u;
    }
    /// Unlinks detached `link` from bucket `u`, clearing bit `u` if empty.
    #[inline(always)]
    pub fn unlink_links<S: ?Sized>(&mut self, u: usize, link: IntrusiveLink<K>, store: &mut S, link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
        if self.buckets[u].unlink_links(link, store, link_of) {
            self.mask &= !(1u8 << u);
        }
    }
    /// Unlinks `key` from bucket `u`, resetting `key`'s link to [`IntrusiveLink::EMPTY`], and clears bit `u` if empty.
    #[inline(always)]
    pub fn unlink<S: ?Sized>(&mut self, u: usize, key: K, store: &mut S, mut link_of: impl FnMut(&mut S, K) -> Option<&mut IntrusiveLink<K>>) {
        if let Some(l) = link_of(store, key) {
            let link = core::mem::replace(l, IntrusiveLink::EMPTY);
            self.unlink_links(u, link, store, link_of);
        }
    }
}

/// Decision returned by a [`SlabPriorityScheduler::drain_pending_recheck`] predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PendingRecheckAction {
    /// Stream is now writable; move it back into its active urgency bucket.
    Unblock,
    /// Stream is still blocked; move it back to the blocked list.
    KeepBlocked,
    /// Stream is no longer tracked; remove it from the scheduler.
    Remove,
}

/// Decision returned by a [`SlabPriorityScheduler::select_next`] predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamSelectAction {
    /// Select this stream as the next candidate (applying incremental round-robin rotation if enabled).
    Select,
    /// Stream is currently flow-control blocked; move it to the blocked list and keep scanning.
    Block,
    /// Stream is closed or has no data; remove it from the scheduler and keep scanning.
    Remove,
}

/// Internal slab node scheduling state (re-exported for formal contract verification).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedState {
    /// Slot is on the intrusive free list.
    Free,
    /// Slot is linked in an active urgency bucket.
    Active,
    /// Slot is linked in the flow-control blocked list.
    Blocked,
    /// Slot is awaiting a writability recheck.
    PendingRecheck,
}

#[derive(Clone, Copy, Debug)]
struct SchedNode<K: Copy> {
    key: K,
    urgency: u8,
    incremental: bool,
    state: SchedState,
    link: IntrusiveLink<u32>,
}

/// Generic slab-backed O(1) RFC 9218 priority scheduler supporting both HTTP/2 (`u32`) and HTTP/3 (`u64`) stream IDs.
#[derive(Clone, Debug)]
pub struct SlabPriorityScheduler<K: Copy + Eq + Into<u64>> {
    nodes: Vec<SchedNode<K>>,
    free_head: u32,
    index: IntMap<u32>,
    buckets: UrgencyBuckets<u32>,
    blocked: IntrusiveList<u32>,
    pending_recheck: IntrusiveList<u32>,
    active_len: usize,
    blocked_len: usize,
}

impl<K: Copy + Eq + Into<u64>> Default for SlabPriorityScheduler<K> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Copy + Eq + Into<u64>> SlabPriorityScheduler<K> {
    #[inline(always)]
    const fn from_index(index: IntMap<u32>) -> Self {
        Self { nodes: Vec::new(), free_head: u32::MAX, index, buckets: UrgencyBuckets::EMPTY, blocked: IntrusiveList::EMPTY, pending_recheck: IntrusiveList::EMPTY, active_len: 0, blocked_len: 0 }
    }
    /// Creates an empty [`SlabPriorityScheduler`] with zero initial heap allocations.
    #[inline]
    pub const fn new() -> Self {
        Self::from_index(IntMap::new())
    }
    /// Creates an empty [`SlabPriorityScheduler`] seeded explicitly with `seed` for stream-ID hashing.
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self::from_index(IntMap::with_seed(seed))
    }
    /// Returns the total number of tracked streams (active + blocked + pending recheck).
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.index.len()
    }
    /// Returns `true` if no streams are currently tracked.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    /// Returns the number of active (schedulable) streams across all urgency buckets.
    #[inline(always)]
    pub const fn active_len(&self) -> usize {
        self.active_len
    }
    /// Returns the number of blocked streams (including those queued for pending recheck).
    #[inline(always)]
    pub const fn blocked_len(&self) -> usize {
        self.blocked_len
    }
    /// Returns `true` if `key` is currently tracked by this scheduler.
    #[inline(always)]
    pub fn contains(&self, key: K) -> bool {
        self.index.contains_key(key.into())
    }
    /// Returns the stored [`crate::ExtensiblePriority`] for `key`, if tracked.
    #[inline]
    pub fn priority(&self, key: K) -> Option<crate::ExtensiblePriority> {
        let &idx = self.index.get(key.into())?;
        let n = self.nodes[idx as usize];
        Some(crate::ExtensiblePriority { urgency: n.urgency, incremental: n.incremental })
    }
    #[inline(always)]
    fn node_link(ns: &mut [SchedNode<K>], k: u32) -> Option<&mut IntrusiveLink<u32>> {
        ns.get_mut(k as usize).map(|n| &mut n.link)
    }
    #[inline(always)]
    fn take_link(&mut self, idx: u32) -> IntrusiveLink<u32> {
        core::mem::replace(&mut self.nodes[idx as usize].link, IntrusiveLink::EMPTY)
    }
    #[inline(always)]
    fn detach_active(&mut self, u: usize, idx: u32) {
        let link = self.take_link(idx);
        self.buckets.unlink_links(u, link, &mut *self.nodes, Self::node_link);
    }
    #[inline(always)]
    fn enqueue_active(&mut self, u: usize, idx: u32) {
        self.nodes[idx as usize].state = SchedState::Active;
        self.buckets.push_back(u, idx, &mut *self.nodes, Self::node_link);
        self.active_len += 1;
    }
    #[inline(always)]
    fn enqueue_blocked(&mut self, idx: u32) {
        self.nodes[idx as usize].state = SchedState::Blocked;
        self.blocked.push_back(idx, &mut *self.nodes, Self::node_link);
        self.blocked_len += 1;
    }
    #[inline(always)]
    fn free_slot(&mut self, idx: u32) {
        let n = &mut self.nodes[idx as usize];
        (n.state, n.link, self.free_head) = (SchedState::Free, IntrusiveLink { prev: u32::MAX, next: self.free_head }, idx);
    }
    #[inline(always)]
    fn detach_and_free_active(&mut self, u: usize, idx: u32, key: K) {
        self.detach_active(u, idx);
        self.active_len -= 1;
        let _ = self.index.remove(key.into());
        self.free_slot(idx);
    }
    /// Inserts `key` with `priority` into its active urgency bucket, or updates its priority if already tracked.
    #[inline]
    pub fn push(&mut self, key: K, priority: crate::ExtensiblePriority) {
        if self.reprioritize(key, priority) {
            return;
        }
        let u = priority.urgency.min(7);
        let reuse = self.free_head != u32::MAX;
        let idx = if reuse {
            let i = self.free_head;
            self.free_head = self.nodes[i as usize].link.next;
            i
        } else {
            self.nodes.len() as u32
        };
        let link = self.buckets.link_tail(u as usize, idx, &mut *self.nodes, Self::node_link);
        let node = SchedNode { key, urgency: u, incremental: priority.incremental, state: SchedState::Active, link };
        if reuse {
            self.nodes[idx as usize] = node;
        } else {
            self.nodes.push(node);
        }
        self.index.insert(key.into(), idx);
        self.active_len += 1;
    }
    /// Updates the priority of an already tracked `key`, returning `true` if `key` was present.
    #[inline]
    pub fn reprioritize(&mut self, key: K, priority: crate::ExtensiblePriority) -> bool {
        let Some(&idx) = self.index.get(key.into()) else {
            return false;
        };
        let u = priority.urgency.min(7);
        let n = self.nodes[idx as usize];
        self.nodes[idx as usize].urgency = u;
        self.nodes[idx as usize].incremental = priority.incremental;
        if n.state == SchedState::Active && n.urgency != u {
            self.detach_active(n.urgency as usize, idx);
            self.buckets.push_back(u as usize, idx, &mut *self.nodes, Self::node_link);
        }
        true
    }
    /// Removes `key` from whichever queue it currently occupies, returning `true` if it was present.
    #[inline]
    pub fn remove(&mut self, key: K) -> bool {
        let Some(idx) = self.index.remove(key.into()) else {
            return false;
        };
        let n = self.nodes[idx as usize];
        let link = self.take_link(idx);
        match n.state {
            SchedState::Active => {
                self.buckets.unlink_links(n.urgency as usize, link, &mut *self.nodes, Self::node_link);
                self.active_len -= 1;
            }
            SchedState::Blocked => {
                self.blocked.unlink_links(link, &mut *self.nodes, Self::node_link);
                self.blocked_len -= 1;
            }
            SchedState::PendingRecheck => {
                self.pending_recheck.unlink_links(link, &mut *self.nodes, Self::node_link);
                self.blocked_len -= 1;
            }
            SchedState::Free => {}
        }
        self.free_slot(idx);
        true
    }
    /// Moves an active `key` into the blocked list, returning `true` if its state changed.
    #[inline]
    pub fn mark_blocked(&mut self, key: K) -> bool {
        let Some(&idx) = self.index.get(key.into()) else {
            return false;
        };
        let n = self.nodes[idx as usize];
        if n.state != SchedState::Active {
            return false;
        }
        self.detach_active(n.urgency as usize, idx);
        self.active_len -= 1;
        self.enqueue_blocked(idx);
        true
    }
    /// Moves a blocked (or pending-recheck) `key` back into its active urgency bucket, returning `true` if its state changed.
    #[inline]
    pub fn mark_unblocked(&mut self, key: K) -> bool {
        let Some(&idx) = self.index.get(key.into()) else {
            return false;
        };
        let n = self.nodes[idx as usize];
        if !matches!(n.state, SchedState::Blocked | SchedState::PendingRecheck) {
            return false;
        }
        let link = self.take_link(idx);
        if n.state == SchedState::Blocked {
            self.blocked.unlink_links(link, &mut *self.nodes, Self::node_link);
        } else {
            self.pending_recheck.unlink_links(link, &mut *self.nodes, Self::node_link);
        }
        self.blocked_len -= 1;
        self.enqueue_active(n.urgency as usize, idx);
        true
    }
    /// Moves all currently blocked streams onto the pending-recheck queue (e.g. after a connection window update).
    #[inline]
    pub fn move_blocked_to_pending_recheck(&mut self) {
        let mut cur = self.blocked.head();
        if cur.is_none() {
            return;
        }
        while let Some(idx) = cur {
            self.nodes[idx as usize].state = SchedState::PendingRecheck;
            cur = u32::from_link(self.nodes[idx as usize].link.next);
        }
        let moved = core::mem::replace(&mut self.blocked, IntrusiveList::EMPTY);
        self.pending_recheck.append_list(moved, &mut *self.nodes, Self::node_link);
    }
    /// Drains all streams in the pending-recheck queue, applying `decide` to unblock, re-block, or remove each stream.
    #[inline]
    pub fn drain_pending_recheck(&mut self, mut decide: impl FnMut(K) -> PendingRecheckAction) {
        while let Some(idx) = self.pending_recheck.head() {
            let n = self.nodes[idx as usize];
            let action = decide(n.key);
            let link = self.take_link(idx);
            self.pending_recheck.unlink_links(link, &mut *self.nodes, Self::node_link);
            match action {
                PendingRecheckAction::Unblock => {
                    self.blocked_len -= 1;
                    self.enqueue_active(n.urgency as usize, idx);
                }
                PendingRecheckAction::KeepBlocked => {
                    self.nodes[idx as usize].state = SchedState::Blocked;
                    self.blocked.push_back(idx, &mut *self.nodes, Self::node_link);
                }
                PendingRecheckAction::Remove => {
                    self.blocked_len -= 1;
                    let _ = self.index.remove(n.key.into());
                    self.free_slot(idx);
                }
            }
        }
    }
    /// Peeks the highest-priority active stream key without rotating incremental buckets.
    #[inline(always)]
    pub fn peek_next(&self) -> Option<K> {
        self.buckets.peek_highest().map(|idx| self.nodes[idx as usize].key)
    }
    #[inline(always)]
    fn rotate_if_incremental(&mut self, u: usize, idx: u32) {
        let n = self.nodes[idx as usize];
        if n.incremental && n.link.next != u32::MAX {
            self.detach_active(u, idx);
            self.buckets.push_back(u, idx, &mut *self.nodes, Self::node_link);
        }
    }
    /// Returns the next active stream key in RFC 9218 priority order, rotating incremental streams round-robin.
    #[inline]
    pub fn next_stream(&mut self) -> Option<K> {
        let u = self.buckets.highest_urgency()?;
        let idx = self.buckets.head(u)?;
        let key = self.nodes[idx as usize].key;
        self.rotate_if_incremental(u, idx);
        Some(key)
    }
    /// Scans active streams in RFC 9218 priority order, passing `(key, stored_priority)` directly from the slab slot to `decide` without redundant `IntMap` probes.
    #[inline]
    pub fn pop_or_rotate_next(&mut self, requeue_if_incremental: bool, mut decide: impl FnMut(K, crate::ExtensiblePriority) -> StreamSelectAction) -> Option<(K, crate::ExtensiblePriority)> {
        loop {
            let u = self.buckets.highest_urgency()?;
            let idx = self.buckets.head(u)?;
            let n = self.nodes[idx as usize];
            let prio = crate::ExtensiblePriority { urgency: n.urgency, incremental: n.incremental };
            match decide(n.key, prio) {
                StreamSelectAction::Select => {
                    if requeue_if_incremental {
                        self.rotate_if_incremental(u, idx);
                    } else {
                        self.detach_and_free_active(u, idx, n.key);
                    }
                    return Some((n.key, prio));
                }
                StreamSelectAction::Block => {
                    self.detach_active(u, idx);
                    self.active_len -= 1;
                    self.enqueue_blocked(idx);
                }
                StreamSelectAction::Remove => self.detach_and_free_active(u, idx, n.key),
            }
        }
    }
    /// Scans active streams in RFC 9218 priority order until `decide` selects a stream or no active streams remain.
    #[inline]
    pub fn select_next(&mut self, mut decide: impl FnMut(K) -> StreamSelectAction) -> Option<K> {
        self.pop_or_rotate_next(true, |k, _| decide(k)).map(|(k, _)| k)
    }
    /// Removes all tracked streams while retaining allocated slab and map capacity.
    #[inline]
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.index.clear();
        (self.free_head, self.buckets, self.blocked, self.pending_recheck, self.active_len, self.blocked_len) = (u32::MAX, UrgencyBuckets::EMPTY, IntrusiveList::EMPTY, IntrusiveList::EMPTY, 0, 0);
    }
}

// ---------------------------------------------------------------------------
// CursorBuf, SeededDirectDir, Cold Box Helpers, BlockedQueue, InactiveLruTable
// ---------------------------------------------------------------------------

/// Reusable byte queue backed by a `Vec<u8>` with a moving read head and lazy compaction.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct CursorBuf {
    buf: Vec<u8>,
    head: usize,
}

impl CursorBuf {
    /// Creates an empty [`CursorBuf`].
    #[inline(always)]
    pub const fn new() -> Self {
        Self { buf: Vec::new(), head: 0 }
    }
    /// Returns the number of unread bytes.
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.buf.len() - self.head
    }
    /// Returns `true` if no unread bytes remain.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.head >= self.buf.len()
    }
    /// Returns the unread byte slice.
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.head..]
    }
    /// Clears all buffered bytes while retaining capacity.
    #[inline]
    pub fn clear(&mut self) {
        self.buf.clear();
        self.head = 0;
    }
    /// Shifts unread bytes to the front of the backing buffer.
    #[inline]
    pub fn compact(&mut self) {
        if self.head > 0 {
            let rem = self.buf.len() - self.head;
            self.buf.copy_within(self.head.., 0);
            self.buf.truncate(rem);
            self.head = 0;
        }
    }
    /// Compacts the buffer if appending `extra` bytes would exceed `max_buf`.
    #[inline]
    pub fn compact_for(&mut self, extra: usize, max_buf: usize) {
        if self.head > 0 && self.buf.len().saturating_add(extra) > max_buf {
            self.compact();
        }
    }
    /// Appends `data` unconditionally.
    #[inline]
    pub fn extend_from_slice(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
    /// Appends `data` if unread length plus `data.len()` stays within `max_buf`; returns `false` on overflow.
    #[inline]
    pub fn try_append(&mut self, data: &[u8], max_buf: usize) -> bool {
        if self.len().saturating_add(data.len()) > max_buf {
            return false;
        }
        self.compact_for(data.len(), max_buf);
        self.buf.extend_from_slice(data);
        true
    }
    /// Returns mutable access to the underlying `Vec<u8>`.
    #[inline]
    pub fn vec_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
    /// Takes all unread bytes as a `Vec<u8>`, resetting the buffer to empty.
    #[inline]
    pub fn take_vec(&mut self) -> Vec<u8> {
        let head = self.head;
        self.head = 0;
        if head == 0 {
            core::mem::take(&mut self.buf)
        } else {
            let out = self.buf[head..].to_vec();
            self.buf.clear();
            out
        }
    }
    /// Advances the read cursor by `n` bytes, compacting when half-empty past 4 KiB.
    #[inline]
    pub fn consume(&mut self, n: usize) {
        let rem = self.len();
        if n >= rem {
            self.clear();
        } else if n > 0 {
            self.head += n;
            if self.head >= 4096 && self.head.saturating_mul(2) >= self.buf.len() {
                self.compact();
            }
        }
    }
}

/// Allocates `f()` on the heap in a cold out-of-line function to keep hot callers' stack frames small.
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn alloc_boxed_cold<T>(f: impl FnOnce() -> T) -> Box<T> {
    Box::new(f())
}

/// Returns a mutable reference to `*slot`, allocating `init()` on the heap in a cold helper if `None`.
#[doc(hidden)]
#[inline(always)]
pub fn get_or_alloc_boxed<T>(slot: &mut Option<Box<T>>, init: impl FnOnce() -> T) -> &mut T {
    match slot {
        Some(v) => v,
        None => slot.insert(alloc_boxed_cold(init)),
    }
}

/// Allocates a boxed slice of `len` clones of `elem` in a cold out-of-line helper.
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn alloc_boxed_slice_cold<T: Clone>(elem: T, len: usize) -> Box<[T]> {
    alloc::vec![elem; len].into_boxed_slice()
}

/// Normalizes a stream-table hash seed so it is always non-zero.
#[doc(hidden)]
#[inline(always)]
pub const fn normalize_stream_seed(seed: u64) -> u64 {
    if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    }
}

/// Derives an odd multiplicative hash factor from a stream-table seed.
#[doc(hidden)]
#[inline(always)]
pub const fn slot_mul_from_seed(seed: u64) -> u64 {
    (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xbf58_476d_1ce4_e5b9) | 1
}

/// Shared direct-mapped directory + collision `IntMap<u32>` for seeded H2/H3 stream tables.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct SeededDirectDir {
    /// Direct-mapped slot directory (`u32::MAX` = empty).
    pub dir: Vec<u32>,
    /// Power-of-2 mask (`dir.len() - 1`).
    pub dir_mask: u32,
    /// Right-shift for Fibonacci-style multiplicative hashing.
    pub dir_shift: u8,
    /// Odd multiplicative hash factor derived from seed.
    pub dir_mul: u32,
    /// Overflow collision map allocated only on direct-directory collision.
    pub index: Option<Box<IntMap<u32>>>,
}

impl SeededDirectDir {
    /// Creates an empty directory seeded with `seed`.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        let dir_mul = ((seed ^ (seed >> 32)) as u32).wrapping_mul(0x9e37_79b1) | 1;
        Self { dir: Vec::new(), dir_mask: 0, dir_shift: 0, dir_mul, index: None }
    }
    /// Computes the direct-mapped bucket index for `sid`.
    #[inline(always)]
    pub const fn dir_index(&self, sid: u32) -> usize {
        ((sid.wrapping_mul(self.dir_mul) >> self.dir_shift) & self.dir_mask) as usize
    }
    /// Returns `true` if the direct directory has been allocated.
    #[inline(always)]
    pub fn is_allocated(&self) -> bool {
        !self.dir.is_empty()
    }
    #[cold]
    #[inline(never)]
    fn insert_collision_cold(&mut self, sid: u32, slot: u32, hash_seed: u64) {
        self.index.get_or_insert_with(|| alloc_boxed_cold(|| IntMap::with_seed(normalize_stream_seed(hash_seed)))).insert(sid as u64, slot);
    }
    /// Removes a colliding `sid` from the overflow index, dropping the map when empty.
    #[cold]
    #[inline(never)]
    pub fn remove_collision_cold(&mut self, old_sid: u32) {
        if let Some(ix) = self.index.as_deref_mut() {
            ix.remove(old_sid as u64);
            if ix.is_empty() {
                self.index = None;
            }
        }
    }
    /// Records `(sid -> slot)` into the direct directory or overflow collision map.
    #[inline(always)]
    pub fn record(&mut self, sid: u32, slot: u32, hash_seed: u64) {
        let di = self.dir_index(sid);
        if self.dir[di] == u32::MAX {
            self.dir[di] = slot;
        } else {
            self.insert_collision_cold(sid, slot, hash_seed);
        }
    }
    /// Looks up `sid` in the direct directory or overflow collision map, validating direct hits via `slot_sid`.
    #[inline(always)]
    pub fn lookup(&self, sid: u32, slot_sid: impl FnOnce(u32) -> u32) -> Option<u32> {
        if !self.dir.is_empty() {
            let s = self.dir[self.dir_index(sid)];
            if s != u32::MAX {
                if slot_sid(s) == sid {
                    return Some(s);
                }
            } else if self.index.is_none() {
                return None;
            }
        }
        self.index.as_deref().and_then(|ix| ix.get(sid as u64).copied())
    }
    /// Removes `(sid -> slot)` from the direct directory or overflow collision map.
    #[inline(always)]
    pub fn remove(&mut self, sid: u32, slot: u32) {
        if !self.dir.is_empty() {
            let di = self.dir_index(sid);
            if self.dir[di] == slot {
                self.dir[di] = u32::MAX;
                return;
            }
        }
        if self.index.is_some() {
            self.remove_collision_cold(sid);
        }
    }
    /// Rebuilds the direct directory to hold `next_len` entries using `for_each_live` yielding `(sid, slot)`.
    #[cold]
    #[inline(never)]
    pub fn rebuild(&mut self, next_len: usize, hash_seed: u64, mut for_each_live: impl FnMut(&mut dyn FnMut(u32, u32))) {
        let cap = next_len.next_power_of_two().max(64);
        self.dir_mask = (cap - 1) as u32;
        self.dir_shift = (32 - cap.trailing_zeros()) as u8;
        self.dir.clear();
        self.dir.resize(cap, u32::MAX);
        if let Some(ix) = self.index.as_deref_mut() {
            ix.clear();
        }
        let mut any_collision = false;
        for_each_live(&mut |sid, slot| {
            let di = self.dir_index(sid);
            if self.dir[di] == u32::MAX {
                self.dir[di] = slot;
            } else {
                self.index.get_or_insert_with(|| alloc_boxed_cold(|| IntMap::with_seed(normalize_stream_seed(hash_seed)))).insert(sid as u64, slot);
                any_collision = true;
            }
        });
        if !any_collision {
            self.index = None;
        }
    }
    /// Clears all directory entries and releases the collision map.
    #[inline]
    pub fn clear(&mut self) {
        self.dir.clear();
        self.dir_mask = 0;
        self.dir_shift = 0;
        self.index = None;
    }
}

/// FIFO queue of blocked stream/push metadata tracking queued trailer count in O(1).
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct BlockedQueue<T> {
    queue: VecDeque<T>,
    trailers_count: u32,
}

impl<T> Default for BlockedQueue<T> {
    fn default() -> Self {
        Self { queue: VecDeque::new(), trailers_count: 0 }
    }
}

impl<T> BlockedQueue<T> {
    /// Pushes `item` to the back of the queue, incrementing the trailer count if `is_trailers`.
    #[inline]
    pub fn push(&mut self, item: T, is_trailers: bool) {
        self.trailers_count += u32::from(is_trailers);
        self.queue.push_back(item);
    }
    /// Pops the front item, decrementing the trailer count if `is_trailers(&item)`.
    #[inline]
    pub fn pop(&mut self, is_trailers: impl FnOnce(&T) -> bool) -> Option<T> {
        let item = self.queue.pop_front()?;
        self.trailers_count -= u32::from(is_trailers(&item));
        Some(item)
    }
    /// Returns `true` if no blocked items are queued.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    /// Returns a mutable reference to the most recently queued item.
    #[inline]
    pub fn back_mut(&mut self) -> Option<&mut T> {
        self.queue.back_mut()
    }
    /// Returns `true` if any trailers are queued or the last queued item satisfies `is_fin`.
    #[inline]
    pub fn closed_or_has_trailers(&self, is_fin: impl FnOnce(&T) -> bool) -> bool {
        self.trailers_count > 0 || self.queue.back().is_some_and(is_fin)
    }
}

/// Trait for compact stream metadata packed into `u16` for [`InactiveLruTable`].
#[doc(hidden)]
pub trait PackedU16: Copy {
    /// Packs `self` into a `u16`.
    fn pack_u16(self) -> u16;
    /// Unpacks `raw` back into `Self`.
    fn unpack_u16(raw: u16) -> Self;
}

impl PackedU16 for crate::ExtensiblePriority {
    #[inline(always)]
    fn pack_u16(self) -> u16 {
        (self.urgency as u16) | ((self.incremental as u16) << 8)
    }
    #[inline(always)]
    fn unpack_u16(raw: u16) -> Self {
        Self { urgency: (raw & 0xff) as u8, incremental: (raw >> 8) != 0 }
    }
}

impl PackedU16 for crate::RequestMethod {
    #[inline(always)]
    fn pack_u16(self) -> u16 {
        match self {
            Self::Other => 0,
            Self::Head => 1,
            Self::Connect => 2,
        }
    }
    #[inline(always)]
    fn unpack_u16(raw: u16) -> Self {
        match raw {
            1 => Self::Head,
            2 => Self::Connect,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct InactiveEntry {
    val: u16,
    in_inactive: bool,
    link: IntrusiveLink<u64>,
}

/// Bounded O(1) stream-metadata table with intrusive LRU eviction of inactive entries.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct InactiveLruTable<T: PackedU16> {
    entries: IntMap<InactiveEntry>,
    inactive: IntrusiveList<u64>,
    _marker: core::marker::PhantomData<T>,
}

impl<T: PackedU16> Default for InactiveLruTable<T> {
    #[inline]
    fn default() -> Self {
        Self::with_seed(crate::_swar::next_intmap_seed())
    }
}

impl<T: PackedU16> InactiveLruTable<T> {
    /// Creates an empty [`InactiveLruTable`] seeded with `seed`.
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self { entries: IntMap::with_seed(seed), inactive: IntrusiveList::EMPTY, _marker: core::marker::PhantomData }
    }
    fn link_mut(m: &mut IntMap<InactiveEntry>, k: u64) -> Option<&mut IntrusiveLink<u64>> {
        m.get_mut(k).map(|e| &mut e.link)
    }
    /// Returns `true` if no entries are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Returns the stored value for `id` or `default` if absent.
    #[inline]
    pub fn get_or(&self, id: u64, default: T) -> T {
        self.entries.get(id).map_or(default, |e| T::unpack_u16(e.val))
    }
    /// Marks `id` inactive (eligible for LRU eviction).
    #[cold]
    #[inline(never)]
    pub fn mark_inactive(&mut self, id: u64) {
        let old_tail = self.inactive.tail_link();
        let Some(e) = self.entries.get_mut(id) else {
            return;
        };
        if e.in_inactive {
            return;
        }
        (e.in_inactive, e.link) = (true, IntrusiveLink { prev: old_tail, next: None });
        let _ = self.inactive.link_tail(id, &mut self.entries, Self::link_mut);
    }
    /// Marks `id` active (pinning it against LRU eviction).
    #[cold]
    #[inline(never)]
    pub fn mark_active(&mut self, id: u64) {
        if !self.entries.is_empty()
            && let Some(e) = self.entries.get_mut(id)
            && e.in_inactive
        {
            e.in_inactive = false;
            let link = core::mem::replace(&mut e.link, IntrusiveLink::EMPTY);
            self.inactive.unlink_links(link, &mut self.entries, Self::link_mut);
        }
    }
    /// Removes `id` from the table and inactive list.
    #[cold]
    #[inline(never)]
    pub fn remove(&mut self, id: u64) {
        if !self.entries.is_empty()
            && let Some(e) = self.entries.remove(id)
            && e.in_inactive
        {
            self.inactive.unlink_links(e.link, &mut self.entries, Self::link_mut);
        }
    }
    /// Records `(id -> val)` respecting `cap` via inactive LRU eviction.
    #[cold]
    #[inline(never)]
    pub fn record(&mut self, id: u64, val: T, override_existing: bool, is_active: bool, cap: usize) {
        let raw = val.pack_u16();
        if let Some(e) = self.entries.get_mut(id) {
            if override_existing {
                e.val = raw;
            }
            return;
        }
        if self.entries.len() >= cap {
            let Some(evict_id) = self.inactive.head() else {
                return;
            };
            self.remove(evict_id);
        }
        self.entries.insert(id, InactiveEntry { val: raw, in_inactive: false, link: IntrusiveLink::EMPTY });
        if !is_active {
            self.mark_inactive(id);
        }
    }
}

// ---------------------------------------------------------------------------
// 4-Way LRU Section Arena & SWAR / Bounded-Eq / Tail-Cache Helpers
// ---------------------------------------------------------------------------

/// Compact 4-way LRU ordering state.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct Lru4([u8; 4]);

impl Lru4 {
    /// Initial 4-way order `[0, 1, 2, 3]`.
    pub const INIT: Self = Self([0, 1, 2, 3]);
    /// Returns the way index at LRU rank `ord`.
    #[inline(always)]
    pub const fn slot(self, ord: usize) -> usize {
        (self.0[ord] & 3) as usize
    }
    /// Returns the least-recently-used way index.
    #[inline(always)]
    pub const fn victim(self) -> usize {
        (self.0[3] & 3) as usize
    }
    /// Promotes the entry at rank `ord` to most-recently-used.
    #[inline(always)]
    pub fn promote(&mut self, ord: usize) {
        if ord > 0 {
            self.0[..=ord].rotate_right(1);
        }
    }
    /// Promotes the victim entry (rank 3) to most-recently-used.
    #[inline(always)]
    pub fn promote_victim(&mut self) {
        self.0.rotate_right(1);
    }
}

/// Slot descriptor for [`Lru4SectionArena`].
#[doc(hidden)]
pub trait Lru4ArenaSlot: Copy {
    /// Empty/invalid slot value.
    const EMPTY: Self;
    /// Returns `true` if this slot holds a live entry.
    fn is_live(&self) -> bool;
    /// Marks this slot invalid.
    fn invalidate(&mut self);
    /// Returns `(offset, length)` in the byte arena.
    fn buf_span(&self) -> (usize, usize);
    /// Returns `(offset, length)` in the auxiliary arena.
    fn aux_span(&self) -> (usize, usize);
    /// Updates the byte arena offset after compaction.
    fn set_buf_off(&mut self, new_off: usize);
    /// Updates the auxiliary arena offset after compaction.
    fn set_aux_off(&mut self, new_off: usize);
}

#[derive(Clone, Copy, Debug)]
struct ArenaSpan {
    off: u32,
    len: u16,
    idx: u8,
}

impl ArenaSpan {
    const EMPTY: Self = Self { off: 0, len: 0, idx: 0 };
}

#[cold]
#[inline(never)]
fn compact_vec_in_place<T: Copy>(buf: &mut Vec<T>, spans: &mut [ArenaSpan]) {
    let n = spans.len();
    for i in 1..n {
        let cur = spans[i];
        let mut j = i;
        while j > 0 && spans[j - 1].off > cur.off {
            spans[j] = spans[j - 1];
            j -= 1;
        }
        spans[j] = cur;
    }
    let mut write_pos = 0usize;
    for span in spans.iter_mut() {
        let (off, len) = (span.off as usize, span.len as usize);
        if off != write_pos {
            buf.copy_within(off..off + len, write_pos);
        }
        span.off = write_pos as u32;
        write_pos += len;
    }
    buf.truncate(write_pos);
}

/// 4-way set-associative section cache backed by compacting byte and auxiliary arenas.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct Lru4SectionArena<S: Lru4ArenaSlot, A: Copy, const SETS: usize, const SLOTS: usize> {
    /// Per-set 4-way LRU orderings.
    pub orders: [Lru4; SETS],
    /// Per-slot 16-bit signature tags (`0` = empty/invalid, `(sig as u16) | 1` = live).
    pub tags: [u16; SLOTS],
    /// Heap-allocated slot table of length `SLOTS`.
    pub slots: Box<[S; SLOTS]>,
    /// Auxiliary metadata pool.
    pub aux: Vec<A>,
    /// Byte payload pool.
    pub buf: Vec<u8>,
}

impl<S: Lru4ArenaSlot, A: Copy, const SETS: usize, const SLOTS: usize> Lru4SectionArena<S, A, SETS, SLOTS> {
    /// Allocates an empty arena with `SLOTS` invalid slots.
    #[cold]
    #[inline(never)]
    pub fn new() -> Self {
        const {
            assert!(SETS > 0 && SETS.is_power_of_two());
            assert!(SLOTS == SETS * 4);
            assert!(SLOTS <= u8::MAX as usize);
        }
        #[cold]
        #[inline(never)]
        fn fallback<S: Lru4ArenaSlot, const SLOTS: usize>() -> Box<[S; SLOTS]> {
            Box::new([S::EMPTY; SLOTS])
        }
        let slots = alloc::vec![S::EMPTY; SLOTS].into_boxed_slice().try_into().unwrap_or_else(|_| fallback());
        Self { orders: [Lru4::INIT; SETS], tags: [0; SLOTS], slots, aux: Vec::new(), buf: Vec::new() }
    }
    /// Computes the set index from a 64-bit signature.
    #[inline(always)]
    pub const fn set_of(sig: u64) -> usize {
        ((sig >> 4) as usize) & (SETS - 1)
    }
    /// Computes the non-zero 16-bit tag from a 64-bit signature.
    #[inline(always)]
    pub const fn tag_of(sig: u64) -> u16 {
        (sig as u16) | 1
    }
    /// Returns `true` if any of the 4 ways in `set` holds `tag` using a single 64-bit SWAR word probe.
    #[inline(always)]
    pub fn has_tag_in_set(&self, set: usize, tag: u16) -> bool {
        let base = (set & (SETS - 1)) * 4;
        let wt = &self.tags[base..base + 4];
        let w = (wt[0] as u64) | ((wt[1] as u64) << 16) | ((wt[2] as u64) << 32) | ((wt[3] as u64) << 48);
        swar_match_u16x4(w, tag) != 0
    }
    /// Returns the flat slot index for `(set, ord)`.
    #[inline(always)]
    pub fn slot_idx(&self, set: usize, ord: usize) -> usize {
        let set = set & (SETS - 1);
        set * 4 + self.orders[set].slot(ord)
    }
    /// Returns the victim slot index for `set`.
    #[inline(always)]
    pub fn victim_idx(&self, set: usize) -> usize {
        let set = set & (SETS - 1);
        set * 4 + self.orders[set].victim()
    }
    /// Promotes `ord` in `set` to MRU.
    #[inline(always)]
    pub fn promote(&mut self, set: usize, ord: usize) {
        self.orders[set & (SETS - 1)].promote(ord);
    }
    /// Promotes the victim way in `set` to MRU.
    #[inline(always)]
    pub fn promote_victim(&mut self, set: usize) {
        self.orders[set & (SETS - 1)].promote_victim();
    }
    /// Records the signature tag for slot `idx`.
    #[inline(always)]
    pub fn set_tag(&mut self, idx: usize, sig: u64) {
        self.tags[idx & (SLOTS - 1)] = Self::tag_of(sig);
    }
    /// Probes the 4-way set for `sig` in MRU order, returning `(set, ord, idx)` on the first matching slot.
    #[inline(always)]
    pub fn probe_set(&self, sig: u64, mut matches: impl FnMut(usize, &S, &[u8], &[A]) -> bool) -> Option<(usize, usize, usize)> {
        let (set, tag) = (Self::set_of(sig), Self::tag_of(sig));
        if !self.has_tag_in_set(set, tag) {
            return None;
        }
        for ord in 0..4 {
            let idx = self.slot_idx(set, ord) & (SLOTS - 1);
            if self.tags[idx] != tag {
                continue;
            }
            if matches(idx, &self.slots[idx], &self.buf, &self.aux) {
                return Some((set, ord, idx));
            }
        }
        None
    }
    /// Probes the 4-way set for `sig`, promoting the matching way to MRU and returning its flat slot index.
    #[inline(always)]
    pub fn probe_set_promote(&mut self, sig: u64, matches: impl FnMut(usize, &S, &[u8], &[A]) -> bool) -> Option<usize> {
        let (set, ord, idx) = self.probe_set(sig, matches)?;
        self.promote(set, ord);
        Some(idx)
    }
    /// Invalidates all slots, zeroes all tags, clears `buf`/`aux`, and optionally resets LRU orders.
    #[inline]
    pub fn clear_all(&mut self, reset_orders: bool) {
        for s in self.slots.iter_mut() {
            s.invalidate();
        }
        self.tags.fill(0);
        self.buf.clear();
        self.aux.clear();
        if reset_orders {
            self.orders = [Lru4::INIT; SETS];
        }
    }
    /// Compacts `buf` and `aux` in place, excluding `victim` and clearing tags of dead slots.
    #[cold]
    #[inline(never)]
    pub fn compact_excluding(&mut self, victim: usize) {
        let mut buf_spans = [ArenaSpan::EMPTY; SLOTS];
        let mut aux_spans = [ArenaSpan::EMPTY; SLOTS];
        let mut live = 0usize;
        for (idx, s) in self.slots.iter_mut().enumerate() {
            if idx == victim || !s.is_live() {
                s.invalidate();
                self.tags[idx] = 0;
                continue;
            }
            let (bo, bl) = s.buf_span();
            let (ao, al) = s.aux_span();
            buf_spans[live] = ArenaSpan { off: bo as u32, len: bl as u16, idx: idx as u8 };
            aux_spans[live] = ArenaSpan { off: ao as u32, len: al as u16, idx: idx as u8 };
            live += 1;
        }
        compact_vec_in_place(&mut self.buf, &mut buf_spans[..live]);
        compact_vec_in_place(&mut self.aux, &mut aux_spans[..live]);
        for (bsp, asp) in buf_spans[..live].iter().zip(&aux_spans[..live]) {
            self.slots[bsp.idx as usize].set_buf_off(bsp.off as usize);
            self.slots[asp.idx as usize].set_aux_off(asp.off as usize);
        }
    }
    /// Ensures `need_bytes` and `need_aux` fit within `max_bytes`/`max_aux`, compacting if needed.
    #[inline(always)]
    pub fn ensure_space(&mut self, victim: usize, need_bytes: usize, need_aux: usize, max_bytes: usize, max_aux: usize) -> bool {
        if self.buf.len().saturating_add(need_bytes) > max_bytes || self.aux.len().saturating_add(need_aux) > max_aux {
            self.compact_excluding(victim);
            if self.buf.len().saturating_add(need_bytes) > max_bytes || self.aux.len().saturating_add(need_aux) > max_aux {
                return false;
            }
        }
        true
    }
}

impl<S: Lru4ArenaSlot, A: Copy, const SETS: usize, const SLOTS: usize> Default for Lru4SectionArena<S, A, SETS, SLOTS> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

pub use crate::codec::eq_diff_eqlen;

/// SWAR 4x16-bit equality mask returning bit 15 set in each matching 16-bit lane.
#[doc(hidden)]
#[inline(always)]
pub const fn swar_match_u16x4(word: u64, tag: u16) -> u64 {
    let diff = word ^ (tag as u64).wrapping_mul(0x0001_0001_0001_0001);
    !((diff & 0x7fff_7fff_7fff_7fff).wrapping_add(0x7fff_7fff_7fff_7fff) | diff) & 0x8000_8000_8000_8000
}

/// Sets lane `way` (`0..4`) of a 4x16-bit SWAR tag word to `tag`.
#[doc(hidden)]
#[inline(always)]
pub fn swar_set_u16x4(word: &mut u64, way: usize, tag: u16) {
    let shift = way * 16;
    *word = (*word & !(0xffffu64 << shift)) | ((tag as u64) << shift);
}

#[inline(always)]
fn eq_chunks_diff<const N: usize>(a: &[u8], b: &[u8]) -> u64 {
    let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<N>(), b.first_chunk::<N>(), a.last_chunk::<N>(), b.last_chunk::<N>()) else {
        return 1;
    };
    if N >= 16 {
        let (mut d0, mut d1) = (0u128, 0u128);
        for (ca, cb) in la.as_chunks::<16>().0.iter().zip(lb.as_chunks::<16>().0) {
            d0 |= u128::from_ne_bytes(*ca) ^ u128::from_ne_bytes(*cb);
        }
        for (ca, cb) in fa.as_chunks::<16>().0.iter().zip(fb.as_chunks::<16>().0) {
            d1 |= u128::from_ne_bytes(*ca) ^ u128::from_ne_bytes(*cb);
        }
        return ((d0 | d1) as u64) | (((d0 | d1) >> 64) as u64);
    }
    let mut diff = 0u64;
    for (ca, cb) in la.as_chunks::<8>().0.iter().zip(lb.as_chunks::<8>().0) {
        diff |= u64::from_ne_bytes(*ca) ^ u64::from_ne_bytes(*cb);
    }
    for (ca, cb) in fa.as_chunks::<8>().0.iter().zip(fb.as_chunks::<8>().0) {
        diff |= u64::from_ne_bytes(*ca) ^ u64::from_ne_bytes(*cb);
    }
    diff
}

/// Branchless bounded-length slice diff returning `0` iff equal.
#[doc(hidden)]
#[inline(always)]
pub fn eq_bounded_diff<const MIN: usize, const MAX: usize>(a: &[u8], b: &[u8]) -> u64 {
    let n = a.len();
    if MAX <= 16 || n <= 16 {
        if MIN >= 8 || n >= 8 {
            eq_chunks_diff::<8>(a, b)
        } else if MIN >= 4 || n >= 4 {
            let (Some(fa), Some(fb), Some(la), Some(lb)) = (a.first_chunk::<4>(), b.first_chunk::<4>(), a.last_chunk::<4>(), b.last_chunk::<4>()) else {
                return 1;
            };
            ((u32::from_ne_bytes(*fa) ^ u32::from_ne_bytes(*fb)) | (u32::from_ne_bytes(*la) ^ u32::from_ne_bytes(*lb))) as u64
        } else if n != 0 {
            ((a[0] ^ b[0]) | (a[n >> 1] ^ b[n >> 1]) | (a[n - 1] ^ b[n - 1])) as u64
        } else {
            0
        }
    } else if MAX <= 32 || n <= 32 {
        eq_chunks_diff::<16>(a, b)
    } else if MAX <= 64 || n <= 64 {
        eq_chunks_diff::<32>(a, b)
    } else if MAX <= 128 || n <= 128 {
        eq_chunks_diff::<64>(a, b)
    } else {
        u64::from(!eq_bytes_eqlen(a, b))
    }
}

/// Branchless bounded-length slice equality check.
#[doc(hidden)]
#[inline(always)]
pub fn eq_bounded<const MIN: usize, const MAX: usize>(a: &[u8], b: &[u8]) -> bool {
    eq_bounded_diff::<MIN, MAX>(a, b) == 0
}

#[cold]
#[inline(never)]
fn hash_tail_short(input: &[u8], seed: u64) -> u64 {
    hash_bytes_wy::<false>(input, seed)
}

/// Fast 64-bit hash for tail-value cache lookups (uses first+last 8 bytes when `len >= 8`).
#[doc(hidden)]
#[inline(always)]
pub fn fast_tail_hash(input: &[u8], seed: u64) -> u64 {
    if let (Some(f), Some(l)) = (input.first_chunk::<8>(), input.last_chunk::<8>()) {
        (u64::from_ne_bytes(*f) ^ u64::from_ne_bytes(*l).rotate_left(17) ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15)
    } else {
        hash_tail_short(input, seed | 1)
    }
}

/// Shared 64-byte-aligned 4-probe tail-value cache slot for HPACK and QPACK codecs.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
#[repr(C, align(64))]
pub struct TailCacheEntry<const K: usize, const V: usize> {
    tag: u16,
    val_len: u8,
    flags: u8,
    key: [u8; K],
    val: [u8; V],
}

impl<const K: usize, const V: usize> TailCacheEntry<K, V> {
    /// Empty slot constant.
    pub const EMPTY: Self = Self { tag: 0, val_len: 0, flags: 0, key: [0; K], val: [0; V] };
    /// Returns the fixed-size value buffer copy for zero-borrow hot-path copying.
    #[inline(always)]
    pub const fn val_buf(&self) -> [u8; V] {
        self.val
    }
    /// Looks up `(idx0, tag, key)` in a `SLOTS`-sized power-of-2 table, returning `(entry, val_len, flags)`.
    #[inline(always)]
    pub fn lookup_entry<'a, const SLOTS: usize>(table: &'a [Self], idx0: usize, tag: u16, key: &[u8]) -> Option<(&'a Self, usize, u8)> {
        let kl = key.len();
        for p in 0..4 {
            let e = &table[(idx0 + p) & (SLOTS - 1)];
            if e.tag == tag && eq_bounded::<0, K>(&e.key[..kl], key) {
                return Some((e, e.val_len as usize, e.flags));
            }
            if e.tag == 0 {
                break;
            }
        }
        None
    }
    /// Looks up `(idx0, tag, key)` in a `SLOTS`-sized power-of-2 table, returning `(val, flags)`.
    #[inline(always)]
    pub fn lookup_with_flags<'a, const SLOTS: usize>(table: &'a [Self], idx0: usize, tag: u16, key: &[u8]) -> Option<(&'a [u8], u8)> {
        Self::lookup_entry::<SLOTS>(table, idx0, tag, key).map(|(e, vl, fl)| (&e.val[..vl], fl))
    }
    /// Looks up `(idx0, tag, key)` in a `SLOTS`-sized power-of-2 table.
    #[inline(always)]
    pub fn lookup<'a, const SLOTS: usize>(table: &'a [Self], idx0: usize, tag: u16, key: &[u8]) -> Option<&'a [u8]> {
        Self::lookup_with_flags::<SLOTS>(table, idx0, tag, key).map(|(v, _)| v)
    }
    /// Inserts `(key -> val, flags)` into a lazily-allocated `SLOTS`-sized table.
    #[cold]
    #[inline(never)]
    pub fn insert_with_flags<const SLOTS: usize>(slot: &mut Option<Box<[Self]>>, idx0: usize, tag: u16, key: &[u8], val: &[u8], flags: u8) {
        let table = slot.get_or_insert_with(|| alloc_boxed_slice_cold(Self::EMPTY, SLOTS));
        let mut dst = idx0 & (SLOTS - 1);
        for p in 0..4 {
            let i = (idx0 + p) & (SLOTS - 1);
            if table[i].tag == 0 {
                dst = i;
                break;
            }
        }
        let e = &mut table[dst];
        e.tag = tag;
        e.val_len = val.len() as u8;
        e.flags = flags;
        e.key[..key.len()].copy_from_slice(key);
        e.val[..val.len()].copy_from_slice(val);
    }
    /// Inserts `(key -> val)` with `flags = 0` into a lazily-allocated `SLOTS`-sized table.
    #[cold]
    #[inline(never)]
    pub fn insert<const SLOTS: usize>(slot: &mut Option<Box<[Self]>>, idx0: usize, tag: u16, key: &[u8], val: &[u8]) {
        Self::insert_with_flags::<SLOTS>(slot, idx0, tag, key, val, 0);
    }
}

/// 2-hit recent-signature filter for admission into HPACK/QPACK section caches.
#[doc(hidden)]
#[inline(always)]
pub fn check_or_insert_recent<const N: usize>(table: &mut [u16; N], sig: u64) -> bool {
    let idx = ((sig >> 12) as usize) & (N - 1);
    let tag = (sig as u16) | 1;
    let seen = table[idx] == tag;
    table[idx] = tag;
    seen
}

// ---------------------------------------------------------------------------
// Shared QPACK/HPACK Section, Template & Value-Wire Cache Primitives
// ---------------------------------------------------------------------------

/// Maximum headers cached in a [`SecKv`] template block.
#[doc(hidden)]
pub const SEC_KV_HDR_MAX: usize = 24;
/// Maximum header name length stored in [`SecKv`].
#[doc(hidden)]
pub const SEC_KV_NAME_MAX: usize = 24;
/// Maximum header value length stored in [`SecKv`].
#[doc(hidden)]
pub const SEC_KV_VAL_MAX: usize = 192;
/// Total byte capacity of a [`SecKv`] backing buffer.
#[doc(hidden)]
pub const SEC_KV_USABLE: usize = 512;
/// Maximum literal header name length cached in a [`TplBase`].
#[doc(hidden)]
pub const LIT_NAME_MAX: usize = 24;
/// Maximum encoded wire length of a variable header name in [`TplBase`].
#[doc(hidden)]
pub const LIT_NAME_WIRE_MAX: usize = 28;
/// Maximum headers supported by the stack-packed outbound `HeaderMap` bridge and section caches.
#[doc(hidden)]
pub const ENC_SEC_HDR_MAX: usize = 32;
/// Maximum total KV bytes cached in an [`EncSecSlot`].
#[doc(hidden)]
pub const ENC_SEC_KV_MAX: usize = 4096;
/// Number of template slots in a [`TemplateSet`].
#[doc(hidden)]
pub const TPL_SLOTS: usize = 4;
/// Number of sets in a [`ValWireTable`].
#[doc(hidden)]
pub const VAL_WIRE_SETS: usize = 64;
/// Number of ways per set in a [`ValWireTable`].
#[doc(hidden)]
pub const VAL_WIRE_WAYS: usize = 4;
/// Maximum unencoded value length cached in a [`ValWireSlot`].
#[doc(hidden)]
pub const VAL_WIRE_MAX: usize = 30;
/// Maximum wire-encoded value length cached in a [`ValWireSlot`].
#[doc(hidden)]
pub const VAL_WIRE_ENC_MAX: usize = 31;

/// Compact key/value storage for cached header-section templates.
#[doc(hidden)]
#[repr(C)]
#[derive(Clone, Debug)]
pub struct SecKv {
    /// `(offset, name_len, value_len)` metadata per cached header.
    pub meta: [(u16, u8, u8); SEC_KV_HDR_MAX],
    /// Contiguous backing byte slab.
    pub bytes: Box<[u8]>,
}

/// Extra per-slot metadata stored inside an [`EncSecSlot`].
#[doc(hidden)]
pub trait EncSlotExtra: Copy {
    /// Empty/default metadata constant.
    const EMPTY: Self;
}

/// Cached encoded header-section slot stored inside an [`Lru4SectionArena`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct EncSecSlot<E: EncSlotExtra> {
    /// 64-bit section signature.
    pub sig: u64,
    /// Byte offset of packed KV data in the arena buffer.
    pub kv_off: u32,
    /// Byte offset of framed/unframed wire output in the arena buffer.
    pub wire_off: u32,
    /// Offset of `u32` header-length metadata entries in the auxiliary arena.
    pub meta_off: u16,
    /// Wire payload length (excluding optional frame prefix).
    pub wire_len: u16,
    /// Number of headers in this section.
    pub hdr_len: u8,
    /// Length of prepended frame header prefix (`0..=3`).
    pub hdr_pfx_len: u8,
    /// Whether this slot holds a valid entry.
    pub valid: bool,
    /// Protocol-specific slot metadata.
    pub extra: E,
}

impl<E: EncSlotExtra> EncSecSlot<E> {
    /// Empty slot constant.
    pub const EMPTY: Self = Self { sig: 0, kv_off: 0, wire_off: 0, meta_off: 0, wire_len: 0, hdr_len: 0, hdr_pfx_len: 0, valid: false, extra: E::EMPTY };
}

impl<E: EncSlotExtra> Lru4ArenaSlot for EncSecSlot<E> {
    const EMPTY: Self = Self::EMPTY;
    #[inline(always)]
    fn is_live(&self) -> bool {
        self.valid
    }
    #[inline(always)]
    fn invalidate(&mut self) {
        self.valid = false;
    }
    #[inline(always)]
    fn buf_span(&self) -> (usize, usize) {
        (self.kv_off as usize, (self.wire_off as usize).saturating_sub(self.kv_off as usize) + (self.hdr_pfx_len as usize) + (self.wire_len as usize))
    }
    #[inline(always)]
    fn aux_span(&self) -> (usize, usize) {
        (self.meta_off as usize, self.hdr_len as usize)
    }
    #[inline(always)]
    fn set_buf_off(&mut self, new_off: usize) {
        let kv_len = self.wire_off.saturating_sub(self.kv_off);
        self.kv_off = new_off as u32;
        self.wire_off = (new_off as u32) + kv_len;
    }
    #[inline(always)]
    fn set_aux_off(&mut self, new_off: usize) {
        self.meta_off = new_off as u16;
    }
}

/// Checks whether the packed KV data in `buf`/`kv_meta` matches `headers`.
#[doc(hidden)]
#[inline(always)]
pub fn pooled_kv_matches(buf: &[u8], kv_meta: &[u32], (kv_off, wire_off, meta_off): (usize, usize, usize), headers: &[(&[u8], &[u8])]) -> bool {
    let Some(mut rest) = buf.get(kv_off..wire_off) else {
        return false;
    };
    let Some(metas) = kv_meta.get(meta_off..meta_off + headers.len()) else {
        return false;
    };
    if let (Some(&lm), Some(&(ln, lv))) = (metas.last(), headers.last()) {
        let (lo, lnlu, lvlu) = ((lm >> 20) as usize, ((lm >> 12) & 0xff) as usize, (lm & 0xfff) as usize);
        if ((ln.len() ^ lnlu) | (lv.len() ^ lvlu)) != 0 {
            return false;
        }
        let Some(lpair) = rest.get(lo..lo + lnlu + lvlu) else {
            return false;
        };
        let (lsn, lsv) = lpair.split_at(lnlu);
        if (eq_diff_eqlen::<false>(lsn, ln) | eq_diff_eqlen::<true>(lsv, lv)) != 0 {
            return false;
        }
        rest = &rest[..lo];
    }
    let mut diff = 0u64;
    for (&m, &(name, val)) in metas[..metas.len().saturating_sub(1)].iter().zip(headers) {
        let (nlu, vlu) = (((m >> 12) & 0xff) as usize, (m & 0xfff) as usize);
        if ((name.len() ^ nlu) | (val.len() ^ vlu)) != 0 {
            return false;
        }
        let Some((pair, next)) = rest.split_at_checked(nlu + vlu) else {
            return false;
        };
        rest = next;
        let (sn, sv) = pair.split_at(nlu);
        diff |= eq_diff_eqlen::<false>(sn, name) | eq_diff_eqlen::<true>(sv, val);
    }
    diff == 0
}

/// Prepends an HTTP/3 `HEADERS` (`0x01`) frame prefix (2B or 3B) immediately before `payload_start`.
#[doc(hidden)]
#[inline(always)]
pub fn prepend_headers_prefix(buf: &mut [u8], payload_start: usize, len: usize) -> usize {
    if len <= 63 {
        (buf[payload_start - 2], buf[payload_start - 1]) = (0x01, len as u8);
        payload_start - 2
    } else {
        let b = ((len as u16) | 0x4000).to_be_bytes();
        (buf[payload_start - 3], buf[payload_start - 2], buf[payload_start - 1]) = (0x01, b[0], b[1]);
        payload_start - 3
    }
}

/// Validates KV and wire sizes for [`EncSecSlot`] insertion, returning `(total_bytes, hdr_prefix, hdr_prefix_len)`.
#[doc(hidden)]
#[cold]
#[inline(never)]
pub fn validate_enc_sec_kv(headers: &[(&[u8], &[u8])], wire: &[u8], max_wire: usize) -> Option<(usize, [u8; 3], usize)> {
    if headers.is_empty() || headers.len() > ENC_SEC_HDR_MAX || wire.len() < 2 || wire.len() > max_wire {
        return None;
    }
    let mut kv_len = 0usize;
    for &(n, v) in headers {
        if n.len() > 255 || v.len() > 4095 {
            return None;
        }
        kv_len = kv_len.saturating_add(n.len()).saturating_add(v.len());
        if kv_len > ENC_SEC_KV_MAX {
            return None;
        }
    }
    let mut hdr = [0u8; 3];
    let hs = 3 - prepend_headers_prefix(&mut hdr, 3, wire.len());
    hdr.copy_within(3 - hs..3, 0);
    Some((kv_len + hs + wire.len(), hdr, hs))
}

/// Extension methods on [`Lru4SectionArena`] for [`EncSecSlot`] caches.
#[doc(hidden)]
pub trait EncSecArenaExt<E: EncSlotExtra> {
    /// Returns `true` if `slot`'s packed KV data matches `headers`.
    fn kv_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])]) -> bool;
    /// Returns the cached wire slice (with or without prepended frame header).
    fn wire_slice(&self, slot: &EncSecSlot<E>, framed: bool) -> &[u8];
    /// Returns `true` if `slot` is live, matches `headers`, and satisfies `extra_ok`.
    fn slot_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])], extra_ok: impl FnOnce(&E) -> bool) -> bool;
    /// Packs `headers` + `wire_info` + `extra` into `victim` slot, compacting if needed.
    fn pack_enc_slot(&mut self, loc_sig: (usize, usize, Option<usize>, u64), headers: &[(&[u8], &[u8])], wire_info: (&[u8; 3], usize, &[u8]), extra: E, limits: (usize, usize, usize)) -> bool;
}

impl<E: EncSlotExtra, const SETS: usize, const SLOTS: usize> EncSecArenaExt<E> for Lru4SectionArena<EncSecSlot<E>, u32, SETS, SLOTS> {
    #[inline(always)]
    fn kv_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])]) -> bool {
        pooled_kv_matches(&self.buf, &self.aux, (slot.kv_off as usize, slot.wire_off as usize, slot.meta_off as usize), headers)
    }
    #[inline(always)]
    fn slot_matches(&self, slot: &EncSecSlot<E>, headers: &[(&[u8], &[u8])], extra_ok: impl FnOnce(&E) -> bool) -> bool {
        slot.valid && (slot.hdr_len as usize) == headers.len() && extra_ok(&slot.extra) && self.kv_matches(slot, headers)
    }
    #[inline(always)]
    fn wire_slice(&self, slot: &EncSecSlot<E>, framed: bool) -> &[u8] {
        let w0 = slot.wire_off as usize;
        if framed {
            &self.buf[w0..w0 + (slot.hdr_pfx_len as usize) + (slot.wire_len as usize)]
        } else {
            let start = w0 + (slot.hdr_pfx_len as usize);
            &self.buf[start..start + (slot.wire_len as usize)]
        }
    }
    #[cold]
    #[inline(never)]
    fn pack_enc_slot(
        &mut self, (set, victim, existing_ord, sig): (usize, usize, Option<usize>, u64), headers: &[(&[u8], &[u8])], (hdr, hs, wire): (&[u8; 3], usize, &[u8]), extra: E,
        (need_bytes, max_pool, max_meta): (usize, usize, usize),
    ) -> bool {
        if !self.ensure_space(victim, need_bytes, headers.len(), max_pool, max_meta) {
            return false;
        }
        let (meta_off, kv_off) = (self.aux.len() as u16, self.buf.len() as u32);
        let mut rel = 0usize;
        for &(n, v) in headers {
            self.aux.push(((rel as u32) << 20) | ((n.len() as u32) << 12) | (v.len() as u32));
            self.buf.extend_from_slice(n);
            self.buf.extend_from_slice(v);
            rel += n.len() + v.len();
        }
        let wire_off = self.buf.len() as u32;
        self.buf.extend_from_slice(&hdr[..hs]);
        self.buf.extend_from_slice(wire);
        self.slots[victim] = EncSecSlot { sig, kv_off, wire_off, meta_off, wire_len: wire.len() as u16, hdr_len: headers.len() as u8, hdr_pfx_len: hs as u8, valid: true, extra };
        if let Some(ord) = existing_ord {
            self.promote(set, ord);
        } else {
            self.promote_victim(set);
        }
        self.set_tag(victim, sig);
        true
    }
}

/// Stores `pfx` and `sfx` header pairs into `kv`.
#[doc(hidden)]
#[inline(always)]
pub fn store_kv_split(kv: &mut SecKv, pfx: &[(&[u8], &[u8])], sfx: &[(&[u8], &[u8])]) -> bool {
    if pfx.len() + sfx.len() > SEC_KV_HDR_MAX {
        return false;
    }
    let mut off = 0usize;
    for (m, &(n, v)) in kv.meta.iter_mut().zip(pfx.iter().chain(sfx.iter())) {
        if n.len().wrapping_sub(1) >= SEC_KV_NAME_MAX || v.len().wrapping_sub(1) >= SEC_KV_VAL_MAX || off + n.len() + v.len() > SEC_KV_USABLE {
            return false;
        }
        *m = (off as u16, n.len() as u8, v.len() as u8);
        kv.bytes[off..off + n.len()].copy_from_slice(n);
        off += n.len();
        kv.bytes[off..off + v.len()].copy_from_slice(v);
        off += v.len();
    }
    true
}

/// Returns `true` if `kv` matches `headers` starting at index `start_idx`.
#[doc(hidden)]
#[inline(always)]
pub fn kv_matches_at(kv: &SecKv, start_idx: usize, headers: &[(&[u8], &[u8])]) -> bool {
    let Some(metas) = kv.meta.get(start_idx..start_idx + headers.len()) else {
        return false;
    };
    let mut diff = 0u64;
    for (&(o, nlu, vlu), &(name, value)) in metas.iter().zip(headers) {
        let (o, nlu, vlu) = (o as usize, nlu as usize, vlu as usize);
        if ((name.len() ^ nlu) | (value.len() ^ vlu)) != 0 {
            return false;
        }
        let Some(pair) = kv.bytes.get(o..o + nlu + vlu) else {
            return false;
        };
        let (sn, sv) = pair.split_at(nlu);
        diff |= eq_diff_eqlen::<false>(sn, name) | eq_diff_eqlen::<true>(sv, value);
    }
    diff == 0
}

/// Returns `true` if `kv` matches both `pfx` and `sfx`.
#[doc(hidden)]
#[inline(always)]
pub fn kv_matches_split(kv: &SecKv, pfx: &[(&[u8], &[u8])], sfx: &[(&[u8], &[u8])]) -> bool {
    (pfx.is_empty() || kv_matches_at(kv, 0, pfx)) && (sfx.is_empty() || kv_matches_at(kv, pfx.len(), sfx))
}

/// Encodes a 1- or 2-byte prefixed integer into `buf[*pos..]`.
#[doc(hidden)]
#[inline(always)]
pub fn push_short_prefixed(buf: &mut [u8], pos: &mut usize, val: u64, max1: u64, pfx: u8) -> bool {
    if val < max1 {
        if *pos < buf.len() {
            buf[*pos] = pfx | (val as u8);
            *pos += 1;
            return true;
        }
    } else if val < max1 + 128 && *pos + 2 <= buf.len() {
        (buf[*pos], buf[*pos + 1], *pos) = (pfx | (max1 as u8), (val - max1) as u8, *pos + 2);
        return true;
    }
    false
}

/// 64-byte-aligned cached value-to-wire slot for [`ValWireTable`].
#[doc(hidden)]
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct ValWireSlot {
    val_len: u8,
    wire_len: u8,
    flags: u8,
    val: [u8; VAL_WIRE_MAX],
    wire: [u8; VAL_WIRE_ENC_MAX],
}

const _: () = assert!(core::mem::size_of::<ValWireSlot>() == 64);

impl ValWireSlot {
    const EMPTY: Self = Self { val_len: 0, wire_len: 0, flags: 0, val: [0; VAL_WIRE_MAX], wire: [0; VAL_WIRE_ENC_MAX] };
}

/// 4-way set-associative SWAR-tagged cache mapping short literal values to their encoded wire bytes.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct ValWireTable {
    tags: [u64; VAL_WIRE_SETS],
    slots: Box<[ValWireSlot]>,
}

impl ValWireTable {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self { tags: [0; VAL_WIRE_SETS], slots: alloc_boxed_slice_cold(ValWireSlot::EMPTY, VAL_WIRE_SETS * VAL_WIRE_WAYS) })
    }
    #[cold]
    #[inline(never)]
    fn push_val_miss(cache: &mut Option<Box<Self>>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let start = *pos;
        if !push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff) {
            return false;
        }
        let (vl, wl) = (value.len(), *pos - start);
        if wl <= VAL_WIRE_ENC_MAX {
            let set_idx = ((val_hash ^ u64::from(use_huff)) & (VAL_WIRE_SETS as u64 - 1)) as usize;
            let tbl = cache.get_or_insert_with(Self::alloc_boxed);
            let sbase = set_idx * VAL_WIRE_WAYS;
            let set = &mut tbl.slots[sbase..sbase + VAL_WIRE_WAYS];
            let victim = set.iter().position(|s| s.wire_len == 0).or_else(|| set.iter().position(|s| (s.flags & 2) == 0)).unwrap_or_else(|| {
                set.iter_mut().for_each(|s| s.flags &= !2);
                0
            });
            let s = &mut set[victim];
            (s.val_len, s.wire_len, s.flags) = (vl as u8, wl as u8, u8::from(use_huff) | (((val_hash >> 32) as u8) & 0xfc));
            s.val[..vl].copy_from_slice(value);
            s.wire[..wl].copy_from_slice(&buf[start..*pos]);
            swar_set_u16x4(&mut tbl.tags[set_idx], victim, ((vl as u16) << 8) | ((val_hash as u16) & 0xfe) | u16::from(use_huff));
        }
        true
    }
    /// Appends the wire encoding of `value` into `buf[*pos..]`, consulting/populating the SWAR cache.
    #[inline(always)]
    pub fn push_val_hashed(cache: &mut Option<Box<Self>>, val_hash: u64, buf: &mut [u8], pos: &mut usize, value: &[u8], use_huff: bool) -> bool {
        let vl = value.len();
        if vl.wrapping_sub(1) < VAL_WIRE_MAX {
            if let Some(tbl) = cache.as_deref_mut() {
                let set_idx = ((val_hash ^ u64::from(use_huff)) & (VAL_WIRE_SETS as u64 - 1)) as usize;
                let tag = ((vl as u16) << 8) | ((val_hash as u16) & 0xfe) | u16::from(use_huff);
                let mut m = swar_match_u16x4(tbl.tags[set_idx], tag);
                while m != 0 {
                    let way = (m.trailing_zeros() >> 4) as usize;
                    m &= m - 1;
                    let s = &mut tbl.slots[set_idx * VAL_WIRE_WAYS + way];
                    if eq_bounded::<1, VAL_WIRE_MAX>(&s.val[..vl], value) {
                        if (s.flags & 2) == 0 {
                            s.flags |= 2;
                        }
                        let wl = s.wire_len as usize;
                        if *pos + wl > buf.len() {
                            return false;
                        }
                        if *pos + VAL_WIRE_ENC_MAX <= buf.len() {
                            buf[*pos..*pos + VAL_WIRE_ENC_MAX].copy_from_slice(&s.wire);
                        } else {
                            copy_short_inline(&mut buf[*pos..*pos + wl], &s.wire[..wl]);
                        }
                        *pos += wl;
                        return true;
                    }
                }
            }
            return Self::push_val_miss(cache, val_hash, buf, pos, value, use_huff);
        }
        push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff)
    }
}

/// Shared base state for single-variable header-section encoding templates.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct TplBase {
    /// Whether this template slot is valid.
    pub valid: bool,
    /// Number of fixed prefix headers before the variable header.
    pub pfx_hdr_len: u8,
    /// Number of fixed suffix headers after the variable header.
    pub sfx_hdr_len: u8,
    /// Length of the variable header name.
    pub var_name_len: u8,
    /// Encoded wire length of the variable header name.
    pub var_name_wire_len: u8,
    /// Template flags (never-indexed, static-exact, no-dyn-exact).
    pub var_flags: u8,
    /// Sensitive header bitmask.
    pub sens_mask: u32,
    /// Variable header name bytes.
    pub var_name: [u8; LIT_NAME_MAX],
    /// Pre-encoded wire prefix for the variable header name.
    pub var_name_wire: [u8; LIT_NAME_WIRE_MAX],
    /// Fixed prefix + suffix KV backing storage.
    pub kv: SecKv,
}

impl TplBase {
    /// Allocates an invalid [`TplBase`].
    #[cold]
    #[inline(never)]
    pub fn new() -> Self {
        Self {
            valid: false,
            pfx_hdr_len: 0,
            sfx_hdr_len: 0,
            var_name_len: 0,
            var_name_wire_len: 0,
            var_flags: 0,
            sens_mask: 0,
            var_name: [0; LIT_NAME_MAX],
            var_name_wire: [0; LIT_NAME_WIRE_MAX],
            kv: SecKv { meta: [(0, 0, 0); SEC_KV_HDR_MAX], bytes: alloc::vec![0u8; SEC_KV_USABLE].into_boxed_slice() },
        }
    }
    /// Returns `true` if `headers` and `sens_mask` match the fixed prefix and suffix of this template.
    #[inline(always)]
    pub fn matches_common(&self, headers: &[(&[u8], &[u8])], sens_mask: u32) -> bool {
        self.valid
            && self.sens_mask == sens_mask
            && (self.pfx_hdr_len as usize) + 1 + (self.sfx_hdr_len as usize) == headers.len()
            && kv_matches_split(&self.kv, &headers[..self.pfx_hdr_len as usize], &headers[self.pfx_hdr_len as usize + 1..])
    }
    /// Returns `true` if `name` matches the variable header name.
    #[inline(always)]
    pub fn var_name_matches(&self, name: &[u8]) -> bool {
        self.var_name_wire_len != 0 && (self.var_name_len as usize) == name.len() && eq_bytes_eqlen(&self.var_name[..name.len()], name)
    }
    /// Emits the variable header name wire prefix and value into `buf[*pos..]`.
    #[inline(always)]
    pub fn push_var_wire_and_val(&self, val_cache: &mut Option<Box<ValWireTable>>, buf: &mut [u8], pos: &mut usize, value: &[u8], val_hash: u64, (never, use_huff): (bool, bool)) -> bool {
        let vnwl = self.var_name_wire_len as usize;
        if *pos + vnwl > buf.len() {
            return false;
        }
        copy_short_inline(&mut buf[*pos..*pos + vnwl], &self.var_name_wire[..vnwl]);
        *pos += vnwl;
        if never {
            push_str_slice(buf, pos, value, (127, 0x80, 0x00), use_huff)
        } else {
            ValWireTable::push_val_hashed(val_cache, val_hash, buf, pos, value, use_huff)
        }
    }
    /// Appends fixed suffix wire bytes into `buf[*pos..]`.
    #[inline(always)]
    pub fn push_suffix(buf: &mut [u8], pos: &mut usize, swire: &[u8]) -> bool {
        if swire.is_empty() {
            return true;
        }
        let end = *pos + swire.len();
        if end > buf.len() {
            return false;
        }
        buf[*pos..end].copy_from_slice(swire);
        *pos = end;
        true
    }
    /// Commits template metadata after storing prefix/suffix KV bytes.
    #[inline]
    pub fn commit_meta(&mut self, var_idx: usize, hdr_len: usize, (vnl, vnwl, var_flags): (u8, u8, u8), sens_mask: u32) {
        (self.valid, self.pfx_hdr_len, self.sfx_hdr_len, self.var_name_len, self.var_name_wire_len, self.var_flags, self.sens_mask) = (true, var_idx as u8, (hdr_len - 1 - var_idx) as u8, vnl, vnwl, var_flags, sens_mask);
    }
}

impl Default for TplBase {
    fn default() -> Self {
        Self::new()
    }
}

/// Trait implemented by concrete template slots stored in [`TemplateSet`].
#[doc(hidden)]
pub trait TemplateSlot {
    /// Returns a reference to the shared [`TplBase`].
    fn base(&self) -> &TplBase;
    /// Allocates a new invalid slot.
    fn new_slot() -> Self;
}

/// 4-way LRU set of [`TemplateSlot`] instances.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct TemplateSet<T> {
    /// 4-way LRU ordering.
    pub lru: Lru4,
    /// Template slots.
    pub slots: [T; TPL_SLOTS],
}

impl<T: TemplateSlot> TemplateSet<T> {
    /// Allocates a boxed [`TemplateSet`] in a cold helper.
    #[inline(always)]
    pub fn alloc_boxed() -> Box<Self> {
        alloc_boxed_cold(|| Self { lru: Lru4::INIT, slots: core::array::from_fn(|_| T::new_slot()) })
    }
    /// Returns the most-recently-used slot index.
    #[inline(always)]
    pub fn last_slot(&self) -> usize {
        self.lru.slot(0)
    }
    /// Promotes `slot` to most-recently-used.
    #[inline(always)]
    pub fn promote(&mut self, slot: usize) {
        if self.lru.slot(0) != slot {
            for ord in 1..TPL_SLOTS {
                if self.lru.slot(ord) == slot {
                    self.lru.promote(ord);
                    break;
                }
            }
        }
    }
    /// Selects an empty slot or the LRU victim slot.
    #[inline(always)]
    pub fn victim(&self) -> usize {
        self.slots.iter().position(|s| !s.base().valid).unwrap_or_else(|| self.lru.victim())
    }
    /// Finds the first slot matching `matches`.
    #[inline(always)]
    pub fn find_slot_matching(&self, mut matches: impl FnMut(&T) -> bool) -> Option<usize> {
        self.slots.iter().position(&mut matches)
    }
    /// Finds the first slot in MRU order matching `matches`, promoting it on hit.
    #[inline(always)]
    pub fn find_and_promote(&mut self, mut matches: impl FnMut(&T) -> bool) -> Option<usize> {
        let first = self.lru.slot(0);
        if matches(&self.slots[first]) {
            return Some(first);
        }
        for ord in 1..TPL_SLOTS {
            let ti = self.lru.slot(ord);
            if matches(&self.slots[ti]) {
                self.lru.promote(ord);
                return Some(ti);
            }
        }
        None
    }
}

/// Computes a 1-bit shape fingerprint for template fast-path gating.
#[doc(hidden)]
#[inline(always)]
pub fn tpl_shape_bit(headers: &[(&[u8], &[u8])]) -> u32 {
    let n = headers.len();
    if n == 0 {
        return 0;
    }
    let b = ((n.wrapping_mul(7)) ^ headers[0].0.len() ^ (headers[n - 1].0.len() << 2)) & 31;
    1u32 << b
}

/// Updates the template-shape bitmask when a template or exact slot is inserted.
#[doc(hidden)]
#[inline(always)]
pub fn set_tpl_mask(mask: &mut u32, headers: &[(&[u8], &[u8])], is_tpl: bool) {
    let bit = tpl_shape_bit(headers);
    if is_tpl {
        *mask |= bit;
    } else {
        *mask &= !bit;
    }
}

/// Returns `true` if `headers` matches a known template shape in `mask`.
#[doc(hidden)]
#[inline(always)]
pub fn has_tpl_mask(mask: u32, headers: &[(&[u8], &[u8])]) -> bool {
    (mask & tpl_shape_bit(headers)) != 0
}

/// Fast 64-bit hash for variable header values.
#[doc(hidden)]
#[inline(always)]
pub fn fast_val_hash(value: &[u8], seed: u64) -> u64 {
    if let (Some(&f8), Some(&l8)) = (value.first_chunk::<8>(), value.last_chunk::<8>()) {
        let h = (u64::from_ne_bytes(f8) ^ u64::from_ne_bytes(l8).rotate_left(19) ^ seed ^ (value.len() as u64)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^ (h >> 33)
    } else {
        hash_bytes_wy::<false>(value, seed)
    }
}

// ---------------------------------------------------------------------------
// Zero-Copy Single-Pass HeaderMap Outbound Bridge (H1 -> H2 / H3)
// ---------------------------------------------------------------------------

/// Iterates `prefix` followed by all outbound entries of `headers`, skipping `Host`/`Protocol` as requested,
/// lowercasing custom names only when `HeaderMap`'s O(1) `_all_custom_names_lowercase()` flag is `false`.
#[doc(hidden)]
#[inline]
pub fn for_each_header_map_entry<'a>(prefix: &[(&'a [u8], &'a [u8])], headers: &'a HeaderMap, (skip_host, skip_protocol): (bool, bool), mut emit: impl FnMut(&[u8], &'a [u8], IndexingMode)) {
    let all_lower = headers._all_custom_names_lowercase();
    let mut lower_heap = Vec::new();
    for &(k, v) in prefix {
        emit(k, v, IndexingMode::Indexed);
    }
    for (name, value, known, sensitive) in headers._iter_outbound() {
        if should_skip_head_entry(skip_host, skip_protocol, name, known) {
            continue;
        }
        let mode = if sensitive { IndexingMode::NeverIndexed } else { IndexingMode::Indexed };
        if known.is_none() && !all_lower && has_ascii_upper(name) {
            if name.len() <= 64 {
                let mut stack = [0u8; 64];
                copy_lower_ascii_swar(&mut stack[..name.len()], name);
                emit(&stack[..name.len()], value, mode);
            } else {
                lower_heap.resize(name.len(), 0);
                copy_lower_ascii_swar(&mut lower_heap, name);
                emit(&lower_heap, value, mode);
            }
        } else {
            emit(name, value, mode);
        }
    }
}

#[cold]
#[inline(never)]
fn with_header_map_stack_slow<R>(prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), on_packed: impl FnOnce(&[(&[u8], &[u8])], u32) -> R) -> Option<R> {
    if prefix.len() > ENC_SEC_HDR_MAX {
        return None;
    }
    let all_lower = headers._all_custom_names_lowercase();
    let mut stack_pairs = [(&[][..], &[][..]); ENC_SEC_HDR_MAX];
    let mut lower_buf = [0u8; 256];
    let mut lower_spans = [(0u16, 0u16); ENC_SEC_HDR_MAX];
    let (mut n, mut lower_len, mut sens_mask) = (prefix.len(), 0usize, 0u32);
    stack_pairs[..n].copy_from_slice(prefix);
    for (name, value, known, sensitive) in headers._iter_outbound() {
        if should_skip_head_entry(skip_host, skip_protocol, name, known) {
            continue;
        }
        if n >= ENC_SEC_HDR_MAX {
            return None;
        }
        if known.is_none() && !all_lower && has_ascii_upper(name) {
            let end = lower_len.saturating_add(name.len());
            if end > lower_buf.len() {
                return None;
            }
            copy_lower_ascii_swar(&mut lower_buf[lower_len..end], name);
            lower_spans[n] = (lower_len as u16, end as u16);
            lower_len = end;
            stack_pairs[n] = (&[], value);
        } else {
            stack_pairs[n] = (name, value);
        }
        if sensitive {
            sens_mask |= 1u32 << n;
        }
        n += 1;
    }
    if lower_len != 0 {
        for i in prefix.len()..n {
            let (s, e) = lower_spans[i];
            if e != 0 {
                stack_pairs[i].0 = &lower_buf[s as usize..e as usize];
            }
        }
    }
    Some(on_packed(&stack_pairs[..n], sens_mask))
}

/// Zero-allocation stack-packed `HeaderMap` outbound bridge for up to [`ENC_SEC_HDR_MAX`] headers.
///
/// Exploits `HeaderMap::_all_custom_names_lowercase()` so pre-lowercased H1/H2/H3 maps incur zero
/// byte copies or lowercasing passes. Returns `None` if total headers exceed [`ENC_SEC_HDR_MAX`] or
/// lowercase scratch exceeds 256 bytes.
#[doc(hidden)]
#[inline]
pub fn with_header_map_stack<R>(prefix: &[(&[u8], &[u8])], headers: &HeaderMap, (skip_host, skip_protocol): (bool, bool), on_packed: impl FnOnce(&[(&[u8], &[u8])], u32) -> R) -> Option<R> {
    if headers._all_custom_names_lowercase() && prefix.len().saturating_add(headers.len()) <= 16 {
        let mut stack_pairs = [(&[][..], &[][..]); 16];
        let (mut n, mut sens_mask) = (prefix.len(), 0u32);
        stack_pairs[..n].copy_from_slice(prefix);
        for (name, value, known, sensitive) in headers._iter_outbound() {
            if should_skip_head_entry(skip_host, skip_protocol, name, known) {
                continue;
            }
            stack_pairs[n] = (name, value);
            if sensitive {
                sens_mask |= 1u32 << n;
            }
            n += 1;
        }
        return Some(on_packed(&stack_pairs[..n], sens_mask));
    }
    with_header_map_stack_slow(prefix, headers, (skip_host, skip_protocol), on_packed)
}
