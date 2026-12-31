//! O(1) RFC 9218 priority scheduling, slot-indexed slab stream table, and intrusive dual stream queues.

use crate::{
    conn::{H2Connection, StreamState},
    error::H2Error,
    frame::StreamPriority,
};
use alloc::{boxed::Box, vec::Vec};
pub(crate) use marbhttp_header_secure::binary_http::normalize_stream_seed;
use marbhttp_header_secure::{
    binary_http::{next_intmap_seed, BodyTracker, IntMap, IntrusiveKey, IntrusiveLink, IntrusiveList, RequestMethod, SeededDirectDir, UrgencyBuckets},
    impl_default,
};

pub(crate) const SLOT_NONE: u32 = u32::MAX;
const INLINE_SLOTS: usize = 4;
const FULL_INLINE_MASK: u16 = (1u16 << INLINE_SLOTS) - 1;
#[inline]
pub(crate) fn next_seed32() -> u32 {
    next_intmap_seed() as u32
}

#[inline(always)]
fn rotate_bucket<S: ?Sized>(b: &mut UrgencyBuckets<u32>, u: usize, slot: u32, store: &mut S, mut link_of: impl FnMut(&mut S, u32) -> Option<&mut IntrusiveLink<u32>>) {
    if b.tail(u) != Some(slot) {
        b.unlink(u, slot, store, &mut link_of);
        b.push_back(u, slot, store, link_of);
    }
}

pub(crate) struct SmallBuf<T: Copy, const N: usize> {
    inline: [T; N],
    len: usize,
    spill: Vec<T>,
}
impl<T: Copy, const N: usize> SmallBuf<T, N> {
    #[inline(always)]
    pub(crate) const fn new(init: T) -> Self {
        Self { inline: [init; N], len: 0, spill: Vec::new() }
    }
    #[inline(always)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[inline(always)]
    pub(crate) fn push(&mut self, item: T) {
        if self.len < N {
            self.inline[self.len] = item;
            self.len += 1;
        } else {
            self.spill.push(item);
        }
    }
    #[inline(always)]
    pub(crate) fn for_each(self, mut f: impl FnMut(T)) {
        for &item in &self.inline[..self.len] {
            f(item);
        }
        for item in self.spill {
            f(item);
        }
    }
}

const SCHED_FREE: u8 = 0;
const SCHED_ACTIVE: u8 = 1;
const SCHED_BLOCKED: u8 = 2;

const BUCKET_BLOCKED: usize = 16;

#[derive(Clone, Copy, Debug)]
struct SchedNode {
    sid: u32,
    prev: u32,
    next: u32,
    prio: StreamPriority,
    state: u8,
}

/// Bounded O(1) writable-only RFC 9218 §9 priority scheduler using a reusable slab, separated non-incremental/incremental urgency buckets (`0..=7`), and O(1) intrusive blocked-stream unlinking.
///
/// ```
/// use marbhttp_h2::{H2Config, H2Connection, PriorityScheduler, StreamPriority};
/// let mut sched = PriorityScheduler::with_seed(0x9e37_79b9);
/// sched.push(1, StreamPriority { urgency: 5, incremental: false });
/// sched.push(3, StreamPriority { urgency: 1, incremental: true });
/// let conn = H2Connection::new(H2Config::new());
/// assert!(!sched.is_empty());
/// assert!(sched.next_stream(&conn, false).is_none());
/// ```
#[derive(Clone, Debug)]
pub struct PriorityScheduler {
    heads: [u32; 17],
    tails: [u32; 17],
    non_empty: u16,
    active_len: u32,
    blocked_len: u32,
    free_head: u32,
    nodes: Vec<SchedNode>,
    index: IntMap<u32>,
    last_window_epoch: u64,
}
impl_default!(PriorityScheduler => Self::new());
impl PriorityScheduler {
    #[inline(always)]
    const fn bucket_of(prio: StreamPriority) -> usize {
        let u = if prio.urgency > 7 { 7 } else { prio.urgency as usize };
        if prio.incremental {
            u + 8
        } else {
            u
        }
    }
    #[inline(always)]
    const fn from_index(index: IntMap<u32>) -> Self {
        Self { heads: [SLOT_NONE; 17], tails: [SLOT_NONE; 17], non_empty: 0, active_len: 0, blocked_len: 0, free_head: SLOT_NONE, nodes: Vec::new(), index, last_window_epoch: 0 }
    }
    #[doc = "Creates an empty [`PriorityScheduler`]."]
    #[inline]
    pub const fn new() -> Self {
        Self::from_index(IntMap::new())
    }
    #[doc = "Creates an empty [`PriorityScheduler`] with a caller-supplied 64-bit hash seed for `no_std` collision resistance."]
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self::from_index(IntMap::with_seed(seed))
    }
    #[doc = "Returns `true` if no streams are currently queued."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.active_len == 0 && self.blocked_len == 0
    }
    #[inline(always)]
    fn link_list(&mut self, idx: u32, b: usize, front: bool) {
        let (state, is_active) = if b == BUCKET_BLOCKED { (SCHED_BLOCKED, false) } else { (SCHED_ACTIVE, true) };
        if front {
            let head = self.heads[b];
            let n = &mut self.nodes[idx as usize];
            (n.prev, n.next, n.state) = (SLOT_NONE, head, state);
            if head != SLOT_NONE {
                self.nodes[head as usize].prev = idx;
            } else {
                self.tails[b] = idx;
            }
            self.heads[b] = idx;
        } else {
            let tail = self.tails[b];
            let n = &mut self.nodes[idx as usize];
            (n.prev, n.next, n.state) = (tail, SLOT_NONE, state);
            if tail != SLOT_NONE {
                self.nodes[tail as usize].next = idx;
            } else {
                self.heads[b] = idx;
            }
            self.tails[b] = idx;
        }
        if is_active {
            self.non_empty |= 1u16 << b;
            self.active_len += 1;
        } else {
            self.blocked_len += 1;
        }
    }
    #[inline(always)]
    fn unlink_list(&mut self, idx: u32, b: usize) {
        let (prev, next) = {
            let n = &mut self.nodes[idx as usize];
            let p = (n.prev, n.next);
            (n.prev, n.next) = (SLOT_NONE, SLOT_NONE);
            p
        };
        if prev != SLOT_NONE {
            self.nodes[prev as usize].next = next;
        } else {
            self.heads[b] = next;
            if next == SLOT_NONE && b < BUCKET_BLOCKED {
                self.non_empty &= !(1u16 << b);
            }
        }
        if next != SLOT_NONE {
            self.nodes[next as usize].prev = prev;
        } else {
            self.tails[b] = prev;
        }
        if b < BUCKET_BLOCKED {
            self.active_len -= 1;
        } else {
            self.blocked_len -= 1;
        }
    }
    #[inline(always)]
    fn free_node(&mut self, idx: u32) {
        let sid = self.nodes[idx as usize].sid;
        self.index.remove(sid as u64);
        let n = &mut self.nodes[idx as usize];
        (n.sid, n.prev, n.next, n.state) = (0, SLOT_NONE, self.free_head, SCHED_FREE);
        self.free_head = idx;
    }
    #[inline(always)]
    fn alloc_node(&mut self, sid: u32, prio: StreamPriority) -> u32 {
        let node = SchedNode { sid, prev: SLOT_NONE, next: SLOT_NONE, prio, state: SCHED_ACTIVE };
        let idx = if self.free_head != SLOT_NONE {
            let i = self.free_head;
            self.free_head = self.nodes[i as usize].next;
            self.nodes[i as usize] = node;
            i
        } else {
            let i = self.nodes.len() as u32;
            self.nodes.push(node);
            i
        };
        self.index.insert(sid as u64, idx);
        idx
    }
    #[inline(always)]
    fn peek_highest_bucket(&self) -> Option<usize> {
        let (non_inc, inc) = (self.non_empty & 0x00FF, self.non_empty >> 8);
        let combined = non_inc | inc;
        if combined == 0 {
            return None;
        }
        let u = combined.trailing_zeros() as usize;
        Some(if (non_inc & (1u16 << u)) != 0 { u } else { u + 8 })
    }
    #[inline]
    fn move_node_prio(&mut self, idx: u32, prio: StreamPriority, front: bool) {
        let (old_b, new_b) = (Self::bucket_of(self.nodes[idx as usize].prio), Self::bucket_of(prio));
        self.nodes[idx as usize].prio = prio;
        if self.nodes[idx as usize].state == SCHED_ACTIVE && (old_b != new_b || (front && self.heads[new_b] != idx)) {
            self.unlink_list(idx, old_b);
            self.link_list(idx, new_b, front);
        }
    }
    #[doc = "Queues or reprioritizes `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1) with zero stale entries."]
    #[inline]
    pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
        if stream_id == 0 {
            return;
        }
        let prio = StreamPriority::new(priority.urgency.min(7), priority.incremental);
        if let Some(&idx) = self.index.get(stream_id as u64) {
            self.move_node_prio(idx, prio, false);
        } else {
            let idx = self.alloc_node(stream_id, prio);
            self.link_list(idx, Self::bucket_of(prio), false);
        }
    }
    #[doc = "Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse."]
    #[inline]
    pub fn remove(&mut self, stream_id: u32) {
        if let Some(&idx) = self.index.get(stream_id as u64) {
            let (st, b) = (self.nodes[idx as usize].state, Self::bucket_of(self.nodes[idx as usize].prio));
            if st == SCHED_ACTIVE {
                self.unlink_list(idx, b);
            } else if st == SCHED_BLOCKED {
                self.unlink_list(idx, BUCKET_BLOCKED);
            }
            self.free_node(idx);
        }
    }
    #[doc = "Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1)."]
    #[inline]
    pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) {
        self.push(stream_id, priority);
    }
    #[doc = "Unlinks flow-control-blocked `stream_id` from writable urgency queues in O(1) until unblocked."]
    #[inline]
    pub fn on_stream_blocked(&mut self, stream_id: u32) {
        if let Some(&idx) = self.index.get(stream_id as u64)
            && self.nodes[idx as usize].state == SCHED_ACTIVE
        {
            let b = Self::bucket_of(self.nodes[idx as usize].prio);
            self.unlink_list(idx, b);
            self.link_list(idx, BUCKET_BLOCKED, false);
        }
    }
    #[doc = "Re-links previously blocked `stream_id` into its writable urgency queue in O(1) on `WINDOW_UPDATE`."]
    #[inline]
    pub fn on_window_update(&mut self, stream_id: u32) {
        if let Some(&idx) = self.index.get(stream_id as u64)
            && self.nodes[idx as usize].state == SCHED_BLOCKED
        {
            self.unlink_list(idx, BUCKET_BLOCKED);
            let b = Self::bucket_of(self.nodes[idx as usize].prio);
            self.link_list(idx, b, false);
        }
    }
    #[cold]
    #[inline(never)]
    fn sync_unblocked(&mut self, conn: &H2Connection) {
        let epoch = conn.window_epoch();
        if !conn.for_each_unblocked_since(self.last_window_epoch, |sid| {
            if let Some(&idx) = self.index.get(sid as u64)
                && self.nodes[idx as usize].state == SCHED_BLOCKED
            {
                let prio = conn.stream_priority(sid);
                self.unlink_list(idx, BUCKET_BLOCKED);
                self.nodes[idx as usize].prio = prio;
                self.link_list(idx, Self::bucket_of(prio), false);
            }
        }) {
            let mut cur = self.heads[BUCKET_BLOCKED];
            while cur != SLOT_NONE {
                let next = self.nodes[cur as usize].next;
                let sid = self.nodes[cur as usize].sid;
                match conn.stream_sched_info(sid) {
                    Some((StreamState::Open | StreamState::HalfClosedRemote, prio, send_win)) if send_win > 0 => {
                        self.unlink_list(cur, BUCKET_BLOCKED);
                        self.nodes[cur as usize].prio = prio;
                        self.link_list(cur, Self::bucket_of(prio), false);
                    }
                    Some((StreamState::Open | StreamState::HalfClosedRemote, _, _)) => {}
                    _ => {
                        self.unlink_list(cur, BUCKET_BLOCKED);
                        self.free_node(cur);
                    }
                }
                cur = next;
            }
        }
        self.last_window_epoch = epoch;
    }
    #[inline(always)]
    fn sync_epoch(&mut self, conn: &H2Connection) -> Option<u64> {
        if conn.conn_send_window() <= 0 {
            return None;
        }
        let epoch = conn.window_epoch();
        if self.blocked_len > 0 && epoch != self.last_window_epoch {
            self.sync_unblocked(conn);
        }
        Some(epoch)
    }
    #[doc = "Pops the next highest-priority writable stream in O(1) amortized using writable-only urgency queues with immediate unlinking of flow-control-blocked streams."]
    #[inline]
    pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
        let epoch = self.sync_epoch(conn)?;
        self.pop_next_synced(conn, epoch, requeue_if_incremental)
    }
    #[inline]
    fn pop_next_synced(&mut self, conn: &H2Connection, epoch: u64, requeue_if_incremental: bool) -> Option<u32> {
        loop {
            let b = self.peek_highest_bucket()?;
            let idx = self.heads[b];
            let (sid, stored_prio) = (self.nodes[idx as usize].sid, self.nodes[idx as usize].prio);
            match conn.stream_sched_info(sid) {
                Some((StreamState::Open | StreamState::HalfClosedRemote, prio, send_win)) => {
                    if send_win <= 0 {
                        self.last_window_epoch = epoch;
                        self.unlink_list(idx, b);
                        self.link_list(idx, BUCKET_BLOCKED, false);
                        continue;
                    }
                    if stored_prio != prio {
                        if !requeue_if_incremental && stored_prio.urgency == prio.urgency {
                            self.unlink_list(idx, b);
                            self.free_node(idx);
                            return Some(sid);
                        }
                        if requeue_if_incremental && stored_prio.urgency == prio.urgency {
                            self.move_node_prio(idx, prio, !prio.incremental);
                            return Some(sid);
                        }
                        self.move_node_prio(idx, prio, false);
                        continue;
                    }
                    if !requeue_if_incremental {
                        self.unlink_list(idx, b);
                        self.free_node(idx);
                    } else if prio.incremental && self.tails[b] != idx {
                        self.unlink_list(idx, b);
                        self.link_list(idx, b, false);
                    }
                    return Some(sid);
                }
                _ => {
                    self.unlink_list(idx, b);
                    self.free_node(idx);
                }
            }
        }
    }
    #[doc = "Pops up to `out.len()` writable streams in RFC 9218 priority order in a single call, amortizing connection window and unblock-epoch synchronization across the entire batch."]
    #[inline]
    pub fn next_streams_batch(&mut self, conn: &H2Connection, requeue_if_incremental: bool, out: &mut [u32]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let Some(epoch) = self.sync_epoch(conn) else { return 0 };
        let mut count = 0usize;
        while count < out.len() {
            let Some(sid) = self.pop_next_synced(conn, epoch, requeue_if_incremental) else {
                break;
            };
            out[count] = sid;
            count += 1;
        }
        count
    }
}

pub(crate) const QUEUE_WRITABLE: usize = 0;
pub(crate) const QUEUE_READY: usize = 1;
const BODY_MODE_MASK: u16 = 3;
const BODY_HAS_CL: u16 = 1;
const BODY_LARGE: u16 = 2;
const BODY_UNBOUNDED: u16 = 3;
const FLAG_HEADERS_RECV: u16 = 1 << 2;
const FLAG_METHOD_SHIFT: u16 = 3;
const FLAG_LOCAL_HDRS_SENT: u16 = 1 << 5;
pub(crate) const FLAG_WRITABLE_LINKED: u16 = 1 << 6;
pub(crate) const FLAG_DATA_READY: u16 = 1 << 7;
pub(crate) const FLAG_READY_LINKED: u16 = 1 << 8;
pub(crate) const FLAG_HAS_OUT_CL: u16 = 1 << 9;
const FLAG_EXT_CONNECT: u16 = 1 << 10;
const FLAG_PUSHED: u16 = 1 << 11;
const PRIORITY_URGENCY_SHIFT: u16 = 12;
const PRIORITY_INCREMENTAL_BIT: u16 = 1 << 15;
const PRIORITY_MASK: u16 = 0xF000;
#[inline(always)]
const fn pack_priority(p: StreamPriority) -> u16 {
    let u = if p.urgency > 7 { 7 } else { p.urgency } as u16;
    (u << PRIORITY_URGENCY_SHIFT) | if p.incremental { PRIORITY_INCREMENTAL_BIT } else { 0 }
}
#[inline(always)]
const fn linked_flag(q: usize) -> u16 {
    if q == QUEUE_WRITABLE {
        FLAG_WRITABLE_LINKED
    } else {
        FLAG_READY_LINKED
    }
}
#[inline(always)]
const fn pack_method(m: RequestMethod) -> u16 {
    match m {
        RequestMethod::Other => 0,
        RequestMethod::Head => 1,
        RequestMethod::Connect => 2,
    }
}
#[inline(always)]
const fn unpack_method(f: u16) -> RequestMethod {
    match (f >> FLAG_METHOD_SHIFT) & 3 {
        1 => RequestMethod::Head,
        2 => RequestMethod::Connect,
        _ => RequestMethod::Other,
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamEntry {
    pub(crate) sid: u32,
    pub(crate) recv_window: i32,
    pub(crate) send_window: i32,
    in_body_received: u32,
    in_body_limit: u32,
    pub(crate) flags: u16,
    pub(crate) state: StreamState,
    pub(crate) informational_count: u8,
}
const _: () = assert!(core::mem::size_of::<StreamEntry>() <= 24);
#[derive(Clone, Copy, Debug)]
pub(crate) struct StreamInit {
    pub(crate) state: StreamState,
    pub(crate) expected: Option<u64>,
    pub(crate) out_expected: Option<u64>,
    pub(crate) headers_received: bool,
    pub(crate) local_headers_sent: bool,
    pub(crate) method: RequestMethod,
    pub(crate) priority: StreamPriority,
}
impl StreamEntry {
    pub(crate) const EMPTY: Self = Self { sid: 0, recv_window: 0, send_window: 0, in_body_received: 0, in_body_limit: 0, informational_count: 0, state: StreamState::Idle, flags: BODY_UNBOUNDED };
    #[cold]
    #[inline(never)]
    fn pack_in_body_large(expected: Option<u64>, eff_max: u64) -> Result<(u32, u16, Option<BodyTracker>), H2Error> {
        Ok((0, BODY_LARGE, Some(BodyTracker::new(expected, eff_max)?)))
    }
    #[inline(always)]
    fn pack_in_body(expected: Option<u64>, eff_max: u64) -> Result<(u32, u16, Option<BodyTracker>), H2Error> {
        match expected {
            Some(cl) => {
                if cl > eff_max {
                    return Err(H2Error::BodyTooLarge);
                }
                if cl <= u32::MAX as u64 {
                    Ok((cl as u32, BODY_HAS_CL, None))
                } else {
                    Self::pack_in_body_large(Some(cl), eff_max)
                }
            }
            None => {
                if eff_max == u64::MAX {
                    Ok((0, BODY_UNBOUNDED, None))
                } else if eff_max <= u32::MAX as u64 {
                    Ok((eff_max as u32, 0, None))
                } else {
                    Self::pack_in_body_large(None, eff_max)
                }
            }
        }
    }
    #[inline(always)]
    const fn from_parts(sid: u32, recv_window: u32, send_window: u32, in_body_limit: u32, body_flags: u16, init: StreamInit) -> Self {
        let base = body_flags | if init.out_expected.is_some() { FLAG_HAS_OUT_CL } else { 0 } | pack_priority(init.priority);
        let flags = base | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
        Self { sid, recv_window: recv_window as i32, send_window: send_window as i32, in_body_received: 0, in_body_limit, informational_count: 0, state: init.state, flags }
    }
    #[inline(always)]
    pub(crate) fn new_fast(sid: u32, recv_window: u32, send_window: u32, eff_max: u64, init: StreamInit) -> (Self, Option<BodyTracker>) {
        let (limit, bflags, large) = match init.expected {
            Some(cl) if cl <= u32::MAX as u64 => (cl as u32, BODY_HAS_CL, None),
            None if eff_max <= u32::MAX as u64 => (eff_max as u32, 0, None),
            None if eff_max == u64::MAX => (0, BODY_UNBOUNDED, None),
            other => match Self::pack_in_body_large(other, eff_max) {
                Ok(v) => v,
                Err(_) => (0, BODY_UNBOUNDED, None),
            },
        };
        (Self::from_parts(sid, recv_window, send_window, limit, bflags, init), large)
    }
    #[inline(always)]
    pub(crate) const fn urgency(&self) -> usize {
        ((self.flags >> PRIORITY_URGENCY_SHIFT) & 7) as usize
    }
    #[inline(always)]
    pub(crate) const fn priority(&self) -> StreamPriority {
        StreamPriority { urgency: ((self.flags >> PRIORITY_URGENCY_SHIFT) & 7) as u8, incremental: (self.flags & PRIORITY_INCREMENTAL_BIT) != 0 }
    }
    #[inline(always)]
    pub(crate) fn set_priority(&mut self, p: StreamPriority) {
        self.flags = (self.flags & !PRIORITY_MASK) | pack_priority(p);
    }
    #[inline(always)]
    pub(crate) fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<(Self, Option<BodyTracker>), H2Error> {
        let eff_max = if init.method == RequestMethod::Connect { u64::MAX } else { max_body };
        let (limit, bflags, large) = Self::pack_in_body(init.expected, eff_max)?;
        Ok((Self::from_parts(sid, recv_window, send_window, limit, bflags, init), large))
    }
    #[inline(always)]
    pub(crate) const fn is_writable(&self) -> bool {
        self.sid != 0 && self.send_window > 0 && matches!(self.state, StreamState::Open | StreamState::HalfClosedRemote)
    }
    #[inline(always)]
    pub(crate) const fn is_data_ready(&self) -> bool {
        (self.flags & FLAG_DATA_READY) != 0
    }
    #[inline(always)]
    pub(crate) const fn is_linked(&self, q: usize) -> bool {
        (self.flags & linked_flag(q)) != 0
    }
    #[inline(always)]
    pub(crate) const fn headers_received(&self) -> bool {
        (self.flags & FLAG_HEADERS_RECV) != 0
    }
    #[inline(always)]
    pub(crate) const fn local_headers_sent(&self) -> bool {
        (self.flags & FLAG_LOCAL_HDRS_SENT) != 0
    }
    #[inline(always)]
    pub(crate) const fn request_method(&self) -> RequestMethod {
        unpack_method(self.flags)
    }
    #[inline(always)]
    fn set_flag(&mut self, mask: u16, v: bool) {
        self.flags = if v { self.flags | mask } else { self.flags & !mask };
    }
    #[inline(always)]
    pub(crate) const fn is_ext_connect(&self) -> bool {
        (self.flags & FLAG_EXT_CONNECT) != 0
    }
    #[inline(always)]
    pub(crate) fn set_ext_connect(&mut self, v: bool) {
        self.set_flag(FLAG_EXT_CONNECT, v);
    }
    #[inline(always)]
    pub(crate) const fn is_pushed(&self) -> bool {
        (self.flags & FLAG_PUSHED) != 0
    }
    #[inline(always)]
    pub(crate) fn set_pushed(&mut self, v: bool) {
        self.set_flag(FLAG_PUSHED, v);
    }
    #[inline(always)]
    pub(crate) fn set_headers_received(&mut self) {
        self.flags |= FLAG_HEADERS_RECV;
    }
    #[inline(always)]
    pub(crate) fn set_local_headers_sent(&mut self) {
        self.flags |= FLAG_LOCAL_HDRS_SENT;
    }
    #[inline(always)]
    pub(crate) const fn is_large_in_body(&self) -> bool {
        (self.flags & BODY_MODE_MASK) == BODY_LARGE
    }
    #[inline(always)]
    pub(crate) const fn is_inline_bounded_body(&self) -> bool {
        (self.flags & 2) == 0
    }
    #[inline(always)]
    pub(crate) const fn has_out_cl(&self) -> bool {
        (self.flags & FLAG_HAS_OUT_CL) != 0
    }
    #[inline(always)]
    pub(crate) fn set_out_cl_flag(&mut self, has: bool) {
        self.set_flag(FLAG_HAS_OUT_CL, has);
    }
    #[inline(always)]
    pub(crate) fn set_body_expected_inline(&mut self, expected: Option<u64>, max_body: u64) -> Result<Option<BodyTracker>, H2Error> {
        let (limit, bflags, large) = Self::pack_in_body(expected, max_body)?;
        self.in_body_received = 0;
        self.in_body_limit = limit;
        self.flags = (self.flags & !BODY_MODE_MASK) | bflags;
        Ok(large)
    }
    #[inline(always)]
    pub(crate) fn push_body_inline(&mut self, len: usize) -> Result<(), H2Error> {
        if (self.flags & BODY_MODE_MASK) == BODY_UNBOUNDED {
            return Ok(());
        }
        self.push_bounded_inline(len, false)
    }
    #[inline(always)]
    pub(crate) fn push_bounded_inline(&mut self, len: usize, end_stream: bool) -> Result<(), H2Error> {
        let has_cl = (self.flags & BODY_HAS_CL) != 0;
        let err = if has_cl { H2Error::ContentLengthMismatch } else { H2Error::BodyTooLarge };
        let Ok(add) = u32::try_from(len) else { return Err(err) };
        let Some(next) = self.in_body_received.checked_add(add) else { return Err(err) };
        if end_stream && has_cl {
            ensure!(next == self.in_body_limit, H2Error::ContentLengthMismatch);
        } else {
            ensure!(next <= self.in_body_limit, err);
        }
        self.in_body_received = next;
        Ok(())
    }
    #[inline(always)]
    pub(crate) const fn finish_body_inline(&self) -> Result<(), H2Error> {
        ensure!((self.flags & BODY_MODE_MASK) != BODY_HAS_CL || self.in_body_received == self.in_body_limit, H2Error::ContentLengthMismatch);
        Ok(())
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
struct StreamOverflow {
    entries: Vec<StreamEntry>,
    head_idx: usize,
    first_sid: u32,
    max_sid: u32,
    inline_max_sid: u32,
    last_sid: u32,
    last_slot: u32,
    fast_append: bool,
    contiguous: bool,
    sorted: bool,
    free_head: u32,
    hash_seed: u64,
    active: IntrusiveList<u32>,
    active_links: Vec<IntrusiveLink<u32>>,
    dir: SeededDirectDir,
}
impl StreamOverflow {
    #[inline]
    fn new(seed_hint: u64, inline_max_sid: u32, init_cap: usize) -> Self {
        let hash_seed = if seed_hint != 0 { normalize_stream_seed(seed_hint) } else { normalize_stream_seed(next_intmap_seed()) };
        Self {
            entries: Vec::with_capacity(init_cap),
            dir: SeededDirectDir::new(hash_seed),
            hash_seed,
            active: IntrusiveList::EMPTY,
            active_links: Vec::new(),
            head_idx: 0,
            free_head: SLOT_NONE,
            last_sid: 0,
            last_slot: 0,
            first_sid: 0,
            max_sid: 0,
            inline_max_sid,
            sorted: true,
            contiguous: true,
            fast_append: true,
        }
    }
    #[inline]
    fn reset_retaining_capacity(&mut self, inline_max_sid: u32) {
        self.entries.clear();
        self.dir.dir.clear();
        self.dir.index = None;
        (self.active, self.head_idx, self.free_head, self.last_sid, self.first_sid, self.max_sid, self.inline_max_sid, self.sorted, self.contiguous) =
            (IntrusiveList::EMPTY, 0, SLOT_NONE, 0, 0, 0, inline_max_sid, true, true);
        self.active_links.clear();
        self.fast_append = true;
    }
    #[inline(always)]
    fn link_active(&mut self, slot: u32) {
        let idx = slot as usize;
        if idx >= self.active_links.len() {
            self.active_links.resize(idx + 1, IntrusiveLink::EMPTY);
        }
        let l = self.active.link_tail(slot, &mut self.active_links, |links, s| Some(&mut links[s as usize]));
        self.active_links[idx] = l;
    }
    #[inline(always)]
    fn unlink_active(&mut self, slot: u32) {
        let l = core::mem::replace(&mut self.active_links[slot as usize], IntrusiveLink::EMPTY);
        self.active.unlink_links(l, &mut self.active_links, |links, s| Some(&mut links[s as usize]));
    }
    #[cold]
    #[inline(never)]
    fn reclaim_head_prefix(&mut self) {
        let n = self.head_idx;
        if n > 0 {
            for i in 0..n {
                self.entries[i].sid = 0;
                self.entries[i].in_body_received = self.free_head;
                self.free_head = (INLINE_SLOTS + i) as u32;
            }
            self.head_idx = 0;
            self.first_sid = 0;
        }
    }
    #[cold]
    #[inline(never)]
    fn materialize_active(&mut self, inline_mask: u16) {
        self.fast_append = false;
        self.active_links.resize(INLINE_SLOTS + self.entries.len(), IntrusiveLink::EMPTY);
        let mut m = inline_mask;
        while m != 0 {
            let s = m.trailing_zeros();
            m &= m - 1;
            self.link_active(s);
        }
        for i in self.head_idx..self.entries.len() {
            if self.entries[i].sid != 0 {
                self.link_active((INLINE_SLOTS + i) as u32);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn rebuild_dir(&mut self, next_len: usize, hash_seed: u64) {
        self.fast_append = false;
        let entries = &self.entries;
        self.dir.rebuild(next_len, hash_seed, |emit| {
            for (i, e) in entries.iter().enumerate() {
                if e.sid != 0 {
                    emit(e.sid, (INLINE_SLOTS + i) as u32);
                }
            }
        });
    }
    #[cold]
    #[inline(never)]
    fn grow_entries(&mut self) {
        let cur = self.entries.capacity();
        let next = match cur {
            0 => 64,
            1..=128 => cur * 4,
            _ => cur * 2,
        };
        self.entries.reserve_exact(next - self.entries.len());
    }
    #[inline(always)]
    fn pop_free_slot(&mut self, entry: StreamEntry) -> u32 {
        let s = self.free_head;
        let idx = (s as usize) - INLINE_SLOTS;
        self.free_head = self.entries[idx].in_body_received;
        self.entries[idx] = entry;
        s
    }
    #[inline(always)]
    fn append_monotonic(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        let len = self.entries.len();
        if len != self.head_idx {
            self.contiguous &= sid == self.max_sid + 2;
        } else {
            self.first_sid = sid;
            self.contiguous = true;
        }
        let slot = (INLINE_SLOTS + len) as u32;
        self.entries.push(entry);
        self.max_sid = sid;
        slot
    }
    #[cold]
    #[inline(never)]
    fn enter_hash_mode(&mut self, inline_mask: u16) {
        (self.sorted, self.contiguous, self.fast_append) = (false, false, false);
        self.reclaim_head_prefix();
        if self.active_links.is_empty() {
            self.materialize_active(inline_mask);
        }
    }
    #[inline(always)]
    fn try_insert_dir_fast(&mut self, sid: u32, entry: StreamEntry, count: u32) -> Option<u32> {
        if !self.dir.is_allocated() || ((count as usize) + 1) * 2 >= self.dir.dir.len() {
            return None;
        }
        let slot = if self.free_head != SLOT_NONE {
            self.pop_free_slot(entry)
        } else if self.entries.len() < self.entries.capacity() {
            let s = (INLINE_SLOTS + self.entries.len()) as u32;
            self.entries.push(entry);
            s
        } else {
            return None;
        };
        if !self.active_links.is_empty() {
            self.link_active(slot);
        }
        if sid > self.max_sid {
            self.max_sid = sid;
        }
        self.dir.record(sid, slot, self.hash_seed);
        (self.last_sid, self.last_slot) = (sid, slot);
        Some(slot)
    }
    #[inline(always)]
    fn lookup_dir_or_index(&self, sid: u32) -> Option<u32> {
        self.dir.lookup(sid, |s| self.entries[(s as usize) - INLINE_SLOTS].sid)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamTable {
    inline: [StreamEntry; INLINE_SLOTS],
    overflow: Option<Box<StreamOverflow>>,
    count: u32,
    retain_cap: u16,
    inline_mask: u16,
}
const _: () = assert!(core::mem::size_of::<StreamTable>() <= 128);
impl StreamTable {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { inline: [StreamEntry::EMPTY; INLINE_SLOTS], overflow: None, count: 0, retain_cap: 16, inline_mask: 0 }
    }
    #[inline(always)]
    pub(crate) fn set_retain_cap(&mut self, cap: u32) {
        self.retain_cap = cap.clamp(16, 4096) as u16;
        if self.count == 0 {
            self.on_empty_overflow();
        }
    }
    #[inline(always)]
    pub(crate) const fn len(&self) -> usize {
        self.count as usize
    }
    #[inline(always)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.count == 0
    }
    #[inline(always)]
    fn find_inline_slot_in(inline: &[StreamEntry; INLINE_SLOTS], inline_mask: u16, sid: u32) -> Option<u32> {
        if inline_mask == 0 {
            return None;
        }
        if inline[0].sid == sid {
            return Some(0);
        }
        if INLINE_SLOTS > 1 && inline_mask > 1 {
            for (i, e) in inline.iter().enumerate().skip(1) {
                if e.sid == sid {
                    return Some(i as u32);
                }
            }
        }
        None
    }
    #[inline(always)]
    fn find_inline_slot(&self, sid: u32) -> Option<u32> {
        Self::find_inline_slot_in(&self.inline, self.inline_mask, sid)
    }
    #[inline(always)]
    pub(crate) fn active_head(&self) -> Option<u32> {
        if let Some(ov) = self.overflow.as_deref() {
            if !ov.active_links.is_empty() {
                return ov.active.head();
            }
            if self.inline_mask != 0 {
                return Some(self.inline_mask.trailing_zeros());
            }
            return (ov.head_idx < ov.entries.len()).then_some((INLINE_SLOTS + ov.head_idx) as u32);
        }
        (self.inline_mask != 0).then(|| self.inline_mask.trailing_zeros())
    }
    #[inline]
    pub(crate) fn next_active(&self, slot: u32) -> Option<u32> {
        if let Some(ov) = self.overflow.as_deref()
            && !ov.active_links.is_empty()
        {
            return u32::from_link(ov.active_links[slot as usize].next);
        }
        if (slot as usize) < INLINE_SLOTS {
            let rest = self.inline_mask & !((2u16 << slot) - 1);
            if rest != 0 {
                return Some(rest.trailing_zeros());
            }
            return self.overflow.as_deref().and_then(|ov| (ov.head_idx < ov.entries.len()).then_some((INLINE_SLOTS + ov.head_idx) as u32));
        }
        let ov = self.overflow.as_deref()?;
        let mut next = (slot as usize) + 1 - INLINE_SLOTS;
        while next < ov.entries.len() && ov.entries[next].sid == 0 {
            next += 1;
        }
        (next < ov.entries.len()).then_some((INLINE_SLOTS + next) as u32)
    }
    #[cold]
    #[inline(never)]
    fn binary_search_entry_idx(ov: &StreamOverflow, sid: u32) -> Option<usize> {
        ov.entries[ov.head_idx..].binary_search_by_key(&sid, |e| e.sid).ok().map(|i| ov.head_idx + i)
    }
    #[inline(always)]
    fn fast_append_idx(ov: &StreamOverflow, sid: u32) -> Option<usize> {
        let d = sid.checked_sub(ov.first_sid)?;
        let idx = ov.head_idx + ((d >> 1) as usize);
        ov.entries.get(idx).is_some_and(|e| e.sid == sid).then_some(idx)
    }
    #[inline(always)]
    fn sorted_entry_idx(ov: &StreamOverflow, sid: u32) -> Option<usize> {
        if ov.first_sid != 0
            && let Some(idx) = Self::fast_append_idx(ov, sid)
        {
            return Some(idx);
        }
        if ov.contiguous {
            return None;
        }
        Self::binary_search_entry_idx(ov, sid)
    }
    #[inline(always)]
    pub(crate) fn slot_of_nonzero(&self, sid: u32) -> Option<u32> {
        let Some(ov) = self.overflow.as_deref() else {
            return self.find_inline_slot(sid);
        };
        if ov.fast_append {
            if let Some(idx) = Self::fast_append_idx(ov, sid) {
                return Some((INLINE_SLOTS + idx) as u32);
            }
            if sid <= ov.inline_max_sid
                && let Some(s) = self.find_inline_slot(sid)
            {
                return Some(s);
            }
            return (!ov.contiguous).then(|| Self::binary_search_entry_idx(ov, sid).map(|i| (INLINE_SLOTS + i) as u32)).flatten();
        }
        if ov.last_sid == sid {
            return Some(ov.last_slot);
        }
        if sid <= ov.inline_max_sid
            && let Some(s) = self.find_inline_slot(sid)
        {
            return Some(s);
        }
        if !ov.dir.is_allocated() && ov.sorted {
            return Self::sorted_entry_idx(ov, sid).map(|i| (INLINE_SLOTS + i) as u32);
        }
        ov.lookup_dir_or_index(sid)
    }
    #[inline(always)]
    pub(crate) fn slot_of(&self, sid: u32) -> Option<u32> {
        (sid != 0).then(|| self.slot_of_nonzero(sid)).flatten()
    }
    #[inline(always)]
    pub(crate) fn get_slot(&self, slot: u32) -> &StreamEntry {
        if (slot as usize) < INLINE_SLOTS {
            &self.inline[slot as usize]
        } else {
            self.overflow.as_deref().map_or(&self.inline[0], |ov| &ov.entries[(slot as usize) - INLINE_SLOTS])
        }
    }
    #[inline(always)]
    pub(crate) fn get_slot_mut(&mut self, slot: u32) -> &mut StreamEntry {
        if (slot as usize) < INLINE_SLOTS {
            &mut self.inline[slot as usize]
        } else {
            self.overflow.as_deref_mut().map_or(&mut self.inline[0], |ov| &mut ov.entries[(slot as usize) - INLINE_SLOTS])
        }
    }
    #[inline(always)]
    pub(crate) fn get(&self, sid: u32) -> Option<&StreamEntry> {
        self.slot_of(sid).map(|s| self.get_slot(s))
    }
    #[cold]
    #[inline(never)]
    fn get_mut_overflow_slow<'a>(inline: &'a mut [StreamEntry; INLINE_SLOTS], inline_mask: u16, ov: &'a mut StreamOverflow, count: u32, sid: u32) -> Option<(u32, &'a mut StreamEntry)> {
        if ov.last_sid == sid {
            let s = ov.last_slot;
            return Some((s, &mut ov.entries[(s as usize) - INLINE_SLOTS]));
        }
        if sid <= ov.inline_max_sid
            && let Some(s) = Self::find_inline_slot_in(inline, inline_mask, sid)
        {
            return Some((s, &mut inline[s as usize]));
        }
        let hash_seed = ov.hash_seed;
        if !ov.dir.is_allocated() {
            if ov.sorted {
                let idx = Self::sorted_entry_idx(ov, sid)?;
                let s = (INLINE_SLOTS + idx) as u32;
                (ov.last_sid, ov.last_slot) = (sid, s);
                return Some((s, &mut ov.entries[idx]));
            }
            if ov.entries.is_empty() {
                return None;
            }
            ov.rebuild_dir((count as usize) * 4, hash_seed);
        }
        let s = ov.lookup_dir_or_index(sid)?;
        (ov.last_sid, ov.last_slot) = (sid, s);
        Some((s, &mut ov.entries[(s as usize) - INLINE_SLOTS]))
    }
    #[cold]
    #[inline(never)]
    fn get_mut_fast_append_miss<'a>(inline: &'a mut [StreamEntry; INLINE_SLOTS], inline_mask: u16, ov: &'a mut StreamOverflow, sid: u32) -> Option<(u32, &'a mut StreamEntry)> {
        if sid <= ov.inline_max_sid
            && let Some(s) = Self::find_inline_slot_in(inline, inline_mask, sid)
        {
            return Some((s, &mut inline[s as usize]));
        }
        if ov.contiguous {
            return None;
        }
        let idx = Self::binary_search_entry_idx(ov, sid)?;
        Some(((INLINE_SLOTS + idx) as u32, &mut ov.entries[idx]))
    }
    #[inline(always)]
    pub(crate) fn get_mut_with_slot_nonzero(&mut self, sid: u32) -> Option<(u32, &mut StreamEntry)> {
        let Some(ov) = self.overflow.as_deref_mut() else {
            let s = Self::find_inline_slot_in(&self.inline, self.inline_mask, sid)?;
            return Some((s, &mut self.inline[s as usize]));
        };
        if ov.fast_append {
            if let Some(idx) = Self::fast_append_idx(ov, sid) {
                return ov.entries.get_mut(idx).map(|e| ((INLINE_SLOTS + idx) as u32, e));
            }
            return Self::get_mut_fast_append_miss(&mut self.inline, self.inline_mask, ov, sid);
        }
        Self::get_mut_overflow_slow(&mut self.inline, self.inline_mask, ov, self.count, sid)
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> {
        (sid != 0).then(|| self.get_mut_with_slot_nonzero(sid)).flatten().map(|(_, e)| e)
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, entry: StreamEntry) {
        let sid = entry.sid;
        self.inline[0] = entry;
        self.inline_mask = 1;
        self.count = 1;
        if let Some(ov) = self.overflow.as_deref_mut()
            && sid > ov.inline_max_sid
        {
            ov.inline_max_sid = sid;
        }
    }
    #[cold]
    #[inline(never)]
    fn insert_new_request_slow(&mut self, sid: u32, entry: StreamEntry, seed_hint: u64) -> u32 {
        self.insert_slot(sid, entry, seed_hint)
    }
    #[inline(always)]
    fn insert_inline_slot(&mut self, sid: u32, entry: StreamEntry, link_active: bool) -> u32 {
        let s = (!self.inline_mask).trailing_zeros() as usize;
        self.inline[s] = entry;
        self.inline_mask |= 1u16 << s;
        self.count += 1;
        if let Some(ov) = self.overflow.as_deref_mut() {
            if sid > ov.inline_max_sid {
                ov.inline_max_sid = sid;
            }
            if link_active && !ov.active_links.is_empty() {
                ov.link_active(s as u32);
            }
        }
        s as u32
    }
    #[inline(always)]
    pub(crate) fn insert_new_request_slot(&mut self, sid: u32, entry: StreamEntry, seed_hint: u64) -> u32 {
        if self.inline_mask == FULL_INLINE_MASK {
            if let Some(ov) = self.overflow.as_deref_mut()
                && ov.fast_append
                && ov.entries.len() < ov.entries.capacity()
                && sid > ov.max_sid
            {
                let slot = ov.append_monotonic(sid, entry);
                self.count += 1;
                return slot;
            }
            return self.insert_new_request_slow(sid, entry, seed_hint);
        }
        if self.overflow.as_deref().is_none_or(|ov| ov.active_links.is_empty()) {
            return self.insert_inline_slot(sid, entry, false);
        }
        self.insert_new_request_slow(sid, entry, seed_hint)
    }
    #[inline(always)]
    pub(crate) fn insert_slot(&mut self, sid: u32, entry: StreamEntry, seed_hint: u64) -> u32 {
        if let Some(s) = self.find_inline_slot(sid) {
            self.inline[s as usize] = entry;
            return s;
        }
        if self.inline_mask != FULL_INLINE_MASK {
            return self.insert_inline_slot(sid, entry, true);
        }
        if let Some(ov) = self.overflow.as_deref_mut() {
            if let Some(slot) = ov.try_insert_dir_fast(sid, entry, self.count) {
                self.count += 1;
                return slot;
            }
            if ov.free_head == SLOT_NONE
                && ov.entries.len() < ov.entries.capacity()
                && ov.active_links.is_empty()
                && ov.sorted
                && sid > ov.max_sid
                && (ov.contiguous || ov.entries.len() == ov.head_idx || sid == ov.max_sid + 2)
            {
                let slot = ov.append_monotonic(sid, entry);
                self.count += 1;
                (ov.last_sid, ov.last_slot) = (sid, slot);
                return slot;
            }
        }
        self.insert_overflow(sid, entry, seed_hint)
    }
    #[inline(never)]
    fn insert_overflow(&mut self, sid: u32, entry: StreamEntry, seed_hint: u64) -> u32 {
        let inline_mask = self.inline_mask;
        let inline_max = self.inline.iter().map(|e| e.sid).max().unwrap_or(0);
        let init_cap = (self.retain_cap as usize).clamp(16, 512);
        let ov = self.overflow.get_or_insert_with(|| Box::new(StreamOverflow::new(seed_hint, inline_max, init_cap)));
        let hash_seed = ov.hash_seed;
        if ov.free_head == SLOT_NONE && ov.entries.len() == ov.entries.capacity() && ov.head_idx > 0 {
            ov.enter_hash_mode(inline_mask);
            if !ov.dir.is_allocated() {
                ov.rebuild_dir(((self.count as usize) + 1) * 4, hash_seed);
            }
        }
        let slot = if ov.free_head != SLOT_NONE {
            (ov.sorted, ov.contiguous, ov.fast_append) = (false, false, false);
            ov.pop_free_slot(entry)
        } else {
            if ov.entries.len() == ov.entries.capacity() {
                ov.grow_entries();
            }
            if ov.entries.len() == ov.head_idx {
                ov.first_sid = sid;
                ov.contiguous = true;
            } else {
                if sid != ov.max_sid + 2 {
                    ov.contiguous = false;
                }
                if sid <= ov.max_sid {
                    ov.sorted = false;
                    ov.fast_append = false;
                }
            }
            if sid > ov.max_sid {
                ov.max_sid = sid;
            }
            let s = (INLINE_SLOTS + ov.entries.len()) as u32;
            ov.entries.push(entry);
            s
        };
        let has_tombstones = !ov.contiguous && !ov.dir.is_allocated() && (self.count as usize) + 1 < (ov.entries.len() - ov.head_idx) + (self.inline_mask.count_ones() as usize);
        if has_tombstones {
            ov.sorted = false;
            ov.fast_append = false;
            if ov.active_links.is_empty() {
                ov.materialize_active(inline_mask);
            }
        } else if !ov.active_links.is_empty() {
            ov.link_active(slot);
        }
        self.count += 1;
        (ov.last_sid, ov.last_slot) = (sid, slot);
        if !has_tombstones && !ov.dir.is_allocated() && ov.sorted {
            return slot;
        }
        if (self.count as usize) * 2 >= ov.dir.dir.len() {
            ov.rebuild_dir((self.count as usize) * 4, hash_seed);
            return slot;
        }
        ov.dir.record(sid, slot, hash_seed);
        slot
    }
    #[inline]
    fn on_empty_overflow(&mut self) {
        let inline_max = if self.inline_mask == 0 { 0 } else { self.inline.iter().map(|e| e.sid).max().unwrap_or(0) };
        if let Some(ov) = self.overflow.as_deref_mut() {
            if ov.entries.capacity() <= self.retain_cap as usize {
                ov.reset_retaining_capacity(inline_max);
            } else {
                self.overflow = None;
            }
        }
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, slot: u32) {
        if (slot as usize) < INLINE_SLOTS {
            let s = slot as usize;
            self.inline[s].sid = 0;
            self.inline_mask &= !(1u16 << s);
            self.count -= 1;
            if let Some(ov) = self.overflow.as_deref()
                && (self.count == 0 || !ov.active_links.is_empty())
            {
                self.remove_inline_overflow(slot);
            }
        } else {
            self.remove_overflow(slot);
        }
    }
    #[cold]
    #[inline(never)]
    fn remove_inline_overflow(&mut self, slot: u32) {
        if self.count == 0 {
            self.on_empty_overflow();
        } else if let Some(ov) = self.overflow.as_deref_mut()
            && !ov.active_links.is_empty()
        {
            ov.unlink_active(slot);
        }
    }
    #[inline(never)]
    fn remove_overflow(&mut self, slot: u32) {
        self.count -= 1;
        if self.count == self.inline_mask.count_ones() {
            self.on_empty_overflow();
            return;
        }
        let inline_mask = self.inline_mask;
        let Some(ov) = self.overflow.as_deref_mut() else { return };
        if ov.last_slot == slot {
            ov.last_sid = 0;
        }
        let idx = (slot as usize) - INLINE_SLOTS;
        if ov.active_links.is_empty() && !ov.dir.is_allocated() {
            if idx == ov.head_idx {
                ov.entries[idx].sid = 0;
                ov.head_idx += 1;
                ov.first_sid = if ov.head_idx < ov.entries.len() { ov.entries[ov.head_idx].sid } else { 0 };
                return;
            }
            if idx + 1 == ov.entries.len() {
                ov.entries.pop();
                ov.max_sid = if ov.head_idx < ov.entries.len() { ov.entries[ov.entries.len() - 1].sid } else { 0 };
                return;
            }
        }
        let hash_seed = ov.hash_seed;
        ov.enter_hash_mode(inline_mask);
        ov.unlink_active(slot);
        let old_sid = ov.entries[idx].sid;
        (ov.entries[idx].sid, ov.entries[idx].in_body_received, ov.free_head) = (0, ov.free_head, slot);
        if !ov.dir.is_allocated() {
            ov.rebuild_dir((self.count as usize) * 4, hash_seed);
            return;
        }
        ov.dir.remove(old_sid, slot);
    }
    #[inline(always)]
    pub(crate) fn reset_for_upgrade(&mut self, retain_cap: u32) {
        let mut mask = self.inline_mask;
        while mask != 0 {
            let s = mask.trailing_zeros() as usize;
            self.inline[s].sid = 0;
            mask &= mask - 1;
        }
        self.inline_mask = 0;
        self.count = 0;
        self.retain_cap = retain_cap.clamp(16, 4096) as u16;
        if self.overflow.is_some() {
            self.on_empty_overflow();
        }
    }
    #[inline]
    pub(crate) fn has_overflow(&self) -> bool {
        self.overflow.is_some()
    }
    #[inline]
    pub(crate) fn window_bounds(&self, recv: bool) -> Option<(i32, i32)> {
        let mut cur = self.active_head();
        let (mut lo, mut hi, mut any) = (i32::MAX, i32::MIN, false);
        while let Some(slot) = cur {
            let e = self.get_slot(slot);
            if if recv { e.state.has_active_recv_window() } else { e.state.has_active_send_window() } {
                let w = if recv { e.recv_window } else { e.send_window };
                (lo, hi, any) = (lo.min(w), hi.max(w), true);
            }
            cur = self.next_active(slot);
        }
        any.then_some((lo, hi))
    }
    #[inline]
    pub(crate) fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
        let mut cur = self.active_head();
        while let Some(slot) = cur {
            cur = self.next_active(slot);
            f(self.get_slot_mut(slot))?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct StreamQueuesInner {
    buckets: [UrgencyBuckets<u32>; 2],
    links: Vec<[IntrusiveLink<u32>; 2]>,
}
impl StreamQueuesInner {
    #[inline(always)]
    fn ensure_slot(&mut self, slot: u32) {
        let need = (slot as usize) + 1;
        if self.links.len() < need {
            self.links.resize(need, [IntrusiveLink::EMPTY; 2]);
        }
    }
    #[inline(always)]
    fn link_mut<const Q: usize>(links: &mut [[IntrusiveLink<u32>; 2]], s: u32) -> Option<&mut IntrusiveLink<u32>> {
        links.get_mut(s as usize).map(|pair| &mut pair[Q])
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamQueues {
    inner: Option<Box<StreamQueuesInner>>,
}
impl StreamQueues {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { inner: None }
    }
    #[inline(always)]
    pub(crate) fn reset(&mut self) {
        if self.inner.is_some() {
            self.inner = None;
        }
    }
    #[inline(always)]
    pub(crate) const fn is_lazy_u3(&self) -> bool {
        self.inner.is_none()
    }
    #[inline(always)]
    pub(crate) fn slot_has_next<const Q: usize>(&self, slot: u32) -> bool {
        self.inner.as_deref().and_then(|i| i.links.get(slot as usize)).is_some_and(|l| l[Q].next != SLOT_NONE)
    }
    #[cold]
    #[inline(never)]
    fn after_insert_slow(&mut self, table: &mut StreamTable, slot: u32, writable: bool, u: usize) {
        let _ = self.ensure_inner(table);
        if writable {
            self.link_slot::<QUEUE_WRITABLE>(table, slot, u);
        }
    }
    #[inline(always)]
    fn after_insert(&mut self, table: &mut StreamTable, slot: u32, writable: bool, u: usize) {
        if self.inner.is_none() && writable && u == 3 {
            return;
        }
        self.after_insert_slow(table, slot, writable, u);
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, table: &mut StreamTable, entry: StreamEntry) {
        let (writable, u) = (entry.is_writable(), entry.urgency());
        table.insert_first(entry);
        self.after_insert(table, 0, writable, u);
    }
    #[cold]
    #[inline(never)]
    fn materialize_inner(&mut self, table: &mut StreamTable) -> &mut StreamQueuesInner {
        let init_len = INLINE_SLOTS + table.overflow.as_deref().map_or(0, |ov| ov.entries.len());
        let mut inner = Box::new(StreamQueuesInner { buckets: [UrgencyBuckets::EMPTY; 2], links: alloc::vec![[IntrusiveLink::EMPTY; 2]; init_len] });
        let mut cur = table.active_head();
        while let Some(slot) = cur {
            cur = table.next_active(slot);
            let e = table.get_slot(slot);
            if e.is_writable() {
                let u = e.urgency();
                inner.ensure_slot(slot);
                let l = inner.buckets[QUEUE_WRITABLE].link_tail(u, slot, inner.links.as_mut_slice(), StreamQueuesInner::link_mut::<QUEUE_WRITABLE>);
                inner.links[slot as usize][QUEUE_WRITABLE] = l;
                table.get_slot_mut(slot).flags |= FLAG_WRITABLE_LINKED;
            }
        }
        self.inner.insert(inner)
    }
    #[inline(always)]
    fn ensure_inner(&mut self, table: &mut StreamTable) -> &mut StreamQueuesInner {
        match self.inner {
            Some(ref mut inner) => inner,
            None => self.materialize_inner(table),
        }
    }
    #[inline]
    pub(crate) fn next<const Q: usize>(&self, table: &StreamTable, conn_send_window: i32) -> Option<u32> {
        if conn_send_window <= 0 {
            return None;
        }
        let slot = if let Some(inner) = self.inner.as_deref() {
            inner.buckets[Q].peek_highest()
        } else if Q == QUEUE_WRITABLE {
            table.active_head()
        } else {
            None
        };
        slot.map(|s| table.get_slot(s).sid)
    }
    #[inline(always)]
    fn link_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        let inner = self.ensure_inner(table);
        if (table.get_slot(slot).flags & linked_flag(Q)) != 0 {
            return;
        }
        inner.ensure_slot(slot);
        let l = inner.buckets[Q].link_tail(u, slot, inner.links.as_mut_slice(), StreamQueuesInner::link_mut::<Q>);
        inner.links[slot as usize][Q] = l;
        table.get_slot_mut(slot).flags |= linked_flag(Q);
    }
    #[inline(always)]
    fn unlink_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        let e = table.get_slot_mut(slot);
        if (e.flags & linked_flag(Q)) == 0 {
            return;
        }
        e.flags &= !linked_flag(Q);
        if let Some(inner) = self.inner.as_deref_mut()
            && (slot as usize) < inner.links.len()
        {
            let link = core::mem::replace(&mut inner.links[slot as usize][Q], IntrusiveLink::EMPTY);
            inner.buckets[Q].unlink_links(u, link, inner.links.as_mut_slice(), StreamQueuesInner::link_mut::<Q>);
        }
    }
    #[inline(always)]
    fn unlink_both_slots(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u);
        self.unlink_slot::<QUEUE_READY>(table, slot, u);
    }
    #[inline(always)]
    pub(crate) fn insert_request_stream(
        &mut self, table: &mut StreamTable, sid: u32, (recv_window, send_window): (u32, u32), (max_body, expected): (u64, Option<u64>), (end_stream, method, priority): (bool, RequestMethod, StreamPriority),
        seed_hint: u64,
    ) -> Option<BodyTracker> {
        let (entry, large) = StreamEntry::new_fast(
            sid,
            recv_window,
            send_window,
            max_body,
            StreamInit { state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, expected, out_expected: None, headers_received: true, local_headers_sent: false, method, priority },
        );
        let (u, writable) = (priority.urgency.min(7) as usize, send_window > 0);
        let slot = table.insert_new_request_slot(sid, entry, seed_hint);
        self.after_insert(table, slot, writable, u);
        large
    }
    #[inline(always)]
    pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, entry: StreamEntry, seed_hint: u64) {
        let (u, writable) = (entry.urgency(), entry.is_writable());
        let slot = table.insert_slot(sid, entry, seed_hint);
        self.after_insert(table, slot, writable, u);
    }
    #[inline(always)]
    fn unlink_if_linked(&mut self, table: &mut StreamTable, slot: u32) {
        let e = table.get_slot(slot);
        if (e.flags & (FLAG_WRITABLE_LINKED | FLAG_READY_LINKED)) != 0 {
            self.unlink_both_slots(table, slot, e.urgency());
        }
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if self.inner.is_some() {
            self.unlink_if_linked(table, slot);
        }
        table.remove_slot(slot);
    }
    #[inline(always)]
    pub(crate) fn on_half_closed_local_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if self.inner.is_none() {
            let _ = self.materialize_inner(table);
        }
        self.unlink_if_linked(table, slot);
    }
    #[inline]
    pub(crate) fn set_priority(&mut self, table: &mut StreamTable, sid: u32, priority: StreamPriority) -> bool {
        let (new_prio, Some(slot)) = (StreamPriority::new(priority.urgency, priority.incremental), table.slot_of(sid)) else { return false };
        let e = table.get_slot_mut(slot);
        let (old_u, new_u) = (e.urgency(), new_prio.urgency as usize);
        if old_u == new_u {
            e.set_priority(new_prio);
            return true;
        }
        let _ = self.ensure_inner(table);
        self.unlink_both_slots(table, slot, old_u);
        let e = table.get_slot_mut(slot);
        e.set_priority(new_prio);
        if e.is_writable() {
            let r = e.is_data_ready();
            self.on_window_opened_slot(table, slot, new_u, r);
        }
        true
    }
    #[inline]
    pub(crate) fn set_data_ready(&mut self, table: &mut StreamTable, sid: u32, ready: bool) -> bool {
        let Some(slot) = table.slot_of(sid) else { return false };
        let (writable, u) = {
            let e = table.get_slot_mut(slot);
            if ready {
                e.flags |= FLAG_DATA_READY;
            } else {
                e.flags &= !FLAG_DATA_READY;
            }
            (e.is_writable(), e.urgency())
        };
        if ready {
            if writable {
                self.link_slot::<QUEUE_READY>(table, slot, u);
            }
        } else if self.inner.is_some() {
            self.unlink_slot::<QUEUE_READY>(table, slot, u);
        }
        true
    }
    #[inline(always)]
    pub(crate) fn on_window_opened_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, ready: bool) {
        self.link_slot::<QUEUE_WRITABLE>(table, slot, u);
        if ready {
            self.link_slot::<QUEUE_READY>(table, slot, u);
        }
    }
    #[inline]
    pub(crate) fn on_reserved_local_opened_slot(&mut self, table: &mut StreamTable, slot: u32) {
        let e = table.get_slot(slot);
        let (writable, u, ready) = (e.is_writable(), e.urgency(), e.is_data_ready());
        if writable {
            if self.inner.is_none() && u == 3 {
                return;
            }
            self.on_window_opened_slot(table, slot, u, ready);
        }
    }
    #[inline(always)]
    pub(crate) fn on_data_sent_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, depleted: bool, rot_w: bool, rot_r: bool) {
        if !(depleted || rot_w || rot_r) {
            return;
        }
        let inner = self.ensure_inner(table);
        if depleted {
            self.unlink_both_slots(table, slot, u);
        } else {
            if rot_w {
                rotate_bucket(&mut inner.buckets[QUEUE_WRITABLE], u, slot, inner.links.as_mut_slice(), StreamQueuesInner::link_mut::<QUEUE_WRITABLE>);
            }
            if rot_r {
                rotate_bucket(&mut inner.buckets[QUEUE_READY], u, slot, inner.links.as_mut_slice(), StreamQueuesInner::link_mut::<QUEUE_READY>);
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn apply_send_window_delta(&mut self, table: &mut StreamTable, delta: i64, mut on_unblocked: impl FnMut(u32)) {
        let (mut cur, mut any_blocked) = (table.active_head(), false);
        while let Some(slot) = cur {
            cur = table.next_active(slot);
            let e = table.get_slot_mut(slot);
            if !e.state.has_active_send_window() {
                continue;
            }
            let was = e.is_writable();
            let sid = e.sid;
            e.send_window = ((e.send_window as i64) + delta) as i32;
            let now = e.is_writable();
            if delta > 0 && !was && now {
                on_unblocked(sid);
            }
            if self.inner.is_none() {
                any_blocked |= !now;
            } else if was != now {
                let (u, ready) = (e.urgency(), e.is_data_ready());
                if now {
                    self.on_window_opened_slot(table, slot, u, ready);
                } else {
                    self.unlink_both_slots(table, slot, u);
                }
            }
        }
        if self.inner.is_none() && any_blocked {
            let _ = self.materialize_inner(table);
        }
    }
}
