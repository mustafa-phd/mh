//! O(1) RFC 9218 priority scheduling, slot-indexed slab stream table, and intrusive dual stream queues.

use crate::{
    conn::{H2Connection, StreamState},
    error::H2Error,
    frame::StreamPriority,
};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::{
    binary_http::{next_intmap_seed, BodyTracker, IntMap, IntrusiveKey, IntrusiveLink, IntrusiveList, RequestMethod, UrgencyBuckets},
    impl_default,
};

pub(crate) const SLOT_NONE: u32 = u32::MAX;
const INLINE_SLOTS: usize = 1;
const EMPTY_BODY_TRACKER: BodyTracker = match BodyTracker::new(None, u64::MAX) {
    Ok(t) => t,
    Err(_) => panic!("BodyTracker::new(None, u64::MAX) is infallible"),
};
#[inline]
pub(crate) fn next_seed32() -> u32 {
    next_intmap_seed() as u32
}

#[inline(always)]
fn move_bucket<S>(b: &mut UrgencyBuckets<u32>, old_u: usize, new_u: usize, slot: u32, store: &mut S, mut link_of: impl FnMut(&mut S, u32) -> Option<&mut IntrusiveLink<u32>>) {
    b.unlink(old_u, slot, store, &mut link_of);
    b.push_back(new_u, slot, store, link_of);
}
#[inline(always)]
fn rotate_bucket<S>(b: &mut UrgencyBuckets<u32>, u: usize, slot: u32, store: &mut S, link_of: impl FnMut(&mut S, u32) -> Option<&mut IntrusiveLink<u32>>) {
    if b.tail(u) != Some(slot) {
        move_bucket(b, u, u, slot, store, link_of);
    }
}

#[derive(Clone, Copy, Debug)]
struct SchedNode {
    sid: u32,
    link: IntrusiveLink<u32>,
    blocked_epoch: u64,
    urgency: u8,
    blocked: bool,
}

/// Bounded O(1) writable-only RFC 9218 §9 priority scheduler using a reusable slab, intrusive urgency buckets (`0..=7`), and O(1) blocked-stream unlinking.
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
    nodes: Vec<SchedNode>,
    free_head: u32,
    buckets: UrgencyBuckets<u32>,
    blocked: IntrusiveList<u32>,
    pending_recheck: IntrusiveList<u32>,
    recheck_epoch: u64,
    blocked_count: u32,
    last_window_epoch: u64,
    index: IntMap<u32>,
}
impl_default!(PriorityScheduler => Self::new());
impl PriorityScheduler {
    #[inline]
    const fn new_with_index(index: IntMap<u32>) -> Self {
        Self {
            nodes: Vec::new(),
            free_head: SLOT_NONE,
            buckets: UrgencyBuckets::EMPTY,
            blocked: IntrusiveList::EMPTY,
            pending_recheck: IntrusiveList::EMPTY,
            recheck_epoch: 0,
            blocked_count: 0,
            last_window_epoch: 0,
            index,
        }
    }
    #[doc = "Creates an empty [`PriorityScheduler`]."]
    #[inline]
    pub const fn new() -> Self {
        Self::new_with_index(IntMap::new())
    }
    #[doc = "Creates an empty [`PriorityScheduler`] with a caller-supplied 64-bit hash seed for `no_std` collision resistance."]
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self::new_with_index(IntMap::with_seed(seed))
    }
    #[doc = "Returns `true` if no streams are currently queued."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    #[inline(always)]
    fn node_link<S: core::ops::DerefMut<Target = [SchedNode]>>(v: &mut S, s: u32) -> Option<&mut IntrusiveLink<u32>> {
        Some(&mut v[s as usize].link)
    }
    #[inline(always)]
    fn link_tail(&mut self, slot: u32, u: usize) {
        self.buckets.push_back(u, slot, &mut self.nodes, Self::node_link);
    }
    #[inline(always)]
    fn unlink_node(&mut self, slot: u32, u: usize) {
        self.buckets.unlink(u, slot, &mut self.nodes, Self::node_link);
    }
    #[inline(always)]
    fn link_blocked(&mut self, slot: u32) {
        let n = &mut self.nodes[slot as usize];
        (n.blocked, n.blocked_epoch) = (true, self.recheck_epoch);
        self.blocked.push_back(slot, &mut self.nodes, Self::node_link);
        self.blocked_count += 1;
    }
    #[inline(always)]
    fn unlink_blocked(&mut self, slot: u32) {
        let n = &mut self.nodes[slot as usize];
        let (l, in_blocked) = (core::mem::replace(&mut n.link, IntrusiveLink::EMPTY), n.blocked_epoch == self.recheck_epoch);
        n.blocked = false;
        if in_blocked {
            self.blocked.unlink_links(l, &mut self.nodes, Self::node_link);
        } else {
            self.pending_recheck.unlink_links(l, &mut self.nodes, Self::node_link);
        }
        self.blocked_count -= 1;
    }
    #[inline(always)]
    fn free_node(&mut self, slot: u32) {
        self.nodes[slot as usize].link.next = self.free_head;
        self.free_head = slot;
    }
    #[doc = "Queues or reprioritizes `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1) with zero stale entries."]
    #[inline]
    pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
        if stream_id == 0 {
            return;
        }
        let u = priority.urgency.min(7);
        if let Some(&slot) = self.index.get(stream_id as u64) {
            let n = &mut self.nodes[slot as usize];
            if n.blocked {
                n.urgency = u;
                return;
            }
            let old_u = n.urgency;
            if old_u != u {
                self.nodes[slot as usize].urgency = u;
                move_bucket(&mut self.buckets, old_u as usize, u as usize, slot, &mut self.nodes, Self::node_link);
            }
            return;
        }
        let node = SchedNode { sid: stream_id, link: IntrusiveLink::EMPTY, blocked_epoch: 0, urgency: u, blocked: false };
        let slot = if self.free_head != SLOT_NONE {
            let s = self.free_head;
            self.free_head = self.nodes[s as usize].link.next;
            self.nodes[s as usize] = node;
            s
        } else {
            let s = self.nodes.len() as u32;
            self.nodes.push(node);
            s
        };
        self.index.insert(stream_id as u64, slot);
        self.link_tail(slot, u as usize);
    }
    #[doc = "Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse."]
    #[inline]
    pub fn remove(&mut self, stream_id: u32) {
        let Some(slot) = self.index.remove(stream_id as u64) else { return };
        if self.nodes[slot as usize].blocked {
            self.unlink_blocked(slot);
        } else {
            let u = self.nodes[slot as usize].urgency as usize;
            self.unlink_node(slot, u);
        }
        self.free_node(slot);
    }
    #[doc = "Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1)."]
    #[inline]
    pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) {
        self.push(stream_id, priority);
    }
    #[doc = "Unlinks flow-control-blocked `stream_id` from writable urgency queues in O(1) until unblocked."]
    #[inline]
    pub fn on_stream_blocked(&mut self, stream_id: u32) {
        let Some(&slot) = self.index.get(stream_id as u64) else { return };
        if !self.nodes[slot as usize].blocked {
            let u = self.nodes[slot as usize].urgency as usize;
            self.unlink_node(slot, u);
            self.link_blocked(slot);
        }
    }
    #[doc = "Re-links previously blocked `stream_id` into its writable urgency queue in O(1) on `WINDOW_UPDATE`."]
    #[inline]
    pub fn on_window_update(&mut self, stream_id: u32) {
        let Some(&slot) = self.index.get(stream_id as u64) else { return };
        if self.nodes[slot as usize].blocked {
            self.unlink_blocked(slot);
            let u = self.nodes[slot as usize].urgency as usize;
            self.link_tail(slot, u);
        }
    }
    #[inline(always)]
    fn relink_unblocked_prio(&mut self, slot: u32, prio: StreamPriority) {
        self.unlink_blocked(slot);
        let u = prio.urgency.min(7);
        self.nodes[slot as usize].urgency = u;
        self.link_tail(slot, u as usize);
    }
    #[inline(always)]
    fn relink_unblocked(&mut self, slot: u32, sid: u32, conn: &H2Connection) {
        self.relink_unblocked_prio(slot, conn.stream_priority(sid));
    }
    #[inline(always)]
    fn drop_node(&mut self, slot: u32, sid: u32, blocked: bool, u: usize) {
        if blocked {
            self.unlink_blocked(slot);
        } else {
            self.unlink_node(slot, u);
        }
        self.free_node(slot);
        self.index.remove(sid as u64);
    }
    #[cold]
    #[inline(never)]
    fn sync_unblocked(&mut self, conn: &H2Connection) {
        let epoch = conn.window_epoch();
        if !conn.for_each_unblocked_since(self.last_window_epoch, |sid| {
            if let Some(&slot) = self.index.get(sid as u64)
                && self.nodes[slot as usize].blocked
            {
                self.relink_unblocked(slot, sid, conn);
            }
        }) {
            let old = core::mem::replace(&mut self.blocked, IntrusiveList::EMPTY);
            if old.head().is_some() {
                self.pending_recheck.append_list(old, &mut self.nodes, Self::node_link);
                self.recheck_epoch = self.recheck_epoch.wrapping_add(1);
            }
        }
        self.last_window_epoch = epoch;
    }
    #[cold]
    #[inline(never)]
    fn drain_pending_recheck(&mut self, conn: &H2Connection) {
        while let Some(c) = self.pending_recheck.head() {
            let sid = self.nodes[c as usize].sid;
            match conn.stream_sched_info(sid) {
                Some((StreamState::Open | StreamState::HalfClosedRemote, prio, send_win)) => {
                    if send_win > 0 {
                        self.relink_unblocked_prio(c, prio);
                    } else {
                        self.unlink_blocked(c);
                        self.link_blocked(c);
                    }
                }
                _ => self.drop_node(c, sid, true, 0),
            }
        }
    }
    #[doc = "Pops the next highest-priority writable stream in O(1) amortized using writable-only urgency queues with immediate unlinking of flow-control-blocked streams."]
    #[inline]
    pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
        if conn.conn_send_window() <= 0 {
            return None;
        }
        let epoch = conn.window_epoch();
        if self.blocked_count > 0 && epoch != self.last_window_epoch {
            self.sync_unblocked(conn);
        }
        if self.pending_recheck.head().is_some() {
            self.drain_pending_recheck(conn);
        }
        let mut mask = self.buckets.mask();
        while mask != 0 {
            let u = mask.trailing_zeros() as usize;
            let (mut jumped, mut cur, stop) = (false, self.buckets.head(u), self.buckets.tail(u));
            while let Some(c) = cur {
                let (next, sid, at_stop) = (u32::from_link(self.nodes[c as usize].link.next), self.nodes[c as usize].sid, Some(c) == stop);
                let Some((StreamState::Open | StreamState::HalfClosedRemote, prio, send_win)) = conn.stream_sched_info(sid) else {
                    self.drop_node(c, sid, false, u);
                    if at_stop {
                        break;
                    }
                    cur = next;
                    continue;
                };
                let nu = prio.urgency.min(7) as usize;
                if nu != u {
                    self.nodes[c as usize].urgency = nu as u8;
                    move_bucket(&mut self.buckets, u, nu, c, &mut self.nodes, Self::node_link);
                    mask |= 1u8 << nu;
                    if nu < u {
                        jumped = true;
                        break;
                    } else if at_stop {
                        break;
                    }
                    cur = next;
                    continue;
                }
                if send_win <= 0 {
                    self.unlink_node(c, u);
                    self.link_blocked(c);
                    self.last_window_epoch = epoch;
                    if at_stop {
                        break;
                    }
                    cur = next;
                    continue;
                }
                if !requeue_if_incremental {
                    self.drop_node(c, sid, false, u);
                } else if prio.incremental {
                    rotate_bucket(&mut self.buckets, u, c, &mut self.nodes, Self::node_link);
                }
                return Some(sid);
            }
            if !jumped {
                mask &= !(1u8 << u);
            }
        }
        None
    }
}

pub(crate) const QUEUE_WRITABLE: usize = 0;
pub(crate) const QUEUE_READY: usize = 1;
const FLAG_HEADERS_RECV: u16 = 1 << 1;
const FLAG_LOCAL_HDRS_SENT: u16 = 1 << 2;
const FLAG_METHOD_SHIFT: u16 = 3;
pub(crate) const FLAG_WRITABLE_LINKED: u16 = 1 << 5;
pub(crate) const FLAG_DATA_READY: u16 = 1 << 6;
pub(crate) const FLAG_READY_LINKED: u16 = 1 << 7;
const FLAG_HAS_OUT_CL: u16 = 1 << 8;
const FLAG_EXT_CONNECT: u16 = 1 << 9;
const FLAG_PUSHED: u16 = 1 << 10;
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
    pub(crate) pending_release: u32,
    in_body: BodyTracker,
    out_body_remaining: u64,
    pub(crate) flags: u16,
    pub(crate) informational_count: u16,
    pub(crate) priority: StreamPriority,
    pub(crate) state: StreamState,
    pub(crate) links: [IntrusiveLink<u32>; 2],
}
const _: () = assert!(core::mem::size_of::<StreamEntry>() <= 64);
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
    pub(crate) const EMPTY: Self = Self {
        sid: 0,
        recv_window: 0,
        send_window: 0,
        pending_release: 0,
        in_body: EMPTY_BODY_TRACKER,
        out_body_remaining: 0,
        informational_count: 0,
        links: [IntrusiveLink { prev: 0, next: 0 }; 2],
        priority: StreamPriority { urgency: 0, incremental: false },
        state: StreamState::Idle,
        flags: 0,
    };
    #[inline(always)]
    const fn from_parts(sid: u32, recv_window: u32, send_window: u32, in_body: BodyTracker, init: StreamInit) -> Self {
        let (out_body_remaining, has_out_cl) = match init.out_expected {
            Some(cl) => (cl, FLAG_HAS_OUT_CL),
            None => (0, 0),
        };
        let flags = has_out_cl | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
        Self {
            sid,
            recv_window: recv_window as i32,
            send_window: send_window as i32,
            pending_release: 0,
            in_body,
            out_body_remaining,
            informational_count: 0,
            links: [IntrusiveLink::EMPTY; 2],
            priority: init.priority,
            state: init.state,
            flags,
        }
    }
    #[inline(always)]
    pub(crate) fn new_fast(sid: u32, recv_window: u32, send_window: u32, eff_max: u64, init: StreamInit) -> Self {
        let in_body = match BodyTracker::new(init.expected, eff_max) {
            Ok(t) => t,
            Err(_) => EMPTY_BODY_TRACKER,
        };
        Self::from_parts(sid, recv_window, send_window, in_body, init)
    }
    #[inline(always)]
    pub(crate) fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<Self, H2Error> {
        let eff_max = if init.method == RequestMethod::Connect { u64::MAX } else { max_body };
        Ok(Self::from_parts(sid, recv_window, send_window, BodyTracker::new(init.expected, eff_max)?, init))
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
    pub(crate) const fn is_ext_connect(&self) -> bool {
        (self.flags & FLAG_EXT_CONNECT) != 0
    }
    #[inline(always)]
    pub(crate) fn set_ext_connect(&mut self, v: bool) {
        self.flags = if v { self.flags | FLAG_EXT_CONNECT } else { self.flags & !FLAG_EXT_CONNECT };
    }
    #[inline(always)]
    pub(crate) const fn is_pushed(&self) -> bool {
        (self.flags & FLAG_PUSHED) != 0
    }
    #[inline(always)]
    pub(crate) fn set_pushed(&mut self, v: bool) {
        self.flags = if v { self.flags | FLAG_PUSHED } else { self.flags & !FLAG_PUSHED };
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
    pub(crate) fn set_body_expected(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> {
        self.in_body = BodyTracker::new(expected, max_body)?;
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn push_body(&mut self, len: usize) -> Result<(), H2Error> {
        self.in_body.push(len).map_err(H2Error::from)
    }
    #[inline(always)]
    pub(crate) const fn finish_body(&self) -> Result<(), H2Error> {
        if self.in_body.finish().is_ok() {
            Ok(())
        } else {
            Err(H2Error::ContentLengthMismatch)
        }
    }
    #[inline(always)]
    pub(crate) fn set_out_body_expected(&mut self, expected: Option<u64>) {
        (self.out_body_remaining, self.flags) = match expected {
            Some(cl) => (cl, self.flags | FLAG_HAS_OUT_CL),
            None => (0, self.flags & !FLAG_HAS_OUT_CL),
        };
    }
    #[inline(always)]
    pub(crate) const fn check_out_body(&self, len: usize, end_stream: bool) -> Result<(), H2Error> {
        if (self.flags & FLAG_HAS_OUT_CL) != 0 {
            let n = len as u64;
            ensure!(n <= self.out_body_remaining, H2Error::ContentLengthMismatch);
            ensure!(!end_stream || n == self.out_body_remaining, H2Error::ContentLengthMismatch);
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn advance_out_body(&mut self, len: usize) {
        if (self.flags & FLAG_HAS_OUT_CL) != 0 {
            self.out_body_remaining -= len as u64;
        }
    }
    #[inline(always)]
    pub(crate) const fn finish_out_body(&self) -> Result<(), H2Error> {
        ensure!((self.flags & FLAG_HAS_OUT_CL) == 0 || self.out_body_remaining == 0, H2Error::ContentLengthMismatch);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct StreamOverflow {
    entries: Vec<StreamEntry>,
    dir: Vec<u32>,
    index: Option<Box<IntMap<u32>>>,
    active: IntrusiveList<u32>,
    active_links: Vec<IntrusiveLink<u32>>,
    free_head: u32,
    dir_seed: u32,
    dir_mask: u32,
    last_sid: u32,
    last_slot: u32,
    sorted: bool,
}
impl StreamOverflow {
    #[inline]
    fn new(hash_seed: u64) -> Self {
        let dir_seed = if hash_seed != 0 { (hash_seed ^ (hash_seed >> 32)) as u32 | 1 } else { 0 };
        Self { entries: Vec::new(), dir: Vec::new(), index: None, active: IntrusiveList::EMPTY, active_links: Vec::new(), free_head: SLOT_NONE, dir_seed, dir_mask: 0, last_sid: 0, last_slot: 0, sorted: true }
    }
    #[inline(always)]
    fn dir_index(&self, sid: u32) -> usize {
        if self.dir_seed == 0 {
            ((sid >> 1) & self.dir_mask) as usize
        } else {
            ((((sid >> 1) ^ (sid >> 16)).wrapping_mul(self.dir_seed)) & self.dir_mask) as usize
        }
    }
    #[inline]
    fn reset_retaining_capacity(&mut self) {
        self.entries.clear();
        if !self.dir.is_empty() {
            self.dir.fill(SLOT_NONE);
        }
        if let Some(ix) = self.index.as_deref_mut() {
            ix.clear();
        }
        (self.active, self.free_head, self.last_sid, self.sorted) = (IntrusiveList::EMPTY, SLOT_NONE, 0, true);
        self.active_links.clear();
    }
    #[inline]
    fn new_index(seed: u64) -> Box<IntMap<u32>> {
        Box::new(if seed != 0 { IntMap::with_seed(seed) } else { IntMap::new() })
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
    fn materialize_active(&mut self, inline_sid: u32) {
        self.active_links.resize(INLINE_SLOTS + self.entries.len(), IntrusiveLink::EMPTY);
        if inline_sid != 0 {
            self.link_active(0);
        }
        for i in 0..self.entries.len() {
            if self.entries[i].sid != 0 {
                self.link_active((INLINE_SLOTS + i) as u32);
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn rebuild_dir(&mut self, next_len: usize, hash_seed: u64) {
        let cap = next_len.next_power_of_two().max(64);
        self.dir_mask = (cap - 1) as u32;
        self.dir.clear();
        self.dir.resize(cap, SLOT_NONE);
        if let Some(ix) = self.index.as_deref_mut() {
            ix.clear();
        }
        let mut any_collision = false;
        for (i, e) in self.entries.iter().enumerate() {
            if e.sid != 0 {
                let (slot, di) = ((INLINE_SLOTS + i) as u32, self.dir_index(e.sid));
                if self.dir[di] == SLOT_NONE {
                    self.dir[di] = slot;
                } else {
                    self.index.get_or_insert_with(|| Self::new_index(hash_seed)).insert(e.sid as u64, slot);
                    any_collision = true;
                }
            }
        }
        if !any_collision {
            self.index = None;
        }
    }
    #[cold]
    #[inline(never)]
    fn insert_collision_cold(&mut self, sid: u32, slot: u32, hash_seed: u64) {
        self.index.get_or_insert_with(|| Self::new_index(hash_seed)).insert(sid as u64, slot);
    }
    #[cold]
    #[inline(never)]
    fn grow_entries(&mut self) {
        let cur = self.entries.capacity();
        let next = match cur {
            0 => 16,
            1..=128 => cur * 4,
            _ => cur * 2,
        };
        self.entries.reserve_exact(next - self.entries.len());
    }
    #[cold]
    #[inline(never)]
    fn remove_collision_cold(&mut self, old_sid: u32) {
        if let Some(ix) = self.index.as_deref_mut() {
            ix.remove(old_sid as u64);
            if ix.is_empty() {
                self.index = None;
            }
        }
    }
    #[inline(always)]
    fn lookup_dir_or_index(&self, sid: u32) -> Option<u32> {
        if !self.dir.is_empty() {
            let s = self.dir[self.dir_index(sid)];
            if s != SLOT_NONE {
                if self.entries[(s as usize) - INLINE_SLOTS].sid == sid {
                    return Some(s);
                }
            } else if self.index.is_none() {
                return None;
            }
        }
        self.index.as_deref().and_then(|ix| ix.get(sid as u64).copied())
    }
    #[inline(always)]
    fn record_dir(&mut self, sid: u32, slot: u32, hash_seed: u64) {
        let di = self.dir_index(sid);
        if self.dir[di] == SLOT_NONE {
            self.dir[di] = slot;
        } else {
            self.insert_collision_cold(sid, slot, hash_seed);
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamTable {
    inline: StreamEntry,
    overflow: Option<Box<StreamOverflow>>,
    count: u32,
    retain_cap: u32,
    hash_seed: u64,
}
impl StreamTable {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { inline: StreamEntry::EMPTY, overflow: None, count: 0, retain_cap: 16, hash_seed: 0 }
    }
    #[inline(always)]
    pub(crate) fn set_retain_cap(&mut self, cap: u32) {
        self.retain_cap = cap.clamp(16, 4096);
        if self.count == 0 {
            self.on_empty_overflow();
        }
    }
    #[inline(always)]
    pub(crate) fn set_hash_seed(&mut self, seed: u64) {
        self.hash_seed = seed;
    }
    #[inline(always)]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.hash_seed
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
    pub(crate) fn active_head(&self) -> Option<u32> {
        if let Some(ov) = self.overflow.as_deref() {
            if !ov.active_links.is_empty() {
                return ov.active.head();
            }
            if self.inline.sid != 0 {
                return Some(0);
            }
            return (!ov.entries.is_empty()).then_some(INLINE_SLOTS as u32);
        }
        (self.inline.sid != 0).then_some(0)
    }
    #[inline(always)]
    pub(crate) fn next_active(&self, slot: u32) -> Option<u32> {
        let ov = self.overflow.as_deref()?;
        if !ov.active_links.is_empty() {
            u32::from_link(ov.active_links[slot as usize].next)
        } else {
            let next = slot + 1;
            ((next as usize) < INLINE_SLOTS + ov.entries.len()).then_some(next)
        }
    }
    #[inline(always)]
    pub(crate) fn slot_of_nonzero(&self, sid: u32) -> Option<u32> {
        if self.inline.sid == sid {
            return Some(0);
        }
        let ov = self.overflow.as_deref()?;
        if ov.last_sid == sid {
            return Some(ov.last_slot);
        }
        if ov.dir.is_empty() && ov.sorted {
            return ov.entries.binary_search_by_key(&sid, |e| e.sid).ok().map(|i| (INLINE_SLOTS + i) as u32);
        }
        ov.lookup_dir_or_index(sid)
    }
    #[inline(always)]
    pub(crate) fn slot_of(&self, sid: u32) -> Option<u32> {
        (sid != 0).then(|| self.slot_of_nonzero(sid)).flatten()
    }
    #[inline(always)]
    pub(crate) fn get_slot(&self, slot: u32) -> &StreamEntry {
        if slot == 0 {
            &self.inline
        } else {
            self.overflow.as_deref().map_or(&self.inline, |ov| &ov.entries[(slot as usize) - INLINE_SLOTS])
        }
    }
    #[inline(always)]
    pub(crate) fn get_slot_mut(&mut self, slot: u32) -> &mut StreamEntry {
        if slot == 0 {
            &mut self.inline
        } else {
            self.overflow.as_deref_mut().map_or(&mut self.inline, |ov| &mut ov.entries[(slot as usize) - INLINE_SLOTS])
        }
    }
    #[inline(always)]
    pub(crate) fn get(&self, sid: u32) -> Option<&StreamEntry> {
        self.slot_of(sid).map(|s| self.get_slot(s))
    }
    #[inline(always)]
    pub(crate) fn get_mut_with_slot_nonzero(&mut self, sid: u32) -> Option<(u32, &mut StreamEntry)> {
        if self.inline.sid == sid {
            return Some((0, &mut self.inline));
        }
        let hash_seed = self.hash_seed;
        let count = self.count as usize;
        let ov = self.overflow.as_deref_mut()?;
        if ov.last_sid == sid {
            let s = ov.last_slot;
            return Some((s, &mut ov.entries[(s as usize) - INLINE_SLOTS]));
        }
        if ov.dir.is_empty() && !ov.entries.is_empty() {
            ov.rebuild_dir(count * 4, hash_seed);
        }
        let s = ov.lookup_dir_or_index(sid)?;
        (ov.last_sid, ov.last_slot) = (sid, s);
        Some((s, &mut ov.entries[(s as usize) - INLINE_SLOTS]))
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> {
        (sid != 0).then(|| self.get_mut_with_slot_nonzero(sid)).flatten().map(|(_, e)| e)
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, entry: StreamEntry) {
        self.inline = entry;
        self.count = 1;
    }
    #[inline(always)]
    pub(crate) fn insert_slot(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        if self.inline.sid == 0 {
            self.inline = entry;
            self.count += 1;
            if let Some(ov) = self.overflow.as_deref_mut()
                && !ov.active_links.is_empty()
            {
                ov.link_active(0);
            }
            return 0;
        } else if self.inline.sid == sid {
            self.inline = entry;
            return 0;
        }
        if let Some(ov) = self.overflow.as_deref_mut()
            && ov.free_head == SLOT_NONE
            && ov.entries.len() < ov.entries.capacity()
            && ov.active_links.is_empty()
            && ((ov.dir.is_empty() && ov.sorted && sid > ov.last_sid) || (!ov.dir.is_empty() && ((self.count as usize) + 1) < ov.dir.len()))
        {
            let slot = (INLINE_SLOTS + ov.entries.len()) as u32;
            ov.entries.push(entry);
            self.count += 1;
            if !ov.dir.is_empty() {
                ov.record_dir(sid, slot, self.hash_seed);
            }
            (ov.last_sid, ov.last_slot) = (sid, slot);
            return slot;
        }
        self.insert_overflow(sid, entry)
    }
    #[inline(never)]
    fn insert_overflow(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        let hash_seed = self.hash_seed;
        let ov = self.overflow.get_or_insert_with(|| Box::new(StreamOverflow::new(hash_seed)));
        let slot = if ov.free_head != SLOT_NONE {
            ov.sorted = false;
            let s = ov.free_head;
            let idx = (s as usize) - INLINE_SLOTS;
            ov.free_head = ov.entries[idx].links[0].next;
            ov.entries[idx] = entry;
            s
        } else {
            if ov.entries.len() == ov.entries.capacity() {
                ov.grow_entries();
            }
            if ov.entries.last().is_some_and(|e| sid <= e.sid) {
                ov.sorted = false;
            }
            let s = (INLINE_SLOTS + ov.entries.len()) as u32;
            ov.entries.push(entry);
            s
        };
        if !ov.active_links.is_empty() {
            ov.link_active(slot);
        }
        self.count += 1;
        (ov.last_sid, ov.last_slot) = (sid, slot);
        if ov.dir.is_empty() && ov.sorted {
            return slot;
        }
        if (self.count as usize) >= ov.dir.len() {
            ov.rebuild_dir((self.count as usize) * 4, hash_seed);
            return slot;
        }
        ov.record_dir(sid, slot, hash_seed);
        slot
    }
    #[inline]
    fn on_empty_overflow(&mut self) {
        if let Some(ov) = self.overflow.as_deref_mut() {
            if ov.entries.capacity() <= self.retain_cap as usize {
                ov.reset_retaining_capacity();
            } else {
                self.overflow = None;
            }
        }
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, slot: u32) {
        if slot == 0 {
            self.inline.sid = 0;
            self.count -= 1;
            if self.overflow.is_some() {
                self.remove_slot0_overflow();
            }
        } else {
            self.remove_overflow(slot);
        }
    }
    #[cold]
    #[inline(never)]
    fn remove_slot0_overflow(&mut self) {
        if self.count == 0 {
            self.on_empty_overflow();
        } else if let Some(ov) = self.overflow.as_deref_mut()
            && !ov.active_links.is_empty()
        {
            ov.unlink_active(0);
        }
    }
    #[inline(never)]
    fn remove_overflow(&mut self, slot: u32) {
        self.count -= 1;
        if self.count == 0 {
            self.on_empty_overflow();
            return;
        }
        let Some(ov) = self.overflow.as_deref_mut() else { return };
        ov.sorted = false;
        if ov.last_slot == slot {
            ov.last_sid = 0;
        }
        if ov.active_links.is_empty() {
            ov.materialize_active(self.inline.sid);
        }
        ov.unlink_active(slot);
        let idx = (slot as usize) - INLINE_SLOTS;
        let old_sid = ov.entries[idx].sid;
        (ov.entries[idx].sid, ov.entries[idx].links[0].next, ov.free_head) = (0, ov.free_head, slot);
        if ov.dir.is_empty() {
            ov.rebuild_dir((self.count as usize) * 4, self.hash_seed);
            return;
        }
        let di = ov.dir_index(old_sid);
        if ov.dir[di] == slot {
            ov.dir[di] = SLOT_NONE;
        }
        if ov.index.is_some() {
            ov.remove_collision_cold(old_sid);
        }
    }
    #[inline(always)]
    pub(crate) fn reset_for_upgrade(&mut self, retain_cap: u32) {
        self.inline.sid = 0;
        self.count = 0;
        self.retain_cap = retain_cap.clamp(16, 4096);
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
pub(crate) struct StreamQueues {
    inner: Option<Box<[UrgencyBuckets<u32>; 2]>>,
    lazy_u3: bool,
}
impl StreamQueues {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { inner: None, lazy_u3: true }
    }
    #[inline(always)]
    pub(crate) fn reset(&mut self) {
        if self.inner.is_some() {
            self.inner = None;
        }
        self.lazy_u3 = true;
    }
    #[inline(always)]
    pub(crate) const fn is_lazy_u3(&self) -> bool {
        self.lazy_u3
    }
    #[inline(always)]
    fn after_insert(&mut self, table: &mut StreamTable, slot: u32, writable: bool, u: usize) {
        if self.lazy_u3 && writable && u == 3 {
            return;
        }
        let _ = self.ensure_inner(table);
        if writable {
            self.link_slot::<QUEUE_WRITABLE>(table, slot, u);
        }
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, table: &mut StreamTable, entry: StreamEntry) {
        let (writable, u) = (entry.is_writable(), entry.priority.urgency.min(7) as usize);
        table.insert_first(entry);
        self.after_insert(table, 0, writable, u);
    }
    #[cold]
    #[inline(never)]
    fn materialize_inner(&mut self, table: &mut StreamTable) -> &mut [UrgencyBuckets<u32>; 2] {
        self.lazy_u3 = false;
        let (mut buckets, mut cur) = ([UrgencyBuckets::EMPTY; 2], table.active_head());
        while let Some(slot) = cur {
            cur = table.next_active(slot);
            let e = table.get_slot(slot);
            if e.is_writable() {
                let u = e.priority.urgency.min(7) as usize;
                let l = buckets[QUEUE_WRITABLE].link_tail(u, slot, table, Self::slot_link_mut::<QUEUE_WRITABLE>);
                let e = table.get_slot_mut(slot);
                (e.links[QUEUE_WRITABLE], e.flags) = (l, e.flags | FLAG_WRITABLE_LINKED);
            }
        }
        self.inner.insert(Box::new(buckets))
    }
    #[inline(always)]
    fn ensure_inner(&mut self, table: &mut StreamTable) -> &mut [UrgencyBuckets<u32>; 2] {
        match self.inner {
            Some(ref mut inner) => inner,
            None => self.materialize_inner(table),
        }
    }
    #[inline(always)]
    pub(crate) fn next<const Q: usize>(&self, table: &StreamTable, conn_send_window: i32) -> Option<u32> {
        if conn_send_window <= 0 {
            return None;
        }
        let slot = if let Some(inner) = self.inner.as_deref() {
            inner[Q].peek_highest()
        } else if Q == QUEUE_WRITABLE && self.lazy_u3 {
            table.active_head()
        } else {
            None
        };
        slot.map(|s| table.get_slot(s).sid)
    }
    #[inline(always)]
    fn slot_link_mut<const Q: usize>(t: &mut StreamTable, s: u32) -> Option<&mut IntrusiveLink<u32>> {
        if s == 0 {
            Some(&mut t.inline.links[Q])
        } else {
            t.overflow.as_deref_mut().and_then(|ov| ov.entries.get_mut((s as usize) - INLINE_SLOTS)).map(|e| &mut e.links[Q])
        }
    }
    #[inline(always)]
    fn link_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        let inner = self.ensure_inner(table);
        if (table.get_slot(slot).flags & linked_flag(Q)) != 0 {
            return;
        }
        let l = inner[Q].link_tail(u, slot, table, Self::slot_link_mut::<Q>);
        let e = table.get_slot_mut(slot);
        (e.links[Q], e.flags) = (l, e.flags | linked_flag(Q));
    }
    #[inline(always)]
    fn unlink_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        let e = table.get_slot_mut(slot);
        if (e.flags & linked_flag(Q)) == 0 {
            return;
        }
        let link = core::mem::replace(&mut e.links[Q], IntrusiveLink::EMPTY);
        e.flags &= !linked_flag(Q);
        if let Some(inner) = self.inner.as_deref_mut() {
            inner[Q].unlink_links(u, link, table, Self::slot_link_mut::<Q>);
        }
    }
    #[inline(always)]
    fn unlink_both_slots(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u);
        self.unlink_slot::<QUEUE_READY>(table, slot, u);
    }
    #[inline(always)]
    pub(crate) fn insert_request_stream(
        &mut self, table: &mut StreamTable, sid: u32, (recv_window, send_window): (u32, u32), max_body: u64, expected: Option<u64>, (end_stream, method, priority): (bool, RequestMethod, StreamPriority),
    ) {
        let entry = StreamEntry::new_fast(
            sid,
            recv_window,
            send_window,
            max_body,
            StreamInit { state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, expected, out_expected: None, headers_received: true, local_headers_sent: false, method, priority },
        );
        self.insert_stream(table, sid, entry);
    }
    #[inline(always)]
    pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, entry: StreamEntry) {
        let (u, writable) = (entry.priority.urgency.min(7) as usize, entry.is_writable());
        let slot = table.insert_slot(sid, entry);
        self.after_insert(table, slot, writable, u);
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if self.inner.is_some() {
            let e = table.get_slot(slot);
            if (e.flags & (FLAG_WRITABLE_LINKED | FLAG_READY_LINKED)) != 0 {
                self.unlink_both_slots(table, slot, e.priority.urgency.min(7) as usize);
            }
        }
        table.remove_slot(slot);
    }
    #[inline(always)]
    pub(crate) fn on_half_closed_local_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if self.lazy_u3 {
            let _ = self.materialize_inner(table);
        }
        let e = table.get_slot(slot);
        if (e.flags & (FLAG_WRITABLE_LINKED | FLAG_READY_LINKED)) != 0 {
            self.unlink_both_slots(table, slot, e.priority.urgency.min(7) as usize);
        }
    }
    #[inline]
    pub(crate) fn set_priority(&mut self, table: &mut StreamTable, sid: u32, priority: StreamPriority) -> bool {
        let (new_prio, Some(slot)) = (StreamPriority::new(priority.urgency, priority.incremental), table.slot_of(sid)) else { return false };
        let e = table.get_slot_mut(slot);
        let (old_u, new_u) = (e.priority.urgency.min(7) as usize, new_prio.urgency as usize);
        if old_u == new_u {
            e.priority = new_prio;
            return true;
        }
        let _ = self.ensure_inner(table);
        self.unlink_both_slots(table, slot, old_u);
        let e = table.get_slot_mut(slot);
        e.priority = new_prio;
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
            (e.is_writable(), e.priority.urgency.min(7) as usize)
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
        let (writable, u, ready) = (e.is_writable(), e.priority.urgency.min(7) as usize, e.is_data_ready());
        if writable {
            if self.lazy_u3 && u == 3 {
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
                rotate_bucket(&mut inner[QUEUE_WRITABLE], u, slot, table, Self::slot_link_mut::<QUEUE_WRITABLE>);
            }
            if rot_r {
                rotate_bucket(&mut inner[QUEUE_READY], u, slot, table, Self::slot_link_mut::<QUEUE_READY>);
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn apply_send_window_delta(&mut self, table: &mut StreamTable, delta: i64) {
        let (mut cur, mut any_blocked) = (table.active_head(), false);
        while let Some(slot) = cur {
            cur = table.next_active(slot);
            let e = table.get_slot_mut(slot);
            if !e.state.has_active_send_window() {
                continue;
            }
            let was = e.is_writable();
            e.send_window = ((e.send_window as i64) + delta) as i32;
            let now = e.is_writable();
            if self.lazy_u3 {
                any_blocked |= !now;
            } else if was != now {
                let (u, ready) = (e.priority.urgency.min(7) as usize, e.is_data_ready());
                if now {
                    self.on_window_opened_slot(table, slot, u, ready);
                } else {
                    self.unlink_both_slots(table, slot, u);
                }
            }
        }
        if self.lazy_u3 && any_blocked {
            let _ = self.materialize_inner(table);
        }
    }
}
