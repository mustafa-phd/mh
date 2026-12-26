//! O(1) RFC 9218 priority scheduling, slot-indexed slab stream table, and intrusive dual stream queues.

use crate::{
    conn::{H2Connection, StreamState},
    error::H2Error,
    frame::StreamPriority,
};
use alloc::{boxed::Box, vec::Vec};
use marbhttp_header_secure::binary_http::{next_intmap_seed, IntMap, IntrusiveKey, IntrusiveLink, IntrusiveList, RequestMethod, UrgencyBuckets};
pub(crate) const SLOT_NONE: u32 = u32::MAX;
const INLINE_SLOTS: usize = 1;
const MRU_SLOTS: usize = 8;
#[inline]
pub(crate) fn next_seed32() -> u32 {
    next_intmap_seed() as u32
}
#[derive(Clone, Copy, Debug)]
struct SchedNode {
    sid: u32,
    link: IntrusiveLink<u32>,
    urgency: u8,
    blocked: bool,
}
#[doc = "Bounded O(1) writable-only RFC 9218 §9 priority scheduler using a reusable slab, intrusive urgency buckets (`0..=7`), and O(1) blocked-stream unlinking."]
#[derive(Clone, Debug)]
pub struct PriorityScheduler {
    nodes: Vec<SchedNode>,
    free_head: u32,
    buckets: UrgencyBuckets<u32>,
    blocked: IntrusiveList<u32>,
    blocked_count: u32,
    last_window_epoch: u64,
    index: IntMap<u32>,
}
impl Default for PriorityScheduler {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
impl PriorityScheduler {
    #[doc = "Creates an empty [`PriorityScheduler`]."]
    #[inline]
    pub const fn new() -> Self {
        Self { nodes: Vec::new(), free_head: SLOT_NONE, buckets: UrgencyBuckets::EMPTY, blocked: IntrusiveList::EMPTY, blocked_count: 0, last_window_epoch: 0, index: IntMap::new() }
    }
    #[doc = "Returns `true` if no streams are currently queued."]
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    #[inline(always)]
    fn link_tail(&mut self, slot: u32, u: usize) {
        self.buckets.push_back(u, slot, &mut self.nodes, |v, s| Some(&mut v[s as usize].link));
    }
    #[inline(always)]
    fn unlink_node(&mut self, slot: u32, u: usize) {
        self.buckets.unlink(u, slot, &mut self.nodes, |v, s| Some(&mut v[s as usize].link));
    }
    #[inline(always)]
    fn link_blocked(&mut self, slot: u32) {
        self.nodes[slot as usize].blocked = true;
        self.blocked.push_back(slot, &mut self.nodes, |v, s| Some(&mut v[s as usize].link));
        self.blocked_count += 1;
    }
    #[inline(always)]
    fn unlink_blocked(&mut self, slot: u32) {
        let l = core::mem::replace(&mut self.nodes[slot as usize].link, IntrusiveLink::EMPTY);
        self.nodes[slot as usize].blocked = false;
        self.blocked.unlink_links(l, &mut self.nodes, |v, s| Some(&mut v[s as usize].link));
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
                self.unlink_node(slot, old_u as usize);
                self.nodes[slot as usize].urgency = u;
                self.link_tail(slot, u as usize);
            }
            return;
        }
        let node = SchedNode { sid: stream_id, link: IntrusiveLink::EMPTY, urgency: u, blocked: false };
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
    fn relink_unblocked(&mut self, slot: u32, sid: u32, conn: &H2Connection) {
        self.unlink_blocked(slot);
        let u = conn.stream_priority(sid).urgency.min(7);
        self.nodes[slot as usize].urgency = u;
        self.link_tail(slot, u as usize);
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
            let mut cur = self.blocked.head();
            while let Some(c) = cur {
                let (next, sid) = (u32::from_link(self.nodes[c as usize].link.next), self.nodes[c as usize].sid);
                if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) {
                    self.unlink_blocked(c);
                    self.free_node(c);
                    self.index.remove(sid as u64);
                } else if conn.stream_send_window(sid).is_some_and(|w| w > 0) {
                    self.relink_unblocked(c, sid, conn);
                }
                cur = next;
            }
        }
        self.last_window_epoch = epoch;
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
        let mut mask = self.buckets.mask();
        while mask != 0 {
            let u = mask.trailing_zeros() as usize;
            let (mut jumped, mut cur, stop) = (false, self.buckets.head(u), self.buckets.tail(u));
            while let Some(c) = cur {
                let (next, sid, at_stop) = (u32::from_link(self.nodes[c as usize].link.next), self.nodes[c as usize].sid, Some(c) == stop);
                if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) {
                    self.unlink_node(c, u);
                    self.free_node(c);
                    self.index.remove(sid as u64);
                    if at_stop {
                        break;
                    }
                    cur = next;
                    continue;
                }
                let prio = conn.stream_priority(sid);
                let nu = prio.urgency.min(7) as usize;
                if nu != u {
                    self.unlink_node(c, u);
                    self.nodes[c as usize].urgency = nu as u8;
                    self.link_tail(c, nu);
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
                if conn.stream_send_window(sid).is_some_and(|w| w <= 0) {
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
                    self.unlink_node(c, u);
                    self.free_node(c);
                    self.index.remove(sid as u64);
                } else if prio.incremental && self.buckets.tail(u) != Some(c) {
                    self.unlink_node(c, u);
                    self.link_tail(c, u);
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
const FLAG_HAS_CL: u16 = 1 << 0;
const FLAG_HEADERS_RECV: u16 = 1 << 1;
const FLAG_LOCAL_HDRS_SENT: u16 = 1 << 2;
const FLAG_METHOD_SHIFT: u16 = 3;
pub(crate) const FLAG_WRITABLE_LINKED: u16 = 1 << 5;
pub(crate) const FLAG_DATA_READY: u16 = 1 << 6;
pub(crate) const FLAG_READY_LINKED: u16 = 1 << 7;
const FLAG_HAS_OUT_CL: u16 = 1 << 8;
const LINKED_FLAGS: [u16; 2] = [FLAG_WRITABLE_LINKED, FLAG_READY_LINKED];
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
    pub(crate) body_expected: u64,
    pub(crate) body_received: u64,
    pub(crate) flags: u16,
    pub(crate) informational_count: u16,
    pub(crate) priority: StreamPriority,
    pub(crate) state: StreamState,
    pub(crate) links: [IntrusiveLink<u32>; 2],
    pub(crate) out_body_expected: u64,
    pub(crate) out_body_sent: u64,
}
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
        informational_count: 0,
        links: [IntrusiveLink { prev: 0, next: 0 }; 2],
        body_expected: 0,
        body_received: 0,
        out_body_expected: 0,
        out_body_sent: 0,
        priority: StreamPriority { urgency: 0, incremental: false },
        state: StreamState::Idle,
        flags: 0,
    };
    #[inline(always)]
    pub(crate) fn new_fast(sid: u32, recv_window: u32, send_window: u32, init: StreamInit) -> Self {
        let ((body_expected, has_cl), (out_body_expected, has_out_cl)) = (
            match init.expected {
                Some(cl) => (cl, FLAG_HAS_CL),
                None => (0, 0),
            },
            match init.out_expected {
                Some(cl) => (cl, FLAG_HAS_OUT_CL),
                None => (0, 0),
            },
        );
        let flags = has_cl | has_out_cl | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
        Self {
            sid,
            recv_window: recv_window as i32,
            send_window: send_window as i32,
            pending_release: 0,
            informational_count: 0,
            links: [IntrusiveLink::EMPTY; 2],
            body_expected,
            body_received: 0,
            out_body_expected,
            out_body_sent: 0,
            priority: init.priority,
            state: init.state,
            flags,
        }
    }
    #[inline(always)]
    pub(crate) fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<Self, H2Error> {
        if let Some(cl) = init.expected {
            ensure!(cl <= max_body, H2Error::BodyTooLarge);
        }
        Ok(Self::new_fast(sid, recv_window, send_window, init))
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
        (self.flags & LINKED_FLAGS[q]) != 0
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
    pub(crate) fn set_headers_received(&mut self) {
        self.flags |= FLAG_HEADERS_RECV;
    }
    #[inline(always)]
    pub(crate) fn set_local_headers_sent(&mut self) {
        self.flags |= FLAG_LOCAL_HDRS_SENT;
    }
    #[inline(always)]
    pub(crate) fn set_body_expected(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> {
        match expected {
            Some(cl) => {
                ensure!(cl <= max_body, H2Error::BodyTooLarge);
                (self.body_expected, self.body_received) = (cl, 0);
                self.flags |= FLAG_HAS_CL;
            }
            None => {
                (self.body_expected, self.body_received) = (0, 0);
                self.flags &= !FLAG_HAS_CL;
            }
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn push_body(&mut self, len: usize, max_body: u64) -> Result<(), H2Error> {
        let n = len as u64;
        if (self.flags & FLAG_HAS_CL) != 0 {
            ensure!(n <= self.body_expected - self.body_received, H2Error::ContentLengthMismatch);
        } else {
            let lim = if self.request_method() == RequestMethod::Connect { u64::MAX } else { max_body };
            ensure!(n <= lim - self.body_received, H2Error::BodyTooLarge);
        }
        self.body_received += n;
        Ok(())
    }
    #[inline(always)]
    pub(crate) const fn finish_body(&self) -> Result<(), H2Error> {
        ensure!((self.flags & FLAG_HAS_CL) == 0 || self.body_received == self.body_expected, H2Error::ContentLengthMismatch);
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn set_out_body_expected(&mut self, expected: Option<u64>) {
        match expected {
            Some(cl) => {
                (self.out_body_expected, self.out_body_sent) = (cl, 0);
                self.flags |= FLAG_HAS_OUT_CL;
            }
            None => {
                (self.out_body_expected, self.out_body_sent) = (0, 0);
                self.flags &= !FLAG_HAS_OUT_CL;
            }
        }
    }
    #[inline(always)]
    pub(crate) const fn check_out_body(&self, len: usize, end_stream: bool) -> Result<(), H2Error> {
        if (self.flags & FLAG_HAS_OUT_CL) != 0 {
            let n = len as u64;
            ensure!(n <= self.out_body_expected - self.out_body_sent, H2Error::ContentLengthMismatch);
            ensure!(!end_stream || self.out_body_sent + n == self.out_body_expected, H2Error::ContentLengthMismatch);
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn advance_out_body(&mut self, len: usize) {
        self.out_body_sent += len as u64;
    }
    #[inline(always)]
    pub(crate) const fn finish_out_body(&self) -> Result<(), H2Error> {
        ensure!((self.flags & FLAG_HAS_OUT_CL) == 0 || self.out_body_sent == self.out_body_expected, H2Error::ContentLengthMismatch);
        Ok(())
    }
}
#[inline(always)]
const fn mru_slot(sid: u32) -> usize {
    ((sid >> 1) & 7) as usize
}
#[derive(Clone, Debug)]
pub(crate) struct StreamTable {
    mru: [(u32, u32); MRU_SLOTS],
    inline: [StreamEntry; INLINE_SLOTS],
    overflow: Vec<StreamEntry>,
    index: Option<Box<IntMap<u32>>>,
    free_head: u32,
    count: u32,
    dense_base: u32,
    next_dense_sid: u32,
    inline_mask: u8,
}
impl StreamTable {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { mru: [(0, 0); MRU_SLOTS], inline: [StreamEntry::EMPTY; INLINE_SLOTS], overflow: Vec::new(), index: None, free_head: SLOT_NONE, count: 0, dense_base: 0, next_dense_sid: 0, inline_mask: 0 }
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
    pub(crate) const fn inline_mask(&self) -> u8 {
        self.inline_mask
    }
    #[inline(always)]
    pub(crate) fn overflow_slice(&self) -> &[StreamEntry] {
        &self.overflow
    }
    #[cold]
    #[inline(never)]
    fn materialize_index(&mut self) -> &mut IntMap<u32> {
        self.next_dense_sid = 0;
        let idx = self.index.get_or_insert_with(|| Box::new(IntMap::new()));
        for (i, e) in self.overflow.iter().enumerate() {
            if e.sid != 0 {
                idx.insert(e.sid as u64, (INLINE_SLOTS + i) as u32);
            }
        }
        idx
    }
    #[cold]
    #[inline(never)]
    fn lookup_overflow(&self, sid: u32) -> Option<u32> {
        if let Some(ix) = self.index.as_deref() {
            ix.get(sid as u64).copied()
        } else if self.dense_base != 0 && sid >= self.dense_base {
            let d = sid - self.dense_base;
            if (d & 1) == 0 {
                let idx = (d >> 1) as usize;
                self.overflow.get(idx).and_then(|e| (e.sid == sid).then_some((INLINE_SLOTS + idx) as u32))
            } else {
                None
            }
        } else {
            None
        }
    }
    #[inline(always)]
    pub(crate) fn slot_of_nonzero(&self, sid: u32) -> Option<u32> {
        let (msid, mslot) = self.mru[mru_slot(sid)];
        if msid == sid {
            Some(mslot)
        } else if self.inline[0].sid == sid {
            Some(0)
        } else {
            self.lookup_overflow(sid)
        }
    }
    #[inline(always)]
    pub(crate) fn slot_of(&self, sid: u32) -> Option<u32> {
        if sid == 0 {
            None
        } else {
            self.slot_of_nonzero(sid)
        }
    }
    #[inline(always)]
    pub(crate) fn get_slot(&self, slot: u32) -> &StreamEntry {
        if slot == 0 {
            &self.inline[0]
        } else {
            &self.overflow[(slot as usize) - INLINE_SLOTS]
        }
    }
    #[inline(always)]
    pub(crate) fn get_slot_mut(&mut self, slot: u32) -> &mut StreamEntry {
        if slot == 0 {
            &mut self.inline[0]
        } else {
            &mut self.overflow[(slot as usize) - INLINE_SLOTS]
        }
    }
    #[inline(always)]
    pub(crate) fn get(&self, sid: u32) -> Option<&StreamEntry> {
        self.slot_of(sid).map(|sl| self.get_slot(sl))
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> {
        self.slot_of(sid).map(|sl| self.get_slot_mut(sl))
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, entry: StreamEntry) {
        self.inline[0] = entry;
        self.mru[mru_slot(entry.sid)] = (entry.sid, 0);
        (self.inline_mask, self.count) = (1, 1);
    }
    #[inline(always)]
    pub(crate) fn insert_slot(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        let slot = if self.inline[0].sid == 0 || self.inline[0].sid == sid {
            if self.inline[0].sid == 0 {
                self.count += 1;
            }
            self.inline_mask = 1;
            self.inline[0] = entry;
            0
        } else {
            self.insert_overflow(sid, entry)
        };
        self.mru[mru_slot(sid)] = (sid, slot);
        slot
    }
    #[inline(always)]
    fn insert_overflow(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        if self.index.is_none() && self.free_head == SLOT_NONE {
            let len = self.overflow.len();
            if len == 0 {
                self.dense_base = sid;
            }
            if (len as u32) < 0x4000_0000 && self.dense_base.wrapping_add((len as u32) << 1) == sid {
                if len == self.overflow.capacity() {
                    self.grow_overflow();
                }
                self.overflow.push(entry);
                self.count += 1;
                self.next_dense_sid = if sid <= 0x7fff_fffd { sid + 2 } else { 0 };
                return (INLINE_SLOTS + len) as u32;
            }
        }
        self.insert_overflow_indexed(sid, entry)
    }
    #[cold]
    #[inline(never)]
    fn insert_overflow_indexed(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        let slot = if self.free_head != SLOT_NONE {
            let s = self.free_head;
            let idx = (s as usize) - INLINE_SLOTS;
            self.free_head = self.overflow[idx].links[0].next;
            self.overflow[idx] = entry;
            s
        } else {
            if self.overflow.len() == self.overflow.capacity() {
                self.grow_overflow();
            }
            let s = (INLINE_SLOTS + self.overflow.len()) as u32;
            self.overflow.push(entry);
            s
        };
        let ix = if self.index.is_none() { self.materialize_index() } else { self.index.as_deref_mut().unwrap() };
        ix.insert(sid as u64, slot);
        self.count += 1;
        slot
    }
    #[cold]
    #[inline(never)]
    fn grow_overflow(&mut self) {
        let cur = self.overflow.capacity();
        let next = match cur {
            0 => 16,
            1..=128 => cur * 4,
            _ => cur * 2,
        };
        self.overflow.reserve_exact(next - self.overflow.len());
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, slot: u32) {
        if slot == 0 {
            let sid = self.inline[0].sid;
            self.inline[0].sid = 0;
            self.inline_mask = 0;
            self.count -= 1;
            let m = mru_slot(sid);
            if self.mru[m].0 == sid {
                self.mru[m].0 = 0;
            }
        } else {
            self.remove_overflow(slot);
        }
    }
    #[inline(never)]
    fn remove_overflow(&mut self, slot: u32) {
        self.next_dense_sid = 0;
        let idx = (slot as usize) - INLINE_SLOTS;
        let old_sid = self.overflow[idx].sid;
        self.overflow[idx].sid = 0;
        self.overflow[idx].links[0].next = self.free_head;
        self.free_head = slot;
        self.count -= 1;
        let os = mru_slot(old_sid);
        if self.mru[os].0 == old_sid {
            self.mru[os].0 = 0;
        }
        if let Some(ix) = self.index.as_deref_mut() {
            ix.remove(old_sid as u64);
        }
    }
    #[inline]
    pub(crate) fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
        if self.inline_mask != 0 {
            f(&mut self.inline[0])?;
        }
        for e in &mut self.overflow {
            if e.sid != 0 {
                f(e)?;
            }
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn overflow_slot_range(&self) -> core::ops::Range<u32> {
        (INLINE_SLOTS as u32)..((INLINE_SLOTS + self.overflow.len()) as u32)
    }
}
const DEFAULT_URGENCY: usize = 3;
#[derive(Clone, Debug)]
pub(crate) struct StreamQueues {
    inner: Option<Box<[UrgencyBuckets<u32>; 2]>>,
    u3_head: u32,
    u3_tail: u32,
    u3_spec_next: u32,
}
impl StreamQueues {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { inner: None, u3_head: SLOT_NONE, u3_tail: SLOT_NONE, u3_spec_next: 0 }
    }
    #[inline(always)]
    pub(crate) fn insert_first(&mut self, table: &mut StreamTable, mut entry: StreamEntry) {
        if entry.is_writable() {
            let u = entry.priority.urgency.min(7) as usize;
            if u == DEFAULT_URGENCY {
                entry.links[QUEUE_WRITABLE] = IntrusiveLink { prev: SLOT_NONE, next: 1 };
                entry.flags |= FLAG_WRITABLE_LINKED;
                table.insert_first(entry);
                (self.u3_head, self.u3_tail, self.u3_spec_next) = (0, 0, 1);
                return;
            }
            table.insert_first(entry);
            let buckets = self.ensure_inner();
            Self::link_slot_in::<QUEUE_WRITABLE>(buckets, table, 0, u);
            return;
        }
        table.insert_first(entry);
    }
    #[cold]
    #[inline(never)]
    fn alloc_inner(&mut self) -> &mut [UrgencyBuckets<u32>; 2] {
        self.inner.insert(Box::new([UrgencyBuckets::EMPTY; 2]))
    }
    #[inline(always)]
    fn ensure_inner(&mut self) -> &mut [UrgencyBuckets<u32>; 2] {
        if self.inner.is_none() {
            return self.alloc_inner();
        }
        self.inner.as_deref_mut().unwrap()
    }
    #[inline(always)]
    fn seal_u3(&mut self, table: &mut StreamTable) {
        if self.u3_spec_next != 0 {
            self.u3_spec_next = 0;
            if self.u3_tail != SLOT_NONE {
                table.get_slot_mut(self.u3_tail).links[QUEUE_WRITABLE].next = SLOT_NONE;
            }
        }
    }
    #[inline(always)]
    fn link_u3(&mut self, table: &mut StreamTable, slot: u32) {
        if (table.get_slot(slot).flags & FLAG_WRITABLE_LINKED) != 0 {
            return;
        }
        self.seal_u3(table);
        let old_tail = self.u3_tail;
        if old_tail != SLOT_NONE {
            table.get_slot_mut(old_tail).links[QUEUE_WRITABLE].next = slot;
        } else {
            self.u3_head = slot;
        }
        self.u3_tail = slot;
        let e = table.get_slot_mut(slot);
        (e.links[QUEUE_WRITABLE], e.flags) = (IntrusiveLink { prev: old_tail, next: SLOT_NONE }, e.flags | FLAG_WRITABLE_LINKED);
    }
    #[inline(always)]
    fn unlink_u3(&mut self, table: &mut StreamTable, slot: u32) {
        if (table.get_slot(slot).flags & FLAG_WRITABLE_LINKED) == 0 {
            return;
        }
        self.seal_u3(table);
        let e = table.get_slot_mut(slot);
        let link = core::mem::replace(&mut e.links[QUEUE_WRITABLE], IntrusiveLink::EMPTY);
        e.flags &= !FLAG_WRITABLE_LINKED;
        if link.prev != SLOT_NONE {
            table.get_slot_mut(link.prev).links[QUEUE_WRITABLE].next = link.next;
        } else {
            self.u3_head = link.next;
        }
        if link.next != SLOT_NONE {
            table.get_slot_mut(link.next).links[QUEUE_WRITABLE].prev = link.prev;
        } else {
            self.u3_tail = link.prev;
        }
    }
    #[inline(always)]
    fn link_writable(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        if u == DEFAULT_URGENCY {
            self.link_u3(table, slot);
        } else {
            let buckets = self.ensure_inner();
            Self::link_slot_in::<QUEUE_WRITABLE>(buckets, table, slot, u);
        }
    }
    #[inline(always)]
    fn unlink_writable(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
        if u == DEFAULT_URGENCY {
            self.unlink_u3(table, slot);
        } else if let Some(buckets) = self.inner.as_deref_mut() {
            Self::unlink_slot_in::<QUEUE_WRITABLE>(buckets, table, slot, u);
        }
    }
    #[inline(always)]
    pub(crate) fn next<const Q: usize>(&self, table: &StreamTable, conn_send_window: i32) -> Option<u32> {
        if conn_send_window <= 0 {
            return None;
        }
        if Q == QUEUE_WRITABLE {
            if let Some(buckets) = self.inner.as_deref()
                && let Some(u) = buckets[QUEUE_WRITABLE].highest_urgency()
                && (u < DEFAULT_URGENCY || self.u3_head == SLOT_NONE)
            {
                return buckets[QUEUE_WRITABLE].head(u).map(|s| table.get_slot(s).sid);
            }
            return (self.u3_head != SLOT_NONE).then(|| table.get_slot(self.u3_head).sid);
        }
        self.inner.as_deref().and_then(|b| b[QUEUE_READY].peek_highest()).map(|s| table.get_slot(s).sid)
    }
    #[inline(always)]
    fn link_slot_in<const Q: usize>(buckets: &mut [UrgencyBuckets<u32>; 2], table: &mut StreamTable, slot: u32, u: usize) {
        if (table.get_slot(slot).flags & LINKED_FLAGS[Q]) != 0 {
            return;
        }
        let l = buckets[Q].link_tail(u, slot, table, |t, s| if s == 0 { Some(&mut t.inline[0].links[Q]) } else { t.overflow.get_mut((s as usize) - INLINE_SLOTS).map(|e| &mut e.links[Q]) });
        let e = table.get_slot_mut(slot);
        (e.links[Q], e.flags) = (l, e.flags | LINKED_FLAGS[Q]);
    }
    #[inline(always)]
    fn unlink_slot_in<const Q: usize>(buckets: &mut [UrgencyBuckets<u32>; 2], table: &mut StreamTable, slot: u32, u: usize) {
        let e = table.get_slot_mut(slot);
        if (e.flags & LINKED_FLAGS[Q]) == 0 {
            return;
        }
        let link = core::mem::replace(&mut e.links[Q], IntrusiveLink::EMPTY);
        e.flags &= !LINKED_FLAGS[Q];
        buckets[Q].unlink_links(u, link, table, |t, s| if s == 0 { Some(&mut t.inline[0].links[Q]) } else { t.overflow.get_mut((s as usize) - INLINE_SLOTS).map(|e| &mut e.links[Q]) });
    }
    #[inline(always)]
    fn rotate_slot_in<const Q: usize>(buckets: &mut [UrgencyBuckets<u32>; 2], table: &mut StreamTable, slot: u32, u: usize) {
        Self::unlink_slot_in::<Q>(buckets, table, slot, u);
        Self::link_slot_in::<Q>(buckets, table, slot, u);
    }
    #[inline(always)]
    pub(crate) fn insert_request_stream(
        &mut self, table: &mut StreamTable, sid: u32, (recv_window, send_window): (u32, u32), expected: Option<u64>, (end_stream, method, priority): (bool, RequestMethod, StreamPriority),
    ) {
        let len = table.overflow.len();
        let slot = (INLINE_SLOTS + len) as u32;
        if sid == table.next_dense_sid && slot == self.u3_spec_next && send_window > 0 && priority.urgency == DEFAULT_URGENCY as u8 {
            if len == table.overflow.capacity() {
                table.grow_overflow();
            }
            let (body_expected, has_cl) = match expected {
                Some(cl) => (cl, FLAG_HAS_CL),
                None => (0, 0),
            };
            let flags = has_cl | FLAG_HEADERS_RECV | FLAG_WRITABLE_LINKED | (pack_method(method) << FLAG_METHOD_SHIFT);
            table.overflow.push(StreamEntry {
                sid,
                recv_window: recv_window as i32,
                send_window: send_window as i32,
                pending_release: 0,
                body_expected,
                body_received: 0,
                flags,
                informational_count: 0,
                priority,
                state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open },
                links: [IntrusiveLink { prev: slot - 1, next: slot + 1 }, IntrusiveLink::EMPTY],
                out_body_expected: 0,
                out_body_sent: 0,
            });
            table.count += 1;
            table.next_dense_sid = sid.wrapping_add(2);
            table.mru[mru_slot(sid)] = (sid, slot);
            (self.u3_tail, self.u3_spec_next) = (slot, slot + 1);
            return;
        }
        self.insert_request_stream_cold(table, sid, (recv_window, send_window), expected, (end_stream, method, priority));
    }
    #[cold]
    #[inline(never)]
    fn insert_request_stream_cold(&mut self, table: &mut StreamTable, sid: u32, (recv_window, send_window): (u32, u32), expected: Option<u64>, (end_stream, method, priority): (bool, RequestMethod, StreamPriority)) {
        let entry = StreamEntry::new_fast(
            sid,
            recv_window,
            send_window,
            StreamInit { state: if end_stream { StreamState::HalfClosedRemote } else { StreamState::Open }, expected, out_expected: None, headers_received: true, local_headers_sent: false, method, priority },
        );
        self.insert_stream_cold(table, sid, &entry);
    }
    #[inline(always)]
    pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, mut entry: StreamEntry) {
        let len = table.overflow.len();
        let slot = (INLINE_SLOTS + len) as u32;
        if sid == table.next_dense_sid && slot == self.u3_spec_next && entry.is_writable() && entry.priority.urgency == DEFAULT_URGENCY as u8 {
            entry.links[QUEUE_WRITABLE] = IntrusiveLink { prev: slot - 1, next: slot + 1 };
            entry.flags |= FLAG_WRITABLE_LINKED;
            if len == table.overflow.capacity() {
                table.grow_overflow();
            }
            table.overflow.push(entry);
            table.count += 1;
            table.next_dense_sid = sid.wrapping_add(2);
            table.mru[mru_slot(sid)] = (sid, slot);
            (self.u3_tail, self.u3_spec_next) = (slot, slot + 1);
            return;
        }
        self.insert_stream_cold(table, sid, &entry);
    }
    #[cold]
    #[inline(never)]
    fn insert_stream_cold(&mut self, table: &mut StreamTable, sid: u32, entry: &StreamEntry) {
        let entry = *entry;
        let (u, writable) = (entry.priority.urgency.min(7) as usize, entry.is_writable());
        let slot = table.insert_slot(sid, entry);
        if !writable {
            return;
        }
        if u == DEFAULT_URGENCY {
            if self.u3_head == SLOT_NONE && slot == 0 {
                let e = table.get_slot_mut(0);
                (e.links[QUEUE_WRITABLE], e.flags) = (IntrusiveLink { prev: SLOT_NONE, next: 1 }, e.flags | FLAG_WRITABLE_LINKED);
                (self.u3_head, self.u3_tail, self.u3_spec_next) = (0, 0, 1);
            } else if slot == self.u3_spec_next && self.u3_spec_next != 0 {
                let e = table.get_slot_mut(slot);
                (e.links[QUEUE_WRITABLE], e.flags) = (IntrusiveLink { prev: self.u3_tail, next: slot + 1 }, e.flags | FLAG_WRITABLE_LINKED);
                (self.u3_tail, self.u3_spec_next) = (slot, slot + 1);
            } else {
                self.link_u3(table, slot);
            }
        } else {
            let buckets = self.ensure_inner();
            Self::link_slot_in::<QUEUE_WRITABLE>(buckets, table, slot, u);
        }
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, table: &mut StreamTable, slot: u32) {
        let e = *table.get_slot(slot);
        let u = e.priority.urgency.min(7) as usize;
        if e.is_linked(QUEUE_WRITABLE) {
            self.unlink_writable(table, slot, u);
        }
        if e.is_linked(QUEUE_READY)
            && let Some(buckets) = self.inner.as_deref_mut()
        {
            Self::unlink_slot_in::<QUEUE_READY>(buckets, table, slot, u);
        }
        table.remove_slot(slot);
    }
    #[inline(always)]
    pub(crate) fn remove_stream(&mut self, table: &mut StreamTable, sid: u32) -> bool {
        let Some(slot) = table.slot_of(sid) else { return false };
        self.remove_slot(table, slot);
        true
    }
    #[inline(always)]
    pub(crate) fn on_half_closed_local_slot(&mut self, table: &mut StreamTable, slot: u32) {
        let e = *table.get_slot(slot);
        let u = e.priority.urgency.min(7) as usize;
        if e.is_linked(QUEUE_WRITABLE) {
            self.unlink_writable(table, slot, u);
        }
        if e.is_linked(QUEUE_READY)
            && let Some(buckets) = self.inner.as_deref_mut()
        {
            Self::unlink_slot_in::<QUEUE_READY>(buckets, table, slot, u);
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
        self.unlink_writable(table, slot, old_u);
        if let Some(buckets) = self.inner.as_deref_mut() {
            Self::unlink_slot_in::<QUEUE_READY>(buckets, table, slot, old_u);
        }
        let e = table.get_slot_mut(slot);
        e.priority = new_prio;
        if e.is_writable() {
            let r = e.is_data_ready();
            self.link_writable(table, slot, new_u);
            if r {
                let buckets = self.ensure_inner();
                Self::link_slot_in::<QUEUE_READY>(buckets, table, slot, new_u);
            }
        }
        true
    }
    #[inline]
    pub(crate) fn set_data_ready(&mut self, table: &mut StreamTable, sid: u32, ready: bool) -> bool {
        let Some(slot) = table.slot_of(sid) else { return false };
        let e = table.get_slot_mut(slot);
        let u = e.priority.urgency.min(7) as usize;
        if ready {
            e.flags |= FLAG_DATA_READY;
            if e.is_writable() {
                let buckets = self.ensure_inner();
                Self::link_slot_in::<QUEUE_READY>(buckets, table, slot, u);
            }
        } else {
            e.flags &= !FLAG_DATA_READY;
            if let Some(buckets) = self.inner.as_deref_mut() {
                Self::unlink_slot_in::<QUEUE_READY>(buckets, table, slot, u);
            }
        }
        true
    }
    #[inline(always)]
    pub(crate) fn on_window_opened_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, ready: bool) {
        self.link_writable(table, slot, u);
        if ready {
            let buckets = self.ensure_inner();
            Self::link_slot_in::<QUEUE_READY>(buckets, table, slot, u);
        }
    }
    #[inline(always)]
    pub(crate) fn on_data_sent_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, depleted: bool, rot_w: bool, rot_r: bool) {
        if depleted {
            self.unlink_writable(table, slot, u);
            if let Some(buckets) = self.inner.as_deref_mut() {
                Self::unlink_slot_in::<QUEUE_READY>(buckets, table, slot, u);
            }
        } else {
            if rot_w {
                if u == DEFAULT_URGENCY {
                    self.seal_u3(table);
                    if self.u3_tail != slot {
                        self.unlink_u3(table, slot);
                        self.link_u3(table, slot);
                    }
                } else if let Some(buckets) = self.inner.as_deref_mut() {
                    Self::rotate_slot_in::<QUEUE_WRITABLE>(buckets, table, slot, u);
                }
            }
            if rot_r && let Some(buckets) = self.inner.as_deref_mut() {
                Self::rotate_slot_in::<QUEUE_READY>(buckets, table, slot, u);
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn rebuild_all(&mut self, table: &mut StreamTable) {
        let (has_in, ov) = (table.inline_mask != 0, table.overflow_slot_range());
        (self.u3_head, self.u3_tail, self.u3_spec_next) = (SLOT_NONE, SLOT_NONE, 0);
        if let Some(buckets) = self.inner.as_deref_mut() {
            *buckets = [UrgencyBuckets::EMPTY; 2];
        }
        let mut visit = |slot: u32| {
            let e = table.get_slot_mut(slot);
            if e.sid == 0 {
                return;
            }
            (e.flags, e.links) = (e.flags & !(FLAG_WRITABLE_LINKED | FLAG_READY_LINKED), [IntrusiveLink::EMPTY; 2]);
            if e.is_writable() {
                let (u, ready) = (e.priority.urgency.min(7) as usize, e.is_data_ready());
                self.link_writable(table, slot, u);
                if ready {
                    let buckets = self.ensure_inner();
                    Self::link_slot_in::<QUEUE_READY>(buckets, table, slot, u);
                }
            }
        };
        if has_in {
            visit(0);
        }
        for slot in ov {
            visit(slot);
        }
    }
}
