//! O(1) RFC 9218 priority scheduling, slot-indexed slab stream table, and intrusive dual stream queues.

use crate::{
    conn::{H2Connection, StreamState},
    error::H2Error,
    frame::StreamPriority,
};
use alloc::{boxed::Box, vec, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use marbhttp_header_secure::binary_http::{IntrusiveKey, IntrusiveLink, RequestMethod, UrgencyBuckets};
pub(crate) const SLOT_NONE: u32 = u32::MAX;
const INLINE_SLOTS: usize = 1;
const MRU_SLOTS: usize = 8;
static INDEX32_SEED: AtomicU32 = AtomicU32::new(0);
#[inline]
pub(crate) fn next_seed32() -> u32 {
    let prev = INDEX32_SEED.load(Ordering::Relaxed);
    if prev == 0 {
        let e = ((&prev as *const u32 as usize) ^ (&INDEX32_SEED as *const AtomicU32 as usize)) as u64;
        let mut m = (e ^ (e >> 32)) as u32 ^ 0x243F_6A88;
        m = (m ^ (m >> 16)).wrapping_mul(0x85EB_CA6B);
        let _ = INDEX32_SEED.compare_exchange(0, (m ^ (m >> 13)) | 1, Ordering::Relaxed, Ordering::Relaxed);
    }
    let mut x = INDEX32_SEED.fetch_add(0x9E37_79B9, Ordering::Relaxed);
    x = (x ^ (x >> 16)).wrapping_mul(0x85EB_CA6B);
    (x ^ (x >> 13)) | 1
}
#[derive(Clone, Debug)]
struct StreamIndex32 {
    slots: Vec<(u32, u32)>,
    len: u32,
    seed: u32,
}
impl StreamIndex32 {
    #[inline(always)]
    const fn new() -> Self {
        Self { slots: Vec::new(), len: 0, seed: 0 }
    }
    #[inline(always)]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }
    #[inline(always)]
    const fn bucket(key: u32, seed: u32, mask: usize) -> usize {
        let x = (key ^ seed).wrapping_mul(seed);
        ((x ^ (x >> 16)) as usize) & mask
    }
    #[inline(always)]
    fn get(&self, key: u32) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let (slots, mask) = (self.slots.as_slice(), self.slots.len() - 1);
        let mut i = Self::bucket(key, self.seed, mask);
        loop {
            let (k, v) = slots[i];
            if k == key {
                return Some(v);
            } else if k == 0 {
                return None;
            }
            i = (i + 1) & mask;
        }
    }
    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        if self.seed == 0 {
            self.seed = next_seed32();
        }
        let new_cap = (self.slots.len() * 2).max(256);
        let (mut next, mask, seed) = (vec![(0u32, 0u32); new_cap], new_cap - 1, self.seed);
        for &(k, v) in &self.slots {
            if k != 0 {
                let mut i = Self::bucket(k, seed, mask);
                while next[i].0 != 0 {
                    i = (i + 1) & mask;
                }
                next[i] = (k, v);
            }
        }
        self.slots = next;
    }
    #[inline]
    fn insert(&mut self, key: u32, val: u32) {
        if (self.len as usize + 1) * 4 >= self.slots.len() * 3 {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut i = Self::bucket(key, self.seed, mask);
        loop {
            let k = self.slots[i].0;
            if k == 0 {
                self.slots[i] = (key, val);
                self.len += 1;
                return;
            } else if k == key {
                self.slots[i].1 = val;
                return;
            }
            i = (i + 1) & mask;
        }
    }
    #[inline]
    fn remove(&mut self, key: u32) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let (mask, mut i) = (self.slots.len() - 1, Self::bucket(key, self.seed, self.slots.len() - 1));
        loop {
            let (k, v) = self.slots[i];
            if k == 0 {
                return None;
            } else if k == key {
                self.len -= 1;
                let (mut hole, mut j) = (i, (i + 1) & mask);
                loop {
                    let (nk, nv) = self.slots[j];
                    if nk == 0 {
                        self.slots[hole] = (0, 0);
                        return Some(v);
                    }
                    let ideal = Self::bucket(nk, self.seed, mask);
                    if (hole.wrapping_sub(ideal) & mask) < (j.wrapping_sub(ideal) & mask) {
                        self.slots[hole] = (nk, nv);
                        hole = j;
                    }
                    j = (j + 1) & mask;
                }
            }
            i = (i + 1) & mask;
        }
    }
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
    blocked_head: u32,
    blocked_count: u32,
    last_window_epoch: u64,
    index: StreamIndex32,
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
        Self { nodes: Vec::new(), free_head: SLOT_NONE, buckets: UrgencyBuckets::EMPTY, blocked_head: SLOT_NONE, blocked_count: 0, last_window_epoch: 0, index: StreamIndex32::new() }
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
        let h = self.blocked_head;
        self.nodes[slot as usize].link = IntrusiveLink { prev: SLOT_NONE, next: h };
        self.nodes[slot as usize].blocked = true;
        if h != SLOT_NONE {
            self.nodes[h as usize].link.prev = slot;
        }
        self.blocked_head = slot;
        self.blocked_count += 1;
    }
    #[inline(always)]
    fn unlink_blocked(&mut self, slot: u32) {
        let l = core::mem::replace(&mut self.nodes[slot as usize].link, IntrusiveLink::EMPTY);
        self.nodes[slot as usize].blocked = false;
        if l.prev != SLOT_NONE {
            self.nodes[l.prev as usize].link.next = l.next;
        } else {
            self.blocked_head = l.next;
        }
        self.blocked_count -= 1;
        if l.next != SLOT_NONE {
            self.nodes[l.next as usize].link.prev = l.prev;
        }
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
        if let Some(slot) = self.index.get(stream_id) {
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
        self.index.insert(stream_id, slot);
        self.link_tail(slot, u as usize);
    }
    #[doc = "Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse."]
    #[inline]
    pub fn remove(&mut self, stream_id: u32) {
        let Some(slot) = self.index.remove(stream_id) else { return };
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
        let Some(slot) = self.index.get(stream_id) else { return };
        if !self.nodes[slot as usize].blocked {
            let u = self.nodes[slot as usize].urgency as usize;
            self.unlink_node(slot, u);
            self.link_blocked(slot);
        }
    }
    #[doc = "Re-links previously blocked `stream_id` into its writable urgency queue in O(1) on `WINDOW_UPDATE`."]
    #[inline]
    pub fn on_window_update(&mut self, stream_id: u32) {
        let Some(slot) = self.index.get(stream_id) else { return };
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
            if let Some(slot) = self.index.get(sid)
                && self.nodes[slot as usize].blocked
            {
                self.relink_unblocked(slot, sid, conn);
            }
        }) {
            let mut cur = self.blocked_head;
            while cur != SLOT_NONE {
                let (next, sid) = (self.nodes[cur as usize].link.next, self.nodes[cur as usize].sid);
                if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) {
                    self.unlink_blocked(cur);
                    self.free_node(cur);
                    self.index.remove(sid);
                } else if conn.stream_send_window(sid).is_some_and(|w| w > 0) {
                    self.relink_unblocked(cur, sid, conn);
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
                    self.index.remove(sid);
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
                    self.index.remove(sid);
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
    index: Option<Box<StreamIndex32>>,
    count: u32,
    last_overflow_sid: u32,
    inline_mask: u8,
    overflow_sorted: bool,
}
impl StreamTable {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { mru: [(0, 0); MRU_SLOTS], inline: [StreamEntry::EMPTY; INLINE_SLOTS], overflow: Vec::new(), index: None, count: 0, last_overflow_sid: 0, inline_mask: 0, overflow_sorted: true }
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
    fn build_index(&mut self) {
        self.overflow_sorted = false;
        let idx = self.index.get_or_insert_with(|| Box::new(StreamIndex32::new()));
        for (i, e) in self.overflow.iter().enumerate() {
            idx.insert(e.sid, (INLINE_SLOTS + i) as u32);
        }
    }
    #[cold]
    #[inline(never)]
    fn lookup_overflow(&self, sid: u32) -> Option<u32> {
        if self.overflow.is_empty() {
            None
        } else if self.overflow_sorted {
            self.overflow.binary_search_by_key(&sid, |e| e.sid).ok().map(|i| (INLINE_SLOTS + i) as u32)
        } else {
            self.index.as_deref().and_then(|ix| ix.get(sid))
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
    #[cold]
    #[inline(never)]
    fn insert_overflow_indexed(&mut self, sid: u32, slot: u32) {
        if self.overflow_sorted {
            self.build_index();
        }
        self.index.get_or_insert_with(|| Box::new(StreamIndex32::new())).insert(sid, slot);
    }
    #[inline(always)]
    fn insert_overflow(&mut self, sid: u32, entry: StreamEntry) -> u32 {
        if self.overflow.len() == self.overflow.capacity() {
            self.grow_overflow();
        }
        let slot = (INLINE_SLOTS + self.overflow.len()) as u32;
        if self.overflow_sorted && sid > self.last_overflow_sid {
            self.last_overflow_sid = sid;
        } else {
            self.insert_overflow_indexed(sid, slot);
        }
        self.overflow.push(entry);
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
    pub(crate) fn remove_slot_compact(&mut self, slot: u32) -> Option<(u32, u32)> {
        if slot == 0 {
            let sid = self.inline[0].sid;
            self.inline[0].sid = 0;
            self.inline_mask = 0;
            self.count -= 1;
            let m = mru_slot(sid);
            if self.mru[m].0 == sid {
                self.mru[m].0 = 0;
            }
            None
        } else {
            self.remove_overflow_compact(slot)
        }
    }
    #[inline(never)]
    fn remove_overflow_compact(&mut self, slot: u32) -> Option<(u32, u32)> {
        let (idx, last_idx) = ((slot as usize) - INLINE_SLOTS, self.overflow.len() - 1);
        let old_sid = self.overflow[idx].sid;
        self.count -= 1;
        let os = mru_slot(old_sid);
        if self.mru[os].0 == old_sid {
            self.mru[os].0 = 0;
        }
        if !self.overflow_sorted
            && let Some(ix) = self.index.as_deref_mut()
        {
            ix.remove(old_sid);
        }
        if idx == last_idx {
            self.overflow.pop();
            if self.overflow_sorted {
                self.last_overflow_sid = self.overflow.last().map_or(0, |e| e.sid);
            }
            return None;
        }
        let (moved, old_slot) = (self.overflow.pop().unwrap(), (INLINE_SLOTS + last_idx) as u32);
        self.overflow[idx] = moved;
        if self.overflow_sorted {
            self.build_index();
        } else {
            self.index.get_or_insert_with(|| Box::new(StreamIndex32::new())).insert(moved.sid, slot);
        }
        let ms = mru_slot(moved.sid);
        if self.mru[ms].0 == moved.sid {
            self.mru[ms].1 = slot;
        }
        Some((old_slot, slot))
    }
    #[inline]
    pub(crate) fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
        if self.inline_mask != 0 {
            f(&mut self.inline[0])?;
        }
        for e in &mut self.overflow {
            f(e)?;
        }
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn overflow_slot_range(&self) -> core::ops::Range<u32> {
        (INLINE_SLOTS as u32)..((INLINE_SLOTS + self.overflow.len()) as u32)
    }
}
#[derive(Clone, Copy, Debug)]
struct IntrusiveList {
    head: u32,
    tail: u32,
}
impl IntrusiveList {
    const EMPTY: Self = Self { head: SLOT_NONE, tail: SLOT_NONE };
    #[inline(always)]
    const fn head(&self) -> Option<u32> {
        if self.head == SLOT_NONE {
            None
        } else {
            Some(self.head)
        }
    }
    #[inline(always)]
    fn link_tail(&mut self, slot: u32, table: &mut StreamTable, q: usize) -> IntrusiveLink<u32> {
        let old_tail = self.tail;
        if old_tail != SLOT_NONE {
            table.get_slot_mut(old_tail).links[q].next = slot;
        } else {
            self.head = slot;
        }
        self.tail = slot;
        IntrusiveLink { prev: old_tail, next: SLOT_NONE }
    }
    #[inline(always)]
    fn unlink_links(&mut self, link: IntrusiveLink<u32>, table: &mut StreamTable, q: usize) -> bool {
        if link.prev != SLOT_NONE {
            table.get_slot_mut(link.prev).links[q].next = link.next;
        } else {
            self.head = link.next;
        }
        if link.next != SLOT_NONE {
            table.get_slot_mut(link.next).links[q].prev = link.prev;
        } else {
            self.tail = link.prev;
        }
        self.head == SLOT_NONE
    }
    #[inline(always)]
    fn remap_slot(&mut self, new_slot: u32, link: IntrusiveLink<u32>, table: &mut StreamTable, q: usize) {
        if link.prev != SLOT_NONE {
            table.get_slot_mut(link.prev).links[q].next = new_slot;
        } else {
            self.head = new_slot;
        }
        if link.next != SLOT_NONE {
            table.get_slot_mut(link.next).links[q].prev = new_slot;
        } else {
            self.tail = new_slot;
        }
    }
}
#[derive(Clone, Copy, Debug)]
struct SchedBuckets {
    buckets: [IntrusiveList; 8],
    mask: u8,
}
impl SchedBuckets {
    const EMPTY: Self = Self { buckets: [IntrusiveList::EMPTY; 8], mask: 0 };
    #[inline(always)]
    fn peek_highest(&self) -> Option<u32> {
        if self.mask == 0 {
            None
        } else {
            self.buckets[self.mask.trailing_zeros() as usize].head()
        }
    }
    #[inline(always)]
    fn link_tail(&mut self, u: usize, slot: u32, table: &mut StreamTable, q: usize) -> IntrusiveLink<u32> {
        self.mask |= 1u8 << u;
        self.buckets[u].link_tail(slot, table, q)
    }
    #[inline(always)]
    fn unlink_links(&mut self, u: usize, link: IntrusiveLink<u32>, table: &mut StreamTable, q: usize) {
        if self.buckets[u].unlink_links(link, table, q) {
            self.mask &= !(1u8 << u);
        }
    }
    #[inline(always)]
    fn remap_slot(&mut self, u: usize, new_slot: u32, link: IntrusiveLink<u32>, table: &mut StreamTable, q: usize) {
        self.buckets[u].remap_slot(new_slot, link, table, q);
    }
}
const LAZY_RESCAN_LIMIT: usize = 8;
#[derive(Clone, Copy, Debug)]
struct StreamQueuesInner {
    buckets: [SchedBuckets; 2],
    lazy_writable: bool,
}
#[derive(Clone, Debug)]
pub(crate) struct StreamQueues {
    inner: Option<Box<StreamQueuesInner>>,
    lazy_best_key: u64,
    lazy_best_slot: u32,
}
impl StreamQueues {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { inner: None, lazy_best_key: u64::MAX, lazy_best_slot: SLOT_NONE }
    }
    #[inline(always)]
    pub(crate) fn is_lazy_writable(&self) -> bool {
        self.inner.as_deref().is_none_or(|q| q.lazy_writable)
    }
    #[inline(always)]
    const fn lazy_key(u: u8, sid: u32) -> u64 {
        (((if u > 7 { 7 } else { u }) as u64) << 32) | (sid as u64)
    }
    #[inline(always)]
    pub(crate) fn note_lazy_writable(&mut self, slot: u32, sid: u32, u: u8) {
        let key = Self::lazy_key(u, sid);
        if key < self.lazy_best_key {
            (self.lazy_best_key, self.lazy_best_slot) = (key, slot);
        }
    }
    #[cold]
    #[inline(never)]
    fn ensure_inner(&mut self) -> &mut StreamQueuesInner {
        self.inner.get_or_insert_with(|| Box::new(StreamQueuesInner { buckets: [SchedBuckets::EMPTY; 2], lazy_writable: true }))
    }
    #[inline(always)]
    pub(crate) fn next<const Q: usize>(&self, table: &StreamTable, conn_send_window: i32) -> Option<u32> {
        if conn_send_window <= 0 {
            return None;
        }
        match self.inner.as_deref() {
            None => {
                if Q == QUEUE_WRITABLE && self.lazy_best_slot != SLOT_NONE {
                    Some(table.get_slot(self.lazy_best_slot).sid)
                } else {
                    None
                }
            }
            Some(q) => {
                if Q == QUEUE_WRITABLE && q.lazy_writable {
                    (self.lazy_best_slot != SLOT_NONE).then(|| table.get_slot(self.lazy_best_slot).sid)
                } else {
                    q.buckets[Q].peek_highest().map(|s| table.get_slot(s).sid)
                }
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn refresh_lazy_best(&mut self, table: &mut StreamTable) {
        if table.len() > LAZY_RESCAN_LIMIT {
            self.materialize_writable(table);
            return;
        }
        (self.lazy_best_key, self.lazy_best_slot) = (u64::MAX, SLOT_NONE);
        if table.inline_mask != 0 {
            let e = &table.inline[0];
            if e.is_writable() {
                self.note_lazy_writable(0, e.sid, e.priority.urgency);
            }
        }
        for (i, e) in table.overflow.iter().enumerate() {
            if e.is_writable() {
                self.note_lazy_writable((INLINE_SLOTS + i) as u32, e.sid, e.priority.urgency);
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn materialize_writable(&mut self, table: &mut StreamTable) {
        if !self.is_lazy_writable() {
            return;
        }
        (self.lazy_best_key, self.lazy_best_slot) = (u64::MAX, SLOT_NONE);
        let q = self.ensure_inner();
        q.lazy_writable = false;
        let mut items = Vec::with_capacity(table.len());
        if table.inline_mask != 0 {
            let e = &table.inline[0];
            if e.is_writable() {
                items.push((e.sid, 0u32, e.priority.urgency.min(7) as usize));
            }
        }
        for (i, e) in table.overflow.iter().enumerate() {
            if e.is_writable() {
                items.push((e.sid, (INLINE_SLOTS + i) as u32, e.priority.urgency.min(7) as usize));
            }
        }
        if items.len() > 1 {
            items.sort_unstable_by_key(|&(sid, _, _)| sid);
        }
        for &(_, slot, u) in &items {
            Self::link_slot_in::<QUEUE_WRITABLE>(q, table, slot, u);
        }
    }
    #[inline(always)]
    fn link_slot_in<const Q: usize>(q: &mut StreamQueuesInner, table: &mut StreamTable, slot: u32, u: usize) {
        if (table.get_slot(slot).flags & LINKED_FLAGS[Q]) != 0 {
            return;
        }
        let l = q.buckets[Q].link_tail(u, slot, table, Q);
        let e = table.get_slot_mut(slot);
        (e.links[Q], e.flags) = (l, e.flags | LINKED_FLAGS[Q]);
    }
    #[inline(always)]
    fn unlink_slot_in<const Q: usize>(q: &mut StreamQueuesInner, table: &mut StreamTable, slot: u32, u: usize) {
        let e = table.get_slot_mut(slot);
        if (e.flags & LINKED_FLAGS[Q]) == 0 {
            return;
        }
        let link = core::mem::replace(&mut e.links[Q], IntrusiveLink::EMPTY);
        e.flags &= !LINKED_FLAGS[Q];
        q.buckets[Q].unlink_links(u, link, table, Q);
    }
    #[inline(always)]
    fn remap_slot_in<const Q: usize>(q: &mut StreamQueuesInner, table: &mut StreamTable, u: usize, new_slot: u32, link: IntrusiveLink<u32>) {
        q.buckets[Q].remap_slot(u, new_slot, link, table, Q);
    }
    #[inline(always)]
    fn rotate_slot_in<const Q: usize>(q: &mut StreamQueuesInner, table: &mut StreamTable, slot: u32, u: usize) {
        Self::unlink_slot_in::<Q>(q, table, slot, u);
        Self::link_slot_in::<Q>(q, table, slot, u);
    }
    #[cold]
    #[inline(never)]
    fn insert_stream_queued(&mut self, table: &mut StreamTable, slot: u32, sid: u32, u: u8, writable: bool) {
        if let Some(q) = self.inner.as_deref_mut()
            && !q.lazy_writable
        {
            if writable {
                Self::link_slot_in::<QUEUE_WRITABLE>(q, table, slot, u.min(7) as usize);
            }
        } else if writable {
            self.note_lazy_writable(slot, sid, u);
        }
    }
    #[inline(always)]
    pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, entry: StreamEntry) {
        let u = entry.priority.urgency;
        if self.inner.is_none() {
            let key = Self::lazy_key(u, sid);
            if key < self.lazy_best_key && entry.is_writable() {
                let slot = table.insert_slot(sid, entry);
                (self.lazy_best_key, self.lazy_best_slot) = (key, slot);
            } else {
                table.insert_slot(sid, entry);
            }
            return;
        }
        let writable = entry.is_writable();
        let slot = table.insert_slot(sid, entry);
        self.insert_stream_queued(table, slot, sid, u, writable);
    }
    #[cold]
    #[inline(never)]
    fn remove_slot_queued(&mut self, table: &mut StreamTable, slot: u32) {
        let q = self.inner.as_deref_mut().unwrap();
        let lazy = q.lazy_writable;
        let e = *table.get_slot(slot);
        let u = e.priority.urgency.min(7) as usize;
        if e.is_linked(QUEUE_WRITABLE) {
            Self::unlink_slot_in::<QUEUE_WRITABLE>(q, table, slot, u);
        }
        let lr = e.is_linked(QUEUE_READY);
        if lr {
            Self::unlink_slot_in::<QUEUE_READY>(q, table, slot, u);
        }
        let remapped = table.remove_slot_compact(slot);
        if let Some((old_slot, new_slot)) = remapped {
            let m = *table.get_slot(new_slot);
            let mu = m.priority.urgency.min(7) as usize;
            if m.is_linked(QUEUE_WRITABLE) {
                Self::remap_slot_in::<QUEUE_WRITABLE>(q, table, mu, new_slot, m.links[QUEUE_WRITABLE]);
            }
            let mr = m.is_linked(QUEUE_READY);
            if mr {
                Self::remap_slot_in::<QUEUE_READY>(q, table, mu, new_slot, m.links[QUEUE_READY]);
            }
            if lazy && old_slot == self.lazy_best_slot {
                self.lazy_best_slot = new_slot;
            }
        }
        if lazy && slot == self.lazy_best_slot {
            self.refresh_lazy_best(table);
        }
    }
    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if self.inner.is_some() {
            self.remove_slot_queued(table, slot);
            return;
        }
        let was_best = slot == self.lazy_best_slot;
        if let Some((old_slot, new_slot)) = table.remove_slot_compact(slot)
            && !was_best
            && old_slot == self.lazy_best_slot
        {
            self.lazy_best_slot = new_slot;
        }
        if was_best {
            self.refresh_lazy_best(table);
        }
    }
    #[inline(always)]
    pub(crate) fn remove_stream(&mut self, table: &mut StreamTable, sid: u32) -> bool {
        let Some(slot) = table.slot_of(sid) else { return false };
        self.remove_slot(table, slot);
        true
    }
    #[inline(always)]
    pub(crate) fn on_half_closed_local_slot(&mut self, table: &mut StreamTable, slot: u32) {
        if let Some(q) = self.inner.as_deref_mut() {
            let lazy = q.lazy_writable;
            let u = table.get_slot(slot).priority.urgency.min(7) as usize;
            Self::unlink_slot_in::<QUEUE_WRITABLE>(q, table, slot, u);
            Self::unlink_slot_in::<QUEUE_READY>(q, table, slot, u);
            if lazy && slot == self.lazy_best_slot {
                self.refresh_lazy_best(table);
            }
        } else if slot == self.lazy_best_slot {
            self.refresh_lazy_best(table);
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
        } else if self.is_lazy_writable() {
            self.materialize_writable(table);
        }
        let q = self.ensure_inner();
        Self::unlink_slot_in::<QUEUE_WRITABLE>(q, table, slot, old_u);
        Self::unlink_slot_in::<QUEUE_READY>(q, table, slot, old_u);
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
        let e = table.get_slot_mut(slot);
        let u = e.priority.urgency.min(7) as usize;
        if ready {
            e.flags |= FLAG_DATA_READY;
            if e.is_writable() {
                let q = self.ensure_inner();
                Self::link_slot_in::<QUEUE_READY>(q, table, slot, u);
            }
        } else {
            e.flags &= !FLAG_DATA_READY;
            if let Some(q) = self.inner.as_deref_mut() {
                Self::unlink_slot_in::<QUEUE_READY>(q, table, slot, u);
            }
        }
        true
    }
    #[inline(always)]
    pub(crate) fn on_window_opened_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, ready: bool) {
        if self.is_lazy_writable() {
            self.materialize_writable(table);
        }
        let q = self.ensure_inner();
        Self::link_slot_in::<QUEUE_WRITABLE>(q, table, slot, u);
        if ready {
            Self::link_slot_in::<QUEUE_READY>(q, table, slot, u);
        }
    }
    #[inline(always)]
    pub(crate) fn on_data_sent_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, depleted: bool, rot_w: bool, rot_r: bool) {
        if (depleted || rot_w) && self.is_lazy_writable() {
            if depleted && slot == self.lazy_best_slot {
                self.refresh_lazy_best(table);
            } else if rot_w {
                self.materialize_writable(table);
            }
        }
        if let Some(q) = self.inner.as_deref_mut() {
            if depleted {
                Self::unlink_slot_in::<QUEUE_WRITABLE>(q, table, slot, u);
                Self::unlink_slot_in::<QUEUE_READY>(q, table, slot, u);
            } else {
                if rot_w && !q.lazy_writable {
                    Self::rotate_slot_in::<QUEUE_WRITABLE>(q, table, slot, u);
                }
                if rot_r {
                    Self::rotate_slot_in::<QUEUE_READY>(q, table, slot, u);
                }
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn rebuild_all(&mut self, table: &mut StreamTable) {
        let Some(q) = self.inner.as_deref_mut() else {
            self.refresh_lazy_best(table);
            return;
        };
        let (lazy, has_in, ov) = (q.lazy_writable, table.inline_mask != 0, table.overflow_slot_range());
        q.buckets = [SchedBuckets::EMPTY; 2];
        let mut visit = |slot: u32| {
            let e = table.get_slot_mut(slot);
            (e.flags, e.links) = (e.flags & !(FLAG_WRITABLE_LINKED | FLAG_READY_LINKED), [IntrusiveLink::EMPTY; 2]);
            if e.is_writable() {
                let (u, ready) = (e.priority.urgency.min(7) as usize, e.is_data_ready());
                if !lazy {
                    Self::link_slot_in::<QUEUE_WRITABLE>(q, table, slot, u);
                }
                let r = ready;
                if r {
                    Self::link_slot_in::<QUEUE_READY>(q, table, slot, u);
                }
            }
        };
        if has_in {
            visit(0);
        }
        for slot in ov {
            visit(slot);
        }
        if lazy {
            self.refresh_lazy_best(table);
        }
    }
}
