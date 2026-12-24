//! O(1) RFC 9218 priority scheduling, slot-indexed slab stream table, and intrusive dual stream queues.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use marbhttp_header_secure::binary_http::{IntrusiveKey, IntrusiveLink, RequestMethod, UrgencyBuckets};

use crate::conn::{H2Connection, StreamState};
use crate::error::H2Error;
use crate::frame::StreamPriority;

compact_items! {
    pub(crate) const SLOT_NONE: u32 = u32::MAX;
    const INLINE_SLOTS: usize = 8;
    static INDEX32_SEED: AtomicU32 = AtomicU32::new(1);
    #[inline(always)] fn next_seed32() -> u32 {
        let mut x = INDEX32_SEED.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9);
        x = (x ^ (x >> 16)).wrapping_mul(0x85EB_CA6B);
        (x ^ (x >> 13)) | 1
    }
    /// Compact single-array O(1) open-addressed 32-bit stream ID -> slot index (key `0` = empty, backward-shift delete).
    #[derive(Clone, Debug)] struct StreamIndex32 { slots: Vec<(u32, u32)>, len: u32, seed: u32 }
    impl StreamIndex32 {
        #[inline(always)] const fn new() -> Self { Self { slots: Vec::new(), len: 0, seed: 0 } }
        #[inline(always)] const fn len(&self) -> usize { self.len as usize }
        #[inline(always)] const fn is_empty(&self) -> bool { self.len == 0 }
        #[inline(always)] const fn bucket(key: u32, seed: u32, mask: usize) -> usize {
            let x = (key ^ seed).wrapping_mul(0x85EB_CA6B);
            ((x ^ (x >> 13)) as usize) & mask
        }
        #[inline(always)] fn get(&self, key: u32) -> Option<u32> {
            if self.len == 0 { return None; }
            let slots = self.slots.as_slice();
            let mask = slots.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            loop {
                let (k, v) = slots[i];
                if k == key { return Some(v); }
                if k == 0 { return None; }
                i = (i + 1) & mask;
            }
        }
        #[inline(never)] fn grow(&mut self) {
            if self.seed == 0 { self.seed = next_seed32(); }
            let new_cap = (self.slots.len() * 2).max(16);
            let mut next = vec![(0u32, 0u32); new_cap];
            let (mask, seed) = (new_cap - 1, self.seed);
            for &(k, v) in &self.slots {
                if k != 0 {
                    let mut i = Self::bucket(k, seed, mask);
                    while next[i].0 != 0 { i = (i + 1) & mask; }
                    next[i] = (k, v);
                }
            }
            self.slots = next;
        }
        #[inline] fn insert(&mut self, key: u32, val: u32) {
            if (self.len as usize + 1) * 4 >= self.slots.len() * 3 { self.grow(); }
            let mask = self.slots.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            loop {
                let k = self.slots[i].0;
                if k == 0 { self.slots[i] = (key, val); self.len += 1; return; }
                if k == key { self.slots[i].1 = val; return; }
                i = (i + 1) & mask;
            }
        }
        #[inline] fn remove(&mut self, key: u32) -> Option<u32> {
            if self.len == 0 { return None; }
            let mask = self.slots.len() - 1;
            let mut i = Self::bucket(key, self.seed, mask);
            loop {
                let (k, v) = self.slots[i];
                if k == 0 { return None; }
                if k == key {
                    self.len -= 1;
                    let (mut hole, mut j) = (i, (i + 1) & mask);
                    loop {
                        let (nk, nv) = self.slots[j];
                        if nk == 0 { self.slots[hole] = (0, 0); return Some(v); }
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
    #[derive(Clone, Copy, Debug)] struct SchedNode { sid: u32, link: IntrusiveLink<u32>, urgency: u8 }
    /// Bounded O(1) RFC 9218 §9 priority scheduler using a reusable slab, intrusive urgency buckets (`0..=7`), and a non-empty bitmask.
    #[derive(Clone, Debug)] pub struct PriorityScheduler { nodes: Vec<SchedNode>, free_head: u32, buckets: UrgencyBuckets<u32>, index: StreamIndex32 }
    impl Default for PriorityScheduler { #[inline] fn default() -> Self { Self::new() } }
    impl PriorityScheduler {
        /// Creates an empty [`PriorityScheduler`].
        #[inline] pub const fn new() -> Self { Self { nodes: Vec::new(), free_head: SLOT_NONE, buckets: UrgencyBuckets::EMPTY, index: StreamIndex32::new() } }
        /// Returns `true` if no streams are currently queued.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.index.is_empty() }
        #[inline(always)] fn link_tail(&mut self, slot: u32, u: usize) { self.buckets.push_back(u, slot, &mut self.nodes, |v, s| Some(&mut v[s as usize].link)); }
        #[inline(always)] fn unlink_node(&mut self, slot: u32, u: usize) { self.buckets.unlink(u, slot, &mut self.nodes, |v, s| Some(&mut v[s as usize].link)); }
        #[inline(always)] fn free_node(&mut self, slot: u32) { self.nodes[slot as usize].link.next = self.free_head; self.free_head = slot; }
        /// Queues or reprioritizes `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1) with zero stale entries.
        #[inline] pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
            if stream_id == 0 { return; }
            let u = priority.urgency.min(7);
            if let Some(slot) = self.index.get(stream_id) {
                let old_u = self.nodes[slot as usize].urgency;
                if old_u == u { return; }
                self.unlink_node(slot, old_u as usize);
                self.nodes[slot as usize].urgency = u;
                self.link_tail(slot, u as usize);
                return;
            }
            let node = SchedNode { sid: stream_id, link: IntrusiveLink::EMPTY, urgency: u };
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
        /// Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse.
        #[inline] pub fn remove(&mut self, stream_id: u32) {
            let Some(slot) = self.index.remove(stream_id) else { return };
            let u = self.nodes[slot as usize].urgency as usize;
            self.unlink_node(slot, u);
            self.free_node(slot);
        }
        /// Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1).
        #[inline] pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) { self.push(stream_id, priority); }
        /// Pops the next highest-priority writable stream in O(1) amortized, skipping flow-control-blocked streams without heap allocation.
        #[inline] pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
            if conn.conn_send_window() <= 0 { return None; }
            let mut mask = self.buckets.mask();
            while mask != 0 {
                let (u, mut jumped) = (mask.trailing_zeros() as usize, false);
                let (mut cur, stop) = (self.buckets.head(u), self.buckets.tail(u));
                while let Some(c) = cur {
                    let (next, sid, at_stop) = (u32::from_link(self.nodes[c as usize].link.next), self.nodes[c as usize].sid, Some(c) == stop);
                    if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) {
                        self.unlink_node(c, u); self.free_node(c); self.index.remove(sid);
                        if at_stop { break; } cur = next; continue;
                    }
                    let prio = conn.stream_priority(sid);
                    let nu = prio.urgency.min(7) as usize;
                    if nu != u {
                        self.unlink_node(c, u); self.nodes[c as usize].urgency = nu as u8; self.link_tail(c, nu);
                        mask |= 1u8 << nu;
                        if nu < u { jumped = true; break; }
                        if at_stop { break; } cur = next; continue;
                    }
                    if conn.stream_send_window(sid).is_some_and(|w| w <= 0) { if at_stop { break; } cur = next; continue; }
                    if !requeue_if_incremental { self.unlink_node(c, u); self.free_node(c); self.index.remove(sid); }
                    else if prio.incremental && self.buckets.tail(u) != Some(c) { self.unlink_node(c, u); self.link_tail(c, u); }
                    return Some(sid);
                }
                if !jumped { mask &= !(1u8 << u); }
            }
            None
        }
    }
    pub(crate) const QUEUE_WRITABLE: usize = 0;
    pub(crate) const QUEUE_READY: usize = 1;
    const FLAG_HAS_CL: u8 = 1 << 0;
    const FLAG_HEADERS_RECV: u8 = 1 << 1;
    const FLAG_LOCAL_HDRS_SENT: u8 = 1 << 2;
    const FLAG_METHOD_SHIFT: u8 = 3;
    pub(crate) const FLAG_WRITABLE_LINKED: u8 = 1 << 5;
    pub(crate) const FLAG_DATA_READY: u8 = 1 << 6;
    pub(crate) const FLAG_READY_LINKED: u8 = 1 << 7;
    const LINKED_FLAGS: [u8; 2] = [FLAG_WRITABLE_LINKED, FLAG_READY_LINKED];
    #[inline(always)] const fn pack_method(m: RequestMethod) -> u8 { match m { RequestMethod::Other => 0, RequestMethod::Head => 1, RequestMethod::Connect => 2 } }
    #[inline(always)] const fn unpack_method(f: u8) -> RequestMethod { match (f >> FLAG_METHOD_SHIFT) & 3 { 1 => RequestMethod::Head, 2 => RequestMethod::Connect, _ => RequestMethod::Other } }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamEntry {
        pub(crate) sid: u32, pub(crate) recv_window: i32, pub(crate) send_window: i32, pub(crate) pending_release: u32, pub(crate) informational_count: u32,
        pub(crate) links: [IntrusiveLink<u32>; 2], pub(crate) body_expected: u64, pub(crate) body_received: u64, pub(crate) priority: StreamPriority, pub(crate) state: StreamState, pub(crate) flags: u8,
    }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamInit {
        pub(crate) state: StreamState, pub(crate) expected: Option<u64>, pub(crate) headers_received: bool, pub(crate) local_headers_sent: bool, pub(crate) method: RequestMethod, pub(crate) priority: StreamPriority,
    }
    impl StreamEntry {
        pub(crate) const EMPTY: Self = Self { sid: 0, recv_window: 0, send_window: 0, pending_release: 0, informational_count: 0, links: [IntrusiveLink::EMPTY; 2], body_expected: 0, body_received: 0, priority: StreamPriority::DEFAULT, state: StreamState::Idle, flags: 0 };
        #[inline(always)] pub(crate) fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<Self, H2Error> {
            let (body_expected, has_cl) = match init.expected { Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (cl, FLAG_HAS_CL) } None => (0, 0) };
            let flags = has_cl | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
            Ok(Self { sid, recv_window: recv_window as i32, send_window: send_window as i32, pending_release: 0, informational_count: 0, links: [IntrusiveLink::EMPTY; 2], body_expected, body_received: 0, priority: init.priority, state: init.state, flags })
        }
        #[inline(always)] pub(crate) const fn is_writable(&self) -> bool { self.sid != 0 && self.send_window > 0 && matches!(self.state, StreamState::Open | StreamState::HalfClosedRemote) }
        #[inline(always)] pub(crate) const fn is_data_ready(&self) -> bool { (self.flags & FLAG_DATA_READY) != 0 }
        #[inline(always)] pub(crate) const fn is_linked(&self, q: usize) -> bool { (self.flags & LINKED_FLAGS[q]) != 0 }
        #[inline(always)] pub(crate) const fn headers_received(&self) -> bool { (self.flags & FLAG_HEADERS_RECV) != 0 }
        #[inline(always)] pub(crate) const fn local_headers_sent(&self) -> bool { (self.flags & FLAG_LOCAL_HDRS_SENT) != 0 }
        #[inline(always)] pub(crate) const fn request_method(&self) -> RequestMethod { unpack_method(self.flags) }
        #[inline(always)] pub(crate) fn set_headers_received(&mut self) { self.flags |= FLAG_HEADERS_RECV; }
        #[inline(always)] pub(crate) fn set_local_headers_sent(&mut self) { self.flags |= FLAG_LOCAL_HDRS_SENT; }
        #[inline(always)] pub(crate) fn set_body_expected(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> {
            match expected { Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (self.body_expected, self.body_received) = (cl, 0); self.flags |= FLAG_HAS_CL; } None => { (self.body_expected, self.body_received) = (0, 0); self.flags &= !FLAG_HAS_CL; } }
            Ok(())
        }
        #[inline(always)] pub(crate) fn push_body(&mut self, len: usize, max_body: u64) -> Result<(), H2Error> {
            let n = len as u64;
            if (self.flags & FLAG_HAS_CL) != 0 { ensure!(n <= self.body_expected - self.body_received, H2Error::ContentLengthMismatch); } else { ensure!(n <= max_body - self.body_received, H2Error::BodyTooLarge); }
            self.body_received += n; Ok(())
        }
        #[inline(always)] pub(crate) const fn finish_body(&self) -> Result<(), H2Error> { ensure!((self.flags & FLAG_HAS_CL) == 0 || self.body_received == self.body_expected, H2Error::ContentLengthMismatch); Ok(()) }
    }
    #[inline(always)] const fn inline_slot(sid: u32) -> usize { ((sid >> 1) & 7) as usize }
    #[derive(Clone, Debug)] pub(crate) struct StreamTable { inline: [StreamEntry; INLINE_SLOTS], overflow: Vec<StreamEntry>, index: StreamIndex32, inline_count: u8, free_head: u32 }
    impl StreamTable {
        #[inline(always)] pub(crate) const fn new() -> Self { Self { inline: [StreamEntry::EMPTY; INLINE_SLOTS], overflow: Vec::new(), index: StreamIndex32::new(), inline_count: 0, free_head: SLOT_NONE } }
        #[inline(always)] pub(crate) const fn len(&self) -> usize { (self.inline_count as usize) + self.index.len() }
        #[inline(always)] pub(crate) const fn is_empty(&self) -> bool { self.inline_count == 0 && self.index.is_empty() }
        #[inline(always)] pub(crate) fn slot_of(&self, sid: u32) -> Option<u32> {
            if sid == 0 { return None; }
            let s = inline_slot(sid);
            if self.inline[s].sid == sid { Some(s as u32) } else { self.index.get(sid) }
        }
        #[inline(always)] pub(crate) fn get_slot(&self, slot: u32) -> &StreamEntry {
            let i = slot as usize;
            if i < INLINE_SLOTS { &self.inline[i] } else { &self.overflow[i - INLINE_SLOTS] }
        }
        #[inline(always)] pub(crate) fn get_slot_mut(&mut self, slot: u32) -> &mut StreamEntry {
            let i = slot as usize;
            if i < INLINE_SLOTS { &mut self.inline[i] } else { &mut self.overflow[i - INLINE_SLOTS] }
        }
        #[inline(always)] pub(crate) fn get(&self, sid: u32) -> Option<&StreamEntry> {
            if sid == 0 { return None; }
            let s = inline_slot(sid);
            if self.inline[s].sid == sid { Some(&self.inline[s]) } else { self.index.get(sid).map(|sl| &self.overflow[(sl as usize) - INLINE_SLOTS]) }
        }
        #[inline(always)] pub(crate) fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> {
            if sid == 0 { return None; }
            let s = inline_slot(sid);
            if self.inline[s].sid == sid { Some(&mut self.inline[s]) } else { self.index.get(sid).map(|sl| &mut self.overflow[(sl as usize) - INLINE_SLOTS]) }
        }
        #[inline(always)] pub(crate) fn insert_slot(&mut self, sid: u32, entry: StreamEntry) -> u32 {
            let s = inline_slot(sid);
            if self.inline[s].sid == 0 || self.inline[s].sid == sid {
                if self.inline[s].sid == 0 { self.inline_count += 1; }
                self.inline[s] = entry;
                return s as u32;
            }
            self.insert_overflow(sid, entry)
        }
        #[inline(never)] fn insert_overflow(&mut self, sid: u32, entry: StreamEntry) -> u32 {
            if let Some(existing) = self.index.get(sid) {
                self.overflow[(existing as usize) - INLINE_SLOTS] = entry;
                return existing;
            }
            let slot = if self.free_head != SLOT_NONE {
                let sl = self.free_head;
                let idx = (sl as usize) - INLINE_SLOTS;
                self.free_head = self.overflow[idx].links[0].next;
                self.overflow[idx] = entry;
                sl
            } else {
                let sl = (INLINE_SLOTS + self.overflow.len()) as u32;
                self.overflow.push(entry);
                sl
            };
            self.index.insert(sid, slot);
            slot
        }
        #[inline(always)] pub(crate) fn remove_slot(&mut self, slot: u32) -> StreamEntry {
            let i = slot as usize;
            if i < INLINE_SLOTS {
                let e = self.inline[i];
                self.inline[i].sid = 0;
                self.inline_count -= 1;
                e
            } else {
                self.remove_overflow_slot(slot)
            }
        }
        #[inline(never)] fn remove_overflow_slot(&mut self, slot: u32) -> StreamEntry {
            let idx = (slot as usize) - INLINE_SLOTS;
            let e = self.overflow[idx];
            self.overflow[idx].sid = 0;
            self.overflow[idx].links[0].next = self.free_head;
            self.free_head = slot;
            self.index.remove(e.sid);
            e
        }
        #[inline] pub(crate) fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
            for e in &mut self.inline { if e.sid != 0 { f(e)?; } }
            for e in &mut self.overflow { if e.sid != 0 { f(e)?; } }
            Ok(())
        }
        #[inline(always)] pub(crate) fn slot_count(&self) -> u32 { (INLINE_SLOTS + self.overflow.len()) as u32 }
    }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamQueues { buckets: [UrgencyBuckets<u32>; 2] }
    impl StreamQueues {
        #[inline(always)] pub(crate) const fn new() -> Self { Self { buckets: [UrgencyBuckets::EMPTY; 2] } }
        #[inline(always)] pub(crate) fn next<const Q: usize>(&self, table: &StreamTable, conn_send_window: i64) -> Option<u32> { (conn_send_window > 0).then(|| self.buckets[Q].peek_highest().map(|s| table.get_slot(s).sid)).flatten() }
        #[inline(always)] pub(crate) fn link_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
            let tail = self.buckets[Q].tail_link(u); let e = table.get_slot_mut(slot); if (e.flags & LINKED_FLAGS[Q]) != 0 { return; }
            (e.links[Q], e.flags) = (IntrusiveLink { prev: tail, next: SLOT_NONE }, e.flags | LINKED_FLAGS[Q]);
            let _ = self.buckets[Q].link_tail(u, slot, table, |t, s| Some(&mut t.get_slot_mut(s).links[Q]));
        }
        #[inline(always)] fn unlink_links<const Q: usize>(&mut self, table: &mut StreamTable, link: IntrusiveLink<u32>, u: usize) { self.buckets[Q].unlink_links(u, link, table, |t, s| Some(&mut t.get_slot_mut(s).links[Q])); }
        #[inline(always)] pub(crate) fn unlink_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) {
            let e = table.get_slot_mut(slot); if (e.flags & LINKED_FLAGS[Q]) == 0 { return; }
            let link = core::mem::replace(&mut e.links[Q], IntrusiveLink::EMPTY); e.flags &= !LINKED_FLAGS[Q]; self.unlink_links::<Q>(table, link, u);
        }
        #[inline(always)] fn rotate_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) { self.unlink_slot::<Q>(table, slot, u); self.link_slot::<Q>(table, slot, u); }
        #[inline(always)] pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, entry: StreamEntry) {
            let (w, u) = (entry.is_writable(), entry.priority.urgency.min(7) as usize);
            let slot = table.insert_slot(sid, entry);
            if w { self.link_slot::<QUEUE_WRITABLE>(table, slot, u); }
        }
        #[inline(always)] pub(crate) fn remove_slot(&mut self, table: &mut StreamTable, slot: u32) {
            let e = table.remove_slot(slot);
            let u = e.priority.urgency.min(7) as usize;
            if e.is_linked(QUEUE_WRITABLE) { self.unlink_links::<QUEUE_WRITABLE>(table, e.links[QUEUE_WRITABLE], u); }
            if e.is_linked(QUEUE_READY) { self.unlink_links::<QUEUE_READY>(table, e.links[QUEUE_READY], u); }
        }
        #[inline(always)] pub(crate) fn remove_stream(&mut self, table: &mut StreamTable, sid: u32) -> bool {
            let Some(slot) = table.slot_of(sid) else { return false };
            self.remove_slot(table, slot);
            true
        }
        #[inline(always)] pub(crate) fn on_half_closed_local_slot(&mut self, table: &mut StreamTable, slot: u32) {
            let u = table.get_slot(slot).priority.urgency.min(7) as usize;
            self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u);
            self.unlink_slot::<QUEUE_READY>(table, slot, u);
        }
        #[inline] pub(crate) fn set_priority(&mut self, table: &mut StreamTable, sid: u32, priority: StreamPriority) -> bool {
            let new_prio = StreamPriority::new(priority.urgency, priority.incremental);
            let Some(slot) = table.slot_of(sid) else { return false };
            let e = table.get_slot_mut(slot);
            let (old_u, new_u) = (e.priority.urgency.min(7) as usize, new_prio.urgency as usize);
            if old_u == new_u { e.priority = new_prio; return true; }
            self.unlink_slot::<QUEUE_WRITABLE>(table, slot, old_u);
            self.unlink_slot::<QUEUE_READY>(table, slot, old_u);
            let e = table.get_slot_mut(slot);
            e.priority = new_prio;
            if e.is_writable() { let r = e.is_data_ready(); self.on_window_opened_slot(table, slot, new_u, r); }
            true
        }
        #[inline] pub(crate) fn set_data_ready(&mut self, table: &mut StreamTable, sid: u32, ready: bool) -> bool {
            let Some(slot) = table.slot_of(sid) else { return false };
            let e = table.get_slot_mut(slot);
            let u = e.priority.urgency.min(7) as usize;
            if ready { e.flags |= FLAG_DATA_READY; if e.is_writable() { self.link_slot::<QUEUE_READY>(table, slot, u); } }
            else { e.flags &= !FLAG_DATA_READY; self.unlink_slot::<QUEUE_READY>(table, slot, u); }
            true
        }
        #[inline(always)] pub(crate) fn on_window_opened_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, ready: bool) {
            self.link_slot::<QUEUE_WRITABLE>(table, slot, u);
            if ready { self.link_slot::<QUEUE_READY>(table, slot, u); }
        }
        #[inline(always)] pub(crate) fn on_data_sent_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, depleted: bool, rot_w: bool, rot_r: bool) {
            if depleted { self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u); self.unlink_slot::<QUEUE_READY>(table, slot, u); } else {
                if rot_w { self.rotate_slot::<QUEUE_WRITABLE>(table, slot, u); }
                if rot_r { self.rotate_slot::<QUEUE_READY>(table, slot, u); }
            }
        }
        #[cold] #[inline(never)] pub(crate) fn rebuild_all(&mut self, table: &mut StreamTable) {
            *self = Self::new();
            for slot in 0..table.slot_count() {
                let e = table.get_slot_mut(slot);
                if e.sid == 0 { continue; }
                (e.flags, e.links) = (e.flags & !(FLAG_WRITABLE_LINKED | FLAG_READY_LINKED), [IntrusiveLink::EMPTY; 2]);
                if e.is_writable() {
                    let (u, ready) = (e.priority.urgency.min(7) as usize, e.is_data_ready());
                    self.on_window_opened_slot(table, slot, u, ready);
                }
            }
        }
    }
}
