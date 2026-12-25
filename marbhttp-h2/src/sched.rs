//! O(1) RFC 9218 priority scheduling, slot-indexed slab stream table, and intrusive dual stream queues.

compact_items! {
    use alloc::{vec, vec::Vec};
    use core::sync::atomic::{AtomicU32, Ordering};
    use marbhttp_header_secure::binary_http::{IntrusiveKey, IntrusiveLink, RequestMethod, UrgencyBuckets};
    use crate::{conn::{H2Connection, StreamState}, error::H2Error, frame::StreamPriority};
    pub(crate) const SLOT_NONE: u32 = u32::MAX; const INLINE_SLOTS: usize = 8; static INDEX32_SEED: AtomicU32 = AtomicU32::new(0);
    #[inline] pub(crate) fn next_seed32() -> u32 {
        let prev = INDEX32_SEED.load(Ordering::Relaxed);
        if prev == 0 {
            let e = ((&prev as *const u32 as usize) ^ (&INDEX32_SEED as *const AtomicU32 as usize)) as u64;
            let mut m = (e ^ (e >> 32)) as u32 ^ 0x243F_6A88; m = (m ^ (m >> 16)).wrapping_mul(0x85EB_CA6B);
            let _ = INDEX32_SEED.compare_exchange(0, (m ^ (m >> 13)) | 1, Ordering::Relaxed, Ordering::Relaxed);
        }
        let mut x = INDEX32_SEED.fetch_add(0x9E37_79B9, Ordering::Relaxed); x = (x ^ (x >> 16)).wrapping_mul(0x85EB_CA6B); (x ^ (x >> 13)) | 1
    }
    #[derive(Clone, Debug)] struct StreamIndex32 { slots: Vec<(u32, u32)>, len: u32, seed: u32 }
    impl StreamIndex32 {
        #[inline(always)] const fn new() -> Self { Self { slots: Vec::new(), len: 0, seed: 0 } }
        #[inline(always)] const fn is_empty(&self) -> bool { self.len == 0 }
        #[inline(always)] const fn bucket(key: u32, seed: u32, mask: usize) -> usize { let x = (key ^ seed).wrapping_mul(seed); ((x ^ (x >> 16)) as usize) & mask }
        #[inline(always)] fn get(&self, key: u32) -> Option<u32> { if self.len == 0 { return None; } let (slots, mask) = (self.slots.as_slice(), self.slots.len() - 1); let mut i = Self::bucket(key, self.seed, mask); loop { let (k, v) = slots[i]; if k == key { return Some(v); } else if k == 0 { return None; } i = (i + 1) & mask; } }
        #[cold] #[inline(never)] fn grow(&mut self) { if self.seed == 0 { self.seed = next_seed32(); } let new_cap = (self.slots.len() * 2).max(64); let (mut next, mask, seed) = (vec![(0u32, 0u32); new_cap], new_cap - 1, self.seed); for &(k, v) in &self.slots { if k != 0 { let mut i = Self::bucket(k, seed, mask); while next[i].0 != 0 { i = (i + 1) & mask; } next[i] = (k, v); } } self.slots = next; }
        #[inline] fn insert(&mut self, key: u32, val: u32) { if (self.len as usize + 1) * 4 >= self.slots.len() * 3 { self.grow(); } let mask = self.slots.len() - 1; let mut i = Self::bucket(key, self.seed, mask); loop { let k = self.slots[i].0; if k == 0 { self.slots[i] = (key, val); self.len += 1; return; } else if k == key { self.slots[i].1 = val; return; } i = (i + 1) & mask; } }
        #[inline] fn remove(&mut self, key: u32) -> Option<u32> { if self.len == 0 { return None; } let (mask, mut i) = (self.slots.len() - 1, Self::bucket(key, self.seed, self.slots.len() - 1)); loop { let (k, v) = self.slots[i]; if k == 0 { return None; } else if k == key { self.len -= 1; let (mut hole, mut j) = (i, (i + 1) & mask); loop { let (nk, nv) = self.slots[j]; if nk == 0 { self.slots[hole] = (0, 0); return Some(v); } let ideal = Self::bucket(nk, self.seed, mask); if (hole.wrapping_sub(ideal) & mask) < (j.wrapping_sub(ideal) & mask) { self.slots[hole] = (nk, nv); hole = j; } j = (j + 1) & mask; } } i = (i + 1) & mask; } }
    }
    #[derive(Clone, Copy, Debug)] struct SchedNode { sid: u32, link: IntrusiveLink<u32>, urgency: u8, blocked: bool }
    /// Bounded O(1) writable-only RFC 9218 §9 priority scheduler using a reusable slab, intrusive urgency buckets (`0..=7`), and O(1) blocked-stream unlinking.
    #[derive(Clone, Debug)] pub struct PriorityScheduler { nodes: Vec<SchedNode>, free_head: u32, buckets: UrgencyBuckets<u32>, blocked_head: u32, blocked_count: u32, last_window_epoch: u64, index: StreamIndex32 }
    impl Default for PriorityScheduler { #[inline] fn default() -> Self { Self::new() } }
    impl PriorityScheduler {
        /// Creates an empty [`PriorityScheduler`].
        #[inline] pub const fn new() -> Self { Self { nodes: Vec::new(), free_head: SLOT_NONE, buckets: UrgencyBuckets::EMPTY, blocked_head: SLOT_NONE, blocked_count: 0, last_window_epoch: 0, index: StreamIndex32::new() } }
        /// Returns `true` if no streams are currently queued.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.index.is_empty() }
        #[inline(always)] fn link_tail(&mut self, slot: u32, u: usize) { self.buckets.push_back(u, slot, &mut self.nodes, |v, s| Some(&mut v[s as usize].link)); }
        #[inline(always)] fn unlink_node(&mut self, slot: u32, u: usize) { self.buckets.unlink(u, slot, &mut self.nodes, |v, s| Some(&mut v[s as usize].link)); }
        #[inline(always)] fn link_blocked(&mut self, slot: u32) { let h = self.blocked_head; self.nodes[slot as usize].link = IntrusiveLink { prev: SLOT_NONE, next: h }; self.nodes[slot as usize].blocked = true; if h != SLOT_NONE { self.nodes[h as usize].link.prev = slot; } self.blocked_head = slot; self.blocked_count += 1; }
        #[inline(always)] fn unlink_blocked(&mut self, slot: u32) {
            let l = core::mem::replace(&mut self.nodes[slot as usize].link, IntrusiveLink::EMPTY); self.nodes[slot as usize].blocked = false;
            if l.prev != SLOT_NONE { self.nodes[l.prev as usize].link.next = l.next; } else { self.blocked_head = l.next; }
            if l.next != SLOT_NONE { self.nodes[l.next as usize].link.prev = l.prev; } self.blocked_count -= 1;
        }
        #[inline(always)] fn free_node(&mut self, slot: u32) { self.nodes[slot as usize].link.next = self.free_head; self.free_head = slot; }
        /// Queues or reprioritizes `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1) with zero stale entries.
        #[inline] pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
            if stream_id == 0 { return; } let u = priority.urgency.min(7);
            if let Some(slot) = self.index.get(stream_id) { let n = &mut self.nodes[slot as usize]; if n.blocked { n.urgency = u; return; } let old_u = n.urgency; if old_u != u { self.unlink_node(slot, old_u as usize); self.nodes[slot as usize].urgency = u; self.link_tail(slot, u as usize); } return; }
            let node = SchedNode { sid: stream_id, link: IntrusiveLink::EMPTY, urgency: u, blocked: false };
            let slot = if self.free_head != SLOT_NONE { let s = self.free_head; self.free_head = self.nodes[s as usize].link.next; self.nodes[s as usize] = node; s } else { let s = self.nodes.len() as u32; self.nodes.push(node); s };
            self.index.insert(stream_id, slot); self.link_tail(slot, u as usize); }
        /// Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse.
        #[inline] pub fn remove(&mut self, stream_id: u32) { let Some(slot) = self.index.remove(stream_id) else { return }; if self.nodes[slot as usize].blocked { self.unlink_blocked(slot); } else { let u = self.nodes[slot as usize].urgency as usize; self.unlink_node(slot, u); } self.free_node(slot); }
        /// Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1).
        #[inline] pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) { self.push(stream_id, priority); }
        /// Unlinks flow-control-blocked `stream_id` from writable urgency queues in O(1) until unblocked.
        #[inline] pub fn on_stream_blocked(&mut self, stream_id: u32) { let Some(slot) = self.index.get(stream_id) else { return }; if !self.nodes[slot as usize].blocked { let u = self.nodes[slot as usize].urgency as usize; self.unlink_node(slot, u); self.link_blocked(slot); } }
        /// Re-links previously blocked `stream_id` into its writable urgency queue in O(1) on `WINDOW_UPDATE`.
        #[inline] pub fn on_window_update(&mut self, stream_id: u32) { let Some(slot) = self.index.get(stream_id) else { return }; if self.nodes[slot as usize].blocked { self.unlink_blocked(slot); let u = self.nodes[slot as usize].urgency as usize; self.link_tail(slot, u); } }
        #[cold] #[inline(never)] fn sync_unblocked(&mut self, conn: &H2Connection) {
            let epoch = conn.window_epoch();
            let ok = conn.for_each_unblocked_since(self.last_window_epoch, |sid| {
                if let Some(slot) = self.index.get(sid) && self.nodes[slot as usize].blocked {
                    self.unlink_blocked(slot); let u = conn.stream_priority(sid).urgency.min(7); self.nodes[slot as usize].urgency = u; self.link_tail(slot, u as usize);
                } });
            if !ok { let mut cur = self.blocked_head; while cur != SLOT_NONE { let next = self.nodes[cur as usize].link.next; let sid = self.nodes[cur as usize].sid;
                if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) { self.unlink_blocked(cur); self.free_node(cur); self.index.remove(sid); }
                else if conn.stream_send_window(sid).is_some_and(|w| w > 0) { self.unlink_blocked(cur); let u = conn.stream_priority(sid).urgency.min(7); self.nodes[cur as usize].urgency = u; self.link_tail(cur, u as usize); }
                cur = next; } }
            self.last_window_epoch = epoch; }
        /// Pops the next highest-priority writable stream in O(1) amortized using writable-only urgency queues with immediate unlinking of flow-control-blocked streams.
        #[inline] pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
            if conn.conn_send_window() <= 0 { return None; }
            let epoch = conn.window_epoch(); if self.blocked_count > 0 && epoch != self.last_window_epoch { self.sync_unblocked(conn); }
            let mut mask = self.buckets.mask();
            while mask != 0 {
                let (u, mut jumped, mut cur, stop) = (mask.trailing_zeros() as usize, false, self.buckets.head(mask.trailing_zeros() as usize), self.buckets.tail(mask.trailing_zeros() as usize));
                while let Some(c) = cur {
                    let (next, sid, at_stop) = (u32::from_link(self.nodes[c as usize].link.next), self.nodes[c as usize].sid, Some(c) == stop);
                    if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) { self.unlink_node(c, u); self.free_node(c); self.index.remove(sid); if at_stop { break; } cur = next; continue; }
                    let prio = conn.stream_priority(sid); let nu = prio.urgency.min(7) as usize;
                    if nu != u { self.unlink_node(c, u); self.nodes[c as usize].urgency = nu as u8; self.link_tail(c, nu); mask |= 1u8 << nu; if nu < u { jumped = true; break; } else if at_stop { break; } cur = next; continue; }
                    if conn.stream_send_window(sid).is_some_and(|w| w <= 0) { self.unlink_node(c, u); self.link_blocked(c); self.last_window_epoch = epoch; if at_stop { break; } cur = next; continue; }
                    if !requeue_if_incremental { self.unlink_node(c, u); self.free_node(c); self.index.remove(sid); } else if prio.incremental && self.buckets.tail(u) != Some(c) { self.unlink_node(c, u); self.link_tail(c, u); }
                    return Some(sid);
                } if !jumped { mask &= !(1u8 << u); } } None }
    }
    pub(crate) const QUEUE_WRITABLE: usize = 0; pub(crate) const QUEUE_READY: usize = 1;
    const FLAG_HAS_CL: u16 = 1 << 0; const FLAG_HEADERS_RECV: u16 = 1 << 1; const FLAG_LOCAL_HDRS_SENT: u16 = 1 << 2; const FLAG_METHOD_SHIFT: u16 = 3;
    pub(crate) const FLAG_WRITABLE_LINKED: u16 = 1 << 5; pub(crate) const FLAG_DATA_READY: u16 = 1 << 6; pub(crate) const FLAG_READY_LINKED: u16 = 1 << 7; const FLAG_HAS_OUT_CL: u16 = 1 << 8;
    const LINKED_FLAGS: [u16; 2] = [FLAG_WRITABLE_LINKED, FLAG_READY_LINKED];
    #[inline(always)] const fn pack_method(m: RequestMethod) -> u16 { match m { RequestMethod::Other => 0, RequestMethod::Head => 1, RequestMethod::Connect => 2 } }
    #[inline(always)] const fn unpack_method(f: u16) -> RequestMethod { match (f >> FLAG_METHOD_SHIFT) & 3 { 1 => RequestMethod::Head, 2 => RequestMethod::Connect, _ => RequestMethod::Other } }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamEntry { pub(crate) sid: u32, pub(crate) recv_window: i32, pub(crate) send_window: i32, pub(crate) pending_release: u32, pub(crate) links: [IntrusiveLink<u32>; 2], pub(crate) body_expected: u64, pub(crate) body_received: u64, pub(crate) out_body_expected: u64, pub(crate) out_body_sent: u64, pub(crate) informational_count: u16, pub(crate) flags: u16, pub(crate) priority: StreamPriority, pub(crate) state: StreamState }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamInit { pub(crate) state: StreamState, pub(crate) expected: Option<u64>, pub(crate) out_expected: Option<u64>, pub(crate) headers_received: bool, pub(crate) local_headers_sent: bool, pub(crate) method: RequestMethod, pub(crate) priority: StreamPriority }
    impl StreamEntry {
        pub(crate) const EMPTY: Self = Self { sid: 0, recv_window: 0, send_window: 0, pending_release: 0, informational_count: 0, links: [IntrusiveLink { prev: 0, next: 0 }; 2], body_expected: 0, body_received: 0, out_body_expected: 0, out_body_sent: 0, priority: StreamPriority { urgency: 0, incremental: false }, state: StreamState::Idle, flags: 0 };
        #[inline(always)] pub(crate) fn new(sid: u32, recv_window: u32, send_window: u32, max_body: u64, init: StreamInit) -> Result<Self, H2Error> {
            let (body_expected, has_cl) = match init.expected { Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (cl, FLAG_HAS_CL) } None => (0, 0) };
            let (out_body_expected, has_out_cl) = match init.out_expected { Some(cl) => (cl, FLAG_HAS_OUT_CL), None => (0, 0) };
            let flags = has_cl | has_out_cl | if init.headers_received { FLAG_HEADERS_RECV } else { 0 } | if init.local_headers_sent { FLAG_LOCAL_HDRS_SENT } else { 0 } | (pack_method(init.method) << FLAG_METHOD_SHIFT);
            Ok(Self { sid, recv_window: recv_window as i32, send_window: send_window as i32, pending_release: 0, informational_count: 0, links: [IntrusiveLink::EMPTY; 2], body_expected, body_received: 0, out_body_expected, out_body_sent: 0, priority: init.priority, state: init.state, flags }) }
        #[inline(always)] pub(crate) const fn is_writable(&self) -> bool { self.sid != 0 && self.send_window > 0 && matches!(self.state, StreamState::Open | StreamState::HalfClosedRemote) }
        #[inline(always)] pub(crate) const fn is_data_ready(&self) -> bool { (self.flags & FLAG_DATA_READY) != 0 }
        #[inline(always)] pub(crate) const fn is_linked(&self, q: usize) -> bool { (self.flags & LINKED_FLAGS[q]) != 0 }
        #[inline(always)] pub(crate) const fn headers_received(&self) -> bool { (self.flags & FLAG_HEADERS_RECV) != 0 }
        #[inline(always)] pub(crate) const fn local_headers_sent(&self) -> bool { (self.flags & FLAG_LOCAL_HDRS_SENT) != 0 }
        #[inline(always)] pub(crate) const fn request_method(&self) -> RequestMethod { unpack_method(self.flags) }
        #[inline(always)] pub(crate) fn set_headers_received(&mut self) { self.flags |= FLAG_HEADERS_RECV; }
        #[inline(always)] pub(crate) fn set_local_headers_sent(&mut self) { self.flags |= FLAG_LOCAL_HDRS_SENT; }
        #[inline(always)] pub(crate) fn set_body_expected(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H2Error> { match expected { Some(cl) => { ensure!(cl <= max_body, H2Error::BodyTooLarge); (self.body_expected, self.body_received) = (cl, 0); self.flags |= FLAG_HAS_CL; } None => { (self.body_expected, self.body_received) = (0, 0); self.flags &= !FLAG_HAS_CL; } } Ok(()) }
        #[inline(always)] pub(crate) fn push_body(&mut self, len: usize, max_body: u64) -> Result<(), H2Error> { let n = len as u64; if (self.flags & FLAG_HAS_CL) != 0 { ensure!(n <= self.body_expected - self.body_received, H2Error::ContentLengthMismatch); } else { ensure!(n <= max_body - self.body_received, H2Error::BodyTooLarge); } self.body_received += n; Ok(()) }
        #[inline(always)] pub(crate) const fn finish_body(&self) -> Result<(), H2Error> { ensure!((self.flags & FLAG_HAS_CL) == 0 || self.body_received == self.body_expected, H2Error::ContentLengthMismatch); Ok(()) }
        #[inline(always)] pub(crate) fn set_out_body_expected(&mut self, expected: Option<u64>) { match expected { Some(cl) => { (self.out_body_expected, self.out_body_sent) = (cl, 0); self.flags |= FLAG_HAS_OUT_CL; } None => { (self.out_body_expected, self.out_body_sent) = (0, 0); self.flags &= !FLAG_HAS_OUT_CL; } } }
        #[inline(always)] pub(crate) const fn check_out_body(&self, len: usize, end_stream: bool) -> Result<(), H2Error> { if (self.flags & FLAG_HAS_OUT_CL) != 0 { let n = len as u64; ensure!(n <= self.out_body_expected - self.out_body_sent, H2Error::ContentLengthMismatch); ensure!(!end_stream || self.out_body_sent + n == self.out_body_expected, H2Error::ContentLengthMismatch); } Ok(()) }
        #[inline(always)] pub(crate) fn advance_out_body(&mut self, len: usize) { self.out_body_sent += len as u64; }
        #[inline(always)] pub(crate) const fn finish_out_body(&self) -> Result<(), H2Error> { ensure!((self.flags & FLAG_HAS_OUT_CL) == 0 || self.out_body_sent == self.out_body_expected, H2Error::ContentLengthMismatch); Ok(()) }
    }
    #[inline(always)] const fn inline_slot(sid: u32) -> usize { ((sid >> 1) & 7) as usize }
    #[derive(Clone, Debug)] pub(crate) struct StreamTable { inline: [StreamEntry; INLINE_SLOTS], overflow: Vec<StreamEntry>, index: StreamIndex32, inline_mask: u8, last_sid: u32, last_slot: u32 }
    impl StreamTable {
        #[inline(always)] pub(crate) const fn new() -> Self { Self { inline: [StreamEntry::EMPTY; INLINE_SLOTS], overflow: Vec::new(), index: StreamIndex32::new(), inline_mask: 0, last_sid: 0, last_slot: 0 } }
        #[inline(always)] pub(crate) const fn len(&self) -> usize { (self.inline_mask.count_ones() as usize) + self.overflow.len() }
        #[inline(always)] pub(crate) const fn is_empty(&self) -> bool { self.inline_mask == 0 && self.overflow.is_empty() }
        #[inline(always)] pub(crate) const fn inline_mask(&self) -> u8 { self.inline_mask }
        #[inline(always)] pub(crate) fn overflow_slice(&self) -> &[StreamEntry] { &self.overflow }
        #[inline(always)] pub(crate) fn slot_of_nonzero(&self, sid: u32) -> Option<u32> { let s = inline_slot(sid); if self.inline[s].sid == sid { Some(s as u32) } else if sid == self.last_sid { Some(self.last_slot) } else { self.index.get(sid) } }
        #[inline(always)] pub(crate) fn slot_of(&self, sid: u32) -> Option<u32> { if sid == 0 { None } else { self.slot_of_nonzero(sid) } }
        #[inline(always)] pub(crate) fn get_slot(&self, slot: u32) -> &StreamEntry { let i = slot as usize; if i < INLINE_SLOTS { &self.inline[i] } else { &self.overflow[i - INLINE_SLOTS] } }
        #[inline(always)] pub(crate) fn get_slot_mut(&mut self, slot: u32) -> &mut StreamEntry { let i = slot as usize; if i < INLINE_SLOTS { &mut self.inline[i] } else { &mut self.overflow[i - INLINE_SLOTS] } }
        #[inline(always)] pub(crate) fn get(&self, sid: u32) -> Option<&StreamEntry> { if sid == 0 { return None; } let s = inline_slot(sid); if self.inline[s].sid == sid { Some(&self.inline[s]) } else if sid == self.last_sid { Some(self.get_slot(self.last_slot)) } else { self.index.get(sid).map(|sl| &self.overflow[(sl as usize) - INLINE_SLOTS]) } }
        #[inline(always)] pub(crate) fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> { if sid == 0 { return None; } let s = inline_slot(sid); if self.inline[s].sid == sid { Some(&mut self.inline[s]) } else if sid == self.last_sid { Some(self.get_slot_mut(self.last_slot)) } else { self.index.get(sid).map(|sl| &mut self.overflow[(sl as usize) - INLINE_SLOTS]) } }
        #[inline(always)] pub(crate) fn insert_first(&mut self, entry: StreamEntry) { self.inline[0] = entry; self.inline_mask = 1; (self.last_sid, self.last_slot) = (entry.sid, 0); }
        #[inline(always)] pub(crate) fn insert_slot(&mut self, sid: u32, entry: StreamEntry) -> u32 { let s = inline_slot(sid); let slot = if self.inline[s].sid == 0 || self.inline[s].sid == sid { self.inline_mask |= 1u8 << s; self.inline[s] = entry; s as u32 } else { self.insert_overflow(sid, entry) }; (self.last_sid, self.last_slot) = (sid, slot); slot }
        #[inline] fn insert_overflow(&mut self, sid: u32, entry: StreamEntry) -> u32 { if self.overflow.is_empty() { self.overflow.reserve(64); } let slot = (INLINE_SLOTS + self.overflow.len()) as u32; self.overflow.push(entry); self.index.insert(sid, slot); slot }
        #[inline(always)] pub(crate) fn remove_slot_compact(&mut self, slot: u32) -> Option<(u32, u32)> { let i = slot as usize; if i < INLINE_SLOTS { self.inline[i].sid = 0; self.inline_mask &= !(1u8 << i); if self.last_slot == slot { self.last_sid = 0; } None } else { self.remove_overflow_compact(slot) } }
        #[inline(never)] fn remove_overflow_compact(&mut self, slot: u32) -> Option<(u32, u32)> { let (idx, last_idx) = ((slot as usize) - INLINE_SLOTS, self.overflow.len() - 1); self.index.remove(self.overflow[idx].sid); if idx == last_idx { self.overflow.pop(); if self.last_slot == slot { self.last_sid = 0; } return None; } let (moved, old_slot) = (self.overflow.pop().unwrap(), (INLINE_SLOTS + last_idx) as u32); self.overflow[idx] = moved; self.index.insert(moved.sid, slot); if self.last_slot == slot { self.last_sid = 0; } else if self.last_slot == old_slot { self.last_slot = slot; } Some((old_slot, slot)) }
        #[inline] pub(crate) fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> { let mut m = self.inline_mask; while m != 0 { let i = m.trailing_zeros() as usize; m &= m - 1; f(&mut self.inline[i])?; } for e in &mut self.overflow { f(e)?; } Ok(()) }
        #[inline(always)] pub(crate) fn overflow_slot_range(&self) -> core::ops::Range<u32> { (INLINE_SLOTS as u32)..((INLINE_SLOTS + self.overflow.len()) as u32) }
    }
    #[derive(Clone, Copy, Debug)] struct SlotBuckets { heads: [u32; 8], tails: [u32; 8], mask: u8 }
    impl SlotBuckets {
        const EMPTY: Self = Self { heads: [0; 8], tails: [0; 8], mask: 0 };
        #[inline(always)] fn peek_highest(&self) -> Option<u32> { (self.mask != 0).then(|| self.heads[self.mask.trailing_zeros() as usize]) }
        #[inline(always)] fn tail_or_none(&self, u: usize) -> u32 { if (self.mask & (1u8 << u)) != 0 { self.tails[u] } else { SLOT_NONE } }
        #[inline(always)] fn link_tail<const Q: usize>(&mut self, u: usize, slot: u32, table: &mut StreamTable) { let tail = self.tail_or_none(u); if tail != SLOT_NONE { table.get_slot_mut(tail).links[Q].next = slot; } else { self.heads[u] = slot; } self.tails[u] = slot; self.mask |= 1u8 << u; }
        #[inline(always)] fn unlink_links<const Q: usize>(&mut self, u: usize, link: IntrusiveLink<u32>, table: &mut StreamTable) {
            if link.prev != SLOT_NONE { table.get_slot_mut(link.prev).links[Q].next = link.next; } else { self.heads[u] = link.next; }
            if link.next != SLOT_NONE { table.get_slot_mut(link.next).links[Q].prev = link.prev; } else { self.tails[u] = link.prev; }
            if self.heads[u] == SLOT_NONE { self.mask &= !(1u8 << u); } }
        #[inline(always)] fn remap_slot<const Q: usize>(&mut self, u: usize, new_slot: u32, link: IntrusiveLink<u32>, table: &mut StreamTable) {
            if link.prev != SLOT_NONE { table.get_slot_mut(link.prev).links[Q].next = new_slot; } else { self.heads[u] = new_slot; }
            if link.next != SLOT_NONE { table.get_slot_mut(link.next).links[Q].prev = new_slot; } else { self.tails[u] = new_slot; } }
    }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamQueues { buckets: [SlotBuckets; 2], pub(crate) lazy_writable: bool }
    impl StreamQueues {
        #[inline(always)] pub(crate) const fn new() -> Self { Self { buckets: [SlotBuckets::EMPTY; 2], lazy_writable: true } }
        #[inline(always)] pub(crate) fn next<const Q: usize>(&self, table: &StreamTable, conn_send_window: i64) -> Option<u32> { if conn_send_window <= 0 { return None; } else if Q == QUEUE_WRITABLE && self.lazy_writable { return Self::scan_inline_writable(table); } self.buckets[Q].peek_highest().map(|s| table.get_slot(s).sid) }
        #[inline] fn scan_inline_writable(table: &StreamTable) -> Option<u32> { let mut m = table.inline_mask(); if m.is_power_of_two() { let e = table.get_slot(m.trailing_zeros()); return e.is_writable().then_some(e.sid); } let mut best: Option<(u8, u32)> = None; while m != 0 { let i = m.trailing_zeros(); m &= m - 1; let e = table.get_slot(i); if e.is_writable() { let key = (e.priority.urgency.min(7), e.sid); if best.is_none_or(|b| key < b) { best = Some(key); } } } best.map(|(_, sid)| sid) }
        #[cold] #[inline(never)] pub(crate) fn materialize_writable(&mut self, table: &mut StreamTable) { if !self.lazy_writable { return; } self.lazy_writable = false; let (mut items, mut n, mut m) = ([(0u32, 0u32, 0usize); INLINE_SLOTS], 0usize, table.inline_mask()); while m != 0 { let slot = m.trailing_zeros(); m &= m - 1; let e = table.get_slot(slot); if e.is_writable() { items[n] = (e.sid, slot, e.priority.urgency.min(7) as usize); n += 1; } } if n > 1 { items[..n].sort_unstable_by_key(|&(sid, _, _)| sid); } for &(_, slot, u) in &items[..n] { self.link_slot::<QUEUE_WRITABLE>(table, slot, u); } }
        #[inline(always)] pub(crate) fn link_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) { let tail = self.buckets[Q].tail_or_none(u); let e = table.get_slot_mut(slot); if (e.flags & LINKED_FLAGS[Q]) != 0 { return; } (e.links[Q], e.flags) = (IntrusiveLink { prev: tail, next: SLOT_NONE }, e.flags | LINKED_FLAGS[Q]); self.buckets[Q].link_tail::<Q>(u, slot, table); }
        #[inline(always)] pub(crate) fn unlink_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) { let e = table.get_slot_mut(slot); if (e.flags & LINKED_FLAGS[Q]) == 0 { return; } let link = core::mem::replace(&mut e.links[Q], IntrusiveLink::EMPTY); e.flags &= !LINKED_FLAGS[Q]; self.buckets[Q].unlink_links::<Q>(u, link, table); }
        #[inline(always)] fn rotate_slot<const Q: usize>(&mut self, table: &mut StreamTable, slot: u32, u: usize) { self.unlink_slot::<Q>(table, slot, u); self.link_slot::<Q>(table, slot, u); }
        #[inline(always)] pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, mut entry: StreamEntry) {
            let (w, u) = (entry.is_writable(), entry.priority.urgency.min(7) as usize);
            if !self.lazy_writable && w { let tail = self.buckets[QUEUE_WRITABLE].tail_or_none(u); entry.links[QUEUE_WRITABLE] = IntrusiveLink { prev: tail, next: SLOT_NONE }; entry.flags |= FLAG_WRITABLE_LINKED; let slot = table.insert_slot(sid, entry); if tail != SLOT_NONE { table.get_slot_mut(tail).links[QUEUE_WRITABLE].next = slot; } else { self.buckets[QUEUE_WRITABLE].heads[u] = slot; } self.buckets[QUEUE_WRITABLE].tails[u] = slot; self.buckets[QUEUE_WRITABLE].mask |= 1u8 << u; return; }
            let slot = table.insert_slot(sid, entry); if self.lazy_writable && slot as usize >= INLINE_SLOTS { self.materialize_writable(table); if w { self.link_slot::<QUEUE_WRITABLE>(table, slot, u); } } }
        #[inline] pub(crate) fn remove_slot(&mut self, table: &mut StreamTable, slot: u32) {
            let e = *table.get_slot(slot); let u = e.priority.urgency.min(7) as usize;
            if e.is_linked(QUEUE_WRITABLE) { self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u); }
            if e.is_linked(QUEUE_READY) { self.unlink_slot::<QUEUE_READY>(table, slot, u); }
            if let Some((_, new_slot)) = table.remove_slot_compact(slot) { let m = *table.get_slot(new_slot); let mu = m.priority.urgency.min(7) as usize;
                if m.is_linked(QUEUE_WRITABLE) { self.buckets[QUEUE_WRITABLE].remap_slot::<QUEUE_WRITABLE>(mu, new_slot, m.links[QUEUE_WRITABLE], table); }
                if m.is_linked(QUEUE_READY) { self.buckets[QUEUE_READY].remap_slot::<QUEUE_READY>(mu, new_slot, m.links[QUEUE_READY], table); } } }
        #[inline(always)] pub(crate) fn remove_stream(&mut self, table: &mut StreamTable, sid: u32) -> bool { let Some(slot) = table.slot_of(sid) else { return false }; self.remove_slot(table, slot); true }
        #[inline(always)] pub(crate) fn on_half_closed_local_slot(&mut self, table: &mut StreamTable, slot: u32) { let u = table.get_slot(slot).priority.urgency.min(7) as usize; self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u); self.unlink_slot::<QUEUE_READY>(table, slot, u); }
        #[inline] pub(crate) fn set_priority(&mut self, table: &mut StreamTable, sid: u32, priority: StreamPriority) -> bool { let (new_prio, Some(slot)) = (StreamPriority::new(priority.urgency, priority.incremental), table.slot_of(sid)) else { return false }; let e = table.get_slot_mut(slot); let (old_u, new_u) = (e.priority.urgency.min(7) as usize, new_prio.urgency as usize); if old_u == new_u { e.priority = new_prio; return true; } else if self.lazy_writable { self.materialize_writable(table); } self.unlink_slot::<QUEUE_WRITABLE>(table, slot, old_u); self.unlink_slot::<QUEUE_READY>(table, slot, old_u); let e = table.get_slot_mut(slot); e.priority = new_prio; if e.is_writable() { let r = e.is_data_ready(); self.on_window_opened_slot(table, slot, new_u, r); } true }
        #[inline] pub(crate) fn set_data_ready(&mut self, table: &mut StreamTable, sid: u32, ready: bool) -> bool { let Some(slot) = table.slot_of(sid) else { return false }; let e = table.get_slot_mut(slot); let u = e.priority.urgency.min(7) as usize; if ready { e.flags |= FLAG_DATA_READY; if e.is_writable() { self.link_slot::<QUEUE_READY>(table, slot, u); } } else { e.flags &= !FLAG_DATA_READY; self.unlink_slot::<QUEUE_READY>(table, slot, u); } true }
        #[inline(always)] pub(crate) fn on_window_opened_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, ready: bool) { if self.lazy_writable { self.materialize_writable(table); } self.link_slot::<QUEUE_WRITABLE>(table, slot, u); if ready { self.link_slot::<QUEUE_READY>(table, slot, u); } }
        #[inline(always)] pub(crate) fn on_data_sent_slot(&mut self, table: &mut StreamTable, slot: u32, u: usize, depleted: bool, rot_w: bool, rot_r: bool) { if depleted { self.unlink_slot::<QUEUE_WRITABLE>(table, slot, u); self.unlink_slot::<QUEUE_READY>(table, slot, u); } else {
            if rot_w { self.rotate_slot::<QUEUE_WRITABLE>(table, slot, u); }
            if rot_r { self.rotate_slot::<QUEUE_READY>(table, slot, u); } } }
        #[cold] #[inline(never)] pub(crate) fn rebuild_all(&mut self, table: &mut StreamTable) { let (lazy, mut m, ov) = (self.lazy_writable, table.inline_mask(), table.overflow_slot_range()); (self.buckets, self.lazy_writable) = ([SlotBuckets::EMPTY; 2], lazy); let mut visit = |slot: u32| { let e = table.get_slot_mut(slot); (e.flags, e.links) = (e.flags & !(FLAG_WRITABLE_LINKED | FLAG_READY_LINKED), [IntrusiveLink::EMPTY; 2]); if e.is_writable() { let (u, ready) = (e.priority.urgency.min(7) as usize, e.is_data_ready());
            if !lazy { self.link_slot::<QUEUE_WRITABLE>(table, slot, u); }
            if ready { self.link_slot::<QUEUE_READY>(table, slot, u); } } }; while m != 0 { let i = m.trailing_zeros(); m &= m - 1; visit(i); } for slot in ov { visit(slot); } }
    }
}
