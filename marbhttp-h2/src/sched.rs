//! O(1) RFC 9218 priority scheduling, compact 56-byte stream table, and intrusive dual stream queues.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{IntMap, RequestMethod};

use crate::conn::{H2Connection, StreamState};
use crate::error::H2Error;
use crate::frame::StreamPriority;

compact_items! {
    /// O(1) RFC 9218 §9 priority scheduler using 8 urgency buckets (`0..=7`), a non-empty bitmask, and lazy generation invalidation.
    #[derive(Clone, Debug, Default)] pub struct PriorityScheduler { buckets: [VecDeque<(u32, u32)>; 8], non_empty_mask: u8, active: IntMap<u32>, next_gen: u32 }
    impl PriorityScheduler {
        /// Creates an empty [`PriorityScheduler`].
        #[inline] pub const fn new() -> Self { Self { buckets: [const { VecDeque::new() }; 8], non_empty_mask: 0, active: IntMap::new(), next_gen: 1 } }
        /// Returns `true` if no streams are currently queued.
        #[inline(always)] pub const fn is_empty(&self) -> bool { self.active.is_empty() }
        /// Queues `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1).
        #[inline] pub fn push(&mut self, stream_id: u32, priority: StreamPriority) {
            let u = priority.urgency.min(7) as u32;
            if stream_id == 0 || self.active.get(stream_id as u64).is_some_and(|&m| (m & 7) == u) { return; }
            let g = self.next_gen;
            self.next_gen = (g.wrapping_add(1) & 0x1FFF_FFFF).max(1);
            self.active.insert(stream_id as u64, (g << 3) | u);
            self.buckets[u as usize].push_back((stream_id, g)); self.non_empty_mask |= 1u8 << u;
        }
        /// Removes `stream_id` in O(1) via lazy generation invalidation.
        #[inline] pub fn remove(&mut self, stream_id: u32) { self.active.remove(stream_id as u64); }
        /// Updates `stream_id`'s bucket when its RFC 9218 [`StreamPriority`] changes in O(1).
        #[inline] pub fn reprioritize(&mut self, stream_id: u32, priority: StreamPriority) { self.push(stream_id, priority); }
        /// Pops the next highest-priority writable stream in O(1) amortized, skipping flow-control-blocked streams without heap allocation.
        #[inline] pub fn next_stream(&mut self, conn: &H2Connection, requeue_if_incremental: bool) -> Option<u32> {
            if conn.conn_send_window() <= 0 { return None; }
            let mut mask = self.non_empty_mask;
            while mask != 0 {
                let (u, mut jumped) = (mask.trailing_zeros() as usize, false);
                for _ in 0..self.buckets[u].len() {
                    let Some((sid, g)) = self.buckets[u].pop_front() else { break };
                    let Some(&meta) = self.active.get(sid as u64) else { continue };
                    if (meta >> 3) != g || (meta & 7) as usize != u { continue; }
                    if !matches!(conn.stream_state(sid), StreamState::Open | StreamState::HalfClosedRemote) { self.active.remove(sid as u64); continue; }
                    let prio = conn.stream_priority(sid);
                    let nu = prio.urgency.min(7) as usize;
                    if nu != u { self.push(sid, prio); mask |= 1u8 << nu; if nu < u { jumped = true; break; } continue; }
                    if conn.stream_send_window(sid).is_some_and(|w| w <= 0) { self.buckets[u].push_back((sid, g)); continue; }
                    if !requeue_if_incremental { self.active.remove(sid as u64); } else if prio.incremental { self.buckets[u].push_back((sid, g)); } else { self.buckets[u].push_front((sid, g)); }
                    if self.buckets[u].is_empty() { self.non_empty_mask &= !(1u8 << u); }
                    return Some(sid);
                }
                if self.buckets[u].is_empty() { self.non_empty_mask &= !(1u8 << u); }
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
    #[derive(Clone, Copy, Debug, Default)] pub(crate) struct IntrusiveLink { pub(crate) prev: u32, pub(crate) next: u32 }
    impl IntrusiveLink { const EMPTY: Self = Self { prev: 0, next: 0 }; }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamEntry {
        pub(crate) sid: u32, pub(crate) recv_window: i32, pub(crate) send_window: i32, pub(crate) pending_release: u32, pub(crate) informational_count: u32,
        pub(crate) links: [IntrusiveLink; 2], pub(crate) body_expected: u64, pub(crate) body_received: u64, pub(crate) priority: StreamPriority, pub(crate) state: StreamState, pub(crate) flags: u8,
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
    #[derive(Clone, Debug)] pub(crate) struct StreamTable { inline: [StreamEntry; 8], inline_count: u8, overflow: IntMap<StreamEntry> }
    impl StreamTable {
        #[inline(always)] pub(crate) fn new() -> Self { Self { inline: [StreamEntry::EMPTY; 8], inline_count: 0, overflow: IntMap::new() } }
        #[inline(always)] pub(crate) const fn len(&self) -> usize { (self.inline_count as usize) + self.overflow.len() }
        #[inline(always)] pub(crate) const fn is_empty(&self) -> bool { self.inline_count == 0 && self.overflow.is_empty() }
        #[inline(always)] pub(crate) fn get(&self, sid: u32) -> Option<&StreamEntry> { if sid == 0 { return None; } let e = &self.inline[inline_slot(sid)]; if e.sid == sid { Some(e) } else { self.overflow.get(sid as u64) } }
        #[inline(always)] pub(crate) fn get_mut(&mut self, sid: u32) -> Option<&mut StreamEntry> { if sid == 0 { return None; } let s = inline_slot(sid); if self.inline[s].sid == sid { Some(&mut self.inline[s]) } else { self.overflow.get_mut(sid as u64) } }
        #[inline(always)] pub(crate) fn insert(&mut self, sid: u32, entry: StreamEntry) { let s = inline_slot(sid); if self.inline[s].sid == 0 { self.inline[s] = entry; self.inline_count += 1; } else { self.overflow.insert(sid as u64, entry); } }
        #[inline(always)] pub(crate) fn remove(&mut self, sid: u32) -> Option<StreamEntry> {
            let s = inline_slot(sid);
            if sid != 0 && self.inline[s].sid == sid { let e = self.inline[s]; self.inline[s].sid = 0; self.inline_count -= 1; Some(e) } else { self.overflow.remove(sid as u64) }
        }
        #[inline] pub(crate) fn try_for_each_mut(&mut self, mut f: impl FnMut(&mut StreamEntry) -> Result<(), H2Error>) -> Result<(), H2Error> {
            for e in &mut self.inline { if e.sid != 0 { f(e)?; } }
            self.overflow.try_for_each_mut(|_, e| f(e))
        }
    }
    #[derive(Clone, Copy, Debug)] struct UrgencyBuckets { head: [u32; 8], tail: [u32; 8], mask: u8 }
    impl UrgencyBuckets { #[inline(always)] const fn new() -> Self { Self { head: [0; 8], tail: [0; 8], mask: 0 } } }
    #[derive(Clone, Copy, Debug)] pub(crate) struct StreamQueues { buckets: [UrgencyBuckets; 2] }
    impl StreamQueues {
        #[inline(always)] pub(crate) const fn new() -> Self { Self { buckets: [UrgencyBuckets::new(); 2] } }
        #[inline(always)] pub(crate) fn next<const Q: usize>(&self, conn_send_window: i64) -> Option<u32> { let b = &self.buckets[Q]; (conn_send_window > 0 && b.mask != 0).then(|| b.head[b.mask.trailing_zeros() as usize]) }
        #[inline(always)] pub(crate) fn link<const Q: usize>(&mut self, table: &mut StreamTable, sid: u32, u: usize) {
            let tail = self.buckets[Q].tail[u];
            let Some(e) = table.get_mut(sid) else { return };
            if (e.flags & LINKED_FLAGS[Q]) != 0 { return; }
            (e.links[Q], e.flags) = (IntrusiveLink { prev: tail, next: 0 }, e.flags | LINKED_FLAGS[Q]);
            if tail == 0 { self.buckets[Q].head[u] = sid; } else if let Some(te) = table.get_mut(tail) { te.links[Q].next = sid; }
            (self.buckets[Q].tail[u], self.buckets[Q].mask) = (sid, self.buckets[Q].mask | (1u8 << u));
        }
        #[inline(always)] fn unlink_links<const Q: usize>(&mut self, table: &mut StreamTable, link: IntrusiveLink, u: usize) {
            let b = &mut self.buckets[Q];
            if link.prev == 0 { b.head[u] = link.next; } else if let Some(pe) = table.get_mut(link.prev) { pe.links[Q].next = link.next; }
            if link.next == 0 { b.tail[u] = link.prev; } else if let Some(ne) = table.get_mut(link.next) { ne.links[Q].prev = link.prev; }
            if b.head[u] == 0 { b.mask &= !(1u8 << u); }
        }
        #[inline(always)] pub(crate) fn unlink<const Q: usize>(&mut self, table: &mut StreamTable, sid: u32, u: usize) {
            let Some(e) = table.get_mut(sid) else { return };
            if (e.flags & LINKED_FLAGS[Q]) == 0 { return; }
            let link = e.links[Q];
            (e.links[Q], e.flags) = (IntrusiveLink::EMPTY, e.flags & !LINKED_FLAGS[Q]);
            self.unlink_links::<Q>(table, link, u);
        }
        #[inline(always)] fn rotate<const Q: usize>(&mut self, table: &mut StreamTable, sid: u32, u: usize) { self.unlink::<Q>(table, sid, u); self.link::<Q>(table, sid, u); }
        #[inline] pub(crate) fn insert_stream(&mut self, table: &mut StreamTable, sid: u32, entry: StreamEntry) {
            let (w, u) = (entry.is_writable(), entry.priority.urgency.min(7) as usize);
            table.insert(sid, entry); if w { self.link::<QUEUE_WRITABLE>(table, sid, u); }
        }
        #[inline(always)] pub(crate) fn remove_stream(&mut self, table: &mut StreamTable, sid: u32) -> bool {
            table.remove(sid).is_some_and(|e| {
                let u = e.priority.urgency.min(7) as usize;
                if e.is_linked(QUEUE_WRITABLE) { self.unlink_links::<QUEUE_WRITABLE>(table, e.links[QUEUE_WRITABLE], u); }
                if e.is_linked(QUEUE_READY) { self.unlink_links::<QUEUE_READY>(table, e.links[QUEUE_READY], u); }
                true
            })
        }
        #[inline] pub(crate) fn on_half_closed_local(&mut self, table: &mut StreamTable, sid: u32) {
            let Some(u) = table.get(sid).map(|e| e.priority.urgency.min(7) as usize) else { return };
            self.unlink::<QUEUE_WRITABLE>(table, sid, u); self.unlink::<QUEUE_READY>(table, sid, u);
        }
        #[inline] pub(crate) fn set_priority(&mut self, table: &mut StreamTable, sid: u32, priority: StreamPriority) -> bool {
            let new_prio = StreamPriority::new(priority.urgency, priority.incremental);
            let Some(e) = table.get_mut(sid) else { return false };
            let (old_u, new_u) = (e.priority.urgency.min(7) as usize, new_prio.urgency as usize);
            if old_u == new_u { e.priority = new_prio; return true; }
            self.unlink::<QUEUE_WRITABLE>(table, sid, old_u); self.unlink::<QUEUE_READY>(table, sid, old_u);
            if let Some(e) = table.get_mut(sid) { e.priority = new_prio; if e.is_writable() { let r = e.is_data_ready(); self.on_window_opened(table, sid, new_u, r); } }
            true
        }
        #[inline] pub(crate) fn set_data_ready(&mut self, table: &mut StreamTable, sid: u32, ready: bool) -> bool {
            let Some(e) = table.get_mut(sid) else { return false };
            let u = e.priority.urgency.min(7) as usize;
            if ready { e.flags |= FLAG_DATA_READY; if e.is_writable() { self.link::<QUEUE_READY>(table, sid, u); } } else { e.flags &= !FLAG_DATA_READY; self.unlink::<QUEUE_READY>(table, sid, u); }
            true
        }
        #[inline(always)] pub(crate) fn on_window_opened(&mut self, table: &mut StreamTable, sid: u32, u: usize, ready: bool) { self.link::<QUEUE_WRITABLE>(table, sid, u); if ready { self.link::<QUEUE_READY>(table, sid, u); } }
        #[inline(always)] pub(crate) fn on_data_sent(&mut self, table: &mut StreamTable, sid: u32, u: usize, depleted: bool, rot_w: bool, rot_r: bool) {
            if depleted { self.unlink::<QUEUE_WRITABLE>(table, sid, u); self.unlink::<QUEUE_READY>(table, sid, u); } else {
                if rot_w { self.rotate::<QUEUE_WRITABLE>(table, sid, u); }
                if rot_r { self.rotate::<QUEUE_READY>(table, sid, u); }
            }
        }
        #[cold] #[inline(never)] pub(crate) fn rebuild_all(&mut self, table: &mut StreamTable) {
            *self = Self::new();
            let mut to_link = Vec::new();
            let _ = table.try_for_each_mut(|e| { (e.flags, e.links) = (e.flags & !(FLAG_WRITABLE_LINKED | FLAG_READY_LINKED), [IntrusiveLink::EMPTY; 2]); if e.is_writable() { to_link.push((e.sid, e.priority.urgency.min(7) as usize, e.is_data_ready())); } Ok(()) });
            for (sid, u, ready) in to_link { self.on_window_opened(table, sid, u, ready); }
        }
    }
}
