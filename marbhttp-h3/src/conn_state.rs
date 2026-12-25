//! Cohesive internal state registries for [`crate::conn::H3Connection`]: [`PriorityTable`] and [`StreamRegistry`].

compact_items! {
    use alloc::{collections::VecDeque, vec::Vec}; use marbhttp_header_secure::binary_http::{BodyTracker, IntMap, IntSet, IntrusiveLink, IntrusiveList};
    use crate::{conn::H3Role, error::H3Error, frame::{H3Priority, H3Setting}, qpack::{QpackDecoder, QpackDecoderInstruction}, quic::EncryptionLevel, validate::RequestMethod};
    #[derive(Clone, Debug, Default)] pub(crate) struct BoundedPushIdSet { contiguous_below: u64, above: IntSet, order: VecDeque<u64> }
    impl BoundedPushIdSet {
        #[inline] pub(crate) fn contains(&self, id: u64) -> bool { id < self.contiguous_below || self.above.contains(id) }
        #[inline] pub(crate) fn len(&self) -> usize { self.above.len() }
        #[inline] pub(crate) fn insert(&mut self, id: u64, cap: usize) {
            if id < self.contiguous_below || !self.above.insert(id) { return; }
            while self.above.remove(self.contiguous_below) { self.contiguous_below = self.contiguous_below.saturating_add(1); }
            if id >= self.contiguous_below { self.order.push_back(id); }
            let cap = cap.max(1);
            while self.above.len() > cap { let Some(old) = self.order.pop_front() else { break }; if old >= self.contiguous_below { self.above.remove(old); } }
            if self.order.len() > cap.saturating_mul(2) { let cb = self.contiguous_below; self.order.retain(|&x| x >= cb && self.above.contains(x)); }
        }
    }
    #[derive(Clone, Copy, Debug)] pub(crate) struct PushStreamState { pub(crate) push_id: u64, pub(crate) headers_received: bool, pub(crate) awaiting_final_response: bool, pub(crate) trailers_received: bool, pub(crate) informational_count: u32, pub(crate) body: BodyTracker }
    #[derive(Clone, Debug, Default)] pub(crate) struct ExtConnState { pub(crate) peer_max_push_id: Option<u64>, pub(crate) local_max_push_id: Option<u64>, pub(crate) promised_pushes: BoundedPushIdSet, pub(crate) cancelled_pushes: BoundedPushIdSet, pub(crate) opened_push_ids: BoundedPushIdSet, pub(crate) push_streams: IntMap<PushStreamState>, pub(crate) push_priorities: PriorityTable, pub(crate) wt_sessions: IntSet, pub(crate) wt_pending_client_sessions: IntSet, pub(crate) wt_uni_streams: IntMap<u64>, pub(crate) wt_bidi_streams: IntMap<u64>, pub(crate) custom_settings: Vec<H3Setting>, pub(crate) unknown_peer_settings: Vec<H3Setting> }
    impl ExtConnState { #[inline] pub(crate) fn close_wt_session(&mut self, session_id: u64) { self.wt_sessions.remove(session_id); self.wt_pending_client_sessions.remove(session_id); } }
    #[derive(Clone, Copy, Debug)] pub(crate) struct RequestStreamState { pub(crate) body: BodyTracker, pub(crate) trailers_received: bool, pub(crate) trailers_pending: bool, pub(crate) awaiting_final_response: bool, pub(crate) is_connect_tunnel: bool, pub(crate) informational_count: u32 }
    #[derive(Clone, Copy, Debug)] pub(crate) struct BlockedStreamMeta { pub(crate) fin: bool, pub(crate) level: EncryptionLevel, pub(crate) is_trailers: bool }
    #[derive(Clone, Debug, Default)] struct BlockedMetaQueue { queue: VecDeque<BlockedStreamMeta>, counted_unstarted: bool }
    #[derive(Clone, Copy, Debug)] struct PriorityEntry { prio: H3Priority, in_inactive: bool, link: IntrusiveLink<u64> }
    #[derive(Clone, Debug, Default)] pub(crate) struct PriorityTable { entries: IntMap<PriorityEntry>, inactive: IntrusiveList<u64> }
    impl PriorityTable {
        #[inline] pub(crate) fn is_empty(&self) -> bool { self.entries.is_empty() } #[inline] pub(crate) fn get(&self, id: u64) -> H3Priority { self.entries.get(id).map_or(H3Priority::DEFAULT, |e| e.prio) }
        #[inline] pub(crate) fn mark_inactive(&mut self, id: u64) { let old_tail = self.inactive.tail_link(); let Some(e) = self.entries.get_mut(id) else { return }; if e.in_inactive { return; } (e.in_inactive, e.link) = (true, IntrusiveLink { prev: old_tail, next: None }); let _ = self.inactive.link_tail(id, &mut self.entries, |m, k| m.get_mut(k).map(|e| &mut e.link)); }
        #[inline] pub(crate) fn mark_active(&mut self, id: u64) { if let Some(link) = (!self.entries.is_empty()).then(|| self.entries.get_mut(id).and_then(|e| e.in_inactive.then(|| { e.in_inactive = false; core::mem::replace(&mut e.link, IntrusiveLink::EMPTY) }))).flatten() { self.inactive.unlink_links(link, &mut self.entries, |m, k| m.get_mut(k).map(|e| &mut e.link)); } }
        #[inline] pub(crate) fn remove(&mut self, id: u64) { if !self.entries.is_empty() && let Some(e) = self.entries.remove(id) && e.in_inactive { self.inactive.unlink_links(e.link, &mut self.entries, |m, k| m.get_mut(k).map(|e| &mut e.link)); } }
        #[inline] pub(crate) fn record(&mut self, id: u64, prio: H3Priority, override_existing: bool, is_active: bool, cap: usize) {
            if let Some(e) = self.entries.get_mut(id) { if override_existing { e.prio = prio; } return; }
            if self.entries.len() >= cap { let Some(evict_id) = self.inactive.head() else { return }; self.remove(evict_id); }
            self.entries.insert(id, PriorityEntry { prio, in_inactive: false, link: IntrusiveLink::EMPTY }); if !is_active { self.mark_inactive(id); }
        }
    }
    impl RequestStreamState { const EMPTY: Self = Self { body: match BodyTracker::new(None, 0) { Ok(b) => b, Err(_) => unreachable!() }, trailers_received: false, trailers_pending: false, awaiting_final_response: false, is_connect_tunnel: false, informational_count: 0 }; }
    #[derive(Clone, Debug)] pub(crate) struct StreamRegistry { active_mask: u8, fast_ids: [u64; 8], fast_states: [RequestStreamState; 8], streams: IntMap<RequestStreamState>, request_methods: IntMap<RequestMethod>, blocked_meta: IntMap<BlockedMetaQueue>, blocked_unstarted: usize, priorities: PriorityTable }
    impl Default for StreamRegistry { fn default() -> Self { Self::new() } }
    impl StreamRegistry {
        #[inline] pub(crate) fn new() -> Self { Self { active_mask: 0, fast_ids: [0; 8], fast_states: [RequestStreamState::EMPTY; 8], streams: IntMap::new(), request_methods: IntMap::new(), blocked_meta: IntMap::new(), blocked_unstarted: 0, priorities: PriorityTable::default() } }
        #[inline(always)] fn find_fast(&self, id: u64) -> Option<usize> { let mut m = self.active_mask; while m != 0 { let i = m.trailing_zeros() as usize; if self.fast_ids[i] == id { return Some(i); } m &= m - 1; } None }
        #[cold] #[inline(never)] fn insert_overflow_cold(&mut self, id: u64, state: RequestStreamState) { self.streams.insert(id, state); }
        #[inline(always)] pub(crate) fn active_count(&self) -> usize { self.active_mask.count_ones() as usize + self.streams.len() }
        #[inline(always)] pub(crate) fn is_idle(&self) -> bool { self.active_mask == 0 && self.streams.is_empty() && self.blocked_meta.is_empty() } #[inline(always)] pub(crate) const fn blocked_unstarted_count(&self) -> usize { self.blocked_unstarted }
        #[inline(always)] pub(crate) fn get(&self, id: u64) -> Option<&RequestStreamState> { if let Some(i) = self.find_fast(id) { Some(&self.fast_states[i]) } else if self.streams.is_empty() { None } else { self.streams.get(id) } }
        #[inline(always)] pub(crate) fn get_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> { if let Some(i) = self.find_fast(id) { Some(&mut self.fast_states[i]) } else if self.streams.is_empty() { None } else { self.streams.get_mut(id) } }
        #[inline(always)] pub(crate) fn has_active(&self, id: u64) -> bool { self.get(id).is_some() } #[inline(always)] pub(crate) fn has_blocked(&self, id: u64) -> bool { !self.blocked_meta.is_empty() && self.blocked_meta.contains_key(id) }
        #[inline] pub(crate) fn blocked_queue(&self, id: u64) -> Option<&VecDeque<BlockedStreamMeta>> { self.blocked_meta.get(id).map(|b| &b.queue) } #[inline] pub(crate) fn request_method(&self, id: u64) -> RequestMethod { if self.request_methods.is_empty() { RequestMethod::Other } else { self.request_methods.get(id).copied().unwrap_or(RequestMethod::Other) } }
        #[inline] pub(crate) fn stream_priority(&self, id: u64) -> H3Priority { self.priorities.get(id) } #[inline] pub(crate) fn clear_priority(&mut self, id: u64) { self.priorities.remove(id); }
        #[inline] pub(crate) fn register_request_method(&mut self, id: u64, method: RequestMethod, cap: usize) { if method != RequestMethod::Other && (self.request_methods.contains_key(id) || self.request_methods.len() < cap) { self.request_methods.insert(id, method); } }
        #[inline] pub(crate) fn clear_request_method(&mut self, id: u64) { if !self.request_methods.is_empty() { self.request_methods.remove(id); } }
        #[inline] pub(crate) fn record_priority(&mut self, id: u64, prio: H3Priority, override_existing: bool, cap: usize, qpack_blocked: bool) { let is_active = self.has_active(id) || qpack_blocked; self.priorities.record(id, prio, override_existing, is_active, cap); }
        #[inline(always)] pub(crate) fn insert_new(&mut self, id: u64, state: RequestStreamState) { if self.active_mask != 0xff { let i = (!self.active_mask).trailing_zeros() as usize; self.active_mask |= 1u8 << i; (self.fast_ids[i], self.fast_states[i]) = (id, state); } else { self.insert_overflow_cold(id, state); }; if !self.priorities.is_empty() { self.priorities.mark_active(id); } }
        #[inline] pub(crate) fn insert(&mut self, id: u64, state: RequestStreamState) { if self.get(id).is_none() && !self.blocked_meta.is_empty() && let Some(bm) = self.blocked_meta.get_mut(id) && bm.counted_unstarted { bm.counted_unstarted = false; self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1); }; if let Some(i) = self.find_fast(id) { self.fast_states[i] = state; } else if !self.streams.is_empty() && self.streams.contains_key(id) { self.streams.insert(id, state); } else if self.active_mask != 0xff { let i = (!self.active_mask).trailing_zeros() as usize; self.active_mask |= 1u8 << i; (self.fast_ids[i], self.fast_states[i]) = (id, state); } else { self.insert_overflow_cold(id, state); }; if !self.priorities.is_empty() { self.priorities.mark_active(id); } }
        #[inline] fn release_stream_meta(&mut self, id: u64, role: H3Role, qpack_blocked: bool) { if role == H3Role::Client && !self.request_methods.is_empty() { self.request_methods.remove(id); }; if !self.priorities.is_empty() { if role == H3Role::Client { self.priorities.remove(id); } else if !qpack_blocked { self.priorities.mark_inactive(id); } } }
        #[inline(always)] pub(crate) fn take_fast_fin(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Option<RequestStreamState> { let i = self.find_fast(id)?; let st = self.fast_states[i]; if st.trailers_received || st.trailers_pending || st.awaiting_final_response { return None; }; self.active_mask &= !(1u8 << i); if (role == H3Role::Client && !self.request_methods.is_empty()) || !self.priorities.is_empty() { self.release_stream_meta(id, role, qpack_blocked); }; Some(st) }
        #[inline] pub(crate) fn remove(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Option<RequestStreamState> { let removed = if let Some(i) = self.find_fast(id) { self.active_mask &= !(1u8 << i); Some(self.fast_states[i]) } else if self.streams.is_empty() { None } else { self.streams.remove(id) }; self.release_stream_meta(id, role, qpack_blocked); removed }
        #[inline] pub(crate) fn push_blocked(&mut self, id: u64, meta: BlockedStreamMeta) { if let Some(bm) = self.blocked_meta.get_mut(id) { bm.queue.push_back(meta); return; } let counted_unstarted = self.get(id).is_none(); if counted_unstarted { self.blocked_unstarted += 1; } let mut queue = VecDeque::new(); queue.push_back(meta); self.blocked_meta.insert(id, BlockedMetaQueue { queue, counted_unstarted }); self.priorities.mark_active(id); }
        #[inline] pub(crate) fn remove_blocked(&mut self, id: u64, qpack_blocked: bool) {
            if let Some(bm) = self.blocked_meta.remove(id) {
                if bm.counted_unstarted { self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1); }
                if !self.priorities.is_empty() && self.get(id).is_none() && !qpack_blocked { self.priorities.mark_inactive(id); }
            }
        }
        #[inline] pub(crate) fn pop_blocked(&mut self, id: u64, qpack_blocked: bool) -> Option<BlockedStreamMeta> { let (meta, empty) = { let bm = self.blocked_meta.get_mut(id)?; (bm.queue.pop_front(), bm.queue.is_empty()) }; if empty { self.remove_blocked(id, qpack_blocked); } meta }
        #[inline] pub(crate) fn finish_stream(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Result<(), H3Error> { if let Some(bm) = self.blocked_meta.get_mut(id) && let Some(last) = bm.queue.back_mut() { last.fin = true; return Ok(()); } else if let Some(entry) = self.remove(id, role, qpack_blocked) { bail_if!(entry.awaiting_final_response, H3Error::FrameUnexpected); entry.body.finish()?; } Ok(()) }
        #[inline] pub(crate) fn abort_stream(&mut self, id: u64, role: H3Role, qpack: &mut QpackDecoder, decoder_out: &mut Vec<u8>, max_decoder_buf: usize) -> bool { let cancelled = qpack.cancel_stream(id); self.remove(id, role, false); self.clear_request_method(id); self.priorities.remove(id); self.remove_blocked(id, false); if cancelled || qpack.dynamic_table().capacity() > 0 || qpack.dynamic_table().insert_count() > 0 { crate::conn::push_decoder_inst_bounded(QpackDecoderInstruction::StreamCancellation(id), decoder_out, max_decoder_buf); return true; } false }
    }
}
