//! Cohesive internal state registries for [`crate::conn::H3Connection`]: [`PriorityTable`] and [`StreamRegistry`].

compact_items! {
    use alloc::{collections::VecDeque, vec::Vec}; use marbhttp_header_secure::binary_http::{BodyTracker, BoundedIdSet, IntMap, IntSet, IntrusiveLink, IntrusiveList};
    use crate::{conn::H3Role, error::H3Error, frame::{CapsuleReader, H3Priority, H3Setting}, qpack::{QpackDecoder, QpackDecoderInstruction}, quic::EncryptionLevel, validate::RequestMethod};
    #[derive(Clone, Debug, Default)] pub(crate) struct BoundedPushIdSet { contiguous_below: u64, above: BoundedIdSet }
    impl BoundedPushIdSet {
        #[inline] pub(crate) fn contains(&self, id: u64) -> bool { id < self.contiguous_below || self.above.contains(id) }
        #[inline] pub(crate) fn len(&self) -> usize { self.above.len() }
        #[inline] pub(crate) fn insert(&mut self, id: u64, cap: usize) {
            if id < self.contiguous_below { return; }
            if id == self.contiguous_below {
                self.contiguous_below = self.contiguous_below.saturating_add(1);
                while self.contiguous_below < u64::MAX && self.above.contains(self.contiguous_below) { self.contiguous_below += 1; }
                return;
            }
            self.above.insert(id, cap.max(1));
        }
    }
    #[derive(Clone, Copy, Debug)] pub(crate) struct PushStreamState { pub(crate) push_id: u64, pub(crate) headers_received: bool, pub(crate) awaiting_final_response: bool, pub(crate) trailers_received: bool, pub(crate) trailers_pending: bool, pub(crate) informational_count: u32, pub(crate) body: BodyTracker }
    #[derive(Clone, Copy, Debug)] pub(crate) struct BlockedPushMeta { pub(crate) push_id: u64, pub(crate) fin: bool, pub(crate) is_trailers: bool }
    #[derive(Clone, Debug, Default)] pub(crate) struct ExtConnState { pub(crate) peer_max_push_id: Option<u64>, pub(crate) local_max_push_id: Option<u64>, pub(crate) max_received_push_id_plus1: u64, pub(crate) promised_pushes: BoundedPushIdSet, pub(crate) cancelled_pushes: BoundedPushIdSet, pub(crate) opened_push_ids: BoundedPushIdSet, pub(crate) push_streams: IntMap<PushStreamState>, pub(crate) push_id_to_stream: IntMap<u64>, pub(crate) cancelled_push_stream: Option<u64>, pub(crate) blocked_push_meta: IntMap<VecDeque<BlockedPushMeta>>, pub(crate) push_priorities: PriorityTable, pub(crate) wt_sessions: IntSet, pub(crate) wt_pending_client_sessions: IntSet, pub(crate) wt_pending_server_sessions: IntSet, pub(crate) ext_connect_pending: IntSet, pub(crate) wt_draining_sessions: IntSet, pub(crate) capsule_readers: IntMap<CapsuleReader>, pub(crate) capsule_buffered_bytes: usize, pub(crate) wt_uni_streams: IntMap<u64>, pub(crate) wt_out_uni_streams: IntMap<u64>, pub(crate) wt_bidi_streams: IntMap<u64>, pub(crate) wt_session_children: IntMap<Vec<u64>>, pub(crate) wt_aborted_children: Vec<(u64, bool, bool)>, pub(crate) custom_settings: Vec<H3Setting>, pub(crate) unknown_peer_settings: Vec<H3Setting> }
    impl ExtConnState {
        #[inline] pub(crate) fn insert_capsule_reader(&mut self, stream_id: u64, reader: CapsuleReader) { self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_add(reader.buffered_len()); if let Some(prev) = self.capsule_readers.insert(stream_id, reader) { self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_sub(prev.buffered_len()); } }
        #[inline] pub(crate) fn take_capsule_reader(&mut self, stream_id: u64) -> Option<CapsuleReader> { let r = self.capsule_readers.remove(stream_id)?; self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_sub(r.buffered_len()); Some(r) }
        #[inline] pub(crate) fn remove_capsule_reader(&mut self, stream_id: u64) { let _ = self.take_capsule_reader(stream_id); }
        #[inline] pub(crate) fn add_wt_child(&mut self, session_id: u64, child_id: u64) { let list = self.wt_session_children.get_or_insert_with(session_id, Vec::new); if !list.contains(&child_id) { list.push(child_id); } }
        #[inline] pub(crate) fn remove_wt_child(&mut self, session_id: u64, child_id: u64) {
            if let Some(list) = self.wt_session_children.get_mut(session_id) {
                if let Some(pos) = list.iter().position(|&id| id == child_id) { list.swap_remove(pos); }
                if list.is_empty() { self.wt_session_children.remove(session_id); }
            }
        }
        #[inline] pub(crate) fn close_wt_session(&mut self, session_id: u64, in_fin_bit: u64, out_fin_bit: u64, max_aborted: usize) {
            self.wt_sessions.remove(session_id); self.wt_pending_client_sessions.remove(session_id); self.wt_pending_server_sessions.remove(session_id); self.wt_draining_sessions.remove(session_id); self.remove_capsule_reader(session_id);
            if let Some(children) = self.wt_session_children.remove(session_id) {
                for cid in children {
                    let entry = if (cid & 0x02) != 0 {
                        if self.wt_uni_streams.remove(cid).is_some() { Some((cid, false, true)) } else if self.wt_out_uni_streams.remove(cid).is_some() { Some((cid, true, false)) } else { None }
                    } else if let Some(v) = self.wt_bidi_streams.remove(cid) {
                        let (rw, sr) = ((v & out_fin_bit) == 0, (v & in_fin_bit) == 0);
                        (rw || sr).then_some((cid, rw, sr))
                    } else { None };
                    if let Some(item) = entry && self.wt_aborted_children.len() < max_aborted { self.wt_aborted_children.push(item); }
                }
            }
        }
    }
    pub(crate) const ST_TRAILERS_RECV: u8 = 1; pub(crate) const ST_TRAILERS_PEND: u8 = 2; pub(crate) const ST_AWAIT_FINAL: u8 = 4; pub(crate) const ST_CONNECT: u8 = 8; pub(crate) const ST_EXT_CONNECT: u8 = 16; pub(crate) const ST_WT_CLOSED: u8 = 32;
    #[derive(Clone, Copy, Debug)] pub(crate) struct RequestStreamState { pub(crate) body: BodyTracker, pub(crate) flags: u8, pub(crate) informational_count: u32 }
    impl RequestStreamState { #[inline(always)] pub(crate) const fn new(body: BodyTracker, flags: u8, informational_count: u32) -> Self { Self { body, flags, informational_count } } #[inline(always)] pub(crate) const fn is_connect_tunnel(&self) -> bool { (self.flags & ST_CONNECT) != 0 } #[inline(always)] pub(crate) const fn is_ext_connect(&self) -> bool { (self.flags & ST_EXT_CONNECT) != 0 } }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub(crate) enum BlockedKind { Headers, Trailers, PushPromise(u64) }
    #[derive(Clone, Copy, Debug)] pub(crate) struct BlockedStreamMeta { pub(crate) fin: bool, pub(crate) level: EncryptionLevel, pub(crate) kind: BlockedKind }
    #[derive(Clone, Debug, Default)] struct BlockedMetaQueue { queue: VecDeque<BlockedStreamMeta>, counted_unstarted: bool }
    #[derive(Clone, Copy, Debug)] struct PriorityEntry { prio: H3Priority, in_inactive: bool, link: IntrusiveLink<u64> }
    #[derive(Clone, Debug, Default)] pub(crate) struct PriorityTable { entries: IntMap<PriorityEntry>, inactive: IntrusiveList<u64> }
    impl PriorityTable {
        #[inline] fn link_mut(m: &mut IntMap<PriorityEntry>, k: u64) -> Option<&mut IntrusiveLink<u64>> { m.get_mut(k).map(|e| &mut e.link) }
        #[inline] pub(crate) fn is_empty(&self) -> bool { self.entries.is_empty() } #[inline] pub(crate) fn get(&self, id: u64) -> H3Priority { self.entries.get(id).map_or(H3Priority::DEFAULT, |e| e.prio) }
        #[cold] #[inline(never)] pub(crate) fn mark_inactive(&mut self, id: u64) { let old_tail = self.inactive.tail_link(); let Some(e) = self.entries.get_mut(id) else { return }; if e.in_inactive { return; } (e.in_inactive, e.link) = (true, IntrusiveLink { prev: old_tail, next: None }); let _ = self.inactive.link_tail(id, &mut self.entries, Self::link_mut); }
        #[cold] #[inline(never)] pub(crate) fn mark_active(&mut self, id: u64) { if let Some(link) = (!self.entries.is_empty()).then(|| self.entries.get_mut(id).and_then(|e| e.in_inactive.then(|| { e.in_inactive = false; core::mem::replace(&mut e.link, IntrusiveLink::EMPTY) }))).flatten() { self.inactive.unlink_links(link, &mut self.entries, Self::link_mut); } }
        #[inline] pub(crate) fn remove(&mut self, id: u64) { if !self.entries.is_empty() && let Some(e) = self.entries.remove(id) && e.in_inactive { self.inactive.unlink_links(e.link, &mut self.entries, Self::link_mut); } }
        #[inline] pub(crate) fn record(&mut self, id: u64, prio: H3Priority, override_existing: bool, is_active: bool, cap: usize) {
            if let Some(e) = self.entries.get_mut(id) { if override_existing { e.prio = prio; } return; }
            if self.entries.len() >= cap { let Some(evict_id) = self.inactive.head() else { return }; self.remove(evict_id); }
            self.entries.insert(id, PriorityEntry { prio, in_inactive: false, link: IntrusiveLink::EMPTY }); if !is_active { self.mark_inactive(id); }
        }
    }
    const FAST_STREAMS: usize = 32; const PROBE_LEN: usize = 4; const SLOW_STREAMS: u8 = 1; const SLOW_BLOCKED: u8 = 2; const SLOW_PRIOS: u8 = 4;
    const EMPTY_REQ_STATE: RequestStreamState = RequestStreamState { body: match BodyTracker::new(None, 0) { Ok(b) => b, Err(_) => unreachable!() }, flags: 0, informational_count: 0 };
    #[repr(C)] #[derive(Clone, Debug)] pub(crate) struct StreamRegistry { active_mask: u32, slow_flags: u8, fast_ids: [u64; FAST_STREAMS], fast_states: [RequestStreamState; FAST_STREAMS], streams: IntMap<RequestStreamState>, blocked_meta: IntMap<BlockedMetaQueue>, priorities: PriorityTable, request_methods: IntMap<RequestMethod>, request_method_order: VecDeque<u64>, blocked_unstarted: usize }
    impl Default for StreamRegistry { #[inline] fn default() -> Self { Self { active_mask: 0, slow_flags: 0, fast_ids: [0; FAST_STREAMS], fast_states: [EMPTY_REQ_STATE; FAST_STREAMS], streams: IntMap::new(), request_methods: IntMap::new(), request_method_order: VecDeque::new(), blocked_meta: IntMap::new(), blocked_unstarted: 0, priorities: PriorityTable::default() } } }
    impl StreamRegistry {
        #[inline] pub(crate) fn new() -> Self { Self::default() } #[inline(always)] pub(crate) fn active_count(&self) -> usize { self.streams.len() + (self.active_mask.count_ones() as usize) }
        #[inline(always)] pub(crate) const fn is_idle(&self) -> bool { self.active_mask == 0 && (self.slow_flags & (SLOW_STREAMS | SLOW_BLOCKED)) == 0 }
        #[inline(always)] pub(crate) const fn blocked_unstarted_count(&self) -> usize { self.blocked_unstarted }
        #[inline(always)] const fn slot_idx(id: u64) -> usize { ((id >> 2) as usize) & (FAST_STREAMS - 1) }
        #[inline(always)] fn find_slot(&self, id: u64) -> Option<usize> {
            let base = Self::slot_idx(id);
            let mask = self.active_mask;
            if (mask & (1u32 << base)) != 0 && self.fast_ids[base] == id { return Some(base); }
            let probe_bits = 0x0eu32.rotate_left(base as u32);
            if (mask & probe_bits) != 0 {
                for d in 1..PROBE_LEN { let i = (base + d) & (FAST_STREAMS - 1); if (mask & (1u32 << i)) != 0 && self.fast_ids[i] == id { return Some(i); } }
            }
            None
        }
        #[inline(always)] fn find_free_slot(&self, base: usize) -> Option<usize> {
            let mask = self.active_mask;
            if (mask & (1u32 << base)) == 0 { return Some(base); }
            for d in 1..PROBE_LEN { let i = (base + d) & (FAST_STREAMS - 1); if (mask & (1u32 << i)) == 0 { return Some(i); } }
            None
        }
        #[cold] #[inline(never)] fn insert_overflow_cold(&mut self, id: u64, state: RequestStreamState) { self.streams.insert(id, state); self.slow_flags |= SLOW_STREAMS; }
        #[inline(always)] pub(crate) fn get(&self, id: u64) -> Option<&RequestStreamState> { if let Some(i) = self.find_slot(id) { Some(&self.fast_states[i]) } else if (self.slow_flags & SLOW_STREAMS) == 0 { None } else { self.streams.get(id) } }
        #[inline(always)] pub(crate) fn get_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> { if let Some(i) = self.find_slot(id) { Some(&mut self.fast_states[i]) } else if (self.slow_flags & SLOW_STREAMS) == 0 { None } else { self.streams.get_mut(id) } }
        #[inline(always)] pub(crate) fn has_active(&self, id: u64) -> bool { self.find_slot(id).is_some() || ((self.slow_flags & SLOW_STREAMS) != 0 && self.streams.contains_key(id)) } #[inline(always)] pub(crate) fn has_blocked(&self, id: u64) -> bool { (self.slow_flags & SLOW_BLOCKED) != 0 && self.blocked_meta.contains_key(id) }
        #[inline] pub(crate) fn blocked_queue(&self, id: u64) -> Option<&VecDeque<BlockedStreamMeta>> { self.blocked_meta.get(id).map(|b| &b.queue) } #[inline] pub(crate) fn request_method(&self, id: u64) -> RequestMethod { if self.request_methods.is_empty() { RequestMethod::Other } else { self.request_methods.get(id).copied().unwrap_or(RequestMethod::Other) } }
        #[inline] pub(crate) fn stream_priority(&self, id: u64) -> H3Priority { self.priorities.get(id) } #[inline] pub(crate) fn clear_priority(&mut self, id: u64) { self.priorities.remove(id); if self.priorities.is_empty() { self.slow_flags &= !SLOW_PRIOS; } }
        #[inline] pub(crate) fn register_request_method(&mut self, id: u64, method: RequestMethod, cap: usize) {
            if method == RequestMethod::Other { return; }
            if self.request_methods.contains_key(id) { self.request_methods.insert(id, method); return; }
            while self.request_methods.len() >= cap { let Some(old) = self.request_method_order.pop_front() else { break }; if self.request_methods.contains_key(old) && !self.has_active(old) { self.request_methods.remove(old); } }
            if self.request_methods.len() < cap { self.request_methods.insert(id, method); self.request_method_order.push_back(id); }
            if self.request_method_order.len() > cap.saturating_mul(2) { self.request_method_order.retain(|&x| self.request_methods.contains_key(x)); }
        }
        #[inline] pub(crate) fn clear_request_method(&mut self, id: u64) { if !self.request_methods.is_empty() { self.request_methods.remove(id); if self.request_methods.is_empty() { self.request_method_order.clear(); } } }
        #[inline] pub(crate) fn record_priority(&mut self, id: u64, prio: H3Priority, override_existing: bool, cap: usize, qpack_blocked: bool) { let is_active = self.has_active(id) || qpack_blocked; self.priorities.record(id, prio, override_existing, is_active, cap); if !self.priorities.is_empty() { self.slow_flags |= SLOW_PRIOS; } }
        #[inline(always)] pub(crate) fn insert_first_idle(&mut self, id: u64, state: RequestStreamState) { let i = Self::slot_idx(id); self.active_mask = 1u32 << i; self.fast_ids[i] = id; self.fast_states[i] = state; if (self.slow_flags & SLOW_PRIOS) != 0 { self.priorities.mark_active(id); } }
        #[inline(always)] pub(crate) fn insert_new(&mut self, id: u64, state: RequestStreamState) { if let Some(i) = self.find_free_slot(Self::slot_idx(id)) { self.active_mask |= 1u32 << i; self.fast_ids[i] = id; self.fast_states[i] = state; } else { self.insert_overflow_cold(id, state); }; if (self.slow_flags & SLOW_PRIOS) != 0 { self.priorities.mark_active(id); } }
        #[inline] pub(crate) fn insert(&mut self, id: u64, state: RequestStreamState) { if !self.has_active(id) && (self.slow_flags & SLOW_BLOCKED) != 0 && let Some(bm) = self.blocked_meta.get_mut(id) && bm.counted_unstarted { bm.counted_unstarted = false; self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1); }; if let Some(i) = self.find_slot(id) { self.fast_states[i] = state; } else if ((self.slow_flags & SLOW_STREAMS) == 0 || !self.streams.contains_key(id)) && let Some(i) = self.find_free_slot(Self::slot_idx(id)) { self.active_mask |= 1u32 << i; self.fast_ids[i] = id; self.fast_states[i] = state; } else { self.insert_overflow_cold(id, state); }; if (self.slow_flags & SLOW_PRIOS) != 0 { self.priorities.mark_active(id); } }
        #[inline(always)] fn release_stream_meta(&mut self, id: u64, role: H3Role, qpack_blocked: bool) { if !self.request_methods.is_empty() && (role == H3Role::Client || self.request_methods.get(id) == Some(&RequestMethod::Connect)) { self.clear_request_method(id); }; if (self.slow_flags & SLOW_PRIOS) != 0 { if role == H3Role::Client { self.priorities.remove(id); if self.priorities.is_empty() { self.slow_flags &= !SLOW_PRIOS; } } else if !qpack_blocked { self.priorities.mark_inactive(id); } } }
        #[inline(always)] pub(crate) fn finish_fast_data_server(&mut self, id: u64, data_len: usize) -> Option<Result<(), H3Error>> { if let Some(i) = self.find_slot(id) { let st = &mut self.fast_states[i]; if (st.flags & (ST_TRAILERS_RECV | ST_TRAILERS_PEND | ST_AWAIT_FINAL | ST_CONNECT | ST_WT_CLOSED)) != 0 { return None; } self.active_mask &= !(1u32 << i); let res = st.body.push(data_len).and_then(|()| st.body.finish()).map_err(Into::into); if (self.slow_flags & SLOW_PRIOS) != 0 { self.priorities.mark_inactive(id); } return Some(res); } None }
        #[inline] pub(crate) fn remove(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Option<RequestStreamState> { let removed = if let Some(i) = self.find_slot(id) { self.active_mask &= !(1u32 << i); Some(self.fast_states[i]) } else if (self.slow_flags & SLOW_STREAMS) == 0 { None } else { let r = self.streams.remove(id); if self.streams.is_empty() { self.slow_flags &= !SLOW_STREAMS; } r }; self.release_stream_meta(id, role, qpack_blocked); removed }
        #[inline] pub(crate) fn push_blocked(&mut self, id: u64, meta: BlockedStreamMeta) { if let Some(bm) = self.blocked_meta.get_mut(id) { bm.queue.push_back(meta); return; } let counted_unstarted = self.get(id).is_none(); if counted_unstarted { self.blocked_unstarted += 1; } let mut queue = VecDeque::new(); queue.push_back(meta); self.blocked_meta.insert(id, BlockedMetaQueue { queue, counted_unstarted }); self.slow_flags |= SLOW_BLOCKED; if (self.slow_flags & SLOW_PRIOS) != 0 { self.priorities.mark_active(id); } }
        #[inline] pub(crate) fn remove_blocked(&mut self, id: u64, qpack_blocked: bool) { if (self.slow_flags & SLOW_BLOCKED) != 0 && let Some(bm) = self.blocked_meta.remove(id) { if self.blocked_meta.is_empty() { self.slow_flags &= !SLOW_BLOCKED; }; if bm.counted_unstarted { self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1); }; if (self.slow_flags & SLOW_PRIOS) != 0 && self.get(id).is_none() && !qpack_blocked { self.priorities.mark_inactive(id); } } }
        #[inline] pub(crate) fn pop_blocked(&mut self, id: u64, qpack_blocked: bool) -> Option<BlockedStreamMeta> { let (meta, empty) = { let bm = self.blocked_meta.get_mut(id)?; (bm.queue.pop_front(), bm.queue.is_empty()) }; if empty { self.remove_blocked(id, qpack_blocked); } meta }
        #[inline] pub(crate) fn finish_stream(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Result<(), H3Error> { if let Some(bm) = self.blocked_meta.get_mut(id) && let Some(last) = bm.queue.back_mut() { last.fin = true; return Ok(()); } else if let Some(entry) = self.remove(id, role, qpack_blocked) { bail_if!((entry.flags & ST_AWAIT_FINAL) != 0, H3Error::FrameUnexpected); entry.body.finish()?; } Ok(()) }
        #[inline] pub(crate) fn abort_stream(&mut self, id: u64, role: H3Role, qpack: &mut QpackDecoder, decoder_out: &mut Vec<u8>, max_decoder_buf: usize) -> bool { let cancelled = qpack.cancel_stream(id); self.remove(id, role, false); self.clear_request_method(id); self.clear_priority(id); self.remove_blocked(id, false); if cancelled || qpack.dynamic_table().capacity() > 0 || qpack.dynamic_table().insert_count() > 0 { crate::conn::push_decoder_inst_bounded(QpackDecoderInstruction::StreamCancellation(id), decoder_out, max_decoder_buf); return true; } false }
    }
}
