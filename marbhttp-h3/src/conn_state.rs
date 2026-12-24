//! Cohesive internal state registries for [`crate::conn::H3Connection`]:
//! - [`PriorityTable`]: O(1) RFC 9218 stream priority map with doubly-linked inactive LRU eviction.
//! - [`StreamRegistry`]: unified active streams, QPACK-blocked stream metadata, `request_methods`,
//!   and priority lifecycle with structural cleanup invariants.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use marbhttp_header_secure::binary_http::{BodyTracker, IntMap};

use crate::conn::H3Role;
use crate::error::H3Error;
use crate::frame::H3Priority;
use crate::qpack::{encode_decoder_instruction, QpackDecoder, QpackDecoderInstruction};
use crate::quic::EncryptionLevel;
use crate::validate::RequestMethod;

compact_items! {
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct RequestStreamState {
        pub(crate) body: BodyTracker,
        pub(crate) trailers_received: bool,
        pub(crate) trailers_pending: bool,
        pub(crate) awaiting_final_response: bool,
        pub(crate) informational_count: u32,
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct BlockedStreamMeta {
        pub(crate) fin: bool,
        pub(crate) level: EncryptionLevel,
        pub(crate) is_trailers: bool,
    }

    #[derive(Clone, Debug, Default)]
    struct BlockedMetaQueue {
        queue: VecDeque<BlockedStreamMeta>,
        counted_unstarted: bool,
    }

    #[derive(Clone, Copy, Debug)]
    struct PriorityEntry {
        prio: H3Priority,
        in_inactive: bool,
        prev: Option<u64>,
        next: Option<u64>,
    }

    /// O(1) RFC 9218 stream priority table with bounded inactive-stream LRU eviction.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct PriorityTable {
        entries: IntMap<PriorityEntry>,
        inactive: Option<(u64, u64)>,
    }

    impl PriorityTable {
        #[inline] pub(crate) fn is_empty(&self) -> bool { self.entries.is_empty() }
        #[inline] pub(crate) fn get(&self, stream_id: u64) -> H3Priority {
            self.entries.get(stream_id).map_or(H3Priority::DEFAULT, |e| e.prio)
        }
        #[inline] fn unlink_inactive(&mut self, prev: Option<u64>, next: Option<u64>) {
            if let Some(p) = prev { if let Some(pe) = self.entries.get_mut(p) { pe.next = next; } }
            if let Some(n) = next { if let Some(ne) = self.entries.get_mut(n) { ne.prev = prev; } }
            match (prev, next) {
                (None, None) => self.inactive = None,
                (None, Some(n)) => if let Some(h) = self.inactive.as_mut() { h.0 = n; },
                (Some(p), None) => if let Some(h) = self.inactive.as_mut() { h.1 = p; },
                _ => {}
            }
        }
        #[inline] pub(crate) fn mark_inactive(&mut self, stream_id: u64) {
            let old_tail = self.inactive.map(|(_, t)| t);
            let Some(e) = self.entries.get_mut(stream_id) else { return };
            if e.in_inactive { return; }
            (e.in_inactive, e.prev, e.next) = (true, old_tail, None);
            if let Some(t) = old_tail {
                if let Some(te) = self.entries.get_mut(t) { te.next = Some(stream_id); }
                self.inactive.as_mut().unwrap().1 = stream_id;
            } else {
                self.inactive = Some((stream_id, stream_id));
            }
        }
        #[inline] pub(crate) fn mark_active(&mut self, stream_id: u64) {
            if self.entries.is_empty() { return; }
            let Some((prev, next)) = self.entries.get_mut(stream_id).and_then(|e| {
                if !e.in_inactive { return None; }
                let links = (e.prev, e.next);
                (e.in_inactive, e.prev, e.next) = (false, None, None);
                Some(links)
            }) else { return };
            self.unlink_inactive(prev, next);
        }
        #[inline] pub(crate) fn remove(&mut self, stream_id: u64) {
            if !self.entries.is_empty() {
                if let Some(e) = self.entries.remove(stream_id) {
                    if e.in_inactive { self.unlink_inactive(e.prev, e.next); }
                }
            }
        }
        #[inline] pub(crate) fn record(&mut self, stream_id: u64, prio: H3Priority, override_existing: bool, is_active: bool, cap: usize) {
            if let Some(e) = self.entries.get_mut(stream_id) { if override_existing { e.prio = prio; } return; }
            if self.entries.len() >= cap {
                let Some((evict_id, _)) = self.inactive else { return };
                self.remove(evict_id);
            }
            self.entries.insert(stream_id, PriorityEntry { prio, in_inactive: false, prev: None, next: None });
            if !is_active { self.mark_inactive(stream_id); }
        }
    }

    /// Unified per-stream state registry enforcing synchronized active-stream, blocked-stream,
    /// `request_methods`, and RFC 9218 priority invariants.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct StreamRegistry {
        fast_stream: Option<(u64, RequestStreamState)>,
        streams: IntMap<RequestStreamState>,
        request_methods: IntMap<RequestMethod>,
        blocked_meta: IntMap<BlockedMetaQueue>,
        blocked_unstarted: usize,
        priorities: PriorityTable,
    }

    impl StreamRegistry {
        #[inline] pub(crate) fn new() -> Self { Self::default() }
        #[inline] pub(crate) fn active_count(&self) -> usize { self.streams.len() + usize::from(self.fast_stream.is_some()) }
        #[inline] pub(crate) const fn blocked_unstarted_count(&self) -> usize { self.blocked_unstarted }
        #[inline] pub(crate) fn get(&self, id: u64) -> Option<&RequestStreamState> {
            match self.fast_stream { Some((fid, ref st)) if fid == id => Some(st), _ if self.streams.is_empty() => None, _ => self.streams.get(id) }
        }
        #[inline] pub(crate) fn get_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> {
            match self.fast_stream { Some((fid, ref mut st)) if fid == id => Some(st), _ if self.streams.is_empty() => None, _ => self.streams.get_mut(id) }
        }
        #[inline] pub(crate) fn has_active(&self, id: u64) -> bool { self.get(id).is_some() }
        #[inline] pub(crate) fn has_blocked(&self, id: u64) -> bool { !self.blocked_meta.is_empty() && self.blocked_meta.contains_key(id) }
        #[inline] pub(crate) fn blocked_queue(&self, id: u64) -> Option<&VecDeque<BlockedStreamMeta>> { self.blocked_meta.get(id).map(|b| &b.queue) }
        #[inline] pub(crate) fn request_method(&self, id: u64) -> RequestMethod { self.request_methods.get(id).copied().unwrap_or(RequestMethod::Other) }
        #[inline] pub(crate) fn stream_priority(&self, id: u64) -> H3Priority { self.priorities.get(id) }
        #[inline] pub(crate) fn clear_priority(&mut self, id: u64) { self.priorities.remove(id); }

        #[inline] pub(crate) fn register_request_method(&mut self, stream_id: u64, method: RequestMethod, cap: usize) {
            if method != RequestMethod::Other && (self.request_methods.contains_key(stream_id) || self.request_methods.len() < cap) {
                self.request_methods.insert(stream_id, method);
            }
        }
        #[inline] pub(crate) fn record_priority(&mut self, stream_id: u64, prio: H3Priority, override_existing: bool, cap: usize, qpack_blocked: bool) {
            let is_active = self.has_active(stream_id) || qpack_blocked;
            self.priorities.record(stream_id, prio, override_existing, is_active, cap);
        }
        #[inline] pub(crate) fn insert_new(&mut self, id: u64, state: RequestStreamState) {
            if self.fast_stream.is_none() { self.fast_stream = Some((id, state)); } else { self.streams.insert(id, state); }
            self.priorities.mark_active(id);
        }
        #[inline] pub(crate) fn insert(&mut self, id: u64, state: RequestStreamState) {
            if self.get(id).is_none() && !self.blocked_meta.is_empty() {
                if let Some(bm) = self.blocked_meta.get_mut(id) {
                    if bm.counted_unstarted { bm.counted_unstarted = false; self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1); }
                }
            }
            match self.fast_stream {
                Some((fid, ref mut st)) if fid == id => *st = state,
                None if self.streams.is_empty() || !self.streams.contains_key(id) => self.fast_stream = Some((id, state)),
                _ => { self.streams.insert(id, state); }
            }
            self.priorities.mark_active(id);
        }
        #[inline] pub(crate) fn take_fast_fin(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Option<RequestStreamState> {
            let (fid, st) = self.fast_stream.filter(|&(fid, ref st)| fid == id && !st.trailers_received && !st.trailers_pending && !st.awaiting_final_response)?;
            self.fast_stream = None;
            if !self.request_methods.is_empty() { self.request_methods.remove(fid); }
            if !self.priorities.is_empty() {
                if role == H3Role::Client { self.priorities.remove(fid); } else if !qpack_blocked { self.priorities.mark_inactive(fid); }
            }
            Some(st)
        }
        #[inline] pub(crate) fn remove(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Option<RequestStreamState> {
            if !self.request_methods.is_empty() { self.request_methods.remove(id); }
            let removed = if self.fast_stream.as_ref().is_some_and(|(fid, _)| *fid == id) { self.fast_stream.take().map(|(_, st)| st) } else if self.streams.is_empty() { None } else { self.streams.remove(id) };
            if !self.priorities.is_empty() {
                if role == H3Role::Client { self.priorities.remove(id); } else if !qpack_blocked { self.priorities.mark_inactive(id); }
            }
            removed
        }
        #[inline] pub(crate) fn push_blocked(&mut self, stream_id: u64, meta: BlockedStreamMeta) {
            if let Some(bm) = self.blocked_meta.get_mut(stream_id) { bm.queue.push_back(meta); return; }
            let counted_unstarted = self.get(stream_id).is_none();
            if counted_unstarted { self.blocked_unstarted += 1; }
            let mut queue = VecDeque::new(); queue.push_back(meta);
            self.blocked_meta.insert(stream_id, BlockedMetaQueue { queue, counted_unstarted });
            self.priorities.mark_active(stream_id);
        }
        #[inline] pub(crate) fn remove_blocked(&mut self, stream_id: u64, qpack_blocked: bool) {
            if let Some(bm) = self.blocked_meta.remove(stream_id) {
                if bm.counted_unstarted { self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1); }
                if !self.priorities.is_empty() && self.get(stream_id).is_none() && !qpack_blocked { self.priorities.mark_inactive(stream_id); }
            }
        }
        #[inline] pub(crate) fn pop_blocked(&mut self, stream_id: u64, qpack_blocked: bool) -> Option<BlockedStreamMeta> {
            let (meta, empty) = { let bm = self.blocked_meta.get_mut(stream_id)?; (bm.queue.pop_front(), bm.queue.is_empty()) };
            if empty { self.remove_blocked(stream_id, qpack_blocked); }
            meta
        }
        /// Signals stream `FIN`: preserves `fin = true` on QPACK-blocked streams so trailers/headers
        /// still receive FIN upon unblock, otherwise validates body completion on active streams.
        #[inline] pub(crate) fn finish_stream(&mut self, stream_id: u64, role: H3Role, qpack_blocked: bool) -> Result<(), H3Error> {
            if let Some(bm) = self.blocked_meta.get_mut(stream_id) {
                if let Some(last) = bm.queue.back_mut() { last.fin = true; return Ok(()); }
            }
            if let Some(entry) = self.remove(stream_id, role, qpack_blocked) {
                bail_if!(entry.awaiting_final_response, H3Error::FrameUnexpected);
                entry.body.finish()?;
            }
            Ok(())
        }
        /// Single atomic cleanup path for reset/errored streams: releases active state, priority,
        /// blocked metadata, and cancels any QPACK-blocked headers (emitting `StreamCancellation`).
        #[inline] pub(crate) fn abort_stream(&mut self, stream_id: u64, role: H3Role, qpack: &mut QpackDecoder, decoder_out: &mut Vec<u8>) -> bool {
            let cancelled = qpack.cancel_stream(stream_id);
            self.remove(stream_id, role, false);
            self.priorities.remove(stream_id);
            self.remove_blocked(stream_id, false);
            if cancelled { encode_decoder_instruction(QpackDecoderInstruction::StreamCancellation(stream_id), decoder_out); }
            cancelled
        }
    }
}
