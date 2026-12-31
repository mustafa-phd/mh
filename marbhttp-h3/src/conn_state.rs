//! Cohesive internal state registries for [`crate::conn::H3Connection`]: [`PriorityTable`] and [`StreamRegistry`].

use crate::{
    conn::{H3Role, PeerSettings},
    error::H3Error,
    frame::{CapsuleReader, H3Priority, H3Setting},
    qlog::{ColdStats, QlogHook},
    qpack::QpackDecoder,
    quic::EncryptionLevel,
    validate::RequestMethod,
};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
pub(crate) use marbhttp_header_secure::binary_http::CursorBuf;
use marbhttp_header_secure::binary_http::{slot_mul_from_seed, BoundedIdSet, IntMap, IntSet, IntrusiveLink, IntrusiveList, SlabPriorityScheduler};

pub(crate) trait CursorBufExt {
    fn append(&mut self, data: &[u8], max_buf: usize) -> Result<(), H3Error>;
}
impl CursorBufExt for CursorBuf {
    #[inline]
    fn append(&mut self, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
        bail_if!(!self.try_append(data, max_buf), H3Error::FrameTooLarge);
        Ok(())
    }
}

pub(crate) const PUSH_TRAILERS_RECV: u8 = ST_TRAILERS_RECV;
pub(crate) const PUSH_TRAILERS_PEND: u8 = ST_TRAILERS_PEND;
pub(crate) const PUSH_AWAIT_FINAL: u8 = ST_AWAIT_FINAL;
pub(crate) const PUSH_HDRS_RECV: u8 = 128;
#[derive(Clone, Copy, Debug)]
pub(crate) struct PushStreamState {
    pub(crate) push_id: u64,
    pub(crate) req: RequestStreamState,
}
const _: () = assert!(core::mem::size_of::<PushStreamState>() == 24);
impl PushStreamState {
    #[inline(always)]
    pub(crate) const fn new(push_id: u64, max_body: u64, flags: u8) -> Self {
        Self { push_id, req: RequestStreamState { body_remaining: max_body, informational_count: 0, flags } }
    }
    #[inline(always)]
    pub(crate) const fn headers_received(&self) -> bool {
        (self.req.flags & PUSH_HDRS_RECV) != 0
    }
    #[inline(always)]
    pub(crate) const fn awaiting_final_response(&self) -> bool {
        (self.req.flags & PUSH_AWAIT_FINAL) != 0
    }
    #[inline(always)]
    pub(crate) const fn trailers_received(&self) -> bool {
        (self.req.flags & PUSH_TRAILERS_RECV) != 0
    }
    #[inline(always)]
    pub(crate) const fn trailers_pending(&self) -> bool {
        (self.req.flags & PUSH_TRAILERS_PEND) != 0
    }
    #[inline(always)]
    pub(crate) fn set_body(&mut self, expected: Option<u64>, max_body: u64) -> Result<(), H3Error> {
        self.req = RequestStreamState::new(expected, max_body, self.req.flags, self.req.informational_count)?;
        Ok(())
    }
    #[inline(always)]
    pub(crate) fn push_body(&mut self, len: usize) -> Result<(), H3Error> {
        self.req.push_body(len)
    }
    #[inline(always)]
    pub(crate) const fn finish_body(&self) -> Result<(), H3Error> {
        self.req.finish_body()
    }
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockedPushMeta {
    pub(crate) push_id: u64,
    pub(crate) fin: bool,
    pub(crate) is_trailers: bool,
}
#[derive(Clone, Debug)]
pub(crate) struct BlockedQueue<T> {
    queue: VecDeque<T>,
    trailers_count: u32,
}
impl<T> Default for BlockedQueue<T> {
    fn default() -> Self {
        Self { queue: VecDeque::new(), trailers_count: 0 }
    }
}
impl<T> BlockedQueue<T> {
    #[inline]
    pub(crate) fn push(&mut self, item: T, is_trailers: bool) {
        self.trailers_count += u32::from(is_trailers);
        self.queue.push_back(item);
    }
    #[inline]
    pub(crate) fn pop(&mut self, is_trailers: impl FnOnce(&T) -> bool) -> Option<T> {
        let item = self.queue.pop_front()?;
        self.trailers_count -= u32::from(is_trailers(&item));
        Some(item)
    }
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    #[inline]
    pub(crate) fn back_mut(&mut self) -> Option<&mut T> {
        self.queue.back_mut()
    }
    #[inline]
    pub(crate) fn closed_or_has_trailers(&self, is_fin: impl FnOnce(&T) -> bool) -> bool {
        self.trailers_count > 0 || self.queue.back().is_some_and(is_fin)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WtFcMetric {
    Data,
    Bidi,
    Uni,
}
impl WtFcMetric {
    #[inline(always)]
    const fn bit(self) -> u8 {
        match self {
            Self::Data => WT_FC_DATA,
            Self::Bidi => WT_FC_BIDI,
            Self::Uni => WT_FC_UNI,
        }
    }
    #[inline(always)]
    const fn err(self, is_local: bool) -> H3Error {
        match (self, is_local) {
            (Self::Data, _) => H3Error::BodyTooLarge,
            (Self::Bidi | Self::Uni, true) => H3Error::RequestRejected,
            (Self::Bidi | Self::Uni, false) => H3Error::MaxConcurrentStreamsExceeded,
        }
    }
}
pub(crate) const WT_FC_DATA: u8 = 1;
pub(crate) const WT_FC_BIDI: u8 = 2;
pub(crate) const WT_FC_UNI: u8 = 4;

/// Compact O(1) per-session WebTransport draft-15 flow-control credit state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WtFlowControlState {
    #[doc = "Local advertised maximum cumulative inbound session data bytes."]
    pub local_max_data: u64,
    #[doc = "Cumulative inbound session data bytes received so far."]
    pub local_data_recv: u64,
    #[doc = "Peer advertised maximum cumulative outbound session data bytes."]
    pub peer_max_data: u64,
    #[doc = "Cumulative outbound session data bytes sent so far."]
    pub peer_data_sent: u64,
    #[doc = "Local advertised maximum cumulative peer-initiated bidirectional streams."]
    pub local_max_streams_bidi: u64,
    #[doc = "Cumulative peer-initiated bidirectional streams opened so far."]
    pub local_streams_bidi_recv: u64,
    #[doc = "Peer advertised maximum cumulative locally initiated bidirectional streams."]
    pub peer_max_streams_bidi: u64,
    #[doc = "Cumulative locally initiated bidirectional streams opened so far."]
    pub peer_streams_bidi_sent: u64,
    #[doc = "Local advertised maximum cumulative peer-initiated unidirectional streams."]
    pub local_max_streams_uni: u64,
    #[doc = "Cumulative peer-initiated unidirectional streams opened so far."]
    pub local_streams_uni_recv: u64,
    #[doc = "Peer advertised maximum cumulative locally initiated unidirectional streams."]
    pub peer_max_streams_uni: u64,
    #[doc = "Cumulative locally initiated unidirectional streams opened so far."]
    pub peer_streams_uni_sent: u64,
    #[doc = "Whether any inbound draft-15 session flow-control limit is enforced."]
    pub enforced_local: bool,
    #[doc = "Whether any outbound draft-15 session flow-control limit is enforced."]
    pub enforced_peer: bool,
    #[doc = "Bitmask of independently enforced inbound limits (data, bidi, uni)."]
    local_mask: u8,
    #[doc = "Bitmask of independently enforced outbound limits (data, bidi, uni)."]
    peer_mask: u8,
}
impl WtFlowControlState {
    #[inline]
    pub(crate) const fn from_limits_enforced(
        (local_enforced, local_max_data, local_max_streams_bidi, local_max_streams_uni): (bool, u64, u64, u64), (peer_enforced, peer_max_data, peer_max_streams_bidi, peer_max_streams_uni): (bool, u64, u64, u64),
    ) -> Self {
        let all = WT_FC_DATA | WT_FC_BIDI | WT_FC_UNI;
        let local_mask = if local_enforced { all } else { ((local_max_data > 0) as u8) | (((local_max_streams_bidi > 0) as u8) << 1) | (((local_max_streams_uni > 0) as u8) << 2) };
        let peer_mask = if peer_enforced { all } else { ((peer_max_data > 0) as u8) | (((peer_max_streams_bidi > 0) as u8) << 1) | (((peer_max_streams_uni > 0) as u8) << 2) };
        Self {
            local_max_data,
            local_data_recv: 0,
            peer_max_data,
            peer_data_sent: 0,
            local_max_streams_bidi,
            local_streams_bidi_recv: 0,
            peer_max_streams_bidi,
            peer_streams_bidi_sent: 0,
            local_max_streams_uni,
            local_streams_uni_recv: 0,
            peer_max_streams_uni,
            peer_streams_uni_sent: 0,
            enforced_local: local_mask != 0,
            enforced_peer: peer_mask != 0,
            local_mask,
            peer_mask,
        }
    }
    #[doc = "Returns `true` if inbound session `MAX_DATA` enforcement is active."]
    #[inline]
    pub const fn is_local_data_enforced(&self) -> bool {
        (self.local_mask & WT_FC_DATA) != 0
    }
    #[doc = "Returns `true` if inbound session `MAX_STREAMS_BIDI` enforcement is active."]
    #[inline]
    pub const fn is_local_streams_bidi_enforced(&self) -> bool {
        (self.local_mask & WT_FC_BIDI) != 0
    }
    #[doc = "Returns `true` if inbound session `MAX_STREAMS_UNI` enforcement is active."]
    #[inline]
    pub const fn is_local_streams_uni_enforced(&self) -> bool {
        (self.local_mask & WT_FC_UNI) != 0
    }
    #[doc = "Returns `true` if outbound session `MAX_DATA` enforcement is active."]
    #[inline]
    pub const fn is_peer_data_enforced(&self) -> bool {
        (self.peer_mask & WT_FC_DATA) != 0
    }
    #[doc = "Returns `true` if outbound session `MAX_STREAMS_BIDI` enforcement is active."]
    #[inline]
    pub const fn is_peer_streams_bidi_enforced(&self) -> bool {
        (self.peer_mask & WT_FC_BIDI) != 0
    }
    #[doc = "Returns `true` if outbound session `MAX_STREAMS_UNI` enforcement is active."]
    #[inline]
    pub const fn is_peer_streams_uni_enforced(&self) -> bool {
        (self.peer_mask & WT_FC_UNI) != 0
    }
    #[inline(always)]
    fn check_limit(enforced: bool, cur: u64, add: u64, max: u64, err: H3Error) -> Result<u64, H3Error> {
        if !enforced {
            return Ok(cur);
        }
        let next = cur.checked_add(add).ok_or(err)?;
        bail_if!(next > max, err);
        Ok(next)
    }
    #[inline(always)]
    fn slot(&self, is_local: bool, metric: WtFcMetric) -> (bool, u64, u64) {
        let enforced = ((if is_local { self.local_mask } else { self.peer_mask }) & metric.bit()) != 0;
        let (cur, max) = match (is_local, metric) {
            (true, WtFcMetric::Data) => (self.local_data_recv, self.local_max_data),
            (true, WtFcMetric::Bidi) => (self.local_streams_bidi_recv, self.local_max_streams_bidi),
            (true, WtFcMetric::Uni) => (self.local_streams_uni_recv, self.local_max_streams_uni),
            (false, WtFcMetric::Data) => (self.peer_data_sent, self.peer_max_data),
            (false, WtFcMetric::Bidi) => (self.peer_streams_bidi_sent, self.peer_max_streams_bidi),
            (false, WtFcMetric::Uni) => (self.peer_streams_uni_sent, self.peer_max_streams_uni),
        };
        (enforced, cur, max)
    }
    #[inline(always)]
    fn slot_mut(&mut self, is_local: bool, metric: WtFcMetric) -> (&mut u64, &mut u64, &mut u8, &mut bool) {
        let (mask, flag) = if is_local { (&mut self.local_mask, &mut self.enforced_local) } else { (&mut self.peer_mask, &mut self.enforced_peer) };
        let (cur, max) = match (is_local, metric) {
            (true, WtFcMetric::Data) => (&mut self.local_data_recv, &mut self.local_max_data),
            (true, WtFcMetric::Bidi) => (&mut self.local_streams_bidi_recv, &mut self.local_max_streams_bidi),
            (true, WtFcMetric::Uni) => (&mut self.local_streams_uni_recv, &mut self.local_max_streams_uni),
            (false, WtFcMetric::Data) => (&mut self.peer_data_sent, &mut self.peer_max_data),
            (false, WtFcMetric::Bidi) => (&mut self.peer_streams_bidi_sent, &mut self.peer_max_streams_bidi),
            (false, WtFcMetric::Uni) => (&mut self.peer_streams_uni_sent, &mut self.peer_max_streams_uni),
        };
        (cur, max, mask, flag)
    }
    #[inline]
    pub(crate) fn update_limit(&mut self, is_local: bool, metric: WtFcMetric, val: u64) {
        let (_, target, mask, flag) = self.slot_mut(is_local, metric);
        *target = (*target).max(val);
        *mask |= metric.bit();
        *flag = true;
    }
    #[inline]
    pub(crate) fn check(&self, is_local: bool, metric: WtFcMetric, add: u64) -> Result<(), H3Error> {
        let (enforced, cur, max) = self.slot(is_local, metric);
        Self::check_limit(enforced, cur, add, max, metric.err(is_local)).map(|_| ())
    }
    #[inline]
    pub(crate) fn check_and_add(&mut self, is_local: bool, metric: WtFcMetric, add: u64) -> Result<(), H3Error> {
        let bit = metric.bit();
        let err = metric.err(is_local);
        let (cur, max, mask, _) = self.slot_mut(is_local, metric);
        *cur = Self::check_limit((*mask & bit) != 0, *cur, add, *max, err)?;
        Ok(())
    }
}

pub(crate) const WT_ST_ACTIVE: u8 = 1;
pub(crate) const WT_ST_PENDING_CLIENT: u8 = 2;
pub(crate) const WT_ST_PENDING_SERVER: u8 = 4;
pub(crate) const WT_ST_EXT_CONNECT_PENDING: u8 = 8;
pub(crate) const WT_ST_DRAINING: u8 = 16;

#[derive(Clone, Debug)]
pub(crate) struct ExtConnState {
    pub(crate) zero_rtt_peer_settings: Option<PeerSettings>,
    pub(crate) custom_settings: Vec<H3Setting>,
    pub(crate) unknown_peer_settings: Vec<H3Setting>,
    pub(crate) extension_frame_types: IntSet,
    pub(crate) extension_uni_stream_types: IntSet,
    pub(crate) ext_uni_streams: IntMap<u64>,
    pub(crate) cold_stats: ColdStats,
    pub(crate) qlog: Option<QlogHook>,
    pub(crate) decoder_stream_out: CursorBuf,
    hash_seed: u64,
    pub(crate) push_streams: IntMap<PushStreamState>,
    pub(crate) push_id_to_stream: IntMap<u64>,
    pub(crate) blocked_push_meta: IntMap<BlockedQueue<BlockedPushMeta>>,
    pub(crate) push_priorities: PriorityTable,
    pub(crate) push_methods: MethodTable,
    pub(crate) peer_max_push_id: Option<u64>,
    pub(crate) local_max_push_id: Option<u64>,
    pub(crate) max_received_push_id_plus1: u64,
    pub(crate) promised_pushes: BoundedIdSet,
    pub(crate) cancelled_pushes: BoundedIdSet,
    pub(crate) opened_push_ids: BoundedIdSet,
    pub(crate) cancelled_push_stream: Option<u64>,
    pub(crate) wt_session_states: IntMap<u8>,
    wt_active_count: u32,
    wt_pending_client_count: u32,
    wt_pending_server_count: u32,
    ext_connect_pending_count: u32,
    pub(crate) wt_closed_sessions: BoundedIdSet,
    pub(crate) wt_flow_control: IntMap<WtFlowControlState>,
    pub(crate) capsule_readers: IntMap<CapsuleReader>,
    pub(crate) capsule_buffered_bytes: usize,
    pub(crate) wt_uni_streams: IntMap<u64>,
    pub(crate) wt_out_uni_streams: IntMap<u64>,
    pub(crate) wt_bidi_streams: IntMap<u64>,
    pub(crate) wt_session_children: IntMap<IntMap<()>>,
    pub(crate) wt_aborted_children: Vec<(u64, bool, bool)>,
    pub(crate) wt_origin_policy: crate::webtransport::H3OriginPolicy,
    pub(crate) active_datagram_streams: IntSet,
}
impl Default for ExtConnState {
    #[inline]
    fn default() -> Self {
        Self::with_seed(crate::default_hash_seed())
    }
}
impl ExtConnState {
    #[cold]
    #[inline(never)]
    pub(crate) fn with_seed(seed: u64) -> Self {
        Self {
            zero_rtt_peer_settings: None,
            custom_settings: Vec::new(),
            unknown_peer_settings: Vec::new(),
            extension_frame_types: IntSet::with_seed(seed),
            extension_uni_stream_types: IntSet::with_seed(seed),
            ext_uni_streams: IntMap::with_seed(seed),
            cold_stats: ColdStats::default(),
            qlog: None,
            decoder_stream_out: CursorBuf::new(),
            hash_seed: seed,
            push_streams: IntMap::with_seed(seed),
            push_id_to_stream: IntMap::with_seed(seed),
            blocked_push_meta: IntMap::with_seed(seed),
            push_priorities: PriorityTable::with_seed(seed),
            push_methods: MethodTable::with_seed(seed),
            peer_max_push_id: None,
            local_max_push_id: None,
            max_received_push_id_plus1: 0,
            promised_pushes: BoundedIdSet::with_seed(seed),
            cancelled_pushes: BoundedIdSet::with_seed(seed),
            opened_push_ids: BoundedIdSet::with_seed(seed),
            cancelled_push_stream: None,
            wt_session_states: IntMap::with_seed(seed),
            wt_active_count: 0,
            wt_pending_client_count: 0,
            wt_pending_server_count: 0,
            ext_connect_pending_count: 0,
            wt_closed_sessions: BoundedIdSet::with_seed(seed),
            wt_flow_control: IntMap::with_seed(seed),
            capsule_readers: IntMap::with_seed(seed),
            capsule_buffered_bytes: 0,
            wt_uni_streams: IntMap::with_seed(seed),
            wt_out_uni_streams: IntMap::with_seed(seed),
            wt_bidi_streams: IntMap::with_seed(seed),
            wt_session_children: IntMap::with_seed(seed),
            wt_aborted_children: Vec::new(),
            wt_origin_policy: crate::webtransport::H3OriginPolicy::SameOrigin,
            active_datagram_streams: IntSet::with_seed(seed),
        }
    }
    #[inline(always)]
    pub(crate) fn alloc_boxed(seed: u64) -> Box<Self> {
        crate::alloc_boxed_cold(|| Self::with_seed(seed))
    }
    #[inline]
    pub(crate) fn wt_has_state(&self, id: u64, mask: u8) -> bool {
        self.wt_session_states.get(id).is_some_and(|&f| (f & mask) != 0)
    }
    #[inline(always)]
    pub(crate) fn wt_active_count(&self) -> usize {
        self.wt_active_count as usize
    }
    #[inline(always)]
    pub(crate) fn wt_pending_client_count(&self) -> usize {
        self.wt_pending_client_count as usize
    }
    #[inline(always)]
    pub(crate) fn wt_pending_server_count(&self) -> usize {
        self.wt_pending_server_count as usize
    }
    #[inline(always)]
    pub(crate) fn ext_connect_pending_count(&self) -> usize {
        self.ext_connect_pending_count as usize
    }
    #[inline]
    fn adj_wt_count(&mut self, bits: u8, add: bool) {
        let delta = |c: &mut u32| *c = if add { c.saturating_add(1) } else { c.saturating_sub(1) };
        if (bits & WT_ST_ACTIVE) != 0 {
            delta(&mut self.wt_active_count);
        }
        if (bits & WT_ST_PENDING_CLIENT) != 0 {
            delta(&mut self.wt_pending_client_count);
        }
        if (bits & WT_ST_PENDING_SERVER) != 0 {
            delta(&mut self.wt_pending_server_count);
        }
        if (bits & WT_ST_EXT_CONNECT_PENDING) != 0 {
            delta(&mut self.ext_connect_pending_count);
        }
    }
    #[inline]
    pub(crate) fn wt_set_flag(&mut self, id: u64, bit: u8) -> bool {
        let f = self.wt_session_states.get_or_insert_with(id, || 0);
        let added = bit & !*f;
        if added != 0 {
            *f |= added;
            self.adj_wt_count(added, true);
            true
        } else {
            false
        }
    }
    #[inline]
    pub(crate) fn wt_clear_mask(&mut self, id: u64, mask: u8) -> u8 {
        let Some(f) = self.wt_session_states.get_mut(id) else {
            return 0;
        };
        let cleared = *f & mask;
        if cleared != 0 {
            *f &= !mask;
            let empty = *f == 0;
            if empty {
                self.wt_session_states.remove(id);
            }
            self.adj_wt_count(cleared, false);
        }
        cleared
    }
    #[inline]
    pub(crate) fn wt_clear_flag(&mut self, id: u64, bit: u8) -> bool {
        self.wt_clear_mask(id, bit) != 0
    }
    #[inline]
    pub(crate) fn insert_capsule_reader(&mut self, stream_id: u64, reader: CapsuleReader) {
        self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_add(reader.buffered_len());
        if let Some(prev) = self.capsule_readers.insert(stream_id, reader) {
            self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_sub(prev.buffered_len());
        }
    }
    #[inline]
    pub(crate) fn take_capsule_reader(&mut self, stream_id: u64) -> Option<CapsuleReader> {
        let r = self.capsule_readers.remove(stream_id)?;
        self.capsule_buffered_bytes = self.capsule_buffered_bytes.saturating_sub(r.buffered_len());
        Some(r)
    }
    #[inline]
    pub(crate) fn remove_capsule_reader(&mut self, stream_id: u64) {
        let _ = self.take_capsule_reader(stream_id);
    }
    #[inline]
    pub(crate) fn add_wt_child(&mut self, session_id: u64, child_id: u64) {
        let seed = self.hash_seed;
        self.wt_session_children.get_or_insert_with(session_id, || IntMap::with_seed(seed)).insert(child_id, ());
    }
    #[inline]
    pub(crate) fn remove_wt_child(&mut self, session_id: u64, child_id: u64) {
        if let Some(c) = self.wt_session_children.get_mut(session_id) {
            c.remove(child_id);
            if c.is_empty() {
                self.wt_session_children.remove(session_id);
            }
        }
    }
    #[inline]
    pub(crate) fn for_each_wt_child(&mut self, session_id: u64, mut f: impl FnMut(u64)) {
        if let Some(c) = self.wt_session_children.get_mut(session_id) {
            c.for_each_mut(|cid, _| f(cid));
        }
    }
    #[inline]
    pub(crate) fn close_wt_session(&mut self, session_id: u64, in_fin_bit: u64, out_fin_bit: u64, max_aborted: usize) {
        self.wt_clear_mask(session_id, WT_ST_ACTIVE | WT_ST_PENDING_CLIENT | WT_ST_PENDING_SERVER | WT_ST_DRAINING);
        self.wt_flow_control.remove(session_id);
        self.remove_capsule_reader(session_id);
        if let Some(mut children) = self.wt_session_children.remove(session_id) {
            let (wt_uni, wt_out_uni, wt_bidi, aborted) = (&mut self.wt_uni_streams, &mut self.wt_out_uni_streams, &mut self.wt_bidi_streams, &mut self.wt_aborted_children);
            children.for_each_mut(|cid, _| {
                let entry = if (cid & 0x02) != 0 {
                    if wt_uni.remove(cid).is_some() {
                        Some((cid, false, true))
                    } else if wt_out_uni.remove(cid).is_some() {
                        Some((cid, true, false))
                    } else {
                        None
                    }
                } else if let Some(v) = wt_bidi.remove(cid) {
                    let (rw, sr) = ((v & out_fin_bit) == 0, (v & in_fin_bit) == 0);
                    (rw || sr).then_some((cid, rw, sr))
                } else {
                    None
                };
                if let Some(item) = entry
                    && aborted.len() < max_aborted
                {
                    aborted.push(item);
                }
            });
        }
    }
}

pub(crate) const ST_TRAILERS_RECV: u8 = 1;
pub(crate) const ST_TRAILERS_PEND: u8 = 2;
pub(crate) const ST_AWAIT_FINAL: u8 = 4;
pub(crate) const ST_CONNECT: u8 = 8;
pub(crate) const ST_EXT_CONNECT: u8 = 16;
pub(crate) const ST_WT_CLOSED: u8 = 32;
pub(crate) const ST_HAS_CL: u8 = 64;
#[derive(Clone, Copy, Debug)]
pub(crate) struct RequestStreamState {
    pub(crate) body_remaining: u64,
    pub(crate) informational_count: u32,
    pub(crate) flags: u8,
}
const _: () = assert!(core::mem::size_of::<RequestStreamState>() == 16);
impl RequestStreamState {
    #[inline(always)]
    pub(crate) const fn from_prechecked(expected: Option<u64>, max_body: u64) -> Self {
        match expected {
            Some(cl) => Self { body_remaining: cl, informational_count: 0, flags: ST_HAS_CL },
            None => Self { body_remaining: max_body, informational_count: 0, flags: 0 },
        }
    }
    #[inline(always)]
    pub(crate) const fn new(expected: Option<u64>, max_body: u64, flags: u8, informational_count: u32) -> Result<Self, H3Error> {
        match expected {
            Some(cl) if cl > max_body => Err(H3Error::BodyTooLarge),
            Some(cl) => Ok(Self { body_remaining: cl, informational_count, flags: flags | ST_HAS_CL }),
            None => Ok(Self { body_remaining: max_body, informational_count, flags: flags & !ST_HAS_CL }),
        }
    }
    #[inline(always)]
    pub(crate) fn push_body(&mut self, len: usize) -> Result<(), H3Error> {
        let n = len as u64;
        bail_if!(n > self.body_remaining, if (self.flags & ST_HAS_CL) != 0 { H3Error::ContentLengthMismatch } else { H3Error::BodyTooLarge });
        self.body_remaining -= n;
        Ok(())
    }
    #[inline(always)]
    pub(crate) const fn finish_body(&self) -> Result<(), H3Error> {
        if (self.flags & ST_HAS_CL) != 0 && self.body_remaining != 0 {
            Err(H3Error::ContentLengthMismatch)
        } else {
            Ok(())
        }
    }
    #[inline(always)]
    pub(crate) const fn is_connect_tunnel(&self) -> bool {
        (self.flags & ST_CONNECT) != 0
    }
    #[inline(always)]
    pub(crate) const fn is_ext_connect(&self) -> bool {
        (self.flags & ST_EXT_CONNECT) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockedKind {
    Headers,
    Trailers,
    PushPromise(u64),
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockedStreamMeta {
    pub(crate) fin: bool,
    pub(crate) level: EncryptionLevel,
    pub(crate) kind: BlockedKind,
}
#[derive(Clone, Debug, Default)]
struct BlockedMetaQueue {
    q: BlockedQueue<BlockedStreamMeta>,
    counted_unstarted: bool,
}

#[derive(Clone, Copy, Debug)]
struct InactiveEntry {
    val: u16,
    in_inactive: bool,
    link: IntrusiveLink<u64>,
}
#[derive(Clone, Debug)]
pub(crate) struct InactiveLruTable<T: PackedU16> {
    entries: IntMap<InactiveEntry>,
    inactive: IntrusiveList<u64>,
    _marker: core::marker::PhantomData<T>,
}
impl<T: PackedU16> Default for InactiveLruTable<T> {
    #[inline]
    fn default() -> Self {
        Self::with_seed(crate::default_hash_seed())
    }
}
impl<T: PackedU16> InactiveLruTable<T> {
    #[inline]
    pub(crate) const fn with_seed(seed: u64) -> Self {
        Self { entries: IntMap::with_seed(seed), inactive: IntrusiveList::EMPTY, _marker: core::marker::PhantomData }
    }
    #[inline]
    fn link_mut(m: &mut IntMap<InactiveEntry>, k: u64) -> Option<&mut IntrusiveLink<u64>> {
        m.get_mut(k).map(|e| &mut e.link)
    }
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[inline]
    pub(crate) fn get_or(&self, id: u64, default: T) -> T {
        self.entries.get(id).map_or(default, |e| T::unpack_u16(e.val))
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn mark_inactive(&mut self, id: u64) {
        let old_tail = self.inactive.tail_link();
        let Some(e) = self.entries.get_mut(id) else { return };
        if e.in_inactive {
            return;
        }
        (e.in_inactive, e.link) = (true, IntrusiveLink { prev: old_tail, next: None });
        let _ = self.inactive.link_tail(id, &mut self.entries, Self::link_mut);
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn mark_active(&mut self, id: u64) {
        if !self.entries.is_empty()
            && let Some(e) = self.entries.get_mut(id)
            && e.in_inactive
        {
            e.in_inactive = false;
            let link = core::mem::replace(&mut e.link, IntrusiveLink::EMPTY);
            self.inactive.unlink_links(link, &mut self.entries, Self::link_mut);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn remove(&mut self, id: u64) {
        if !self.entries.is_empty()
            && let Some(e) = self.entries.remove(id)
            && e.in_inactive
        {
            self.inactive.unlink_links(e.link, &mut self.entries, Self::link_mut);
        }
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn record(&mut self, id: u64, val: T, override_existing: bool, is_active: bool, cap: usize) {
        let raw = val.pack_u16();
        if let Some(e) = self.entries.get_mut(id) {
            if override_existing {
                e.val = raw;
            }
            return;
        }
        if self.entries.len() >= cap {
            let Some(evict_id) = self.inactive.head() else { return };
            self.remove(evict_id);
        }
        self.entries.insert(id, InactiveEntry { val: raw, in_inactive: false, link: IntrusiveLink::EMPTY });
        if !is_active {
            self.mark_inactive(id);
        }
    }
}

pub(crate) trait PackedU16: Copy {
    fn pack_u16(self) -> u16;
    fn unpack_u16(raw: u16) -> Self;
}

impl PackedU16 for H3Priority {
    #[inline(always)]
    fn pack_u16(self) -> u16 {
        (self.urgency as u16) | ((self.incremental as u16) << 8)
    }
    #[inline(always)]
    fn unpack_u16(raw: u16) -> Self {
        Self { urgency: (raw & 0xff) as u8, incremental: (raw >> 8) != 0 }
    }
}

impl PackedU16 for RequestMethod {
    #[inline(always)]
    fn pack_u16(self) -> u16 {
        match self {
            Self::Other => 0,
            Self::Head => 1,
            Self::Connect => 2,
        }
    }
    #[inline(always)]
    fn unpack_u16(raw: u16) -> Self {
        match raw {
            1 => Self::Head,
            2 => Self::Connect,
            _ => Self::Other,
        }
    }
}

pub(crate) type PriorityTable = InactiveLruTable<H3Priority>;
pub(crate) type MethodTable = InactiveLruTable<RequestMethod>;

const FAST_STREAMS: usize = 64;
const PROBE_LEN: usize = 8;
const DISPLACED_PROBE_MASK: u64 = (1u64 << PROBE_LEN) - 2;
const NO_SINGLE_ID: u64 = u64::MAX;
const SLOW_STREAMS: u8 = 1;
const SLOW_BLOCKED: u8 = 2;
const SLOW_PRIOS: u8 = 4;
const SLOW_DISPLACED: u8 = 8;
const SLOW_METHODS: u8 = 16;
const EMPTY_REQ_STATE: RequestStreamState = RequestStreamState { body_remaining: 0, informational_count: 0, flags: 0 };

pub(crate) const OUT_PHASE_INFO: u8 = 1;
pub(crate) const OUT_PHASE_HEADERS: u8 = 2;
pub(crate) const OUT_PHASE_FINISHED: u8 = 3;
const OUT_HAS_CL: u8 = 0x80;
const OUT_PHASE_MASK: u8 = 0x03;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OutStreamState {
    phase_flags: u8,
    expected_body: u64,
    pub(crate) sent_body: u64,
}
impl OutStreamState {
    pub(crate) const FINISHED: Self = Self { phase_flags: OUT_PHASE_FINISHED, expected_body: 0, sent_body: 0 };
    #[inline(always)]
    pub(crate) const fn new(phase: u8, expected: Option<u64>, sent_body: u64) -> Self {
        match expected {
            Some(v) => Self { phase_flags: phase | OUT_HAS_CL, expected_body: v, sent_body },
            None => Self { phase_flags: phase, expected_body: 0, sent_body },
        }
    }
    #[inline(always)]
    pub(crate) const fn phase(self) -> u8 {
        self.phase_flags & OUT_PHASE_MASK
    }
    #[inline(always)]
    pub(crate) const fn expected_body(self) -> Option<u64> {
        if (self.phase_flags & OUT_HAS_CL) != 0 {
            Some(self.expected_body)
        } else {
            None
        }
    }
    #[inline(always)]
    pub(crate) fn set_finished(&mut self) {
        self.phase_flags = OUT_PHASE_FINISHED;
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ActiveOutEntry {
    pub(crate) state: OutStreamState,
    pub(crate) link: IntrusiveLink<u64>,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct BidiStreamState {
    pub(crate) buf: CursorBuf,
    pub(crate) remaining_data: u64,
    pub(crate) pending_fin: bool,
    pub(crate) counted_unstarted: bool,
}
pub(crate) const NOT_STALLED: u32 = u32::MAX;
#[derive(Clone, Debug)]
pub(crate) struct PendingOutEntry {
    pub(crate) buf: CursorBuf,
    pub(crate) fin: bool,
    pub(crate) err_retries: u8,
    pub(crate) stalled_pos: u32,
}
impl Default for PendingOutEntry {
    #[inline(always)]
    fn default() -> Self {
        Self { buf: CursorBuf::default(), fin: false, err_retries: 0, stalled_pos: NOT_STALLED }
    }
}
#[derive(Clone, Debug, Default)]
struct BidiStreamEntry {
    out_state: Option<ActiveOutEntry>,
    in_state: Option<BidiStreamState>,
    out_queue: Option<PendingOutEntry>,
}
impl BidiStreamEntry {
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.out_state.is_none() && self.in_state.is_none() && self.out_queue.is_none()
    }
}
#[derive(Clone, Debug, Default)]
pub(crate) struct StalledList(Vec<u64>);
impl StalledList {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }
    #[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
    #[inline]
    pub(crate) fn remove_at<M>(&mut self, pos: u32, map: &mut M, get: fn(&mut M, u64) -> Option<&mut PendingOutEntry>) {
        let idx = pos as usize;
        if idx < self.0.len() {
            self.0.swap_remove(idx);
            if let Some(&moved_sid) = self.0.get(idx)
                && let Some(e) = get(map, moved_sid)
            {
                e.stalled_pos = pos;
            }
        }
    }
    #[inline]
    pub(crate) fn mark_stalled(&mut self, sid: u64, sched: Option<&mut H3PriorityScheduler>, entry: Option<&mut PendingOutEntry>) {
        if let Some(s) = sched {
            s.on_stream_blocked(sid);
        }
        if let Some(e) = entry
            && e.stalled_pos == NOT_STALLED
            && let Ok(pos) = u32::try_from(self.0.len())
            && pos < NOT_STALLED
        {
            e.stalled_pos = pos;
            self.0.push(sid);
        }
    }
    #[inline]
    pub(crate) fn mark_writable<M>(&mut self, sid: u64, sched: Option<&mut H3PriorityScheduler>, map: &mut M, get: fn(&mut M, u64) -> Option<&mut PendingOutEntry>) {
        let pos = if let Some(e) = get(map, sid)
            && e.stalled_pos != NOT_STALLED
        {
            let p = e.stalled_pos;
            e.stalled_pos = NOT_STALLED;
            Some(p)
        } else {
            None
        };
        if let Some(p) = pos {
            self.remove_at(p, map, get);
            if let Some(s) = sched {
                s.on_stream_writable(sid);
            }
        }
    }
    #[inline]
    pub(crate) fn requeue_all<M>(&mut self, sched: Option<&mut H3PriorityScheduler>, map: &mut M, get: fn(&mut M, u64) -> Option<&mut PendingOutEntry>) {
        if let Some(s) = sched {
            for &sid in &self.0 {
                if let Some(e) = get(map, sid)
                    && e.stalled_pos != NOT_STALLED
                {
                    e.stalled_pos = NOT_STALLED;
                    s.on_stream_writable(sid);
                }
            }
        }
        self.0.clear();
    }
}
#[derive(Clone, Debug)]
pub(crate) struct TransportBidiState {
    streams: IntMap<BidiStreamEntry>,
    active_out_order: IntrusiveList<u64>,
    active_out_count: usize,
    finished: Option<Box<BoundedIdSet>>,
    hash_seed: u64,
    in_count: usize,
    unstarted_in: usize,
    in_bytes: usize,
    out_queue_count: usize,
    out_bytes: usize,
    sched: Option<Box<H3PriorityScheduler>>,
    stalled_buf: StalledList,
}
impl TransportBidiState {
    #[cold]
    #[inline(never)]
    pub(crate) fn alloc_boxed(seed: u64) -> Box<Self> {
        Box::new(Self {
            streams: IntMap::with_seed(seed),
            active_out_order: IntrusiveList::EMPTY,
            active_out_count: 0,
            finished: None,
            hash_seed: seed,
            in_count: 0,
            unstarted_in: 0,
            in_bytes: 0,
            out_queue_count: 0,
            out_bytes: 0,
            sched: None,
            stalled_buf: StalledList::new(),
        })
    }
    #[cold]
    #[inline(never)]
    fn finished_mut(&mut self) -> &mut BoundedIdSet {
        let seed = self.hash_seed;
        self.finished.get_or_insert_with(|| Box::new(BoundedIdSet::with_seed(seed)))
    }
    #[inline(always)]
    fn finished_contains(&self, id: u64) -> bool {
        self.finished.as_deref().is_some_and(|f| f.contains(id))
    }
    #[inline(always)]
    fn finished_remove(&mut self, id: u64) {
        if let Some(f) = self.finished.as_deref_mut() {
            f.remove(id);
        }
    }
    #[inline(always)]
    fn active_link_mut(m: &mut IntMap<BidiStreamEntry>, k: u64) -> Option<&mut IntrusiveLink<u64>> {
        m.get_mut(k).and_then(|e| e.out_state.as_mut().map(|o| &mut o.link))
    }
    #[inline(always)]
    pub(crate) const fn in_empty(&self) -> bool {
        self.in_count == 0
    }
    #[inline(always)]
    pub(crate) const fn unstarted_in_count(&self) -> usize {
        self.unstarted_in
    }
    #[inline(always)]
    pub(crate) const fn buffered_bytes(&self) -> usize {
        self.in_bytes.saturating_add(self.out_bytes)
    }
    #[inline(always)]
    pub(crate) const fn out_queue_is_empty(&self) -> bool {
        self.out_queue_count == 0
    }
    #[inline(always)]
    pub(crate) const fn out_queue_len(&self) -> usize {
        self.out_queue_count
    }
    #[inline(always)]
    pub(crate) fn in_contains(&self, sid: u64) -> bool {
        self.in_count > 0 && self.streams.get(sid).is_some_and(|e| e.in_state.is_some())
    }
    #[inline(always)]
    pub(crate) fn out_queue_contains(&self, sid: u64) -> bool {
        self.out_queue_count > 0 && self.streams.get(sid).is_some_and(|e| e.out_queue.is_some())
    }
    #[inline(always)]
    pub(crate) fn has_queued_fin(&self, sid: u64) -> bool {
        self.out_queue_count > 0 && self.streams.get(sid).and_then(|e| e.out_queue.as_ref()).is_some_and(|q| q.fin)
    }
    #[inline(always)]
    pub(crate) fn get_out_state(&self, sid: u64) -> OutStreamState {
        if self.active_out_count > 0
            && let Some(o) = self.streams.get(sid).and_then(|e| e.out_state)
        {
            return o.state;
        } else if (sid & 0x03) == 0x00 && self.finished_contains(sid >> 2) {
            return OutStreamState::FINISHED;
        }
        OutStreamState::default()
    }
    #[inline(always)]
    pub(crate) fn contains_out_state(&self, sid: u64) -> bool {
        (self.active_out_count > 0 && self.streams.get(sid).is_some_and(|e| e.out_state.is_some())) || ((sid & 0x03) == 0x00 && self.finished_contains(sid >> 2))
    }
    #[inline(always)]
    pub(crate) fn update_sent_body(&mut self, sid: u64, next_sent: u64) -> bool {
        if self.active_out_count > 0
            && let Some(o) = self.streams.get_mut(sid).and_then(|e| e.out_state.as_mut())
        {
            o.state.sent_body = next_sent;
            true
        } else {
            false
        }
    }
    #[inline(always)]
    fn prune_if_empty(&mut self, sid: u64) {
        if self.streams.get(sid).is_some_and(BidiStreamEntry::is_empty) {
            self.streams.remove(sid);
        }
    }
    #[inline]
    fn unlink_out_state_entry(&mut self, link: IntrusiveLink<u64>) {
        self.active_out_count = self.active_out_count.saturating_sub(1);
        self.active_out_order.unlink_links(link, &mut self.streams, Self::active_link_mut);
    }
    #[inline]
    fn take_active_out_state(&mut self, sid: u64) {
        if self.active_out_count > 0
            && let Some(o) = self.streams.get_mut(sid).and_then(|e| e.out_state.take())
        {
            self.unlink_out_state_entry(o.link);
            self.prune_if_empty(sid);
        }
    }
    #[inline]
    pub(crate) fn remove_out_state(&mut self, sid: u64) {
        self.take_active_out_state(sid);
        if (sid & 0x03) == 0x00 {
            self.finished_remove(sid >> 2);
        }
    }
    #[inline]
    fn evict_one_active_out(&mut self) -> bool {
        let Some(old) = self.active_out_order.head() else {
            return false;
        };
        self.take_active_out_state(old);
        true
    }
    #[inline(always)]
    pub(crate) fn advance_finished_below(&mut self, below: &mut u64) {
        if let Some(f) = self.finished.as_deref_mut() {
            while *below < u64::MAX && f.remove(*below) {
                *below += 1;
            }
        }
    }
    #[inline(always)]
    pub(crate) fn record_finished_clean_out(&mut self, sid: u64, cap: usize) {
        if cap > 0 && (sid & 0x03) == 0x00 {
            self.finished_mut().insert_monotonic(sid >> 2, cap);
        }
    }
    #[inline]
    pub(crate) fn record_out_state(&mut self, sid: u64, st: OutStreamState, cap: usize) {
        if st.phase() == OUT_PHASE_FINISHED {
            self.take_active_out_state(sid);
            if cap > 0 && (sid & 0x03) == 0x00 {
                self.finished_mut().insert_monotonic(sid >> 2, cap);
            }
        } else {
            if self.active_out_count > 0
                && let Some(o) = self.streams.get_mut(sid).and_then(|e| e.out_state.as_mut())
            {
                o.state = st;
                return;
            }
            if (sid & 0x03) == 0x00 {
                self.finished_remove(sid >> 2);
            }
            if cap == 0 {
                return;
            }
            if self.active_out_count >= cap {
                let _ = self.evict_one_active_out();
            }
            let old_tail = self.active_out_order.tail_link();
            let entry = self.streams.get_or_insert_with(sid, BidiStreamEntry::default);
            entry.out_state = Some(ActiveOutEntry { state: st, link: IntrusiveLink { prev: old_tail, next: None } });
            self.active_out_count += 1;
            let _ = self.active_out_order.link_tail(sid, &mut self.streams, Self::active_link_mut);
        }
    }
    #[inline]
    pub(crate) fn insert_in(&mut self, sid: u64, mut st: BidiStreamState, is_active: bool) {
        st.counted_unstarted = !is_active;
        if !is_active {
            self.unstarted_in += 1;
        }
        self.in_bytes = self.in_bytes.saturating_add(st.buf.len());
        let entry = self.streams.get_or_insert_with(sid, BidiStreamEntry::default);
        if let Some(prev) = entry.in_state.replace(st) {
            if prev.counted_unstarted {
                self.unstarted_in = self.unstarted_in.saturating_sub(1);
            }
            self.in_bytes = self.in_bytes.saturating_sub(prev.buf.len());
        } else {
            self.in_count += 1;
        }
    }
    #[inline]
    fn detach_in_state(&mut self, inc: &BidiStreamState) {
        self.in_count = self.in_count.saturating_sub(1);
        if inc.counted_unstarted {
            self.unstarted_in = self.unstarted_in.saturating_sub(1);
        }
        self.in_bytes = self.in_bytes.saturating_sub(inc.buf.len());
    }
    #[inline]
    pub(crate) fn remove_in(&mut self, sid: u64) -> Option<BidiStreamState> {
        if self.in_count == 0 {
            return None;
        }
        let prev = self.streams.get_mut(sid)?.in_state.take()?;
        self.detach_in_state(&prev);
        self.prune_if_empty(sid);
        Some(prev)
    }
    #[inline]
    pub(crate) fn get_in_mut(&mut self, sid: u64) -> Option<&mut BidiStreamState> {
        if self.in_count == 0 {
            return None;
        }
        self.streams.get_mut(sid).and_then(|e| e.in_state.as_mut())
    }
    #[inline]
    fn get_out_entry(streams: &mut IntMap<BidiStreamEntry>, sid: u64) -> Option<&mut PendingOutEntry> {
        streams.get_mut(sid).and_then(|e| e.out_queue.as_mut())
    }
    #[inline]
    fn remove_stalled_at(&mut self, pos: u32) {
        self.stalled_buf.remove_at(pos, &mut self.streams, Self::get_out_entry);
    }
    #[inline]
    pub(crate) fn insert_and_enqueue_out(&mut self, sid: u64, entry: PendingOutEntry, prio: H3Priority) {
        self.out_bytes = self.out_bytes.saturating_add(entry.buf.len());
        let prev = self.streams.get_or_insert_with(sid, BidiStreamEntry::default).out_queue.replace(entry);
        if let Some(prev) = prev {
            self.out_bytes = self.out_bytes.saturating_sub(prev.buf.len());
            if prev.stalled_pos != NOT_STALLED {
                self.remove_stalled_at(prev.stalled_pos);
            }
        } else {
            self.out_queue_count += 1;
        }
        let seed = self.hash_seed;
        self.sched.get_or_insert_with(|| Box::new(H3PriorityScheduler::with_seed(seed))).push(sid, prio);
    }
    #[inline]
    fn detach_out_queue(&mut self, sid: u64, q: &PendingOutEntry) {
        self.out_queue_count = self.out_queue_count.saturating_sub(1);
        self.out_bytes = self.out_bytes.saturating_sub(q.buf.len());
        if q.stalled_pos != NOT_STALLED {
            self.remove_stalled_at(q.stalled_pos);
        }
        if let Some(s) = self.sched.as_deref_mut() {
            s.remove(sid);
        }
    }
    #[inline]
    pub(crate) fn take_out_queue_entry(&mut self, sid: u64) -> Option<PendingOutEntry> {
        if self.out_queue_count == 0 {
            return None;
        }
        let q = self.streams.get_mut(sid)?.out_queue.take()?;
        self.detach_out_queue(sid, &q);
        self.prune_if_empty(sid);
        Some(q)
    }
    #[inline]
    pub(crate) fn remove_out(&mut self, sid: u64) {
        if let Some(e) = self.streams.get_mut(sid) {
            let (out_state, out_queue, empty) = (e.out_state.take(), e.out_queue.take(), e.is_empty());
            if let Some(o) = out_state {
                self.unlink_out_state_entry(o.link);
            }
            if let Some(q) = out_queue {
                self.detach_out_queue(sid, &q);
            }
            if empty {
                self.streams.remove(sid);
            }
        }
        if (sid & 0x03) == 0x00 {
            self.finished_remove(sid >> 2);
        }
    }
    #[inline]
    pub(crate) fn remove_all(&mut self, sid: u64) {
        if let Some(e) = self.streams.remove(sid) {
            if let Some(o) = e.out_state {
                self.unlink_out_state_entry(o.link);
            }
            if let Some(inc) = e.in_state {
                self.detach_in_state(&inc);
            }
            if let Some(q) = e.out_queue {
                self.detach_out_queue(sid, &q);
            }
        }
        if (sid & 0x03) == 0x00 {
            self.finished_remove(sid >> 2);
        }
    }
    #[inline]
    pub(crate) fn reprioritize(&mut self, sid: u64, prio: H3Priority) {
        if self.out_queue_count > 0
            && let Some(s) = self.sched.as_deref_mut()
        {
            s.reprioritize(sid, prio);
        }
    }
    #[inline]
    pub(crate) fn has_active_out(&self) -> bool {
        self.sched.as_deref().is_some_and(|s| s.active_len() > 0)
    }
    #[inline]
    pub(crate) fn next_scheduled(&mut self) -> Option<(u64, H3Priority)> {
        self.sched.as_deref_mut()?.next_stream()
    }
    #[inline]
    pub(crate) fn get_out_mut(&mut self, sid: u64) -> Option<&mut PendingOutEntry> {
        self.streams.get_mut(sid).and_then(|e| e.out_queue.as_mut())
    }
    #[inline]
    pub(crate) fn sub_out_bytes(&mut self, consumed: usize) {
        self.out_bytes = self.out_bytes.saturating_sub(consumed);
    }
    #[inline]
    pub(crate) fn mark_stalled(&mut self, sid: u64) {
        self.stalled_buf.mark_stalled(sid, self.sched.as_deref_mut(), self.streams.get_mut(sid).and_then(|e| e.out_queue.as_mut()));
    }
    #[inline]
    pub(crate) fn mark_writable(&mut self, sid: u64) {
        self.stalled_buf.mark_writable(sid, self.sched.as_deref_mut(), &mut self.streams, Self::get_out_entry);
    }
    #[inline]
    pub(crate) fn requeue_all_stalled(&mut self) {
        self.stalled_buf.requeue_all(self.sched.as_deref_mut(), &mut self.streams, Self::get_out_entry);
    }
    #[cfg(any(feature = "tokio-quiche", feature = "quinn-proto"))]
    pub(crate) fn clear(&mut self) {
        self.streams.clear();
        self.active_out_order = IntrusiveList::EMPTY;
        self.active_out_count = 0;
        if let Some(f) = self.finished.as_deref_mut() {
            f.clear();
        }
        self.in_count = 0;
        self.unstarted_in = 0;
        self.in_bytes = 0;
        self.out_queue_count = 0;
        self.out_bytes = 0;
        self.sched = None;
        self.stalled_buf.clear();
    }
}

#[repr(C, align(64))]
#[derive(Clone, Debug)]
struct FastStreamSlots {
    slot_mul: u64,
    slots: [(u64, RequestStreamState); FAST_STREAMS],
}

#[derive(Clone, Debug, Default)]
struct SlowStreamMaps {
    streams: IntMap<RequestStreamState>,
    blocked_meta: IntMap<BlockedMetaQueue>,
    priorities: PriorityTable,
    request_methods: MethodTable,
}
impl SlowStreamMaps {
    #[cold]
    #[inline(never)]
    fn alloc_boxed(seed: u64) -> Box<Self> {
        Box::new(Self { streams: IntMap::with_seed(seed), blocked_meta: IntMap::with_seed(seed), priorities: PriorityTable::with_seed(seed), request_methods: MethodTable::with_seed(seed) })
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub(crate) struct StreamRegistry {
    single_id: u64,
    single_state: RequestStreamState,
    active_mask: u64,
    blocked_unstarted: u32,
    active_count: u8,
    slow_flags: u8,
    displaced_count: u8,
    fast: Option<Box<FastStreamSlots>>,
    slow: Option<Box<SlowStreamMaps>>,
    transport: Option<Box<TransportBidiState>>,
    hash_seed: u64,
}
impl Default for StreamRegistry {
    #[inline]
    fn default() -> Self {
        Self::with_seed(crate::default_hash_seed())
    }
}
impl StreamRegistry {
    #[inline]
    pub(crate) const fn with_seed(seed: u64) -> Self {
        let non_zero_seed = if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed };
        Self {
            single_id: NO_SINGLE_ID,
            single_state: EMPTY_REQ_STATE,
            active_mask: 0,
            active_count: 0,
            slow_flags: 0,
            displaced_count: 0,
            fast: None,
            slow: None,
            transport: None,
            blocked_unstarted: 0,
            hash_seed: non_zero_seed,
        }
    }
    #[inline]
    pub(crate) const fn hash_seed(&self) -> u64 {
        self.hash_seed
    }
    #[inline(always)]
    pub(crate) fn transport(&self) -> Option<&TransportBidiState> {
        self.transport.as_deref()
    }
    #[inline(always)]
    pub(crate) fn transport_mut(&mut self) -> &mut TransportBidiState {
        let seed = self.hash_seed;
        self.transport.get_or_insert_with(|| TransportBidiState::alloc_boxed(seed))
    }
    #[inline(always)]
    pub(crate) fn transport_opt_mut(&mut self) -> Option<&mut TransportBidiState> {
        self.transport.as_deref_mut()
    }
    #[inline(always)]
    pub(crate) fn take_transport(&mut self) -> Option<Box<TransportBidiState>> {
        self.transport.take()
    }
    #[inline(always)]
    pub(crate) fn restore_transport(&mut self, tb: Box<TransportBidiState>) {
        self.transport = Some(tb);
    }
    #[cold]
    #[inline(never)]
    fn alloc_fast(seed: u64) -> Box<FastStreamSlots> {
        Box::new(FastStreamSlots { slot_mul: slot_mul_from_seed(seed), slots: [(0, EMPTY_REQ_STATE); FAST_STREAMS] })
    }
    #[inline(always)]
    fn fast_mut(&mut self) -> &mut FastStreamSlots {
        let seed = self.hash_seed;
        self.fast.get_or_insert_with(|| Self::alloc_fast(seed))
    }
    #[cold]
    #[inline(never)]
    fn alloc_slow(&mut self) -> &mut SlowStreamMaps {
        let seed = self.hash_seed;
        self.slow.insert(SlowStreamMaps::alloc_boxed(seed))
    }
    #[inline(always)]
    fn slow_mut(&mut self) -> &mut SlowStreamMaps {
        match self.slow {
            Some(ref mut s) => s,
            None => self.alloc_slow(),
        }
    }
    #[inline(always)]
    pub(crate) fn active_count(&self) -> usize {
        let fast = self.active_count as usize;
        if (self.slow_flags & SLOW_STREAMS) == 0 {
            fast
        } else {
            self.slow.as_deref().map_or(0, |s| s.streams.len()) + fast
        }
    }
    #[inline(always)]
    pub(crate) const fn is_idle(&self) -> bool {
        self.active_count == 0 && (self.slow_flags & (SLOW_STREAMS | SLOW_BLOCKED)) == 0
    }
    #[inline(always)]
    pub(crate) const fn blocked_unstarted_count(&self) -> usize {
        self.blocked_unstarted as usize
    }
    #[inline(always)]
    const fn slot_idx_mul(id: u64, mul: u64, seed: u64) -> usize {
        let x = id >> 2;
        (((x ^ (x >> 6) ^ (x >> 7) ^ seed).wrapping_mul(mul)) & (FAST_STREAMS as u64 - 1)) as usize
    }
    #[inline(always)]
    fn find_slot(&self, id: u64) -> Option<usize> {
        let mask = self.active_mask;
        if mask == 0 {
            return None;
        }
        let fast = self.fast.as_deref()?;
        let base = Self::slot_idx_mul(id, fast.slot_mul, self.hash_seed);
        if (mask & (1u64 << base)) != 0 && fast.slots[base].0 == id {
            return Some(base);
        }
        if (self.slow_flags & SLOW_DISPLACED) != 0 && (mask & DISPLACED_PROBE_MASK.rotate_left(base as u32)) != 0 {
            for d in 1..PROBE_LEN {
                let i = (base + d) & (FAST_STREAMS - 1);
                if (mask & (1u64 << i)) != 0 && fast.slots[i].0 == id {
                    return Some(i);
                }
            }
        }
        None
    }
    #[inline(always)]
    fn find_free_slot(&self, base: usize) -> Option<usize> {
        let mask = self.active_mask;
        if (mask & (1u64 << base)) == 0 {
            return Some(base);
        }
        for d in 1..PROBE_LEN {
            let i = (base + d) & (FAST_STREAMS - 1);
            if (mask & (1u64 << i)) == 0 {
                return Some(i);
            }
        }
        None
    }
    #[inline]
    fn insert_overflow(&mut self, id: u64, state: RequestStreamState) {
        self.slow_mut().streams.insert(id, state);
        self.slow_flags |= SLOW_STREAMS;
    }
    #[cold]
    #[inline(never)]
    fn spill_single(&mut self) {
        let sid = self.single_id;
        let st = self.single_state;
        self.single_id = NO_SINGLE_ID;
        let seed = self.hash_seed;
        let fast = self.fast_mut();
        let base = Self::slot_idx_mul(sid, fast.slot_mul, seed);
        fast.slots[base] = (sid, st);
        self.active_mask = 1u64 << base;
    }
    #[inline(always)]
    pub(crate) fn get(&self, id: u64) -> Option<&RequestStreamState> {
        if self.single_id == id {
            Some(&self.single_state)
        } else if let Some(i) = self.find_slot(id) {
            self.fast.as_deref().map(|f| &f.slots[i].1)
        } else if (self.slow_flags & SLOW_STREAMS) == 0 {
            None
        } else {
            self.slow.as_deref().and_then(|s| s.streams.get(id))
        }
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> {
        if self.single_id == id {
            Some(&mut self.single_state)
        } else if let Some(i) = self.find_slot(id) {
            self.fast.as_deref_mut().map(|f| &mut f.slots[i].1)
        } else if (self.slow_flags & SLOW_STREAMS) == 0 {
            None
        } else {
            self.slow.as_deref_mut().and_then(|s| s.streams.get_mut(id))
        }
    }
    #[inline(always)]
    pub(crate) fn has_active(&self, id: u64) -> bool {
        self.single_id == id || self.find_slot(id).is_some() || ((self.slow_flags & SLOW_STREAMS) != 0 && self.slow.as_deref().is_some_and(|s| s.streams.contains_key(id)))
    }
    #[inline(always)]
    pub(crate) fn has_blocked(&self, id: u64) -> bool {
        (self.slow_flags & SLOW_BLOCKED) != 0 && self.slow.as_deref().is_some_and(|s| s.blocked_meta.contains_key(id))
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn blocked_closed_or_has_trailers(&self, id: u64) -> Option<bool> {
        if (self.slow_flags & SLOW_BLOCKED) == 0 {
            return None;
        }
        self.slow.as_deref()?.blocked_meta.get(id).map(|b| b.q.closed_or_has_trailers(|m| m.fin))
    }
    #[inline(always)]
    pub(crate) const fn has_slow_methods(&self) -> bool {
        (self.slow_flags & SLOW_METHODS) != 0
    }
    #[inline]
    pub(crate) fn request_method(&self, id: u64) -> RequestMethod {
        if (self.slow_flags & SLOW_METHODS) == 0 {
            RequestMethod::Other
        } else {
            self.slow.as_deref().map_or(RequestMethod::Other, |s| s.request_methods.get_or(id, RequestMethod::Other))
        }
    }
    #[inline(always)]
    pub(crate) const fn has_slow_priorities(&self) -> bool {
        (self.slow_flags & SLOW_PRIOS) != 0
    }
    #[inline(always)]
    pub(crate) fn stream_priority(&self, id: u64) -> H3Priority {
        if (self.slow_flags & SLOW_PRIOS) == 0 {
            H3Priority::DEFAULT
        } else {
            self.slow.as_deref().map_or(H3Priority::DEFAULT, |s| s.priorities.get_or(id, H3Priority::DEFAULT))
        }
    }
    #[cold]
    #[inline(never)]
    fn clear_slow_table_cold(&mut self, flag: u8, id: u64) {
        if let Some(s) = self.slow.as_deref_mut() {
            let empty = if flag == SLOW_PRIOS {
                s.priorities.remove(id);
                s.priorities.is_empty()
            } else {
                s.request_methods.remove(id);
                s.request_methods.is_empty()
            };
            if empty {
                self.slow_flags &= !flag;
            }
        }
    }
    #[inline(always)]
    pub(crate) fn clear_priority(&mut self, id: u64) {
        if (self.slow_flags & SLOW_PRIOS) != 0 {
            self.clear_slow_table_cold(SLOW_PRIOS, id);
        }
        if let Some(tb) = self.transport.as_deref_mut() {
            tb.reprioritize(id, H3Priority::DEFAULT);
        }
    }
    #[inline]
    pub(crate) fn register_request_method(&mut self, id: u64, method: RequestMethod, cap: usize) {
        if method == RequestMethod::Other {
            return;
        }
        let is_active = self.has_active(id);
        let s = self.slow_mut();
        s.request_methods.record(id, method, true, is_active, cap);
        if !s.request_methods.is_empty() {
            self.slow_flags |= SLOW_METHODS;
        }
    }
    #[inline(always)]
    pub(crate) fn clear_request_method(&mut self, id: u64) {
        if (self.slow_flags & SLOW_METHODS) != 0 {
            self.clear_slow_table_cold(SLOW_METHODS, id);
        }
    }
    #[inline]
    pub(crate) fn record_priority(&mut self, id: u64, prio: H3Priority, override_existing: bool, cap: usize, qpack_blocked: bool) {
        let is_active = self.has_active(id) || qpack_blocked;
        let s = self.slow_mut();
        s.priorities.record(id, prio, override_existing, is_active, cap);
        if !s.priorities.is_empty() {
            self.slow_flags |= SLOW_PRIOS;
        }
        let effective = if override_existing { prio } else { self.stream_priority(id) };
        if let Some(tb) = self.transport.as_deref_mut() {
            tb.reprioritize(id, effective);
        }
    }
    #[inline(always)]
    fn mark_meta_active(&mut self, id: u64) {
        if (self.slow_flags & (SLOW_PRIOS | SLOW_METHODS)) != 0
            && let Some(s) = self.slow.as_deref_mut()
        {
            if (self.slow_flags & SLOW_PRIOS) != 0 {
                s.priorities.mark_active(id);
            }
            if (self.slow_flags & SLOW_METHODS) != 0 {
                s.request_methods.mark_active(id);
            }
        }
    }
    #[inline(always)]
    fn clear_fast_slot(&mut self, i: usize, id: u64) {
        self.active_mask &= !(1u64 << i);
        self.active_count -= 1;
        if (self.slow_flags & SLOW_DISPLACED) != 0
            && let Some(fast) = self.fast.as_deref()
            && i != Self::slot_idx_mul(id, fast.slot_mul, self.hash_seed)
        {
            self.displaced_count = self.displaced_count.saturating_sub(1);
            if self.displaced_count == 0 {
                self.slow_flags &= !SLOW_DISPLACED;
            }
        }
    }
    #[inline]
    pub(crate) fn insert_new(&mut self, id: u64, state: RequestStreamState) {
        if self.fast.is_none() && self.active_count == 0 && (self.slow_flags & SLOW_STREAMS) == 0 {
            self.single_id = id;
            self.single_state = state;
            self.active_count = 1;
            self.mark_meta_active(id);
            return;
        }
        if self.single_id != NO_SINGLE_ID {
            self.spill_single();
        }
        let seed = self.hash_seed;
        let fast = self.fast_mut();
        let base = Self::slot_idx_mul(id, fast.slot_mul, seed);
        if let Some(i) = self.find_free_slot(base) {
            self.active_mask |= 1u64 << i;
            self.active_count += 1;
            self.fast_mut().slots[i] = (id, state);
            if i != base {
                self.displaced_count += 1;
                self.slow_flags |= SLOW_DISPLACED;
            }
        } else {
            self.insert_overflow(id, state);
        }
        self.mark_meta_active(id);
    }
    #[inline(never)]
    fn try_insert_new_slow(&mut self, id: u64, max_concurrent: usize, expected_body: Option<u64>, max_body: u64) -> Option<Result<(), H3Error>> {
        if (self.slow_flags & SLOW_BLOCKED) != 0 || self.active_count() >= max_concurrent || self.has_active(id) {
            return None;
        }
        let state = match RequestStreamState::new(expected_body, max_body, 0, 0) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        self.insert_new(id, state);
        Some(Ok(()))
    }
    #[inline(always)]
    pub(crate) fn insert_idle_fast(&mut self, id: u64, expected_body: Option<u64>, max_body: u64) -> Result<(), H3Error> {
        let state = RequestStreamState::new(expected_body, max_body, 0, 0)?;
        if let Some(fast) = self.fast.as_deref_mut() {
            let base = Self::slot_idx_mul(id, fast.slot_mul, self.hash_seed);
            fast.slots[base] = (id, state);
            self.active_mask = 1u64 << base;
        } else {
            self.single_id = id;
            self.single_state = state;
        }
        self.active_count = 1;
        self.mark_meta_active(id);
        Ok(())
    }
    #[inline(always)]
    fn find_fast_insert_slot(&self, fast: &FastStreamSlots, id: u64) -> Option<(usize, usize)> {
        let base = Self::slot_idx_mul(id, fast.slot_mul, self.hash_seed);
        let bit = 1u64 << base;
        if (self.active_mask & bit) == 0 {
            if (self.slow_flags & SLOW_DISPLACED) != 0 && (self.active_mask & DISPLACED_PROBE_MASK.rotate_left(base as u32)) != 0 {
                for d in 1..PROBE_LEN {
                    let i = (base + d) & (FAST_STREAMS - 1);
                    if (self.active_mask & (1u64 << i)) != 0 && fast.slots[i].0 == id {
                        return None;
                    }
                }
            }
            return Some((base, base));
        }
        if fast.slots[base].0 == id {
            return None;
        }
        let mut free = usize::MAX;
        for d in 1..PROBE_LEN {
            let i = (base + d) & (FAST_STREAMS - 1);
            if (self.active_mask & (1u64 << i)) == 0 {
                if free == usize::MAX {
                    free = i;
                }
            } else if fast.slots[i].0 == id {
                return None;
            }
        }
        (free != usize::MAX).then_some((base, free))
    }
    #[inline(always)]
    pub(crate) fn try_prepare_new_fast(&self, id: u64, max_concurrent: usize) -> Option<(usize, usize)> {
        if (self.slow_flags & !SLOW_DISPLACED) == 0 && (self.active_count as usize) < max_concurrent {
            if self.active_count == 0 && self.fast.is_none() {
                return Some((usize::MAX, usize::MAX));
            }
            if let Some(fast) = self.fast.as_deref() {
                return self.find_fast_insert_slot(fast, id);
            }
        }
        None
    }
    #[inline(always)]
    pub(crate) fn insert_prepared_fast(&mut self, id: u64, (base, target): (usize, usize), state: RequestStreamState) {
        if target == usize::MAX {
            self.single_id = id;
            self.single_state = state;
            self.active_count = 1;
        } else {
            if let Some(fast) = self.fast.as_deref_mut() {
                fast.slots[target] = (id, state);
            }
            self.active_mask |= 1u64 << target;
            self.active_count += 1;
            if target != base {
                self.displaced_count += 1;
                self.slow_flags |= SLOW_DISPLACED;
            }
        }
    }
    #[inline(always)]
    fn try_insert_new_inline<F: FnOnce() -> Result<RequestStreamState, H3Error>>(&mut self, id: u64, max_concurrent: usize, make_state: F) -> Option<Result<(), H3Error>> {
        let prepared = self.try_prepare_new_fast(id, max_concurrent)?;
        let state = match make_state() {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        self.insert_prepared_fast(id, prepared, state);
        Some(Ok(()))
    }
    #[inline(always)]
    pub(crate) fn try_insert_new_prechecked(&mut self, id: u64, max_concurrent: usize, expected_body: Option<u64>, max_body: u64) -> Option<()> {
        if (self.slow_flags & !SLOW_DISPLACED) == 0 && (self.active_count as usize) < max_concurrent {
            if self.active_count == 0 && self.fast.is_none() {
                self.single_id = id;
                self.single_state = RequestStreamState::from_prechecked(expected_body, max_body);
                self.active_count = 1;
                return Some(());
            }
            if let Some(fast) = self.fast.as_deref_mut() {
                let base = Self::slot_idx_mul(id, fast.slot_mul, self.hash_seed);
                let bit = 1u64 << base;
                if (self.active_mask & bit) == 0 && (self.slow_flags & SLOW_DISPLACED) == 0 {
                    fast.slots[base] = (id, RequestStreamState::from_prechecked(expected_body, max_body));
                    self.active_mask |= bit;
                    self.active_count += 1;
                    return Some(());
                }
            }
        }
        if self.try_insert_new_inline(id, max_concurrent, || Ok(RequestStreamState::from_prechecked(expected_body, max_body))).is_some() {
            return Some(());
        }
        match self.try_insert_new_slow(id, max_concurrent, expected_body, max_body) {
            Some(Ok(())) => Some(()),
            _ => None,
        }
    }
    #[inline(always)]
    pub(crate) fn try_insert_new_fast(&mut self, id: u64, max_concurrent: usize, expected_body: Option<u64>, max_body: u64) -> Option<Result<(), H3Error>> {
        if let Some(res) = self.try_insert_new_inline(id, max_concurrent, || RequestStreamState::new(expected_body, max_body, 0, 0)) {
            return Some(res);
        }
        self.try_insert_new_slow(id, max_concurrent, expected_body, max_body)
    }
    #[inline]
    pub(crate) fn insert(&mut self, id: u64, state: RequestStreamState) {
        if !self.has_active(id)
            && (self.slow_flags & SLOW_BLOCKED) != 0
            && let Some(bm) = self.slow.as_deref_mut().and_then(|s| s.blocked_meta.get_mut(id))
            && bm.counted_unstarted
        {
            bm.counted_unstarted = false;
            self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1);
        }
        if self.single_id == id {
            self.single_state = state;
            self.mark_meta_active(id);
        } else if let Some(i) = self.find_slot(id) {
            self.fast_mut().slots[i].1 = state;
            self.mark_meta_active(id);
        } else if (self.slow_flags & SLOW_STREAMS) != 0 && self.slow.as_deref().is_some_and(|s| s.streams.contains_key(id)) {
            self.insert_overflow(id, state);
            self.mark_meta_active(id);
        } else {
            self.insert_new(id, state);
        }
    }
    #[inline]
    fn finish_or_release_meta(&mut self, id: u64, remove_method: bool, remove_prio: bool, mark_prio_inactive: bool) {
        if (self.slow_flags & (SLOW_METHODS | SLOW_PRIOS)) == 0 {
            return;
        }
        let Some(s) = self.slow.as_deref_mut() else { return };
        if (self.slow_flags & SLOW_METHODS) != 0 {
            if remove_method || s.request_methods.get_or(id, RequestMethod::Other) == RequestMethod::Connect {
                s.request_methods.remove(id);
                if s.request_methods.is_empty() {
                    self.slow_flags &= !SLOW_METHODS;
                }
            } else {
                s.request_methods.mark_inactive(id);
            }
        }
        if (self.slow_flags & SLOW_PRIOS) != 0 {
            if remove_prio {
                s.priorities.remove(id);
                if s.priorities.is_empty() {
                    self.slow_flags &= !SLOW_PRIOS;
                }
            } else if mark_prio_inactive {
                s.priorities.mark_inactive(id);
            }
        }
    }
    #[inline(always)]
    fn release_stream_meta(&mut self, id: u64, role: H3Role, qpack_blocked: bool) {
        let is_client = role == H3Role::Client;
        self.finish_or_release_meta(id, is_client, is_client, !qpack_blocked);
    }
    #[inline(always)]
    fn finish_server_meta(&mut self, id: u64, is_err: bool) {
        self.finish_or_release_meta(id, is_err, false, true);
    }
    #[inline(always)]
    const fn check_fin_body(st: RequestStreamState, data_len: usize) -> Result<(), H3Error> {
        let n = data_len as u64;
        if (st.flags & ST_HAS_CL) != 0 {
            if n == st.body_remaining {
                Ok(())
            } else {
                Err(H3Error::ContentLengthMismatch)
            }
        } else if n <= st.body_remaining {
            Ok(())
        } else {
            Err(H3Error::BodyTooLarge)
        }
    }
    #[inline]
    fn take_stream_if(&mut self, id: u64, pred: impl FnOnce(RequestStreamState) -> bool) -> Option<RequestStreamState> {
        if self.single_id == id {
            let st = self.single_state;
            if !pred(st) {
                return None;
            }
            self.single_id = NO_SINGLE_ID;
            self.active_count = 0;
            return Some(st);
        }
        if let Some(i) = self.find_slot(id) {
            let st = self.fast.as_deref()?.slots[i].1;
            if !pred(st) {
                return None;
            }
            self.clear_fast_slot(i, id);
            return Some(st);
        }
        if (self.slow_flags & SLOW_STREAMS) == 0 {
            return None;
        }
        let s = self.slow.as_deref_mut()?;
        let st = *s.streams.get(id)?;
        if !pred(st) {
            return None;
        }
        s.streams.remove(id);
        if s.streams.is_empty() {
            self.slow_flags &= !SLOW_STREAMS;
        }
        Some(st)
    }
    #[inline(never)]
    fn finish_fast_data_server_slow(&mut self, id: u64, data_len: usize) -> Option<Result<(), H3Error>> {
        const SLOW_DISALLOW: u8 = ST_TRAILERS_RECV | ST_TRAILERS_PEND | ST_AWAIT_FINAL | ST_CONNECT | ST_WT_CLOSED;
        let st = self.take_stream_if(id, |st| (st.flags & SLOW_DISALLOW) == 0)?;
        let res = Self::check_fin_body(st, data_len);
        self.finish_server_meta(id, res.is_err());
        Some(res)
    }
    #[inline(always)]
    pub(crate) fn finish_fast_data_server(&mut self, id: u64, data_len: usize) -> Option<Result<(), H3Error>> {
        if (self.slow_flags & (SLOW_PRIOS | SLOW_METHODS)) == 0 {
            if self.single_id == id {
                let st = self.single_state;
                if (st.flags & !ST_HAS_CL) != 0 {
                    return None;
                }
                self.single_id = NO_SINGLE_ID;
                self.active_count = 0;
                return Some(Self::check_fin_body(st, data_len));
            }
            if let Some(fast) = self.fast.as_deref()
                && self.active_mask != 0
            {
                let base = Self::slot_idx_mul(id, fast.slot_mul, self.hash_seed);
                let bit = 1u64 << base;
                if (self.active_mask & bit) != 0 {
                    let (sid, st) = fast.slots[base];
                    if sid == id {
                        if (st.flags & !ST_HAS_CL) != 0 {
                            return None;
                        }
                        self.active_mask &= !bit;
                        self.active_count -= 1;
                        return Some(Self::check_fin_body(st, data_len));
                    }
                }
                if (self.slow_flags & SLOW_DISPLACED) != 0 && (self.active_mask & DISPLACED_PROBE_MASK.rotate_left(base as u32)) != 0 {
                    for d in 1..PROBE_LEN {
                        let i = (base + d) & (FAST_STREAMS - 1);
                        let ibit = 1u64 << i;
                        if (self.active_mask & ibit) != 0 {
                            let (sid, st) = fast.slots[i];
                            if sid == id {
                                if (st.flags & !ST_HAS_CL) != 0 {
                                    return None;
                                }
                                self.active_mask &= !ibit;
                                self.active_count -= 1;
                                if self.active_mask == 0 {
                                    self.displaced_count = 0;
                                    self.slow_flags &= !SLOW_DISPLACED;
                                }
                                return Some(Self::check_fin_body(st, data_len));
                            }
                        }
                    }
                }
            }
            if self.slow_flags == 0 {
                return None;
            }
        }
        self.finish_fast_data_server_slow(id, data_len)
    }
    #[inline]
    pub(crate) fn remove(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Option<RequestStreamState> {
        let removed = self.take_stream_if(id, |_| true);
        self.release_stream_meta(id, role, qpack_blocked);
        removed
    }
    #[inline]
    pub(crate) fn push_blocked(&mut self, id: u64, meta: BlockedStreamMeta) {
        let is_trl = meta.kind == BlockedKind::Trailers;
        if let Some(bm) = self.slow.as_deref_mut().and_then(|s| s.blocked_meta.get_mut(id)) {
            bm.q.push(meta, is_trl);
            return;
        }
        let counted_unstarted = self.get(id).is_none();
        if counted_unstarted {
            self.blocked_unstarted += 1;
        }
        let mut q = BlockedQueue::default();
        q.push(meta, is_trl);
        self.slow_mut().blocked_meta.insert(id, BlockedMetaQueue { q, counted_unstarted });
        self.slow_flags |= SLOW_BLOCKED;
        self.mark_meta_active(id);
    }
    #[inline]
    pub(crate) fn remove_blocked(&mut self, id: u64, qpack_blocked: bool) {
        if (self.slow_flags & SLOW_BLOCKED) != 0
            && let Some(bm) = self.slow.as_deref_mut().and_then(|s| {
                let bm = s.blocked_meta.remove(id);
                if s.blocked_meta.is_empty() {
                    self.slow_flags &= !SLOW_BLOCKED;
                }
                bm
            })
        {
            if bm.counted_unstarted {
                self.blocked_unstarted = self.blocked_unstarted.saturating_sub(1);
            };
            if (self.slow_flags & SLOW_PRIOS) != 0
                && self.get(id).is_none()
                && !qpack_blocked
                && let Some(s) = self.slow.as_deref_mut()
            {
                s.priorities.mark_inactive(id);
            }
        }
    }
    #[inline]
    pub(crate) fn pop_blocked(&mut self, id: u64, qpack_blocked: bool) -> Option<BlockedStreamMeta> {
        let (meta, empty) = {
            let bm = self.slow.as_deref_mut()?.blocked_meta.get_mut(id)?;
            (bm.q.pop(|m| m.kind == BlockedKind::Trailers), bm.q.is_empty())
        };
        if empty {
            self.remove_blocked(id, qpack_blocked);
        }
        meta
    }
    #[inline]
    pub(crate) fn finish_stream(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Result<(), H3Error> {
        if (self.slow_flags & SLOW_BLOCKED) != 0
            && let Some(bm) = self.slow.as_deref_mut().and_then(|s| s.blocked_meta.get_mut(id))
            && let Some(last) = bm.q.back_mut()
        {
            last.fin = true;
            return Ok(());
        } else if let Some(entry) = self.remove(id, role, qpack_blocked) {
            bail_if!((entry.flags & ST_AWAIT_FINAL) != 0, H3Error::FrameUnexpected);
            entry.finish_body()?;
        }
        Ok(())
    }
    #[inline]
    pub(crate) fn abort_stream(&mut self, id: u64, role: H3Role, qpack: &mut QpackDecoder) -> bool {
        let cancelled = qpack.cancel_stream(id);
        self.remove(id, role, false);
        self.clear_request_method(id);
        self.clear_priority(id);
        self.remove_blocked(id, false);
        if let Some(tb) = self.transport.as_deref_mut() {
            let _ = tb.remove_in(id);
        }
        cancelled || qpack.dynamic_table().capacity() > 0 || qpack.dynamic_table().insert_count() > 0
    }
}

/// Sans-IO O(1) RFC 9218 §9 HTTP/3 priority scheduler backed by a reusable slab and intrusive urgency buckets (`0..=7`).
///
/// Non-incremental streams (`incremental == false`) are scheduled FIFO within their urgency bucket, while incremental
/// streams (`incremental == true`) rotate round-robin on each [`Self::next_stream`] selection.
///
/// ```
/// use marbhttp_h3::{H3Priority, H3PriorityScheduler};
/// let mut sched = H3PriorityScheduler::with_seed(0x9e37_79b9);
/// sched.push(0, H3Priority { urgency: 5, incremental: false });
/// sched.push(4, H3Priority { urgency: 1, incremental: true });
/// sched.push(8, H3Priority { urgency: 1, incremental: true });
/// assert_eq!(sched.next_stream(), Some((4, H3Priority { urgency: 1, incremental: true })));
/// assert_eq!(sched.next_stream(), Some((8, H3Priority { urgency: 1, incremental: true })));
/// assert_eq!(sched.next_stream(), Some((4, H3Priority { urgency: 1, incremental: true })));
/// ```
#[derive(Clone, Debug)]
pub struct H3PriorityScheduler {
    inner: SlabPriorityScheduler<u64>,
}

impl Default for H3PriorityScheduler {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl H3PriorityScheduler {
    #[doc = "Creates an empty [`H3PriorityScheduler`] using the default HashDoS seed."]
    #[inline]
    pub fn new() -> Self {
        Self::with_seed(crate::default_hash_seed())
    }
    #[doc = "Creates an empty [`H3PriorityScheduler`] with a caller-supplied 64-bit hash seed for `no_std` collision resistance."]
    #[inline]
    pub const fn with_seed(seed: u64) -> Self {
        Self { inner: SlabPriorityScheduler::with_seed(seed) }
    }
    #[doc = "Returns `true` if no streams are currently tracked (active or blocked)."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
    #[doc = "Returns the total number of tracked streams (active plus blocked)."]
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.inner.len()
    }
    #[doc = "Returns the number of currently active (non-blocked) schedulable streams."]
    #[inline(always)]
    pub fn active_len(&self) -> usize {
        self.inner.active_len()
    }
    #[doc = "Returns `true` if `stream_id` is currently tracked by this scheduler."]
    #[inline(always)]
    pub fn contains(&self, stream_id: u64) -> bool {
        self.inner.contains(stream_id)
    }
    #[doc = "Queues or reprioritizes `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1) with zero stale entries."]
    #[inline]
    pub fn push(&mut self, stream_id: u64, priority: H3Priority) {
        self.inner.push(stream_id, priority);
    }
    #[doc = "Queues or reprioritizes `stream_id` using its current RFC 9218 priority from `conn`."]
    #[inline]
    pub fn push_from_connection(&mut self, stream_id: u64, conn: &crate::conn::H3Connection) {
        self.inner.push(stream_id, conn.stream_priority(stream_id));
    }
    #[doc = "Updates an already-tracked `stream_id`'s bucket when its RFC 9218 [`H3Priority`] changes in O(1); untracked or removed streams are ignored."]
    #[inline]
    pub fn reprioritize(&mut self, stream_id: u64, priority: H3Priority) {
        let _ = self.inner.reprioritize(stream_id, priority);
    }
    #[doc = "Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse, returning `true` if present."]
    #[inline]
    pub fn remove(&mut self, stream_id: u64) -> bool {
        self.inner.remove(stream_id)
    }
    #[doc = "Unlinks flow-control-blocked `stream_id` from active urgency queues in O(1) until [`Self::on_stream_writable`] is called."]
    #[inline]
    pub fn on_stream_blocked(&mut self, stream_id: u64) {
        let _ = self.inner.mark_blocked(stream_id);
    }
    #[doc = "Re-links a previously blocked `stream_id` into its urgency queue in O(1) when QUIC stream capacity becomes available."]
    #[inline]
    pub fn on_stream_writable(&mut self, stream_id: u64) {
        let _ = self.inner.mark_unblocked(stream_id);
    }
    #[doc = "Peeks the highest-urgency active `(stream_id, H3Priority)` without rotating incremental buckets."]
    #[inline]
    pub fn peek_next(&self) -> Option<(u64, H3Priority)> {
        let sid = self.inner.peek_next()?;
        Some((sid, self.inner.priority(sid)?))
    }
    #[doc = "Selects the next active `(stream_id, H3Priority)` in O(1), rotating incremental streams round-robin and keeping non-incremental streams FIFO."]
    #[inline]
    pub fn next_stream(&mut self) -> Option<(u64, H3Priority)> {
        let sid = self.inner.next_stream()?;
        Some((sid, self.inner.priority(sid)?))
    }
    #[doc = "Removes all tracked streams while retaining allocated slab capacity."]
    #[inline]
    pub fn clear(&mut self) {
        self.inner.clear();
    }
}
