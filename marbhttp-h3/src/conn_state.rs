//! Cohesive internal state registries for [`crate::conn::H3Connection`]: [`PriorityTable`] and [`StreamRegistry`].

use crate::{
    conn::{H3Role, PeerSettings},
    error::H3Error,
    frame::{CapsuleReader, H3Priority, H3Setting},
    qpack::{QpackDecoder, QpackDecoderInstruction},
    quic::EncryptionLevel,
    validate::RequestMethod,
};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use marbhttp_header_secure::binary_http::{BoundedIdSet, IntMap, IntSet, IntrusiveLink, IntrusiveList, UrgencyBuckets};

#[derive(Clone, Debug, Default)]
pub(crate) struct CursorBuf {
    buf: Vec<u8>,
    head: usize,
}
impl CursorBuf {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self { buf: Vec::new(), head: 0 }
    }
    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.buf.len() - self.head
    }
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.head >= self.buf.len()
    }
    #[inline(always)]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[self.head..]
    }
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.buf.clear();
        self.head = 0;
    }
    #[inline]
    pub(crate) fn compact(&mut self) {
        if self.head > 0 {
            let rem = self.buf.len() - self.head;
            self.buf.copy_within(self.head.., 0);
            self.buf.truncate(rem);
            self.head = 0;
        }
    }
    #[inline]
    pub(crate) fn compact_for(&mut self, extra: usize, max_buf: usize) {
        if self.head > 0 && self.buf.len().saturating_add(extra) > max_buf {
            self.compact();
        }
    }
    #[inline]
    pub(crate) fn extend_from_slice(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
    #[inline]
    pub(crate) fn append(&mut self, data: &[u8], max_buf: usize) -> Result<(), H3Error> {
        bail_if!(self.len().saturating_add(data.len()) > max_buf, H3Error::FrameTooLarge);
        self.compact_for(data.len(), max_buf);
        self.buf.extend_from_slice(data);
        Ok(())
    }
    #[inline]
    pub(crate) fn vec_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
    #[inline]
    pub(crate) fn take_vec(&mut self) -> Vec<u8> {
        let head = self.head;
        self.head = 0;
        if head == 0 {
            core::mem::take(&mut self.buf)
        } else {
            let out = self.buf[head..].to_vec();
            self.buf.clear();
            out
        }
    }
    #[inline]
    pub(crate) fn consume(&mut self, n: usize) {
        let rem = self.len();
        if n >= rem {
            self.clear();
        } else if n > 0 {
            self.head += n;
            if self.head >= 4096 && self.head.saturating_mul(2) >= self.buf.len() {
                self.compact();
            }
        }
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
    pub(crate) const fn from_limits(local_max_data: u64, local_max_streams_bidi: u64, local_max_streams_uni: u64, peer_max_data: u64, peer_max_streams_bidi: u64, peer_max_streams_uni: u64) -> Self {
        let local_mask = ((local_max_data > 0) as u8) | (((local_max_streams_bidi > 0) as u8) << 1) | (((local_max_streams_uni > 0) as u8) << 2);
        let peer_mask = ((peer_max_data > 0) as u8) | (((peer_max_streams_bidi > 0) as u8) << 1) | (((peer_max_streams_uni > 0) as u8) << 2);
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
    #[inline]
    pub(crate) fn update_limit(&mut self, is_local: bool, metric: WtFcMetric, val: u64) {
        let (target, mask, flag) = match (is_local, metric) {
            (true, WtFcMetric::Data) => (&mut self.local_max_data, &mut self.local_mask, &mut self.enforced_local),
            (true, WtFcMetric::Bidi) => (&mut self.local_max_streams_bidi, &mut self.local_mask, &mut self.enforced_local),
            (true, WtFcMetric::Uni) => (&mut self.local_max_streams_uni, &mut self.local_mask, &mut self.enforced_local),
            (false, WtFcMetric::Data) => (&mut self.peer_max_data, &mut self.peer_mask, &mut self.enforced_peer),
            (false, WtFcMetric::Bidi) => (&mut self.peer_max_streams_bidi, &mut self.peer_mask, &mut self.enforced_peer),
            (false, WtFcMetric::Uni) => (&mut self.peer_max_streams_uni, &mut self.peer_mask, &mut self.enforced_peer),
        };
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
        let (enforced, cur, max) = self.slot(is_local, metric);
        let next = Self::check_limit(enforced, cur, add, max, metric.err(is_local))?;
        let dst = match (is_local, metric) {
            (true, WtFcMetric::Data) => &mut self.local_data_recv,
            (true, WtFcMetric::Bidi) => &mut self.local_streams_bidi_recv,
            (true, WtFcMetric::Uni) => &mut self.local_streams_uni_recv,
            (false, WtFcMetric::Data) => &mut self.peer_data_sent,
            (false, WtFcMetric::Bidi) => &mut self.peer_streams_bidi_sent,
            (false, WtFcMetric::Uni) => &mut self.peer_streams_uni_sent,
        };
        *dst = next;
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ExtConnState {
    pub(crate) zero_rtt_peer_settings: Option<PeerSettings>,
    pub(crate) peer_max_push_id: Option<u64>,
    pub(crate) local_max_push_id: Option<u64>,
    pub(crate) max_received_push_id_plus1: u64,
    pub(crate) promised_pushes: BoundedIdSet,
    pub(crate) cancelled_pushes: BoundedIdSet,
    pub(crate) opened_push_ids: BoundedIdSet,
    pub(crate) push_streams: IntMap<PushStreamState>,
    pub(crate) push_id_to_stream: IntMap<u64>,
    pub(crate) cancelled_push_stream: Option<u64>,
    pub(crate) blocked_push_meta: IntMap<BlockedQueue<BlockedPushMeta>>,
    pub(crate) push_priorities: PriorityTable,
    pub(crate) push_methods: MethodTable,
    pub(crate) wt_sessions: IntSet,
    pub(crate) wt_pending_client_sessions: IntSet,
    pub(crate) wt_pending_server_sessions: IntSet,
    pub(crate) ext_connect_pending: IntSet,
    pub(crate) wt_draining_sessions: IntSet,
    pub(crate) wt_closed_sessions: BoundedIdSet,
    pub(crate) wt_flow_control: IntMap<WtFlowControlState>,
    pub(crate) capsule_readers: IntMap<CapsuleReader>,
    pub(crate) capsule_buffered_bytes: usize,
    pub(crate) wt_uni_streams: IntMap<u64>,
    pub(crate) wt_out_uni_streams: IntMap<u64>,
    pub(crate) wt_bidi_streams: IntMap<u64>,
    pub(crate) wt_session_children: IntMap<IntMap<()>>,
    pub(crate) wt_aborted_children: Vec<(u64, bool, bool)>,
    pub(crate) custom_settings: Vec<H3Setting>,
    pub(crate) unknown_peer_settings: Vec<H3Setting>,
    pub(crate) extension_frame_types: IntSet,
    hash_seed: u64,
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
            peer_max_push_id: None,
            local_max_push_id: None,
            max_received_push_id_plus1: 0,
            promised_pushes: BoundedIdSet::with_seed(seed),
            cancelled_pushes: BoundedIdSet::with_seed(seed),
            opened_push_ids: BoundedIdSet::with_seed(seed),
            push_streams: IntMap::with_seed(seed),
            push_id_to_stream: IntMap::with_seed(seed),
            cancelled_push_stream: None,
            blocked_push_meta: IntMap::with_seed(seed),
            push_priorities: PriorityTable::with_seed(seed),
            push_methods: MethodTable::with_seed(seed),
            wt_sessions: IntSet::with_seed(seed),
            wt_pending_client_sessions: IntSet::with_seed(seed),
            wt_pending_server_sessions: IntSet::with_seed(seed),
            ext_connect_pending: IntSet::with_seed(seed),
            wt_draining_sessions: IntSet::with_seed(seed),
            wt_closed_sessions: BoundedIdSet::with_seed(seed),
            wt_flow_control: IntMap::with_seed(seed),
            capsule_readers: IntMap::with_seed(seed),
            capsule_buffered_bytes: 0,
            wt_uni_streams: IntMap::with_seed(seed),
            wt_out_uni_streams: IntMap::with_seed(seed),
            wt_bidi_streams: IntMap::with_seed(seed),
            wt_session_children: IntMap::with_seed(seed),
            wt_aborted_children: Vec::new(),
            custom_settings: Vec::new(),
            unknown_peer_settings: Vec::new(),
            extension_frame_types: IntSet::with_seed(seed),
            hash_seed: seed,
        }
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
        self.wt_sessions.remove(session_id);
        self.wt_pending_client_sessions.remove(session_id);
        self.wt_pending_server_sessions.remove(session_id);
        self.wt_draining_sessions.remove(session_id);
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
struct InactiveEntry<T> {
    val: T,
    in_inactive: bool,
    link: IntrusiveLink<u64>,
}
#[derive(Clone, Debug)]
pub(crate) struct InactiveLruTable<T> {
    entries: IntMap<InactiveEntry<T>>,
    inactive: IntrusiveList<u64>,
}
impl<T> Default for InactiveLruTable<T> {
    #[inline]
    fn default() -> Self {
        Self::with_seed(crate::default_hash_seed())
    }
}
impl<T> InactiveLruTable<T> {
    #[inline]
    pub(crate) const fn with_seed(seed: u64) -> Self {
        Self { entries: IntMap::with_seed(seed), inactive: IntrusiveList::EMPTY }
    }
}
impl<T: Copy> InactiveLruTable<T> {
    #[inline]
    fn link_mut(m: &mut IntMap<InactiveEntry<T>>, k: u64) -> Option<&mut IntrusiveLink<u64>> {
        m.get_mut(k).map(|e| &mut e.link)
    }
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[inline]
    pub(crate) fn get_or(&self, id: u64, default: T) -> T {
        self.entries.get(id).map_or(default, |e| e.val)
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
        if let Some(link) = (!self.entries.is_empty())
            .then(|| {
                self.entries.get_mut(id).and_then(|e| {
                    e.in_inactive.then(|| {
                        e.in_inactive = false;
                        core::mem::replace(&mut e.link, IntrusiveLink::EMPTY)
                    })
                })
            })
            .flatten()
        {
            self.inactive.unlink_links(link, &mut self.entries, Self::link_mut);
        }
    }
    #[inline]
    pub(crate) fn remove(&mut self, id: u64) {
        if !self.entries.is_empty()
            && let Some(e) = self.entries.remove(id)
            && e.in_inactive
        {
            self.inactive.unlink_links(e.link, &mut self.entries, Self::link_mut);
        }
    }
    #[inline]
    pub(crate) fn record(&mut self, id: u64, val: T, override_existing: bool, is_active: bool, cap: usize) {
        if let Some(e) = self.entries.get_mut(id) {
            if override_existing {
                e.val = val;
            }
            return;
        }
        if self.entries.len() >= cap {
            let Some(evict_id) = self.inactive.head() else { return };
            self.remove(evict_id);
        }
        self.entries.insert(id, InactiveEntry { val, in_inactive: false, link: IntrusiveLink::EMPTY });
        if !is_active {
            self.mark_inactive(id);
        }
    }
}
pub(crate) type PriorityTable = InactiveLruTable<H3Priority>;
pub(crate) type MethodTable = InactiveLruTable<RequestMethod>;

const FAST_STREAMS: usize = 32;
const PROBE_LEN: usize = 4;
const SLOW_STREAMS: u8 = 1;
const SLOW_BLOCKED: u8 = 2;
const SLOW_PRIOS: u8 = 4;
const SLOW_DISPLACED: u8 = 8;
const SLOW_METHODS: u8 = 16;
const EMPTY_REQ_STATE: RequestStreamState = RequestStreamState { body_remaining: 0, informational_count: 0, flags: 0 };

#[derive(Clone, Debug)]
struct FastStreamSlots {
    ids: [u64; FAST_STREAMS],
    states: [RequestStreamState; FAST_STREAMS],
}
impl FastStreamSlots {
    #[cold]
    #[inline(never)]
    fn alloc_boxed() -> Box<Self> {
        Box::new(Self { ids: [0; FAST_STREAMS], states: [EMPTY_REQ_STATE; FAST_STREAMS] })
    }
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
    fn with_seed(seed: u64) -> Self {
        Self { streams: IntMap::with_seed(seed), blocked_meta: IntMap::with_seed(seed), priorities: PriorityTable::with_seed(seed), request_methods: MethodTable::with_seed(seed) }
    }
}

#[repr(C)]
#[derive(Clone, Debug)]
pub(crate) struct StreamRegistry {
    active_mask: u32,
    slow_flags: u8,
    displaced_count: u8,
    fast: Option<Box<FastStreamSlots>>,
    slow: Option<Box<SlowStreamMaps>>,
    blocked_unstarted: usize,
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
        Self { active_mask: 0, slow_flags: 0, displaced_count: 0, fast: None, slow: None, blocked_unstarted: 0, hash_seed: seed }
    }
    #[inline(always)]
    fn fast_mut(&mut self) -> &mut FastStreamSlots {
        self.fast.get_or_insert_with(FastStreamSlots::alloc_boxed)
    }
    #[cold]
    #[inline(never)]
    fn alloc_slow(&mut self) -> &mut SlowStreamMaps {
        let seed = self.hash_seed;
        self.slow.insert(Box::new(SlowStreamMaps::with_seed(seed)))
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
        let fast = self.active_mask.count_ones() as usize;
        if (self.slow_flags & SLOW_STREAMS) == 0 {
            fast
        } else {
            self.slow.as_deref().map_or(0, |s| s.streams.len()) + fast
        }
    }
    #[inline(always)]
    pub(crate) const fn is_idle(&self) -> bool {
        self.active_mask == 0 && (self.slow_flags & (SLOW_STREAMS | SLOW_BLOCKED)) == 0
    }
    #[inline(always)]
    pub(crate) const fn blocked_unstarted_count(&self) -> usize {
        self.blocked_unstarted
    }
    #[inline(always)]
    const fn slot_idx(id: u64) -> usize {
        ((id >> 2) as usize) & (FAST_STREAMS - 1)
    }
    #[inline(always)]
    fn find_slot(&self, id: u64) -> Option<usize> {
        let mask = self.active_mask;
        if mask == 0 {
            return None;
        }
        let fast = self.fast.as_deref()?;
        let base = Self::slot_idx(id);
        if (mask & (1u32 << base)) != 0 && fast.ids[base] == id {
            return Some(base);
        }
        if (self.slow_flags & SLOW_DISPLACED) != 0 && (mask & 0x0eu32.rotate_left(base as u32)) != 0 {
            for d in 1..PROBE_LEN {
                let i = (base + d) & (FAST_STREAMS - 1);
                if (mask & (1u32 << i)) != 0 && fast.ids[i] == id {
                    return Some(i);
                }
            }
        }
        None
    }
    #[inline(always)]
    fn find_free_slot(&self, base: usize) -> Option<usize> {
        let mask = self.active_mask;
        if (mask & (1u32 << base)) == 0 {
            return Some(base);
        }
        for d in 1..PROBE_LEN {
            let i = (base + d) & (FAST_STREAMS - 1);
            if (mask & (1u32 << i)) == 0 {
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
    #[inline(always)]
    pub(crate) fn get(&self, id: u64) -> Option<&RequestStreamState> {
        if let Some(i) = self.find_slot(id) {
            self.fast.as_deref().map(|f| &f.states[i])
        } else if (self.slow_flags & SLOW_STREAMS) == 0 {
            None
        } else {
            self.slow.as_deref().and_then(|s| s.streams.get(id))
        }
    }
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, id: u64) -> Option<&mut RequestStreamState> {
        if let Some(i) = self.find_slot(id) {
            self.fast.as_deref_mut().map(|f| &mut f.states[i])
        } else if (self.slow_flags & SLOW_STREAMS) == 0 {
            None
        } else {
            self.slow.as_deref_mut().and_then(|s| s.streams.get_mut(id))
        }
    }
    #[inline(always)]
    pub(crate) fn has_active(&self, id: u64) -> bool {
        self.find_slot(id).is_some() || ((self.slow_flags & SLOW_STREAMS) != 0 && self.slow.as_deref().is_some_and(|s| s.streams.contains_key(id)))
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
    #[inline]
    pub(crate) fn request_method(&self, id: u64) -> RequestMethod {
        if (self.slow_flags & SLOW_METHODS) == 0 {
            RequestMethod::Other
        } else {
            self.slow.as_deref().map_or(RequestMethod::Other, |s| s.request_methods.get_or(id, RequestMethod::Other))
        }
    }
    #[inline]
    pub(crate) fn stream_priority(&self, id: u64) -> H3Priority {
        if (self.slow_flags & SLOW_PRIOS) == 0 {
            H3Priority::DEFAULT
        } else {
            self.slow.as_deref().map_or(H3Priority::DEFAULT, |s| s.priorities.get_or(id, H3Priority::DEFAULT))
        }
    }
    #[inline]
    pub(crate) fn clear_priority(&mut self, id: u64) {
        if (self.slow_flags & SLOW_PRIOS) != 0
            && let Some(s) = self.slow.as_deref_mut()
        {
            s.priorities.remove(id);
            if s.priorities.is_empty() {
                self.slow_flags &= !SLOW_PRIOS;
            }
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
    #[inline]
    pub(crate) fn clear_request_method(&mut self, id: u64) {
        if (self.slow_flags & SLOW_METHODS) != 0
            && let Some(s) = self.slow.as_deref_mut()
        {
            s.request_methods.remove(id);
            if s.request_methods.is_empty() {
                self.slow_flags &= !SLOW_METHODS;
            }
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
        self.active_mask &= !(1u32 << i);
        if i != Self::slot_idx(id) {
            self.displaced_count = self.displaced_count.saturating_sub(1);
            if self.displaced_count == 0 {
                self.slow_flags &= !SLOW_DISPLACED;
            }
        }
    }
    #[inline(always)]
    pub(crate) fn insert_new(&mut self, id: u64, state: RequestStreamState) {
        let base = Self::slot_idx(id);
        if let Some(i) = self.find_free_slot(base) {
            self.active_mask |= 1u32 << i;
            let fast = self.fast_mut();
            fast.ids[i] = id;
            fast.states[i] = state;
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
        if (self.slow_flags & SLOW_BLOCKED) != 0 {
            return None;
        }
        if self.active_count() >= max_concurrent || self.has_active(id) {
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
    pub(crate) fn try_insert_new_fast(&mut self, id: u64, max_concurrent: usize, expected_body: Option<u64>, max_body: u64) -> Option<Result<(), H3Error>> {
        if self.slow_flags == 0 {
            let base = Self::slot_idx(id);
            let bit = 1u32 << base;
            if (self.active_mask & bit) == 0 {
                if max_concurrent < FAST_STREAMS && (self.active_mask.count_ones() as usize) >= max_concurrent {
                    return None;
                }
                let state = match RequestStreamState::new(expected_body, max_body, 0, 0) {
                    Ok(s) => s,
                    Err(e) => return Some(Err(e)),
                };
                self.active_mask |= bit;
                let fast = self.fast_mut();
                fast.ids[base] = id;
                fast.states[base] = state;
                return Some(Ok(()));
            }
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
        };
        let base = Self::slot_idx(id);
        if let Some(i) = self.find_slot(id) {
            self.fast_mut().states[i] = state;
        } else if ((self.slow_flags & SLOW_STREAMS) == 0 || !self.slow.as_deref().is_some_and(|s| s.streams.contains_key(id)))
            && let Some(i) = self.find_free_slot(base)
        {
            self.active_mask |= 1u32 << i;
            let fast = self.fast_mut();
            fast.ids[i] = id;
            fast.states[i] = state;
            if i != base {
                self.displaced_count += 1;
                self.slow_flags |= SLOW_DISPLACED;
            }
        } else {
            self.insert_overflow(id, state);
        };
        self.mark_meta_active(id);
    }
    #[inline(always)]
    fn release_stream_meta(&mut self, id: u64, role: H3Role, qpack_blocked: bool) {
        if (self.slow_flags & (SLOW_METHODS | SLOW_PRIOS)) == 0 {
            return;
        }
        let Some(s) = self.slow.as_deref_mut() else { return };
        if (self.slow_flags & SLOW_METHODS) != 0 {
            if role == H3Role::Client || s.request_methods.get_or(id, RequestMethod::Other) == RequestMethod::Connect {
                s.request_methods.remove(id);
                if s.request_methods.is_empty() {
                    self.slow_flags &= !SLOW_METHODS;
                }
            } else {
                s.request_methods.mark_inactive(id);
            }
        }
        if (self.slow_flags & SLOW_PRIOS) != 0 {
            if role == H3Role::Client {
                s.priorities.remove(id);
                if s.priorities.is_empty() {
                    self.slow_flags &= !SLOW_PRIOS;
                }
            } else if !qpack_blocked {
                s.priorities.mark_inactive(id);
            }
        }
    }
    #[inline(always)]
    fn finish_server_meta(&mut self, id: u64, is_err: bool) {
        if (self.slow_flags & (SLOW_PRIOS | SLOW_METHODS)) != 0
            && let Some(s) = self.slow.as_deref_mut()
        {
            if (self.slow_flags & SLOW_PRIOS) != 0 {
                s.priorities.mark_inactive(id);
            }
            if (self.slow_flags & SLOW_METHODS) != 0 {
                if is_err || s.request_methods.get_or(id, RequestMethod::Other) == RequestMethod::Connect {
                    s.request_methods.remove(id);
                    if s.request_methods.is_empty() {
                        self.slow_flags &= !SLOW_METHODS;
                    }
                } else {
                    s.request_methods.mark_inactive(id);
                }
            }
        }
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
    #[inline(never)]
    fn finish_fast_data_server_slow(&mut self, id: u64, data_len: usize) -> Option<Result<(), H3Error>> {
        const SLOW_DISALLOW: u8 = ST_TRAILERS_RECV | ST_TRAILERS_PEND | ST_AWAIT_FINAL | ST_CONNECT | ST_WT_CLOSED;
        let st = if let Some(i) = self.find_slot(id) {
            let st = self.fast.as_deref()?.states[i];
            if (st.flags & SLOW_DISALLOW) != 0 {
                return None;
            }
            self.clear_fast_slot(i, id);
            st
        } else if (self.slow_flags & SLOW_STREAMS) != 0 {
            let s = self.slow.as_deref_mut()?;
            let st = *s.streams.get(id)?;
            if (st.flags & SLOW_DISALLOW) != 0 {
                return None;
            }
            s.streams.remove(id);
            if s.streams.is_empty() {
                self.slow_flags &= !SLOW_STREAMS;
            }
            st
        } else {
            return None;
        };
        let res = Self::check_fin_body(st, data_len);
        self.finish_server_meta(id, res.is_err());
        Some(res)
    }
    #[inline(always)]
    pub(crate) fn finish_fast_data_server(&mut self, id: u64, data_len: usize) -> Option<Result<(), H3Error>> {
        if self.slow_flags == 0 {
            let base = Self::slot_idx(id);
            let bit = 1u32 << base;
            if (self.active_mask & bit) != 0
                && let Some(fast) = self.fast.as_deref()
                && fast.ids[base] == id
            {
                let st = fast.states[base];
                if (st.flags & (ST_TRAILERS_RECV | ST_TRAILERS_PEND | ST_AWAIT_FINAL | ST_CONNECT | ST_WT_CLOSED)) != 0 {
                    return None;
                }
                self.active_mask &= !bit;
                return Some(Self::check_fin_body(st, data_len));
            }
            return None;
        }
        self.finish_fast_data_server_slow(id, data_len)
    }
    #[inline]
    pub(crate) fn remove(&mut self, id: u64, role: H3Role, qpack_blocked: bool) -> Option<RequestStreamState> {
        let removed = if let Some(i) = self.find_slot(id) {
            self.clear_fast_slot(i, id);
            self.fast.as_deref().map(|f| f.states[i])
        } else if (self.slow_flags & SLOW_STREAMS) == 0 {
            None
        } else {
            self.slow.as_deref_mut().and_then(|s| {
                let r = s.streams.remove(id);
                if s.streams.is_empty() {
                    self.slow_flags &= !SLOW_STREAMS;
                }
                r
            })
        };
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
    pub(crate) fn abort_stream(&mut self, id: u64, role: H3Role, qpack: &mut QpackDecoder, decoder_out: &mut CursorBuf, max_decoder_buf: usize) -> bool {
        let cancelled = qpack.cancel_stream(id);
        self.remove(id, role, false);
        self.clear_request_method(id);
        self.clear_priority(id);
        self.remove_blocked(id, false);
        if cancelled || qpack.dynamic_table().capacity() > 0 || qpack.dynamic_table().insert_count() > 0 {
            crate::conn::push_decoder_inst_bounded(QpackDecoderInstruction::StreamCancellation(id), decoder_out, max_decoder_buf);
            return true;
        }
        false
    }
}

const SCHED_SLOT_NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct SchedNode {
    sid: u64,
    link: IntrusiveLink<u32>,
    urgency: u8,
    incremental: bool,
    blocked: bool,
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
    nodes: Vec<SchedNode>,
    free_head: u32,
    buckets: UrgencyBuckets<u32>,
    blocked_count: usize,
    index: IntMap<u32>,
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
        Self { nodes: Vec::new(), free_head: SCHED_SLOT_NONE, buckets: UrgencyBuckets::EMPTY, blocked_count: 0, index: IntMap::with_seed(seed) }
    }
    #[doc = "Returns `true` if no streams are currently tracked (active or blocked)."]
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
    #[doc = "Returns the total number of tracked streams (active plus blocked)."]
    #[inline(always)]
    pub fn len(&self) -> usize {
        self.index.len()
    }
    #[doc = "Returns the number of currently active (non-blocked) schedulable streams."]
    #[inline(always)]
    pub fn active_len(&self) -> usize {
        self.index.len().saturating_sub(self.blocked_count)
    }
    #[doc = "Returns `true` if `stream_id` is currently tracked by this scheduler."]
    #[inline(always)]
    pub fn contains(&self, stream_id: u64) -> bool {
        self.index.contains_key(stream_id)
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
    fn update_tracked(&mut self, slot: u32, priority: H3Priority) {
        let u = priority.urgency.min(7);
        let n = &mut self.nodes[slot as usize];
        n.incremental = priority.incremental;
        if n.blocked {
            n.urgency = u;
            return;
        }
        let old_u = n.urgency;
        if old_u != u {
            n.urgency = u;
            self.unlink_node(slot, old_u as usize);
            self.link_tail(slot, u as usize);
        }
    }
    #[doc = "Queues or reprioritizes `stream_id` into its RFC 9218 urgency bucket (`0..=7`) in O(1) with zero stale entries."]
    #[inline]
    pub fn push(&mut self, stream_id: u64, priority: H3Priority) {
        if let Some(&slot) = self.index.get(stream_id) {
            self.update_tracked(slot, priority);
            return;
        }
        let u = priority.urgency.min(7);
        let node = SchedNode { sid: stream_id, link: IntrusiveLink::EMPTY, urgency: u, incremental: priority.incremental, blocked: false };
        let slot = if self.free_head != SCHED_SLOT_NONE {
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
    #[doc = "Queues or reprioritizes `stream_id` using its current RFC 9218 priority from `conn`."]
    #[inline]
    pub fn push_from_connection(&mut self, stream_id: u64, conn: &crate::conn::H3Connection) {
        self.push(stream_id, conn.stream_priority(stream_id));
    }
    #[doc = "Updates an already-tracked `stream_id`'s bucket when its RFC 9218 [`H3Priority`] changes in O(1); untracked or removed streams are ignored."]
    #[inline]
    pub fn reprioritize(&mut self, stream_id: u64, priority: H3Priority) {
        if let Some(&slot) = self.index.get(stream_id) {
            self.update_tracked(slot, priority);
        }
    }
    #[doc = "Removes `stream_id` in O(1) with immediate intrusive unlinking and slab slot reuse, returning `true` if present."]
    #[inline]
    pub fn remove(&mut self, stream_id: u64) -> bool {
        let Some(slot) = self.index.remove(stream_id) else {
            return false;
        };
        let n = &mut self.nodes[slot as usize];
        if n.blocked {
            n.blocked = false;
            self.blocked_count = self.blocked_count.saturating_sub(1);
        } else {
            let u = n.urgency as usize;
            self.unlink_node(slot, u);
        }
        self.nodes[slot as usize].link.next = self.free_head;
        self.free_head = slot;
        true
    }
    #[doc = "Unlinks flow-control-blocked `stream_id` from active urgency queues in O(1) until [`Self::on_stream_writable`] is called."]
    #[inline]
    pub fn on_stream_blocked(&mut self, stream_id: u64) {
        let Some(&slot) = self.index.get(stream_id) else {
            return;
        };
        if !self.nodes[slot as usize].blocked {
            let u = self.nodes[slot as usize].urgency as usize;
            self.unlink_node(slot, u);
            self.nodes[slot as usize].blocked = true;
            self.blocked_count += 1;
        }
    }
    #[doc = "Re-links a previously blocked `stream_id` into its urgency queue in O(1) when QUIC stream capacity becomes available."]
    #[inline]
    pub fn on_stream_writable(&mut self, stream_id: u64) {
        let Some(&slot) = self.index.get(stream_id) else {
            return;
        };
        if self.nodes[slot as usize].blocked {
            let u = self.nodes[slot as usize].urgency as usize;
            self.nodes[slot as usize].blocked = false;
            self.blocked_count = self.blocked_count.saturating_sub(1);
            self.link_tail(slot, u);
        }
    }
    #[doc = "Peeks the highest-urgency active `(stream_id, H3Priority)` without rotating incremental buckets."]
    #[inline]
    pub fn peek_next(&self) -> Option<(u64, H3Priority)> {
        let slot = self.buckets.peek_highest()?;
        let n = &self.nodes[slot as usize];
        Some((n.sid, H3Priority { urgency: n.urgency, incremental: n.incremental }))
    }
    #[doc = "Selects the next active `(stream_id, H3Priority)` in O(1), rotating incremental streams round-robin and keeping non-incremental streams FIFO."]
    #[inline]
    pub fn next_stream(&mut self) -> Option<(u64, H3Priority)> {
        let u = self.buckets.highest_urgency()?;
        let slot = self.buckets.head(u)?;
        let n = self.nodes[slot as usize];
        if n.incremental && self.buckets.tail(u) != Some(slot) {
            self.unlink_node(slot, u);
            self.link_tail(slot, u);
        }
        Some((n.sid, H3Priority { urgency: n.urgency, incremental: n.incremental }))
    }
    #[doc = "Removes all tracked streams while retaining allocated slab capacity."]
    #[inline]
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free_head = SCHED_SLOT_NONE;
        self.buckets = UrgencyBuckets::EMPTY;
        self.blocked_count = 0;
        self.index.clear();
    }
}
