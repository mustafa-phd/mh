//! Multiplexed background connection driver ([`TokioH2Connection`]) and its `Future` poll loop.

use super::{
    driver::{conn_closed_err, convert_h2_event, copy_scratch_headers, io_err, unexpected_eof_err, TokioH2Driver, TokioH2Error, TokioH2Event},
    stream::{
        BlockedSend, DriverCmd, HeaderCmdKind, OpenKind, PendingOpen, PendingSend, SharedConnState, StreamDropNotice, StreamShared, StreamTrack, TokioH2ControlEvent, TokioH2RecvStream, TokioH2SendStream,
        TokioH2ServerRequest, UnitReply, BLOCKED_NONE,
    },
    LIVENESS_ALIVE, LIVENESS_DEAD, LIVENESS_DRAINING, MAX_FRAMES_PER_POLL, MAX_POLL_ITERS, MAX_READ_BYTES_PER_POLL, MAX_STREAM_PENDING_EVENTS,
};
use crate::{encode_frame, ErrorCode, Frame, FrameHeader, H2Connection, H2Error, H2Event, H2Role, HeaderBlockScratch, StreamState};
use alloc::{boxed::Box, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use marbhttp_header_secure::binary_http::IntMap;
use std::{
    collections::{HashMap, VecDeque},
    sync::{atomic::Ordering, Arc},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
    time::{Instant, Sleep},
};

enum ConnAction {
    None,
    RequestHeaders(u32, Vec<(Vec<u8>, Vec<u8>)>, bool),
    RejectRequest(u32),
    PingAck([u8; 8]),
    WindowUpdate(u32),
    Settings,
    Origin(Vec<u8>),
    AltSvc(u32, Vec<u8>, Vec<u8>),
    StreamEvent(u32, Option<TokioH2Event>, u32, bool, bool),
    GoAway(u32, ErrorCode),
}

#[derive(Clone, Copy)]
enum ShutdownReason {
    Clean,
    H2(H2Error),
    UnexpectedEof,
    Io(std::io::ErrorKind),
}

impl ShutdownReason {
    fn is_err(self) -> bool {
        !matches!(self, Self::Clean)
    }
    fn to_error(self) -> TokioH2Error {
        match self {
            Self::Clean => conn_closed_err(),
            Self::H2(e) => TokioH2Error::H2(e),
            Self::UnexpectedEof => unexpected_eof_err(),
            Self::Io(kind) => io_err(kind, "H2 transport I/O error"),
        }
    }
}

#[derive(Default)]
pub(super) struct ConnControl {
    blocked_streams: Vec<u32>,
    blocked_accept: Option<BlockedSend<TokioH2ServerRequest>>,
    graceful_ping: Option<[u8; 8]>,
    timer_sleep: Option<Pin<Box<Sleep>>>,
    draining_error: Option<(ShutdownReason, TokioH2Error)>,
    closing: bool,
    read_eof: bool,
}

type CapWaiter = (usize, oneshot::Sender<Result<usize, TokioH2Error>>);
type PendingPingMap = HashMap<[u8; 8], oneshot::Sender<Result<[u8; 8], TokioH2Error>>>;

/// Background I/O driver future for a split HTTP/2 connection ([`TokioH2Driver::split`] or [`TokioH2Driver::split_server`]); spawn via `tokio::spawn(conn.drive())` while sharing [`super::TokioH2Handle`]s.
pub struct TokioH2Connection<IO> {
    driver: TokioH2Driver<IO>,
    cmd_tx: mpsc::WeakSender<DriverCmd>,
    cmd_rx: mpsc::Receiver<DriverCmd>,
    drop_tx: mpsc::UnboundedSender<StreamDropNotice>,
    drop_rx: mpsc::UnboundedReceiver<StreamDropNotice>,
    shared: Arc<SharedConnState>,
    stream_recv_cap: usize,
    accept_tx: Option<mpsc::Sender<TokioH2ServerRequest>>,
    streams: IntMap<StreamTrack>,
    pending_opens: VecDeque<PendingOpen>,
    pending_sends: IntMap<VecDeque<PendingSend>>,
    pending_send_bytes: usize,
    pending_cap_waiters: IntMap<VecDeque<CapWaiter>>,
    pending_pings: Option<Box<PendingPingMap>>,
    ctrl: ConnControl,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TokioH2Connection<IO> {
    pub(super) fn new(
        driver: TokioH2Driver<IO>, cmd: (mpsc::WeakSender<DriverCmd>, mpsc::Receiver<DriverCmd>), drop_ch: (mpsc::UnboundedSender<StreamDropNotice>, mpsc::UnboundedReceiver<StreamDropNotice>),
        shared: Arc<SharedConnState>, stream_recv_cap: usize, accept_tx: Option<mpsc::Sender<TokioH2ServerRequest>>, streams: IntMap<StreamTrack>,
    ) -> Self {
        Self {
            driver,
            cmd_tx: cmd.0,
            cmd_rx: cmd.1,
            drop_tx: drop_ch.0,
            drop_rx: drop_ch.1,
            shared,
            stream_recv_cap,
            accept_tx,
            streams,
            pending_opens: VecDeque::new(),
            pending_sends: IntMap::new(),
            pending_send_bytes: 0,
            pending_cap_waiters: IntMap::new(),
            pending_pings: None,
            ctrl: ConnControl::default(),
        }
    }
    /// Drives the HTTP/2 connection to completion, multiplexing outbound commands, flow-control backpressure, inbound demultiplexing, RFC 9218 priority scheduling, and protocol timers.
    pub async fn drive(self) -> Result<(), TokioH2Error> {
        self.await
    }
    #[inline]
    fn mark_stream_blocked(&mut self, sid: u32) {
        if let Some(st) = self.streams.get_mut(sid as u64)
            && st.blocked_idx == BLOCKED_NONE
        {
            st.blocked_idx = self.ctrl.blocked_streams.len() as u32;
            self.ctrl.blocked_streams.push(sid);
        }
    }
    #[inline]
    fn unmark_stream_blocked(&mut self, sid: u32) {
        let Some(idx) = self.streams.get_mut(sid as u64).and_then(|st| (st.blocked_idx != BLOCKED_NONE).then(|| core::mem::replace(&mut st.blocked_idx, BLOCKED_NONE) as usize)) else {
            return;
        };
        if idx < self.ctrl.blocked_streams.len() {
            self.ctrl.blocked_streams.swap_remove(idx);
            if let Some(&moved_sid) = self.ctrl.blocked_streams.get(idx)
                && let Some(moved) = self.streams.get_mut(moved_sid as u64)
            {
                moved.blocked_idx = idx as u32;
            }
        }
    }
    fn make_stream_pair(&mut self, sid: u32, local_closed: bool, remote_closed: bool) -> Option<(TokioH2SendStream, TokioH2RecvStream)> {
        let cmd_tx = self.cmd_tx.upgrade()?;
        let (tx, rx) = mpsc::channel(self.stream_recv_cap);
        let shared = Arc::new(StreamShared::default());
        self.streams.insert(sid as u64, StreamTrack::new((!remote_closed).then_some(tx), Arc::clone(&shared)));
        Some((TokioH2SendStream::new(sid, cmd_tx.clone(), self.drop_tx.clone(), local_closed), TokioH2RecvStream::new(sid, rx, cmd_tx, self.drop_tx.clone(), shared, remote_closed)))
    }
    fn try_open_stream(&mut self, kind: &OpenKind) -> Result<(TokioH2SendStream, TokioH2RecvStream), H2Error> {
        let (sid, end_stream) = match kind {
            OpenKind::Standard { headers, end_stream } => (headers.with_pairs(|pairs| self.driver.conn.send_request(pairs, *end_stream, &mut self.driver.write_buf))?, *end_stream),
            OpenKind::WebTransport { packed } => (packed.with_wt_parts(|s, a, p, pairs| self.driver.conn.send_webtransport_request(s, a, p, pairs, &mut self.driver.write_buf))?, false),
        };
        self.make_stream_pair(sid, end_stream, false).ok_or(H2Error::StreamClosed)
    }
    #[inline]
    fn outbound_send_budget(&self) -> usize {
        self.driver.max_write_buf.saturating_sub(self.driver.outbound_buffered_bytes().saturating_add(self.pending_send_bytes))
    }
    fn effective_send_window(&self, sid: u32) -> Result<usize, H2Error> {
        let sw = self.driver.conn.stream_send_window(sid).ok_or(H2Error::StreamClosed)?;
        Ok(self.driver.conn.conn_send_window().min(sw).max(0) as usize)
    }
    fn effective_send_capacity(&self, sid: u32) -> Result<usize, H2Error> {
        Ok(self.effective_send_window(sid)?.min(self.outbound_send_budget()))
    }
    fn wake_cap_waiters(&mut self, target_sid: Option<u32>) {
        if self.pending_cap_waiters.is_empty() {
            return;
        }
        let mut shared_budget = (self.driver.conn.conn_send_window().max(0) as usize).min(self.outbound_send_budget());
        if shared_budget == 0 {
            return;
        }
        let mut to_remove = Vec::new();
        let check_sid = |sid: u32, q: &mut VecDeque<CapWaiter>, conn: &H2Connection, budget: &mut usize| {
            let Some(sw) = conn.stream_send_window(sid) else {
                q.drain(..).for_each(|(_, tx)| _ = tx.send(Err(TokioH2Error::H2(H2Error::StreamClosed))));
                return true;
            };
            let mut stream_rem = (sw.max(0) as usize).min(*budget);
            while stream_rem > 0
                && let Some((want, tx)) = q.pop_front()
            {
                let grant = want.min(stream_rem);
                if tx.send(Ok(grant)).is_ok() {
                    stream_rem -= grant;
                    *budget -= grant;
                }
            }
            q.is_empty()
        };
        if let Some(sid) = target_sid {
            if let Some(q) = self.pending_cap_waiters.get_mut(sid as u64)
                && check_sid(sid, q, &self.driver.conn, &mut shared_budget)
            {
                let _ = self.pending_cap_waiters.remove(sid as u64);
            }
            return;
        }
        let conn = &self.driver.conn;
        self.pending_cap_waiters.for_each_mut(|k, q| {
            if check_sid(k as u32, q, conn, &mut shared_budget) {
                to_remove.push(k);
            }
        });
        for k in to_remove {
            let _ = self.pending_cap_waiters.remove(k);
        }
    }
    fn try_progress_send(driver: &mut TokioH2Driver<IO>, sid: u32, data: &mut Vec<u8>, shared: &mut Option<Arc<Vec<u8>>>, pos: &mut usize, end_stream: bool, inc: bool) -> Result<bool, H2Error> {
        let max_frame = driver.conn.effective_max_send_frame_size() as usize;
        loop {
            if driver.outbound_buffered_bytes() >= driver.max_write_buf {
                return Ok(false);
            }
            let total_len = shared.as_ref().map_or_else(|| data.len(), |s| s.len());
            let end = if inc { (*pos + max_frame).min(total_len) } else { total_len };
            let n = driver.push_owned_data_chunk(sid, data, shared, pos, end, end_stream && end >= total_len)?;
            if *pos >= total_len {
                return Ok(true);
            }
            if inc || n == 0 {
                return Ok(false);
            }
        }
    }
    fn cleanup_closed_stream(&mut self, sid: u32) {
        if matches!(self.driver.conn.stream_state(sid), StreamState::Closed) && self.streams.get(sid as u64).is_some_and(|st| !st.has_receiver() && !st.has_pending_delivery() && (st.unreleased == 0 || st.recv_dropped)) {
            self.unmark_stream_blocked(sid);
            if let Some(st) = self.streams.remove(sid as u64) {
                self.reclaim_conn_window(st.unreleased);
            }
        }
    }
    fn resume_pending_sends(&mut self) {
        if self.driver.outbound_buffered_bytes() >= self.driver.max_write_buf {
            return;
        }
        let mut closed_any = false;
        while self.driver.outbound_buffered_bytes() < self.driver.max_write_buf
            && let Some(sid) = self.driver.conn.next_ready_writable_stream()
        {
            let Some(mut q) = self.pending_sends.remove(sid as u64) else {
                self.driver.conn.set_stream_data_ready(sid, false);
                continue;
            };
            let inc = self.driver.conn.stream_priority(sid).incremental;
            let step = match q.front_mut() {
                None => {
                    self.driver.conn.set_stream_data_ready(sid, false);
                    continue;
                }
                Some(PendingSend::Data { data, shared, pos, end_stream, .. }) => {
                    let before = *pos;
                    let res = Self::try_progress_send(&mut self.driver, sid, data, shared, pos, *end_stream, inc);
                    let progressed = (*pos).saturating_sub(before);
                    self.pending_send_bytes = self.pending_send_bytes.saturating_sub(progressed);
                    res.map(|done| (done, progressed == 0))
                }
                Some(PendingSend::Trailers { .. }) => Ok((true, false)),
            };
            match step {
                Ok((true, _)) => {
                    if let Some(item) = q.pop_front() {
                        match item {
                            PendingSend::Data { reply, .. } => _ = reply.send(Ok(())),
                            PendingSend::Trailers { headers, reply } => Self::reply_unit(reply, headers.with_pairs(|pairs| self.driver.conn.send_trailers(sid, pairs, &mut self.driver.write_buf))),
                        }
                    }
                    // Immediately drain any queued trailers or zero-byte DATA behind completed DATA so zero-window frames never stall.
                    while match q.front() {
                        Some(PendingSend::Trailers { .. }) => true,
                        Some(PendingSend::Data { data, shared, pos, .. }) => *pos >= shared.as_ref().map_or_else(|| data.len(), |s| s.len()),
                        None => false,
                    } {
                        match q.pop_front() {
                            Some(PendingSend::Trailers { headers, reply }) => {
                                Self::reply_unit(reply, headers.with_pairs(|pairs| self.driver.conn.send_trailers(sid, pairs, &mut self.driver.write_buf)));
                            }
                            Some(PendingSend::Data { end_stream, reply, .. }) => {
                                Self::reply_unit(reply, self.driver.conn.send_data_partial(sid, &[], end_stream, &mut self.driver.write_buf).map(|(n, _)| n));
                            }
                            None => break,
                        }
                    }
                    closed_any |= matches!(self.driver.conn.stream_state(sid), StreamState::Closed);
                    if q.is_empty() {
                        self.driver.conn.set_stream_data_ready(sid, false);
                    } else {
                        self.pending_sends.insert(sid as u64, q);
                    }
                    self.cleanup_closed_stream(sid);
                }
                Ok((false, true)) => {
                    self.pending_sends.insert(sid as u64, q);
                    break;
                }
                Ok((false, false)) => {
                    self.pending_sends.insert(sid as u64, q);
                }
                Err(e) => {
                    self.driver.conn.set_stream_data_ready(sid, false);
                    for p in q.drain(..) {
                        self.pending_send_bytes = self.pending_send_bytes.saturating_sub(p.remaining_bytes());
                        p.fail(TokioH2Error::H2(e));
                    }
                }
            }
        }
        if closed_any {
            self.resume_pending_opens();
        }
    }
    fn resume_pending_opens(&mut self) {
        while let Some(p) = self.pending_opens.pop_front() {
            match self.try_open_stream(&p.0) {
                Ok(pair) => _ = p.1.send(Ok(pair)),
                Err(H2Error::MaxConcurrentStreamsExceeded) => {
                    self.pending_opens.push_front(p);
                    break;
                }
                Err(e) => _ = p.1.send(Err(TokioH2Error::H2(e))),
            }
        }
    }
    fn reply_unit(reply: UnitReply, res: Result<usize, H2Error>) {
        let _ = reply.send(res.map(|_| ()).map_err(TokioH2Error::H2));
    }
    fn mark_draining(&mut self) {
        self.ctrl.closing = true;
        let _ = self.shared.liveness.compare_exchange(LIVENESS_ALIVE, LIVENESS_DRAINING, Ordering::AcqRel, Ordering::Acquire);
    }
    fn start_two_phase_goaway(&mut self, now: Instant) -> Result<[u8; 8], H2Error> {
        self.mark_draining();
        let opaque = self.driver.next_ping_opaque();
        self.driver.conn.record_activity(self.driver.now_us_at(now));
        self.driver.conn.begin_graceful_shutdown(opaque, &mut self.driver.write_buf)?;
        self.ctrl.graceful_ping = Some(opaque);
        Ok(opaque)
    }
    fn reclaim_conn_window(&mut self, reclaim: u32) {
        if reclaim > 0 {
            let _ = self.driver.conn.release_capacity(0, reclaim, &mut self.driver.write_buf);
            let _ = self.driver.conn.flush_window_updates(None, &mut self.driver.write_buf);
        } else if self.driver.conn.pending_conn_release() > 0 {
            let _ = self.driver.conn.flush_window_updates(None, &mut self.driver.write_buf);
        }
    }
    fn remove_stream_track(&mut self, sid: u32) -> u32 {
        self.unmark_stream_blocked(sid);
        self.fail_stream_sends(sid, H2Error::StreamClosed);
        self.streams.remove(sid as u64).map_or(0, |s| s.unreleased)
    }
    fn handle_stream_drop(&mut self, (sid, cancel, is_recv): StreamDropNotice) {
        let reclaim = if cancel {
            let r = self.remove_stream_track(sid);
            if !matches!(self.driver.conn.stream_state(sid), StreamState::Idle | StreamState::Closed) {
                let _ = self.driver.conn.send_rst_stream(sid, ErrorCode::Cancel, &mut self.driver.write_buf);
            }
            self.resume_pending_opens();
            r
        } else if matches!(self.driver.conn.stream_state(sid), StreamState::Idle | StreamState::Closed) {
            self.unmark_stream_blocked(sid);
            self.streams.remove(sid as u64).filter(|_| is_recv).map_or(0, |s| s.unreleased)
        } else if is_recv {
            self.unmark_stream_blocked(sid);
            self.streams.get_mut(sid as u64).map_or(0, |st| {
                st.tx = None;
                st.blocked = None;
                st.pending_events.clear();
                st.recv_dropped = true;
                core::mem::take(&mut st.unreleased)
            })
        } else {
            0
        };
        self.reclaim_conn_window(reclaim);
    }
    fn handle_cmd(&mut self, cmd: DriverCmd, now: Instant) {
        match cmd {
            DriverCmd::OpenStream { reply, .. } if self.ctrl.closing => _ = reply.send(Err(TokioH2Error::H2(H2Error::RefusedStream))),
            DriverCmd::OpenStream { kind, reply } => (self.pending_opens.push_back((kind, reply)), self.resume_pending_opens()).0,
            DriverCmd::AcceptWebTransport { stream_id, extra, reply } => {
                let res = extra.with_pairs(|pairs| self.driver.conn.accept_webtransport_request(stream_id, pairs, &mut self.driver.write_buf));
                Self::reply_unit(reply, res);
            }
            DriverCmd::SendTooEarly { stream_id, reply } => {
                Self::reply_unit(reply, self.driver.conn.send_too_early(stream_id, &mut self.driver.write_buf));
                if matches!(self.driver.conn.stream_state(stream_id), StreamState::Closed) {
                    self.cleanup_closed_stream(stream_id);
                    self.resume_pending_opens();
                }
            }
            DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Trailers, headers, reply } if self.pending_sends.contains_key(stream_id as u64) => {
                if let Some(q) = self.pending_sends.get_mut(stream_id as u64) {
                    q.push_back(PendingSend::Trailers { headers, reply });
                }
            }
            DriverCmd::SendHeaders { stream_id, kind, headers, reply } => {
                let res = headers.with_pairs(|pairs| match kind {
                    HeaderCmdKind::Info => self.driver.conn.send_informational_response(stream_id, pairs, &mut self.driver.write_buf),
                    HeaderCmdKind::Response(es) => self.driver.conn.send_response(stream_id, pairs, es, &mut self.driver.write_buf),
                    HeaderCmdKind::Trailers => self.driver.conn.send_trailers(stream_id, pairs, &mut self.driver.write_buf),
                });
                Self::reply_unit(reply, res);
                if matches!(kind, HeaderCmdKind::Response(true) | HeaderCmdKind::Trailers) && matches!(self.driver.conn.stream_state(stream_id), StreamState::Closed) {
                    self.cleanup_closed_stream(stream_id);
                    self.resume_pending_opens();
                }
            }
            DriverCmd::SendData { stream_id, data, end_stream, reply } => self.enqueue_data_send(stream_id, data, end_stream, reply),
            DriverCmd::SendCapsule { stream_id, is_wt, data, end_stream, reply } => {
                let valid = if is_wt { self.driver.conn.is_wt_session_stream(stream_id) } else { self.driver.conn.is_extended_connect_stream(stream_id) };
                if !valid {
                    let _ = reply.send(Err(TokioH2Error::H2(H2Error::CapsuleError)));
                } else {
                    self.enqueue_data_send(stream_id, data, end_stream, reply);
                }
            }
            DriverCmd::SendPriorityUpdate { push, prioritized_element_id, priority_field_value, reply } => {
                let res = if push {
                    self.driver.conn.send_push_priority_update(prioritized_element_id, &priority_field_value, &mut self.driver.write_buf)
                } else {
                    self.driver.conn.send_priority_update(prioritized_element_id, &priority_field_value, &mut self.driver.write_buf)
                };
                Self::reply_unit(reply, res);
            }
            DriverCmd::QuerySendWindow { stream_id, reply } => {
                let _ = reply.send(self.effective_send_window(stream_id).map_err(TokioH2Error::H2));
            }
            DriverCmd::ReserveSendCapacity { stream_id, want, reply } => match self.effective_send_capacity(stream_id) {
                Ok(avail) if avail > 0 || want == 0 => _ = reply.send(Ok(want.min(avail))),
                Ok(_) => self.pending_cap_waiters.get_or_insert_with(stream_id as u64, VecDeque::new).push_back((want, reply)),
                Err(e) => _ = reply.send(Err(TokioH2Error::H2(e))),
            },
            DriverCmd::ResetStream { stream_id, error_code, reply } => {
                let reclaim = self.remove_stream_track(stream_id);
                Self::reply_unit(reply, self.driver.conn.send_rst_stream(stream_id, error_code, &mut self.driver.write_buf));
                self.reclaim_conn_window(reclaim);
                self.resume_pending_opens();
            }
            DriverCmd::ReleaseCapacity { stream_id, bytes, reply } => {
                let _ = self.streams.get_mut(stream_id as u64).map(|st| st.unreleased = st.unreleased.saturating_sub(bytes));
                Self::reply_unit(reply, self.driver.conn.release_capacity(stream_id, bytes, &mut self.driver.write_buf));
                if stream_id != 0 {
                    self.cleanup_closed_stream(stream_id);
                }
            }
            DriverCmd::Ping { reply } => match self.driver.queue_keepalive_ping(now) {
                Ok(opaque) => _ = crate::get_or_alloc_boxed(&mut self.pending_pings, HashMap::new).insert(opaque, reply),
                Err(e) => _ = reply.send(Err(TokioH2Error::H2(e))),
            },
            DriverCmd::BeginGracefulShutdown { reply } => _ = reply.send(self.start_two_phase_goaway(now).map_err(TokioH2Error::H2)),
            DriverCmd::GoAway { error_code: ErrorCode::NoError, debug_data, reply } if debug_data.is_empty() => _ = reply.send(self.start_two_phase_goaway(now).map(|_| ()).map_err(TokioH2Error::H2)),
            DriverCmd::GoAway { error_code, debug_data, reply } => {
                self.mark_draining();
                Self::reply_unit(reply, self.driver.conn.send_goaway(self.driver.conn.last_remote_stream_id, error_code, &debug_data, &mut self.driver.write_buf));
            }
        }
    }
    fn enqueue_data_send(&mut self, stream_id: u32, mut data: Vec<u8>, end_stream: bool, reply: UnitReply) {
        if !matches!(self.driver.conn.stream_state(stream_id), StreamState::Open | StreamState::HalfClosedRemote) {
            Self::reply_unit(reply, self.driver.conn.send_data_partial(stream_id, &[], end_stream, &mut self.driver.write_buf).map(|(n, _)| n));
            return;
        }
        if data.is_empty() && !self.pending_sends.contains_key(stream_id as u64) {
            Self::reply_unit(reply, self.driver.conn.send_data_partial(stream_id, &[], end_stream, &mut self.driver.write_buf).map(|(n, _)| n));
            if end_stream && matches!(self.driver.conn.stream_state(stream_id), StreamState::Closed) {
                self.cleanup_closed_stream(stream_id);
                self.resume_pending_opens();
            }
            return;
        }
        if self.pending_sends.is_empty() && self.cmd_rx.is_empty() && self.driver.outbound_buffered_bytes() < self.driver.max_write_buf {
            let inc = self.driver.conn.stream_priority(stream_id).incremental;
            let (mut shared, mut pos) = (None, 0usize);
            match Self::try_progress_send(&mut self.driver, stream_id, &mut data, &mut shared, &mut pos, end_stream, inc) {
                Ok(true) => {
                    let _ = reply.send(Ok(()));
                    if end_stream && matches!(self.driver.conn.stream_state(stream_id), StreamState::Closed) {
                        self.cleanup_closed_stream(stream_id);
                        self.resume_pending_opens();
                    }
                    return;
                }
                Err(e) => {
                    let _ = reply.send(Err(TokioH2Error::H2(e)));
                    return;
                }
                Ok(false) => {
                    let rem = shared.as_ref().map_or_else(|| data.len(), |s| s.len()).saturating_sub(pos);
                    self.pending_send_bytes = self.pending_send_bytes.saturating_add(rem);
                    self.pending_sends.get_or_insert_with(stream_id as u64, VecDeque::new).push_back(PendingSend::Data { data, shared, pos, end_stream, reply });
                    self.driver.conn.set_stream_data_ready(stream_id, true);
                    return;
                }
            }
        }
        self.pending_send_bytes = self.pending_send_bytes.saturating_add(data.len());
        self.pending_sends.get_or_insert_with(stream_id as u64, VecDeque::new).push_back(PendingSend::Data { data, shared: None, pos: 0, end_stream, reply });
        self.driver.conn.set_stream_data_ready(stream_id, true);
    }
    fn fail_stream_sends(&mut self, stream_id: u32, err: H2Error) {
        self.driver.conn.set_stream_data_ready(stream_id, false);
        let mut freed = false;
        if let Some(mut q) = self.pending_sends.remove(stream_id as u64) {
            for p in q.drain(..) {
                let rem = p.remaining_bytes();
                if rem > 0 {
                    self.pending_send_bytes = self.pending_send_bytes.saturating_sub(rem);
                    freed = true;
                }
                p.fail(TokioH2Error::H2(err));
            }
        }
        if let Some(mut w) = self.pending_cap_waiters.remove(stream_id as u64) {
            w.drain(..).for_each(|(_, tx)| _ = tx.send(Err(TokioH2Error::H2(err))));
        }
        if freed {
            self.wake_cap_waiters(None);
        }
    }
    fn isolate_stream_error(&mut self, sid: u32, err: H2Error) {
        let mut reclaim = 0u32;
        if let Some(st) = self.streams.get_mut(sid as u64) {
            st.deliver_terminal_error(TokioH2Error::H2(err));
            if st.recv_dropped && !st.has_pending_delivery() {
                reclaim = core::mem::take(&mut st.unreleased);
            }
        }
        self.fail_stream_sends(sid, err);
        self.cleanup_closed_stream(sid);
        self.reclaim_conn_window(reclaim);
        self.resume_pending_opens();
    }
    fn reject_unaccepted_request(&mut self, stream_id: u32) {
        let reclaim = self.remove_stream_track(stream_id);
        if !matches!(self.driver.conn.stream_state(stream_id), StreamState::Idle | StreamState::Closed) {
            let _ = self.driver.conn.send_rst_stream(stream_id, ErrorCode::RefusedStream, &mut self.driver.write_buf);
        }
        self.reclaim_conn_window(reclaim);
    }
    fn deliver_stream_event(&mut self, sid: u32, ev: Option<TokioH2Event>, data_len: u32, close: bool, fail_sends: bool) {
        let mut reclaim = 0u32;
        let mut newly_blocked = false;
        let mut overflowed = false;
        if let Some(st) = self.streams.get_mut(sid as u64) {
            if data_len > 0 {
                st.unreleased = st.unreleased.saturating_add(data_len);
            }
            if let Some(ev) = ev
                && let Some(tx) = st.tx.as_ref()
            {
                if st.has_pending_delivery() {
                    let coalesced = match (&ev, st.pending_events.back_mut()) {
                        (TokioH2Event::Data { data: next_data, end_stream: next_es, .. }, Some(Ok(TokioH2Event::Data { data: prev_data, end_stream: prev_es, .. }))) if !*prev_es => {
                            prev_data.extend_from_slice(next_data);
                            *prev_es = *next_es;
                            true
                        }
                        _ => false,
                    };
                    if !coalesced {
                        if st.pending_events.len() >= MAX_STREAM_PENDING_EVENTS {
                            st.pending_events.clear();
                            st.blocked = None;
                            reclaim = core::mem::take(&mut st.unreleased);
                            overflowed = true;
                        } else {
                            st.pending_events.push_back(Ok(ev));
                        }
                    }
                    if !overflowed {
                        st.close_after_drain |= close;
                    }
                } else {
                    match tx.try_send(Ok(ev)) {
                        Ok(()) if close => st.tx = None,
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(item)) => {
                            let tx_clone = tx.clone();
                            st.blocked = Some(BlockedSend::new(tx_clone, item));
                            st.close_after_drain |= close;
                            newly_blocked = true;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            st.tx = None;
                            st.recv_dropped = true;
                            reclaim = core::mem::take(&mut st.unreleased);
                        }
                    }
                }
            } else {
                if st.recv_dropped && !st.has_pending_delivery() {
                    reclaim = core::mem::take(&mut st.unreleased);
                }
                if close {
                    if st.has_pending_delivery() {
                        st.close_after_drain = true;
                    } else {
                        st.tx = None;
                    }
                }
            }
        } else {
            reclaim = data_len;
        }
        if newly_blocked {
            self.mark_stream_blocked(sid);
        }
        if overflowed {
            self.unmark_stream_blocked(sid);
            if !matches!(self.driver.conn.stream_state(sid), StreamState::Idle | StreamState::Closed) {
                let _ = self.driver.conn.send_rst_stream(sid, ErrorCode::EnhanceYourCalm, &mut self.driver.write_buf);
            }
            self.reclaim_conn_window(reclaim);
            self.isolate_stream_error(sid, H2Error::StreamFlowControlError);
            return;
        }
        self.reclaim_conn_window(reclaim);
        if fail_sends {
            self.fail_stream_sends(sid, H2Error::StreamClosed);
        }
        if close {
            self.cleanup_closed_stream(sid);
            self.resume_pending_opens();
        }
    }
    fn extract_conn_action(ev: H2Event<'_>, scratch: &HeaderBlockScratch, streams: &IntMap<StreamTrack>, has_accept: bool, has_ctrl_sub: bool) -> ConnAction {
        let rx = |s: u32| streams.get(s as u64).is_some_and(StreamTrack::has_receiver);
        match ev {
            H2Event::RequestHeaders { stream_id, end_stream, .. } if has_accept => ConnAction::RequestHeaders(stream_id, copy_scratch_headers(scratch), end_stream),
            H2Event::RequestHeaders { stream_id, .. } => ConnAction::RejectRequest(stream_id),
            H2Event::Ping { opaque_data, ack: true } => ConnAction::PingAck(opaque_data),
            H2Event::WindowUpdate { stream_id, .. } => ConnAction::WindowUpdate(stream_id),
            H2Event::Settings { ack: false } => ConnAction::Settings,
            H2Event::Origin { payload } if has_ctrl_sub => ConnAction::Origin(payload.to_vec()),
            H2Event::AltSvc { stream_id, origin, field_value } if has_ctrl_sub => ConnAction::AltSvc(stream_id, origin.to_vec(), field_value.to_vec()),
            H2Event::GoAway { last_stream_id, error_code, .. } => ConnAction::GoAway(last_stream_id, error_code),
            H2Event::Response { stream_id: s, .. }
            | H2Event::Data { stream_id: s, .. }
            | H2Event::InformationalResponse { stream_id: s, .. }
            | H2Event::Capsule { stream_id: s, .. }
            | H2Event::Trailers { stream_id: s }
            | H2Event::RstStream { stream_id: s, .. } => {
                let (data_len, close, fail_sends) = match ev {
                    H2Event::Data { data, end_stream, .. } => (data.len() as u32, end_stream, false),
                    H2Event::Response { end_stream, .. } => (0, end_stream, false),
                    H2Event::Trailers { .. } => (0, true, false),
                    H2Event::RstStream { .. } => (0, true, true),
                    _ => (0, false, false),
                };
                ConnAction::StreamEvent(s, if rx(s) { convert_h2_event(ev, scratch) } else { None }, data_len, close, fail_sends)
            }
            _ => ConnAction::None,
        }
    }
    fn apply_conn_action(&mut self, action: ConnAction) {
        match action {
            ConnAction::None => {}
            ConnAction::RejectRequest(stream_id) => self.reject_unaccepted_request(stream_id),
            ConnAction::RequestHeaders(stream_id, headers, end_stream) => {
                if self.accept_tx.is_some()
                    && let Some((send, recv)) = self.make_stream_pair(stream_id, false, end_stream)
                    && let Some(atx) = self.accept_tx.as_ref()
                {
                    match atx.try_send(TokioH2ServerRequest { stream_id, headers, end_stream, send, recv }) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(req)) => self.ctrl.blocked_accept = Some(BlockedSend::new(atx.clone(), req)),
                        Err(mpsc::error::TrySendError::Closed(mut req)) => {
                            (req.send.local_closed, req.recv.remote_closed, self.accept_tx) = (true, true, None);
                            self.reject_unaccepted_request(stream_id);
                        }
                    }
                } else {
                    self.reject_unaccepted_request(stream_id);
                }
            }
            ConnAction::PingAck(opaque) => {
                self.driver.ka.pending_ping.take_if(|(p, _)| *p == opaque);
                self.ctrl.graceful_ping.take_if(|p| *p == opaque);
                if let Some(pings) = self.pending_pings.as_deref_mut() {
                    let _ = pings.remove(&opaque).map(|tx| tx.send(Ok(opaque)));
                }
            }
            ConnAction::WindowUpdate(stream_id) => {
                self.wake_cap_waiters((stream_id != 0).then_some(stream_id));
                self.resume_pending_sends();
                self.resume_pending_opens();
            }
            ConnAction::Settings => {
                let snap = self.shared.sync_from_conn(&self.driver.conn);
                self.shared.emit_control(TokioH2ControlEvent::Settings(snap));
                self.wake_cap_waiters(None);
                self.resume_pending_sends();
                self.resume_pending_opens();
            }
            ConnAction::Origin(payload) => self.shared.emit_control(TokioH2ControlEvent::Origin { payload }),
            ConnAction::AltSvc(stream_id, origin, field_value) => self.shared.emit_control(TokioH2ControlEvent::AltSvc { stream_id, origin, field_value }),
            ConnAction::StreamEvent(sid, ev, data_len, close, fail_sends) => self.deliver_stream_event(sid, ev, data_len, close, fail_sends),
            ConnAction::GoAway(last_stream_id, error_code) => {
                let _ = self.shared.liveness.compare_exchange(LIVENESS_ALIVE, LIVENESS_DRAINING, Ordering::AcqRel, Ordering::Acquire);
                self.shared.emit_control(TokioH2ControlEvent::GoAway { last_stream_id, error_code });
                let is_client = self.driver.conn.role() == H2Role::Client;
                let is_evicted = |sid: u32| ((sid & 1 == 1) == is_client) && sid > last_stream_id;
                let evicted: Vec<u32> = self.streams.iter().filter_map(|(k, _)| is_evicted(k as u32).then_some(k as u32)).collect();
                let mut reclaim = 0u32;
                for sid in evicted {
                    let remove_now = if let Some(st) = self.streams.get_mut(sid as u64) {
                        st.deliver_terminal_error(TokioH2Error::H2(H2Error::RefusedStream));
                        !st.has_pending_delivery() && (st.unreleased == 0 || st.recv_dropped)
                    } else {
                        false
                    };
                    if remove_now {
                        self.unmark_stream_blocked(sid);
                        if let Some(st) = self.streams.remove(sid as u64) {
                            reclaim = reclaim.saturating_add(st.unreleased);
                        }
                    }
                    self.fail_stream_sends(sid, H2Error::RefusedStream);
                }
                self.reclaim_conn_window(reclaim);
                self.pending_opens.drain(..).for_each(|p| _ = p.1.send(Err(TokioH2Error::H2(H2Error::RefusedStream))));
            }
        }
    }
    fn poll_blocked_channels(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progress = false;
        if !self.ctrl.blocked_streams.is_empty() {
            let mut idx = 0usize;
            let mut total_reclaim = 0u32;
            while idx < self.ctrl.blocked_streams.len() {
                let sid = self.ctrl.blocked_streams[idx];
                let (mut still_blocked, mut close_check) = (false, false);
                if let Some(st) = self.streams.get_mut(sid as u64)
                    && let Some(mut b) = st.blocked.take()
                {
                    match b.poll_deliver(cx) {
                        Poll::Ready(true) => {
                            progress = true;
                            while let Some(next_ev) = st.pending_events.pop_front() {
                                let Some(tx) = st.tx.as_ref() else { break };
                                match tx.try_send(next_ev) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(item)) => {
                                        st.blocked = Some(BlockedSend::new(tx.clone(), item));
                                        still_blocked = true;
                                        break;
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        st.tx = None;
                                        st.recv_dropped = true;
                                        st.pending_events.clear();
                                        total_reclaim = total_reclaim.saturating_add(core::mem::take(&mut st.unreleased));
                                        break;
                                    }
                                }
                            }
                            if st.blocked.is_none() {
                                if let Some(err) = st.terminal_error.take() {
                                    st.deliver_terminal_error(err);
                                    close_check = true;
                                } else if st.close_after_drain {
                                    st.tx = None;
                                    close_check = true;
                                }
                            }
                        }
                        Poll::Ready(false) => {
                            progress = true;
                            st.tx = None;
                            st.recv_dropped = true;
                            st.pending_events.clear();
                            total_reclaim = total_reclaim.saturating_add(core::mem::take(&mut st.unreleased));
                            close_check = true;
                        }
                        Poll::Pending => {
                            st.blocked = Some(b);
                            still_blocked = true;
                        }
                    }
                }
                if still_blocked {
                    idx += 1;
                } else {
                    self.unmark_stream_blocked(sid);
                    if close_check {
                        self.cleanup_closed_stream(sid);
                    }
                }
            }
            self.reclaim_conn_window(total_reclaim);
        }
        if let Some(mut b) = self.ctrl.blocked_accept.take() {
            if let Poll::Ready(sent) = b.poll_deliver(cx) {
                if !sent {
                    self.accept_tx = None;
                    if let Some(mut req) = b.0.take() {
                        (req.send.local_closed, req.recv.remote_closed) = (true, true);
                        self.reject_unaccepted_request(req.stream_id);
                    }
                }
                progress = true;
            } else {
                self.ctrl.blocked_accept = Some(b);
            }
        }
        progress
    }
    fn shutdown_all_waiters(&mut self, reason: ShutdownReason) {
        self.shared.liveness.store(LIVENESS_DEAD, Ordering::Release);
        self.shared.close_control();
        (self.accept_tx, self.ctrl.blocked_accept) = (None, None);
        self.ctrl.blocked_streams.clear();
        let mk_err = || reason.to_error();
        self.pending_opens.drain(..).for_each(|p| _ = p.1.send(Err(mk_err())));
        self.pending_sends.for_each_mut(|_, q| q.drain(..).for_each(|p| p.fail(mk_err())));
        self.pending_sends.clear();
        self.pending_send_bytes = 0;
        self.pending_cap_waiters.for_each_mut(|_, q| q.drain(..).for_each(|(_, tx)| _ = tx.send(Err(mk_err()))));
        self.pending_cap_waiters.clear();
        if let Some(pings) = self.pending_pings.as_deref_mut() {
            pings.drain().for_each(|(_, tx)| _ = tx.send(Err(mk_err())));
        }
        self.streams.for_each_mut(|_, st| {
            let err = st.terminal_error.take().or_else(|| reason.is_err().then(mk_err));
            if let Some(err) = err
                && let Some(tx) = st.tx.take()
                && let Err(mpsc::error::TrySendError::Full(Err(e))) = tx.try_send(Err(err))
            {
                st.shared.set_terminal_error(e);
            }
        });
        self.streams.clear();
    }
    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TokioH2Error>> {
        let before = self.driver.outbound_buffered_bytes();
        let res = self.driver.poll_flush_outbound(cx);
        if self.driver.outbound_buffered_bytes() < before {
            self.wake_cap_waiters(None);
        }
        res
    }
    fn finish_poll(&mut self, reason: ShutdownReason, res: Result<(), TokioH2Error>) -> Poll<Result<(), TokioH2Error>> {
        self.shutdown_all_waiters(reason);
        Poll::Ready(res)
    }
    fn begin_draining_error(&mut self, reason: ShutdownReason, err: TokioH2Error, cx: &mut Context<'_>) -> Poll<Result<(), TokioH2Error>> {
        let _ = self.driver.conn.drain_pending_into(&mut self.driver.write_buf);
        self.shared.liveness.store(LIVENESS_DEAD, Ordering::Release);
        if self.driver.has_pending_write() {
            match self.poll_flush_write_buf(cx) {
                Poll::Pending => {
                    self.ctrl.draining_error = Some((reason, err));
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {}
            }
        }
        self.finish_poll(reason, Err(err))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for TokioH2Connection<IO> {
    type Output = Result<(), TokioH2Error>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.ctrl.draining_error.is_some() {
            if this.driver.has_pending_write() && this.poll_flush_write_buf(cx).is_pending() {
                return Poll::Pending;
            }
            if let Some((reason, err)) = this.ctrl.draining_error.take() {
                return this.finish_poll(reason, Err(err));
            }
        }
        if let Err(e) = this.driver.queue_handshake() {
            return this.finish_poll(ShutdownReason::H2(e), Err(TokioH2Error::H2(e)));
        }
        let (mut cached_now, mut poll_iters, mut poll_read_bytes) = (None::<Instant>, 0usize, 0usize);
        loop {
            let (mut made_progress, mut cmd_closed, mut cmd_iters) = (this.poll_blocked_channels(cx), false, 0usize);
            while let Poll::Ready(Some(notice)) = this.drop_rx.poll_recv(cx) {
                this.handle_stream_drop(notice);
                made_progress = true;
            }
            let write_hard_full = this.driver.outbound_buffered_bytes() >= this.driver.max_write_buf.saturating_mul(2);
            while !write_hard_full && cmd_iters < MAX_POLL_ITERS {
                match this.cmd_rx.poll_recv(cx) {
                    Poll::Ready(Some(cmd)) => (this.handle_cmd(cmd, *cached_now.get_or_insert_with(Instant::now)), made_progress = true, cmd_iters += 1).0,
                    Poll::Ready(None) => {
                        cmd_closed = true;
                        break;
                    }
                    Poll::Pending => break,
                }
            }
            if !this.pending_sends.is_empty() && this.driver.outbound_buffered_bytes() < this.driver.max_write_buf {
                this.resume_pending_sends();
            }
            if this.driver.has_timers_or_keepalive() {
                if let Err(e) = this.driver.poll_timers_sync(*cached_now.get_or_insert_with(Instant::now)) {
                    return this.begin_draining_error(ShutdownReason::H2(e), TokioH2Error::H2(e), cx);
                }
                this.ctrl.graceful_ping.take_if(|_| this.driver.conn.is_drained());
            }
            if this.driver.has_pending_write() {
                match this.poll_flush_write_buf(cx) {
                    Poll::Ready(Ok(())) => made_progress = true,
                    Poll::Ready(Err(e)) => {
                        let reason = match &e {
                            TokioH2Error::Io(io) => ShutdownReason::Io(io.kind()),
                            TokioH2Error::H2(h2) => ShutdownReason::H2(*h2),
                        };
                        return this.finish_poll(reason, Err(e));
                    }
                    Poll::Pending => {}
                }
            }
            let mut read_budget_hit = false;
            if !this.ctrl.read_eof && this.ctrl.blocked_accept.is_none() {
                let read_end = this.driver.read_window_end();
                if read_end > this.driver.read_len {
                    let rem = MAX_READ_BYTES_PER_POLL.saturating_sub(poll_read_bytes);
                    if rem == 0 {
                        read_budget_hit = true;
                    } else {
                        let mut rbuf = ReadBuf::new(&mut this.driver.read_buf[this.driver.read_len..read_end.min(this.driver.read_len.saturating_add(rem))]);
                        match Pin::new(&mut this.driver.io).poll_read(cx, &mut rbuf) {
                            Poll::Ready(Ok(())) => match rbuf.filled().len() {
                                0 => (this.ctrl.read_eof, made_progress) = (true, true),
                                n => (poll_read_bytes += n, made_progress = true, this.driver.record_read(n, *cached_now.get_or_insert_with(Instant::now))).0,
                            },
                            Poll::Ready(Err(e)) => return this.finish_poll(ShutdownReason::Io(e.kind()), Err(TokioH2Error::Io(e))),
                            Poll::Pending => {}
                        }
                    }
                }
            }
            let mut frame_iters = 0usize;
            while frame_iters < MAX_FRAMES_PER_POLL && this.ctrl.blocked_accept.is_none() {
                if !this.driver.preface_done {
                    match this.driver.try_feed_preface() {
                        Ok(true) => {
                            made_progress = true;
                            continue;
                        }
                        Ok(false) => break,
                        Err(e) => return this.begin_draining_error(ShutdownReason::H2(e), TokioH2Error::H2(e), cx),
                    }
                }
                if this.driver.read_pos >= this.driver.read_len {
                    break;
                }
                let frame_slice = &this.driver.read_buf[this.driver.read_pos..this.driver.read_len];
                let hdr_sid = FrameHeader::decode(frame_slice).ok().map(|h| h.stream_id);
                match this.driver.conn.feed_frame_into(frame_slice, &mut this.driver.write_buf) {
                    Ok(outcome) => {
                        if let H2Event::Data { stream_id, data, end_stream } = outcome.event
                            && this.driver.conn.is_capsule_stream(stream_id)
                        {
                            let (data_len, consumed) = (data.len() as u32, outcome.consumed);
                            let has_rx = this.streams.get(stream_id as u64).is_some_and(StreamTrack::has_receiver);
                            let mut caps = Vec::new();
                            let cap_res = this.driver.conn.feed_capsule_data(stream_id, data, end_stream, |ev, conn| {
                                if has_rx && let Some(ce) = convert_h2_event(ev, conn.header_scratch()) {
                                    caps.push(ce);
                                }
                            });
                            this.driver.consume_read(consumed);
                            if let Err(err) = cap_res {
                                if err.is_stream_error() {
                                    let _ = encode_frame(&Frame::RstStream { stream_id, error_code: err.error_code() }, &mut this.driver.write_buf);
                                }
                                this.reclaim_conn_window(data_len);
                                this.isolate_stream_error(stream_id, err);
                            } else {
                                if data_len > 0 {
                                    if !end_stream && !matches!(this.driver.conn.stream_state(stream_id), StreamState::Idle | StreamState::Closed) {
                                        let _ = this.driver.conn.release_capacity(stream_id, data_len, &mut this.driver.write_buf);
                                    } else {
                                        this.reclaim_conn_window(data_len);
                                    }
                                }
                                if caps.is_empty() {
                                    this.deliver_stream_event(stream_id, None, 0, end_stream, false);
                                } else {
                                    let last = caps.len() - 1;
                                    for (idx, cap) in caps.into_iter().enumerate() {
                                        this.deliver_stream_event(stream_id, Some(cap), 0, end_stream && idx == last, false);
                                    }
                                }
                            }
                            (made_progress, frame_iters) = (true, frame_iters + 1);
                            continue;
                        }
                        let action = Self::extract_conn_action(outcome.event, this.driver.conn.header_scratch(), &this.streams, this.accept_tx.is_some(), this.shared.has_ctrl_subscribers());
                        this.driver.consume_read(outcome.consumed);
                        this.apply_conn_action(action);
                        (made_progress, frame_iters) = (true, frame_iters + 1);
                    }
                    Err(e) if e.error == H2Error::Incomplete => break,
                    Err(e) if e.error.is_stream_error() => {
                        this.driver.consume_read(e.consumed);
                        let _ = this.driver.conn.drain_pending_into(&mut this.driver.write_buf);
                        let err_sid = this.driver.conn.take_last_stream_error().map(|c| c.stream_id).or_else(|| hdr_sid.filter(|&s| s != 0));
                        if let Some(sid) = err_sid {
                            this.isolate_stream_error(sid, e.error);
                        } else {
                            this.reclaim_conn_window(0);
                        }
                        (made_progress, frame_iters) = (true, frame_iters + 1);
                    }
                    Err(e) => {
                        this.driver.consume_read(e.consumed);
                        return this.begin_draining_error(ShutdownReason::H2(e.error), TokioH2Error::H2(e.error), cx);
                    }
                }
            }
            if this.driver.has_pending_write() {
                match this.poll_flush_write_buf(cx) {
                    Poll::Ready(Ok(())) => made_progress = true,
                    Poll::Ready(Err(e)) => {
                        let reason = match &e {
                            TokioH2Error::Io(io) => ShutdownReason::Io(io.kind()),
                            TokioH2Error::H2(h2) => ShutdownReason::H2(*h2),
                        };
                        return this.finish_poll(reason, Err(e));
                    }
                    Poll::Pending => {}
                }
            }
            if this.ctrl.read_eof
                && this.ctrl.blocked_streams.is_empty()
                && this.ctrl.blocked_accept.is_none()
                && !(frame_iters >= MAX_FRAMES_PER_POLL && this.driver.read_pos < this.driver.read_len)
                && !this.driver.has_pending_write()
            {
                let has_inbound_streams = this.streams.iter().any(|(sid, _)| matches!(this.driver.conn.stream_state(sid as u32), StreamState::Open | StreamState::HalfClosedLocal));
                if this.driver.read_pos < this.driver.read_len || this.driver.conn.has_continuation() || has_inbound_streams {
                    return this.finish_poll(ShutdownReason::UnexpectedEof, Err(unexpected_eof_err()));
                }
                let has_outbound_streams = !cmd_closed && this.streams.iter().any(|(sid, _)| this.driver.conn.stream_state(sid as u32) == StreamState::HalfClosedRemote);
                if !has_outbound_streams {
                    return this.finish_poll(ShutdownReason::Clean, Ok(()));
                }
            }
            let drained = (cmd_closed || this.ctrl.closing) && this.ctrl.graceful_ping.is_none() && this.driver.conn.active_stream_count() == 0;
            if drained && this.pending_opens.is_empty() && this.pending_sends.is_empty() && this.ctrl.blocked_streams.is_empty() && this.ctrl.blocked_accept.is_none() && !this.driver.has_pending_write() {
                return this.finish_poll(ShutdownReason::Clean, Ok(()));
            }
            poll_iters += 1;
            if (frame_iters >= MAX_FRAMES_PER_POLL && this.driver.read_pos < this.driver.read_len) || read_budget_hit || cmd_iters >= MAX_POLL_ITERS || (made_progress && poll_iters >= MAX_POLL_ITERS) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if !made_progress {
                if this.driver.has_timers_or_keepalive()
                    && let Some(wait) = this.driver.next_read_timeout_at(*cached_now.get_or_insert_with(Instant::now))
                {
                    let deadline = *cached_now.get_or_insert_with(Instant::now) + wait;
                    let sleep = this.ctrl.timer_sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                    sleep.as_mut().reset(deadline);
                    if sleep.as_mut().poll(cx).is_ready() {
                        cached_now = None;
                        continue;
                    }
                }
                return Poll::Pending;
            }
            cached_now = None;
        }
    }
}
