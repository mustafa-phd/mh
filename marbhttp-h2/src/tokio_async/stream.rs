//! Multiplexed stream handles, flow-control handles, control-event subscriptions, and command types.

use super::{
    driver::{conn_closed_err, early_hints_headers, encode_raw_capsule_vec, encode_wt_capsule_vec, extended_connect_headers, TokioH2Error, TokioH2Event},
    DEFAULT_CONTROL_EVENT_CAP, LIVENESS_ALIVE, LIVENESS_DRAINING, PEER_FLAG_CONNECT_PROTO, PEER_FLAG_HAS_MCS, PEER_FLAG_HAS_MHLS, PEER_FLAG_WT_NEGOTIATED,
};
use crate::{webtransport::WtCapsule, ErrorCode, H2Connection};
use alloc::{boxed::Box, vec::Vec};
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use marbhttp_header_secure::pool::MuxLiveness;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU32, AtomicU8, Ordering},
        Arc, Mutex,
    },
};
use tokio::sync::{broadcast, mpsc, oneshot};

pub(super) const BLOCKED_NONE: u32 = u32::MAX;
const PACKED_INLINE_LENS: usize = 16;

pub(super) type StreamDropNotice = (u32, bool, bool);
pub(super) type UnitReply = oneshot::Sender<Result<(), TokioH2Error>>;
pub(super) type OpenReply = oneshot::Sender<Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error>>;
pub(super) type PendingOpen = (OpenKind, OpenReply);

pub(super) enum HeaderCmdKind {
    Info,
    Response(bool),
    Trailers,
}

pub(super) struct PackedHeaders {
    buf: Vec<u8>,
    inline_lens: [(u32, u32); PACKED_INLINE_LENS],
    inline_len: u8,
    spill_lens: Option<Vec<(u32, u32)>>,
}

impl PackedHeaders {
    fn from_iter<'a>(count: usize, total: usize, iter: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Self {
        let mut buf = Vec::with_capacity(total);
        let mut inline_lens = [(0u32, 0u32); PACKED_INLINE_LENS];
        if count <= PACKED_INLINE_LENS {
            let mut idx = 0usize;
            for (k, v) in iter {
                buf.extend_from_slice(k);
                buf.extend_from_slice(v);
                inline_lens[idx] = (k.len() as u32, v.len() as u32);
                idx += 1;
            }
            Self { buf, inline_lens, inline_len: idx as u8, spill_lens: None }
        } else {
            let mut lens = Vec::with_capacity(count);
            for (k, v) in iter {
                buf.extend_from_slice(k);
                buf.extend_from_slice(v);
                lens.push((k.len() as u32, v.len() as u32));
            }
            Self { buf, inline_lens, inline_len: 0, spill_lens: Some(lens) }
        }
    }
    pub(super) fn from_slice(headers: &[(&[u8], &[u8])]) -> Self {
        let total: usize = headers.iter().map(|&(k, v)| k.len() + v.len()).sum();
        Self::from_iter(headers.len(), total, headers.iter().copied())
    }
    pub(super) fn from_prefixed(prefix: &[(&[u8], &[u8])], extra: &[(&[u8], &[u8])]) -> Self {
        let total: usize = prefix.iter().chain(extra.iter()).map(|&(k, v)| k.len() + v.len()).sum();
        Self::from_iter(prefix.len() + extra.len(), total, prefix.iter().chain(extra.iter()).copied())
    }
    pub(super) fn from_wt_parts(scheme: &[u8], authority: &[u8], path: &[u8], extra: &[(&[u8], &[u8])]) -> Self {
        let meta = [(scheme, authority), (path, &b""[..])];
        Self::from_prefixed(&meta, extra)
    }
    #[inline]
    fn lens_slice(&self) -> &[(u32, u32)] {
        match self.spill_lens.as_deref() {
            Some(s) => s,
            None => &self.inline_lens[..self.inline_len as usize],
        }
    }
    pub(super) fn with_pairs<R>(&self, f: impl FnOnce(&[(&[u8], &[u8])]) -> R) -> R {
        const INLINE: usize = 32;
        let lens = self.lens_slice();
        let (n, mut off) = (lens.len(), 0usize);
        let mut next = |&(nl, vl): &(u32, u32)| {
            let (nl, vl, start) = (nl as usize, vl as usize, off);
            off += nl + vl;
            (&self.buf[start..start + nl], &self.buf[start + nl..off])
        };
        if n <= INLINE {
            let mut stack = [(&b""[..], &b""[..]); INLINE];
            for (dst, l) in stack[..n].iter_mut().zip(lens) {
                *dst = next(l);
            }
            return f(&stack[..n]);
        }
        let pairs: Vec<_> = lens.iter().map(next).collect();
        f(&pairs)
    }
    pub(super) fn with_wt_parts<R>(&self, f: impl FnOnce(&[u8], &[u8], &[u8], &[(&[u8], &[u8])]) -> R) -> R {
        const INLINE: usize = 32;
        let lens = self.lens_slice();
        let mut off = 0usize;
        let mut next = |&(nl, vl): &(u32, u32)| {
            let (nl, vl, start) = (nl as usize, vl as usize, off);
            off += nl + vl;
            (&self.buf[start..start + nl], &self.buf[start + nl..off])
        };
        let (scheme, authority) = lens.first().map_or((&b""[..], &b""[..]), &mut next);
        let (path, _) = lens.get(1).map_or((&b""[..], &b""[..]), &mut next);
        let extra_lens = if lens.len() > 2 { &lens[2..] } else { &[] };
        if extra_lens.len() <= INLINE {
            let mut stack = [(&b""[..], &b""[..]); INLINE];
            for (dst, l) in stack[..extra_lens.len()].iter_mut().zip(extra_lens) {
                *dst = next(l);
            }
            return f(scheme, authority, path, &stack[..extra_lens.len()]);
        }
        let pairs: Vec<_> = extra_lens.iter().map(next).collect();
        f(scheme, authority, path, &pairs)
    }
}

pub(super) enum OpenKind {
    Standard { headers: PackedHeaders, end_stream: bool },
    WebTransport { packed: PackedHeaders },
}

pub(super) enum DriverCmd {
    OpenStream { kind: OpenKind, reply: OpenReply },
    SendHeaders { stream_id: u32, kind: HeaderCmdKind, headers: PackedHeaders, reply: UnitReply },
    AcceptWebTransport { stream_id: u32, extra: PackedHeaders, reply: UnitReply },
    SendTooEarly { stream_id: u32, reply: UnitReply },
    SendData { stream_id: u32, data: Vec<u8>, end_stream: bool, reply: UnitReply },
    SendCapsule { stream_id: u32, is_wt: bool, data: Vec<u8>, end_stream: bool, reply: UnitReply },
    SendPriorityUpdate { push: bool, prioritized_element_id: u32, priority_field_value: Vec<u8>, reply: UnitReply },
    QuerySendWindow { stream_id: u32, reply: oneshot::Sender<Result<usize, TokioH2Error>> },
    ReserveSendCapacity { stream_id: u32, want: usize, reply: oneshot::Sender<Result<usize, TokioH2Error>> },
    ResetStream { stream_id: u32, error_code: ErrorCode, reply: UnitReply },
    ReleaseCapacity { stream_id: u32, bytes: u32, reply: UnitReply },
    Ping { reply: oneshot::Sender<Result<[u8; 8], TokioH2Error>> },
    BeginGracefulShutdown { reply: oneshot::Sender<Result<[u8; 8], TokioH2Error>> },
    GoAway { error_code: ErrorCode, debug_data: Vec<u8>, reply: UnitReply },
}

pub(super) enum PendingSend {
    Data { data: Vec<u8>, shared: Option<Arc<Vec<u8>>>, pos: usize, end_stream: bool, reply: UnitReply },
    Trailers { headers: PackedHeaders, reply: UnitReply },
}

impl PendingSend {
    #[inline]
    pub(super) fn remaining_bytes(&self) -> usize {
        match self {
            Self::Data { data, shared, pos, .. } => shared.as_ref().map_or_else(|| data.len(), |s| s.len()).saturating_sub(*pos),
            Self::Trailers { .. } => 0,
        }
    }
    pub(super) fn fail(self, err: TokioH2Error) {
        match self {
            Self::Data { reply, .. } | Self::Trailers { reply, .. } => _ = reply.send(Err(err)),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct StreamShared {
    used_capacity: AtomicU32,
    terminal_error: Mutex<Option<TokioH2Error>>,
}

impl StreamShared {
    pub(super) fn set_terminal_error(&self, err: TokioH2Error) {
        let mut guard = self.terminal_error.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(err);
        }
    }
    fn take_terminal_error(&self) -> Option<TokioH2Error> {
        self.terminal_error.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

pub(super) struct StreamTrack {
    pub(super) tx: Option<mpsc::Sender<Result<TokioH2Event, TokioH2Error>>>,
    pub(super) shared: Arc<StreamShared>,
    pub(super) unreleased: u32,
    pub(super) pending_events: VecDeque<Result<TokioH2Event, TokioH2Error>>,
    pub(super) blocked: Option<BlockedSend<Result<TokioH2Event, TokioH2Error>>>,
    pub(super) blocked_idx: u32,
    pub(super) terminal_error: Option<TokioH2Error>,
    pub(super) close_after_drain: bool,
    pub(super) recv_dropped: bool,
}

impl StreamTrack {
    pub(super) fn new(tx: Option<mpsc::Sender<Result<TokioH2Event, TokioH2Error>>>, shared: Arc<StreamShared>) -> Self {
        Self { tx, shared, unreleased: 0, pending_events: VecDeque::new(), blocked: None, blocked_idx: BLOCKED_NONE, terminal_error: None, close_after_drain: false, recv_dropped: false }
    }
    #[inline]
    pub(super) fn has_receiver(&self) -> bool {
        self.tx.is_some()
    }
    #[inline]
    pub(super) fn has_pending_delivery(&self) -> bool {
        self.blocked.is_some() || !self.pending_events.is_empty()
    }
    pub(super) fn deliver_terminal_error(&mut self, err: TokioH2Error) {
        if self.has_pending_delivery() {
            if self.terminal_error.is_none() {
                self.terminal_error = Some(err);
            }
            self.close_after_drain = true;
        } else if let Some(tx) = self.tx.take()
            && let Err(mpsc::error::TrySendError::Full(Err(e))) = tx.try_send(Err(err))
        {
            self.shared.set_terminal_error(e);
        }
    }
}

type ReserveFut<T> = Pin<Box<dyn Future<Output = Result<mpsc::OwnedPermit<T>, mpsc::error::SendError<()>>> + Send>>;

pub(super) struct BlockedSend<T>(pub(super) Option<T>, ReserveFut<T>);

impl<T: Send + 'static> BlockedSend<T> {
    pub(super) fn new(tx: mpsc::Sender<T>, item: T) -> Self {
        Self(Some(item), Box::pin(tx.reserve_owned()))
    }
    pub(super) fn poll_deliver(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        self.1.as_mut().poll(cx).map(|r| {
            r.map(|p| {
                if let Some(item) = self.0.take() {
                    p.send(item);
                }
            })
            .is_ok()
        })
    }
}

async fn send_cmd<T>(cmd_tx: &mpsc::Sender<DriverCmd>, build: impl FnOnce(oneshot::Sender<Result<T, TokioH2Error>>) -> DriverCmd) -> Result<T, TokioH2Error> {
    let (tx, rx) = oneshot::channel();
    cmd_tx.send(build(tx)).await.map_err(|_| conn_closed_err())?;
    rx.await.map_err(|_| conn_closed_err())?
}

fn sub_atomic_u32(a: &AtomicU32, delta: u32) {
    let mut cur = a.load(Ordering::Relaxed);
    while let Err(next) = a.compare_exchange_weak(cur, cur.saturating_sub(delta), Ordering::Relaxed, Ordering::Relaxed) {
        cur = next;
    }
}

/// Incoming HTTP/2 server request surfaced by [`TokioH2ServerAccept::accept_request`] or [`TokioH2Handle::accept_request`].
#[derive(Debug)]
pub struct TokioH2ServerRequest {
    /// HTTP/2 stream identifier.
    pub stream_id: u32,
    /// Decoded request `(name, value)` header pairs.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether `END_STREAM` was set on the request `HEADERS` frame.
    pub end_stream: bool,
    /// Outbound stream handle for sending response headers, data, trailers, or `RST_STREAM`.
    pub send: TokioH2SendStream,
    /// Inbound stream handle for receiving request `DATA`, `Trailers`, or `Reset` events.
    pub recv: TokioH2RecvStream,
}

/// Bounded server request acceptance channel returned by [`super::TokioH2Driver::split_server`].
#[derive(Debug)]
pub struct TokioH2ServerAccept {
    rx: mpsc::Receiver<TokioH2ServerRequest>,
    _cmd_tx: mpsc::Sender<DriverCmd>,
}

impl TokioH2ServerAccept {
    pub(super) fn new(rx: mpsc::Receiver<TokioH2ServerRequest>, _cmd_tx: mpsc::Sender<DriverCmd>) -> Self {
        Self { rx, _cmd_tx }
    }
    /// Awaits the next incoming HTTP/2 server request, or `None` once the connection closes.
    pub async fn accept_request(&mut self) -> Option<TokioH2ServerRequest> {
        self.rx.recv().await
    }
}

/// Alias for [`TokioH2FlowControl`] matching `hyperium/h2::FlowControl`.
pub type FlowControl = TokioH2FlowControl;

/// Cloneable receive flow-control handle for releasing stream and connection window capacity asynchronously.
#[derive(Clone, Debug)]
pub struct TokioH2FlowControl {
    stream_id: u32,
    cmd_tx: mpsc::Sender<DriverCmd>,
    shared: Arc<StreamShared>,
}

impl TokioH2FlowControl {
    /// Returns the HTTP/2 stream identifier controlled by this handle.
    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    /// Returns the number of received `DATA` bytes delivered to the caller that have not yet been released via [`Self::release_capacity`].
    #[inline]
    pub fn used_capacity(&self) -> u32 {
        self.shared.used_capacity.load(Ordering::Relaxed)
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply }).await?;
        sub_atomic_u32(&self.shared.used_capacity, bytes);
        Ok(())
    }
    /// Releases all currently tracked [`Self::used_capacity`] bytes for this stream and connection, returning bytes released.
    pub async fn release_all(&self) -> Result<u32, TokioH2Error> {
        let used = self.used_capacity();
        if used == 0 {
            return Ok(0);
        }
        self.release_capacity(used).await?;
        Ok(used)
    }
}

/// Snapshot of live peer HTTP/2 `SETTINGS` parameters observed by a split [`super::TokioH2Connection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokioH2PeerSettings {
    /// Peer `SETTINGS_MAX_CONCURRENT_STREAMS`, if advertised.
    pub max_concurrent_streams: Option<u32>,
    /// Peer `SETTINGS_MAX_FRAME_SIZE` (default `16_384`).
    pub max_frame_size: u32,
    /// Peer `SETTINGS_INITIAL_WINDOW_SIZE` (default `65_535`).
    pub initial_window_size: u32,
    /// Peer `SETTINGS_MAX_HEADER_LIST_SIZE`, if advertised.
    pub max_header_list_size: Option<u32>,
    /// Effective outbound max frame size (`min(local_cap, peer_max_frame_size)`).
    pub effective_max_send_frame_size: u32,
    /// Whether the peer enabled RFC 8441 Extended `CONNECT`.
    pub enable_connect_protocol: bool,
    /// Whether WebTransport-over-HTTP/2 has been negotiated.
    pub webtransport_negotiated: bool,
}

/// Connection-level HTTP/2 control event emitted by a split [`super::TokioH2Connection`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokioH2ControlEvent {
    /// Peer sent a non-ACK `SETTINGS` frame; carries the updated [`TokioH2PeerSettings`] snapshot.
    Settings(TokioH2PeerSettings),
    /// Peer sent an RFC 8336 `ORIGIN` frame (`0x0c`) with raw 16-bit length-prefixed ASCII origin entries.
    Origin {
        /// Raw `ORIGIN` frame payload.
        payload: Vec<u8>,
    },
    /// Peer sent an RFC 7838 `ALTSVC` frame (`0x0a`).
    AltSvc {
        /// Target stream identifier (`0` when `origin` is non-empty).
        stream_id: u32,
        /// ASCII origin (empty when `stream_id != 0`).
        origin: Vec<u8>,
        /// Alt-Svc field value.
        field_value: Vec<u8>,
    },
    /// Peer sent a `GOAWAY` frame.
    GoAway {
        /// Highest peer-processed stream ID.
        last_stream_id: u32,
        /// Wire error code.
        error_code: ErrorCode,
    },
}

/// Live subscription stream of [`TokioH2ControlEvent`]s from a split [`super::TokioH2Connection`].
#[derive(Debug)]
pub struct TokioH2ControlEvents {
    rx: Option<broadcast::Receiver<TokioH2ControlEvent>>,
}

impl TokioH2ControlEvents {
    /// Awaits the next [`TokioH2ControlEvent`], skipping any lagged entries, or returns `None` once the connection closes.
    pub async fn recv(&mut self) -> Option<TokioH2ControlEvent> {
        let rx = self.rx.as_mut()?;
        loop {
            match rx.recv().await {
                Ok(ev) => return Some(ev),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => {
                    self.rx = None;
                    return None;
                }
            }
        }
    }
    /// Non-blocking attempt to receive the next queued [`TokioH2ControlEvent`].
    pub fn try_recv(&mut self) -> Option<TokioH2ControlEvent> {
        let rx = self.rx.as_mut()?;
        loop {
            match rx.try_recv() {
                Ok(ev) => return Some(ev),
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Empty) => return None,
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.rx = None;
                    return None;
                }
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct SharedConnState {
    pub(super) liveness: AtomicU8,
    remote_mcs: AtomicU32,
    remote_mfs: AtomicU32,
    remote_iws: AtomicU32,
    remote_mhls: AtomicU32,
    eff_max_send_frame: AtomicU32,
    peer_flags: AtomicU8,
    ctrl_tx: Mutex<Option<broadcast::Sender<TokioH2ControlEvent>>>,
}

impl SharedConnState {
    pub(super) fn from_conn(conn: &H2Connection) -> Self {
        let (tx, _) = broadcast::channel(DEFAULT_CONTROL_EVENT_CAP);
        let s = Self {
            liveness: AtomicU8::new(LIVENESS_ALIVE),
            remote_mcs: AtomicU32::new(0),
            remote_mfs: AtomicU32::new(0),
            remote_iws: AtomicU32::new(0),
            remote_mhls: AtomicU32::new(0),
            eff_max_send_frame: AtomicU32::new(0),
            peer_flags: AtomicU8::new(0),
            ctrl_tx: Mutex::new(Some(tx)),
        };
        let _ = s.sync_from_conn(conn);
        s
    }
    pub(super) fn sync_from_conn(&self, conn: &H2Connection) -> TokioH2PeerSettings {
        let mcs = conn.remote_max_concurrent_streams();
        let mhls = conn.remote_max_header_list_size().map(|v| u32::try_from(v).unwrap_or(u32::MAX));
        let mfs = conn.remote_max_frame_size();
        let iws = conn.remote_initial_window_size();
        let eff = conn.effective_max_send_frame_size();
        let ecp = conn.remote_enable_connect_protocol();
        let wt = conn.webtransport_negotiated();
        let mut flags = 0u8;
        if let Some(v) = mcs {
            self.remote_mcs.store(v, Ordering::Relaxed);
            flags |= PEER_FLAG_HAS_MCS;
        }
        if let Some(v) = mhls {
            self.remote_mhls.store(v, Ordering::Relaxed);
            flags |= PEER_FLAG_HAS_MHLS;
        }
        if ecp {
            flags |= PEER_FLAG_CONNECT_PROTO;
        }
        if wt {
            flags |= PEER_FLAG_WT_NEGOTIATED;
        }
        self.remote_mfs.store(mfs, Ordering::Relaxed);
        self.remote_iws.store(iws, Ordering::Relaxed);
        self.eff_max_send_frame.store(eff, Ordering::Relaxed);
        self.peer_flags.store(flags, Ordering::Release);
        TokioH2PeerSettings {
            max_concurrent_streams: mcs,
            max_frame_size: mfs,
            initial_window_size: iws,
            max_header_list_size: mhls,
            effective_max_send_frame_size: eff,
            enable_connect_protocol: ecp,
            webtransport_negotiated: wt,
        }
    }
    fn snapshot(&self) -> TokioH2PeerSettings {
        let flags = self.peer_flags.load(Ordering::Acquire);
        TokioH2PeerSettings {
            max_concurrent_streams: ((flags & PEER_FLAG_HAS_MCS) != 0).then(|| self.remote_mcs.load(Ordering::Relaxed)),
            max_frame_size: self.remote_mfs.load(Ordering::Relaxed),
            initial_window_size: self.remote_iws.load(Ordering::Relaxed),
            max_header_list_size: ((flags & PEER_FLAG_HAS_MHLS) != 0).then(|| self.remote_mhls.load(Ordering::Relaxed)),
            effective_max_send_frame_size: self.eff_max_send_frame.load(Ordering::Relaxed),
            enable_connect_protocol: (flags & PEER_FLAG_CONNECT_PROTO) != 0,
            webtransport_negotiated: (flags & PEER_FLAG_WT_NEGOTIATED) != 0,
        }
    }
    pub(super) fn has_ctrl_subscribers(&self) -> bool {
        self.ctrl_tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|tx| tx.receiver_count() > 0)
    }
    pub(super) fn emit_control(&self, ev: TokioH2ControlEvent) {
        if let Some(tx) = self.ctrl_tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
            && tx.receiver_count() > 0
        {
            let _ = tx.send(ev);
        }
    }
    fn subscribe(&self) -> TokioH2ControlEvents {
        let rx = self.ctrl_tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(broadcast::Sender::subscribe);
        TokioH2ControlEvents { rx }
    }
    pub(super) fn close_control(&self) {
        let _ = self.ctrl_tx.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// Cloneable, `Send + Sync` handle to a split HTTP/2 connection ([`super::TokioH2Driver::split`] or [`super::TokioH2Driver::split_server`]) for multiplexing streams or pooling in [`super::TokioH2ClientPool`].
#[derive(Clone, Debug)]
pub struct TokioH2Handle {
    cmd_tx: mpsc::Sender<DriverCmd>,
    shared: Arc<SharedConnState>,
    accept_rx: Option<Arc<tokio::sync::Mutex<mpsc::Receiver<TokioH2ServerRequest>>>>,
    upgraded_stream: Option<Arc<Mutex<Option<TokioH2RecvStream>>>>,
}

impl TokioH2Handle {
    pub(super) fn new(
        cmd_tx: mpsc::Sender<DriverCmd>, shared: Arc<SharedConnState>, accept_rx: Option<Arc<tokio::sync::Mutex<mpsc::Receiver<TokioH2ServerRequest>>>>, upgraded_stream: Option<Arc<Mutex<Option<TokioH2RecvStream>>>>,
    ) -> Self {
        Self { cmd_tx, shared, accept_rx, upgraded_stream }
    }
    pub(super) fn cmd_tx_clone(&self) -> mpsc::Sender<DriverCmd> {
        self.cmd_tx.clone()
    }
    /// Takes the pre-registered [`TokioH2RecvStream`] for client stream `1` when split from an `Upgrade: h2c` driver, returning `None` if already taken or not applicable.
    pub fn take_upgraded_stream(&self) -> Option<TokioH2RecvStream> {
        self.upgraded_stream.as_ref()?.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
    /// Returns the current [`MuxLiveness`] state (`Alive`, `Draining`, or `Dead`) of the underlying [`super::TokioH2Connection`] driver.
    #[inline]
    pub fn liveness(&self) -> MuxLiveness {
        if self.cmd_tx.is_closed() {
            return MuxLiveness::Dead;
        }
        match self.shared.liveness.load(Ordering::Acquire) {
            LIVENESS_ALIVE => MuxLiveness::Alive,
            LIVENESS_DRAINING => MuxLiveness::Draining,
            _ => MuxLiveness::Dead,
        }
    }
    /// Returns `true` if the underlying [`super::TokioH2Connection`] driver is still active and accepting new streams.
    #[inline]
    pub fn is_alive(&self) -> bool {
        self.liveness() == MuxLiveness::Alive
    }
    /// Returns a lock-free snapshot of the peer's live HTTP/2 `SETTINGS` parameters.
    #[inline]
    pub fn peer_settings(&self) -> TokioH2PeerSettings {
        self.shared.snapshot()
    }
    /// Returns the peer's live advertised `SETTINGS_MAX_CONCURRENT_STREAMS`, if received.
    #[inline]
    pub fn remote_max_concurrent_streams(&self) -> Option<u32> {
        self.peer_settings().max_concurrent_streams
    }
    /// Returns the peer's live advertised `SETTINGS_MAX_FRAME_SIZE`.
    #[inline]
    pub fn remote_max_frame_size(&self) -> u32 {
        self.peer_settings().max_frame_size
    }
    /// Returns the effective maximum outbound frame payload size (`min(local_cap, peer_max_frame_size)`).
    #[inline]
    pub fn effective_max_send_frame_size(&self) -> u32 {
        self.peer_settings().effective_max_send_frame_size
    }
    /// Subscribes to live connection-level HTTP/2 control events (`SETTINGS`, `ORIGIN`, `ALTSVC`, `GOAWAY`).
    #[inline]
    pub fn subscribe_control_events(&self) -> TokioH2ControlEvents {
        self.shared.subscribe()
    }
    /// Opens a new client request stream, asynchronously awaiting peer `MAX_CONCURRENT_STREAMS` capacity if currently full.
    pub async fn open_stream(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::OpenStream { kind: OpenKind::Standard { headers: PackedHeaders::from_slice(headers), end_stream }, reply }).await
    }
    /// Alias for [`Self::open_stream`] to initiate a multiplexed HTTP/2 request.
    pub async fn send_request(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        self.open_stream(headers, end_stream).await
    }
    /// Opens an RFC 8441 Extended `CONNECT` stream (`:method: CONNECT`, `:protocol`, `:scheme`, `:authority`, `:path`).
    pub async fn open_extended_connect(&self, protocol: &[u8], scheme: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])]) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        let headers = extended_connect_headers(protocol, scheme, authority, path, extra_headers);
        send_cmd(&self.cmd_tx, |reply| DriverCmd::OpenStream { kind: OpenKind::Standard { headers, end_stream: false }, reply }).await
    }
    /// Opens a WebTransport-over-HTTP/2 session stream (`:protocol = webtransport`) once negotiated.
    pub async fn open_webtransport_session(&self, scheme: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])]) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        let packed = PackedHeaders::from_wt_parts(scheme, authority, path, extra_headers);
        send_cmd(&self.cmd_tx, |reply| DriverCmd::OpenStream { kind: OpenKind::WebTransport { packed }, reply }).await
    }
    /// Accepts an incoming WebTransport-over-HTTP/2 Extended `CONNECT` request on `stream_id` with a `200` response.
    pub async fn accept_webtransport_session(&self, stream_id: u32, extra_headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::AcceptWebTransport { stream_id, extra: PackedHeaders::from_slice(extra_headers), reply }).await
    }
    /// Awaits the next incoming server request when created via [`super::TokioH2Driver::split`] on a server connection.
    pub async fn accept_request(&self) -> Option<TokioH2ServerRequest> {
        let rx = self.accept_rx.as_ref()?;
        rx.lock().await.recv().await
    }
    async fn send_headers_cmd(&self, stream_id: u32, kind: HeaderCmdKind, headers: PackedHeaders) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendHeaders { stream_id, kind, headers, reply }).await
    }
    /// Sends `1xx` informational response `headers` on server `stream_id`.
    pub async fn send_informational_response(&self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_headers_cmd(stream_id, HeaderCmdKind::Info, PackedHeaders::from_slice(headers)).await
    }
    /// Sends an RFC 8297 `103 Early Hints` informational response with `headers` on server `stream_id`.
    pub async fn send_early_hints(&self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_headers_cmd(stream_id, HeaderCmdKind::Info, early_hints_headers(headers)).await
    }
    /// Sends final response `headers` on server `stream_id`.
    pub async fn send_response(&self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.send_headers_cmd(stream_id, HeaderCmdKind::Response(end_stream), PackedHeaders::from_slice(headers)).await
    }
    /// Sends an RFC 8470 `425 Too Early` final response (`END_STREAM`) on server `stream_id`.
    pub async fn send_too_early(&self, stream_id: u32) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendTooEarly { stream_id, reply }).await
    }
    /// Sends `DATA` bytes on `stream_id`, awaiting flow-control window capacity and respecting RFC 9218 stream priority.
    pub async fn send_data(&self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        self.send_data_owned(stream_id, data.to_vec(), end_stream).await
    }
    /// Zero-copy owned variant of [`Self::send_data`], moving `data` directly to the vectored transport writer without intermediate copies.
    pub async fn send_data_owned(&self, stream_id: u32, data: Vec<u8>, end_stream: bool) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendData { stream_id, data, end_stream, reply }).await
    }
    /// Sends an RFC 9297 HTTP Capsule on an active Extended `CONNECT` `stream_id`, awaiting flow-control window capacity.
    pub async fn send_capsule(&self, stream_id: u32, capsule_type: u64, payload: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        let data = encode_raw_capsule_vec(capsule_type, payload)?;
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendCapsule { stream_id, is_wt: false, data, end_stream, reply }).await
    }
    /// Sends a WebTransport-over-HTTP/2 [`WtCapsule`] on an active WebTransport session `stream_id`, awaiting flow-control window capacity.
    pub async fn send_wt_capsule(&self, stream_id: u32, capsule: &WtCapsule<'_>, end_stream: bool) -> Result<(), TokioH2Error> {
        let data = encode_wt_capsule_vec(capsule)?;
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendCapsule { stream_id, is_wt: true, data, end_stream, reply }).await
    }
    /// Sends an RFC 9218 `PRIORITY_UPDATE` frame (`0x10` for requests, `0x11` for push streams).
    pub async fn send_priority_update(&self, push: bool, prioritized_element_id: u32, priority_field_value: &[u8]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendPriorityUpdate { push, prioritized_element_id, priority_field_value: priority_field_value.to_vec(), reply }).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on `stream_id`.
    pub async fn send_trailers(&self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_headers_cmd(stream_id, HeaderCmdKind::Trailers, PackedHeaders::from_slice(headers)).await
    }
    /// Sends `RST_STREAM` with `error_code` on `stream_id`.
    pub async fn reset_stream(&self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ResetStream { stream_id, error_code, reply }).await
    }
    /// Releases `bytes` of receive flow-control capacity for `stream_id` (or connection when `stream_id == 0`).
    pub async fn release_capacity(&self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ReleaseCapacity { stream_id, bytes, reply }).await
    }
    /// Sends a `PING` frame and asynchronously awaits the matching peer `PING ACK`.
    pub async fn ping(&self) -> Result<[u8; 8], TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::Ping { reply }).await
    }
    /// Initiates RFC 9113 §6.8 two-phase graceful shutdown (`GOAWAY(2^31 - 1, NO_ERROR)` + `PING`, then `GOAWAY(last_processed_stream_id, NO_ERROR)` on `PING ACK`) and returns the `PING` payload.
    pub async fn begin_graceful_shutdown(&self) -> Result<[u8; 8], TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::BeginGracefulShutdown { reply }).await
    }
    /// Initiates shutdown (`GOAWAY`): uses two-phase graceful `GOAWAY` + `PING` when `error_code == ErrorCode::NoError && debug_data.is_empty()`, otherwise sends an immediate `GOAWAY`.
    pub async fn goaway(&self, error_code: ErrorCode, debug_data: &[u8]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::GoAway { error_code, debug_data: debug_data.to_vec(), reply }).await
    }
}

enum CapWaitState {
    Sending(Box<BlockedSend<DriverCmd>>, Option<oneshot::Receiver<Result<usize, TokioH2Error>>>),
    Waiting(oneshot::Receiver<Result<usize, TokioH2Error>>),
}

impl fmt::Debug for CapWaitState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sending(..) => f.write_str("CapWaitState::Sending"),
            Self::Waiting(..) => f.write_str("CapWaitState::Waiting"),
        }
    }
}

/// Outbound half of a multiplexed HTTP/2 stream returned by [`TokioH2Handle::open_stream`] or [`TokioH2ServerRequest`]; dropping unfinished emits `RST_STREAM(CANCEL)` and reclaims connection window.
#[derive(Debug)]
pub struct TokioH2SendStream {
    stream_id: u32,
    cmd_tx: mpsc::Sender<DriverCmd>,
    drop_tx: mpsc::UnboundedSender<StreamDropNotice>,
    pub(super) local_closed: bool,
    reserved_capacity: usize,
    cap_wait: Option<CapWaitState>,
}

impl TokioH2SendStream {
    pub(super) fn new(stream_id: u32, cmd_tx: mpsc::Sender<DriverCmd>, drop_tx: mpsc::UnboundedSender<StreamDropNotice>, local_closed: bool) -> Self {
        Self { stream_id, cmd_tx, drop_tx, local_closed, reserved_capacity: 0, cap_wait: None }
    }
    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    /// Returns the currently reserved send capacity in bytes granted by [`Self::reserve_capacity`] or [`Self::poll_capacity`].
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.reserved_capacity
    }
    async fn send_closing(&mut self, close: bool, build: impl FnOnce(u32, oneshot::Sender<Result<(), TokioH2Error>>) -> DriverCmd) -> Result<(), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(build(self.stream_id, tx)).await.map_err(|_| conn_closed_err())?;
        let res = rx.await.map_err(|_| conn_closed_err())?;
        if close && res.is_ok() {
            self.local_closed = true;
        }
        res
    }
    async fn send_capsule_bytes(&mut self, is_wt: bool, data: Vec<u8>, end_stream: bool) -> Result<(), TokioH2Error> {
        self.reserved_capacity = self.reserved_capacity.saturating_sub(data.len());
        self.send_closing(end_stream, |stream_id, reply| DriverCmd::SendCapsule { stream_id, is_wt, data, end_stream, reply }).await
    }
    /// Queries the currently available effective send window (`min(conn_send_window, stream_send_window)`) in bytes.
    pub async fn available_send_window(&self) -> Result<usize, TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::QuerySendWindow { stream_id: self.stream_id, reply }).await
    }
    /// Polls for up to `want` bytes of send capacity, enforcing stream-level and connection-level flow-control windows plus bounded outbound queue limits.
    pub fn poll_capacity(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<Result<usize, TokioH2Error>> {
        if want == 0 || self.reserved_capacity >= want {
            return Poll::Ready(Ok(self.reserved_capacity));
        }
        if self.cap_wait.is_none() {
            let (tx, rx) = oneshot::channel();
            let cmd = DriverCmd::ReserveSendCapacity { stream_id: self.stream_id, want, reply: tx };
            match self.cmd_tx.try_send(cmd) {
                Ok(()) => self.cap_wait = Some(CapWaitState::Waiting(rx)),
                Err(mpsc::error::TrySendError::Full(cmd)) => self.cap_wait = Some(CapWaitState::Sending(Box::new(BlockedSend::new(self.cmd_tx.clone(), cmd)), Some(rx))),
                Err(mpsc::error::TrySendError::Closed(_)) => return Poll::Ready(Err(conn_closed_err())),
            }
        }
        loop {
            match self.cap_wait.as_mut() {
                Some(CapWaitState::Sending(blocked, rx_opt)) => match blocked.poll_deliver(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(false) => {
                        self.cap_wait = None;
                        return Poll::Ready(Err(conn_closed_err()));
                    }
                    Poll::Ready(true) => {
                        let Some(rx) = rx_opt.take() else {
                            self.cap_wait = None;
                            return Poll::Ready(Err(conn_closed_err()));
                        };
                        self.cap_wait = Some(CapWaitState::Waiting(rx));
                    }
                },
                Some(CapWaitState::Waiting(rx)) => match Pin::new(rx).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(Ok(granted))) => {
                        self.cap_wait = None;
                        self.reserved_capacity = self.reserved_capacity.max(granted);
                        return Poll::Ready(Ok(granted));
                    }
                    Poll::Ready(Ok(Err(e))) => {
                        self.cap_wait = None;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Err(_)) => {
                        self.cap_wait = None;
                        return Poll::Ready(Err(conn_closed_err()));
                    }
                },
                None => return Poll::Ready(Err(conn_closed_err())),
            }
        }
    }
    /// Asynchronously waits until send flow-control and bounded queue capacity is available on this stream, returning up to `bytes` granted.
    pub async fn reserve_capacity(&mut self, bytes: usize) -> Result<usize, TokioH2Error> {
        core::future::poll_fn(|cx| self.poll_capacity(cx, bytes)).await
    }
    /// Accepts an incoming WebTransport-over-HTTP/2 Extended `CONNECT` request on this server stream with a `200` response.
    pub async fn accept_webtransport_session(&mut self, extra_headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_closing(false, |stream_id, reply| DriverCmd::AcceptWebTransport { stream_id, extra: PackedHeaders::from_slice(extra_headers), reply }).await
    }
    /// Sends `1xx` informational response `headers` on this server stream.
    pub async fn send_informational_response(&mut self, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_closing(false, |stream_id, reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Info, headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends an RFC 8297 `103 Early Hints` informational response with `headers` on this server stream.
    pub async fn send_early_hints(&mut self, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_closing(false, |stream_id, reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Info, headers: early_hints_headers(headers), reply }).await
    }
    /// Sends final response `headers` on this server stream.
    pub async fn send_response(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.send_closing(end_stream, |stream_id, reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Response(end_stream), headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends an RFC 8470 `425 Too Early` final response (`END_STREAM`) on this server stream.
    pub async fn send_too_early(&mut self) -> Result<(), TokioH2Error> {
        self.send_closing(true, |stream_id, reply| DriverCmd::SendTooEarly { stream_id, reply }).await
    }
    /// Sends all bytes of `data` on this stream, awaiting connection and stream flow-control window updates whenever exhausted.
    pub async fn send_data(&mut self, data: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        self.send_data_owned(data.to_vec(), end_stream).await
    }
    /// Zero-copy owned variant of [`Self::send_data`], moving `data` directly to the vectored transport writer without intermediate copies.
    pub async fn send_data_owned(&mut self, data: Vec<u8>, end_stream: bool) -> Result<(), TokioH2Error> {
        self.reserved_capacity = self.reserved_capacity.saturating_sub(data.len());
        self.send_closing(end_stream, |stream_id, reply| DriverCmd::SendData { stream_id, data, end_stream, reply }).await
    }
    /// Sends an RFC 9297 HTTP Capsule on this Extended `CONNECT` stream, awaiting flow-control window capacity.
    pub async fn send_capsule(&mut self, capsule_type: u64, payload: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        let data = encode_raw_capsule_vec(capsule_type, payload)?;
        self.send_capsule_bytes(false, data, end_stream).await
    }
    /// Sends a WebTransport-over-HTTP/2 [`WtCapsule`] on this WebTransport session stream, awaiting flow-control window capacity.
    pub async fn send_wt_capsule(&mut self, capsule: &WtCapsule<'_>, end_stream: bool) -> Result<(), TokioH2Error> {
        let data = encode_wt_capsule_vec(capsule)?;
        self.send_capsule_bytes(true, data, end_stream).await
    }
    /// Sends an RFC 9218 `PRIORITY_UPDATE` frame (`0x10`) targeting this request stream.
    pub async fn send_priority_update(&self, priority_field_value: &[u8]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendPriorityUpdate { push: false, prioritized_element_id: self.stream_id, priority_field_value: priority_field_value.to_vec(), reply }).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on this stream.
    pub async fn send_trailers(&mut self, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_closing(true, |stream_id, reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Trailers, headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends `RST_STREAM` with `error_code` on this stream.
    pub async fn reset(&mut self, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.send_closing(true, |stream_id, reply| DriverCmd::ResetStream { stream_id, error_code, reply }).await
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply }).await
    }
}

impl Drop for TokioH2SendStream {
    fn drop(&mut self) {
        if !self.local_closed {
            let _ = self.drop_tx.send((self.stream_id, true, false));
        }
    }
}

/// Inbound half of a multiplexed HTTP/2 stream returned by [`TokioH2Handle::open_stream`] or [`TokioH2ServerRequest`]; dropping unfinished emits `RST_STREAM(CANCEL)` and reclaims connection window.
#[derive(Debug)]
pub struct TokioH2RecvStream {
    stream_id: u32,
    rx: mpsc::Receiver<Result<TokioH2Event, TokioH2Error>>,
    cmd_tx: mpsc::Sender<DriverCmd>,
    drop_tx: mpsc::UnboundedSender<StreamDropNotice>,
    shared: Arc<StreamShared>,
    pub(super) remote_closed: bool,
}

impl TokioH2RecvStream {
    pub(super) fn new(
        stream_id: u32, rx: mpsc::Receiver<Result<TokioH2Event, TokioH2Error>>, cmd_tx: mpsc::Sender<DriverCmd>, drop_tx: mpsc::UnboundedSender<StreamDropNotice>, shared: Arc<StreamShared>, remote_closed: bool,
    ) -> Self {
        Self { stream_id, rx, cmd_tx, drop_tx, shared, remote_closed }
    }
    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    /// Returns a cloneable [`TokioH2FlowControl`] handle for releasing receive capacity from another task.
    #[inline]
    pub fn capacity_handle(&self) -> TokioH2FlowControl {
        TokioH2FlowControl { stream_id: self.stream_id, cmd_tx: self.cmd_tx.clone(), shared: Arc::clone(&self.shared) }
    }
    /// Alias for [`Self::capacity_handle`] matching `hyperium/h2::RecvStream::flow_control`.
    #[inline]
    pub fn flow_control(&self) -> TokioH2FlowControl {
        self.capacity_handle()
    }
    /// Returns the number of received `DATA` bytes delivered via [`Self::recv_event`] that have not yet been released.
    #[inline]
    pub fn used_capacity(&self) -> u32 {
        self.shared.used_capacity.load(Ordering::Relaxed)
    }
    /// Awaits the next inbound [`TokioH2Event`] for this stream, or `None` once the stream closes cleanly.
    pub async fn recv_event(&mut self) -> Option<Result<TokioH2Event, TokioH2Error>> {
        let item = self.rx.recv().await;
        if item.is_none()
            && let Some(err) = self.shared.take_terminal_error()
        {
            self.remote_closed = true;
            return Some(Err(err));
        }
        if let Some(Ok(TokioH2Event::Data { ref data, .. })) = item
            && !data.is_empty()
        {
            self.shared.used_capacity.fetch_add(data.len().min(u32::MAX as usize) as u32, Ordering::Relaxed);
        }
        if matches!(item, None | Some(Err(_)) | Some(Ok(TokioH2Event::ResponseHeaders { end_stream: true, .. } | TokioH2Event::Data { end_stream: true, .. } | TokioH2Event::Trailers { .. } | TokioH2Event::Reset { .. })))
        {
            self.remote_closed = true;
        }
        item
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply }).await?;
        sub_atomic_u32(&self.shared.used_capacity, bytes);
        Ok(())
    }
}

impl Drop for TokioH2RecvStream {
    fn drop(&mut self) {
        let _ = self.drop_tx.send((self.stream_id, !self.remote_closed, true));
    }
}
