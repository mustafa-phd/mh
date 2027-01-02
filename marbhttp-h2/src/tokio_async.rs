//! Opt-in async Tokio transport driver for [`crate::H2Connection`] (enabled via the `tokio-async` feature).
//!
//! Provides ergonomic async framing, stream handles, flow-control window release, keepalive `PING` scheduling,
//! and graceful `GOAWAY` connection lifecycle management on top of any [`tokio::io::AsyncRead`] + [`tokio::io::AsyncWrite`] stream.
//!
//! ```
//! use marbhttp_h2::{tokio_async::TokioH2Driver, H2Config, H2Role};
//! tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//!     let (c_io, s_io) = tokio::io::duplex(4096);
//!     let (mut c, s) = (TokioH2Driver::new(c_io, H2Config::new().with_role(H2Role::Client)), TokioH2Driver::new(s_io, H2Config::new()));
//!     c.handshake().await.unwrap();
//!     assert_eq!(s.conn().role(), H2Role::Server);
//! });
//! ```

use crate::{Capsule, ErrorCode, H2Config, H2Connection, H2Error, H2Event, H2RequestHead, H2ResponseHead, H2Role, HeaderBlockScratch, PriorityScheduler, PrioritySpec, StreamState, CLIENT_PREFACE, FRAME_HEADER_LEN};
use alloc::{boxed::Box, vec::Vec};
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use marbhttp_header_secure::{
    altsvc::{AltSvcCache, AltSvcCacheConfig, AltSvcError, OriginKey},
    binary_http::{OriginPayloadError, OriginPayloadIter},
    pool::{AltSvcPoolDecision, ConnectionPool, DialOutcome, MuxAcquireOutcome, MuxConnId, MuxPoolStats, MuxReleaseOutcome, PoolConfig, PoolError, PoolKey},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot},
    time::{Instant, Sleep},
};

const READ_BUF_INIT_CAP: usize = 16_384;
const READ_CHUNK_MIN: usize = 4096;
const WRITE_BUF_INIT_CAP: usize = 4096;
const WRITE_FLUSH_THRESHOLD: usize = 16_384;
const MAX_IDLE_READ_CAP: usize = 65_536;
const MAX_IDLE_WRITE_CAP: usize = 32_768;
const MAX_POLL_ITERS: usize = 32;
const MAX_FRAMES_PER_POLL: usize = 64;
const MAX_READ_BYTES_PER_POLL: usize = 65_536;
const DEFAULT_CMD_QUEUE_CAP: usize = 64;
const DEFAULT_STREAM_RECV_QUEUE_CAP: usize = 32;
const DEFAULT_SERVER_ACCEPT_QUEUE_CAP: usize = 64;
/// Unified error returned by [`TokioH2Driver`] operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum TokioH2Error {
    /// Underlying async I/O transport error.
    Io(std::io::Error),
    /// Protocol or state-machine error from [`H2Connection`].
    H2(H2Error),
}

impl fmt::Display for TokioH2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "H2 transport I/O error: {e}"),
            Self::H2(e) => write!(f, "H2 protocol error: {e}"),
        }
    }
}
impl std::error::Error for TokioH2Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::H2(e) => Some(e),
        }
    }
}
impl From<std::io::Error> for TokioH2Error {
    #[inline]
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<H2Error> for TokioH2Error {
    #[inline]
    fn from(e: H2Error) -> Self {
        Self::H2(e)
    }
}
/// Owned event emitted by [`TokioH2Driver::next_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokioH2Event {
    /// Inbound request headers on `stream_id`.
    RequestHeaders {
        /// Stream identifier.
        stream_id: u32,
        /// Decoded `(name, value)` header pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        /// Whether `END_STREAM` was set on the request headers.
        end_stream: bool,
    },
    /// Inbound response headers on `stream_id`.
    ResponseHeaders {
        /// Stream identifier.
        stream_id: u32,
        /// Decoded `(name, value)` header pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        /// Whether `END_STREAM` was set on the response headers.
        end_stream: bool,
    },
    /// Inbound `DATA` payload bytes on `stream_id`.
    Data {
        /// Stream identifier.
        stream_id: u32,
        /// Payload bytes received.
        data: Vec<u8>,
        /// Whether `END_STREAM` was set on this `DATA` frame.
        end_stream: bool,
    },
    /// Peer reset `stream_id` with `error_code`.
    Reset {
        /// Stream identifier.
        stream_id: u32,
        /// Wire error code.
        error_code: ErrorCode,
    },
    /// Peer sent `GOAWAY`.
    GoAway {
        /// Highest peer-processed stream ID.
        last_stream_id: u32,
        /// Wire error code.
        error_code: ErrorCode,
    },
    /// Peer acknowledged a keepalive `PING`.
    PingAck([u8; 8]),
    /// Peer acknowledged our `SETTINGS` frame.
    SettingsAck,
    /// Inbound `1xx` informational response headers on `stream_id`.
    InformationalResponse {
        /// Stream identifier.
        stream_id: u32,
        /// HTTP status code (`100..200`).
        status: u16,
        /// Decoded `(name, value)` header pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// Inbound trailing `HEADERS` (`END_STREAM`) on `stream_id`.
    Trailers {
        /// Stream identifier.
        stream_id: u32,
        /// Decoded `(name, value)` trailer pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// Inbound `PUSH_PROMISE` request headers on `stream_id` promising `promised_stream_id`.
    PushPromise {
        /// Associated client-initiated stream identifier.
        stream_id: u32,
        /// Promised server-initiated stream identifier.
        promised_stream_id: u32,
        /// Decoded `(name, value)` promised request headers.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// Pre-ACK `PUSH_PROMISE` that was automatically cancelled.
    PushPromiseCancelled {
        /// Associated stream identifier.
        stream_id: u32,
        /// Cancelled promised stream identifier.
        promised_stream_id: u32,
    },
    /// Decoded RFC 9297 HTTP Capsule received on an Extended CONNECT stream.
    Capsule {
        /// Extended CONNECT stream identifier.
        stream_id: u32,
        /// Capsule type varint.
        capsule_type: u64,
        /// Capsule payload bytes.
        payload: Vec<u8>,
    },
    /// Peer sent a non-ACK `SETTINGS` frame.
    Settings,
    /// Peer sent a non-ACK `PING` frame.
    Ping([u8; 8]),
    /// Peer sent a `WINDOW_UPDATE` frame.
    WindowUpdate {
        /// Target stream identifier (`0` for connection).
        stream_id: u32,
        /// Applied window increment.
        increment: u32,
    },
    /// Peer sent a `PRIORITY` frame.
    Priority {
        /// Target stream identifier.
        stream_id: u32,
        /// Priority specification.
        priority: PrioritySpec,
    },
    /// Peer sent an RFC 9218 `PRIORITY_UPDATE` frame.
    PriorityUpdate {
        /// `true` for push (`0x11`), `false` for request (`0x10`).
        push: bool,
        /// Prioritized stream or push identifier.
        prioritized_element_id: u32,
        /// Structured Fields priority value.
        priority_field_value: Vec<u8>,
    },
    /// Peer sent an RFC 7838 `ALTSVC` frame.
    AltSvc {
        /// Target stream identifier (`0` when `origin` is non-empty).
        stream_id: u32,
        /// ASCII origin.
        origin: Vec<u8>,
        /// Alt-Svc field value.
        field_value: Vec<u8>,
    },
    /// Peer sent an RFC 8336 `ORIGIN` frame.
    Origin {
        /// Raw 16-bit length-prefixed ASCII origin entries.
        payload: Vec<u8>,
    },
    /// Peer sent a registered HTTP/2 extension frame.
    ExtensionFrame {
        /// Raw extension frame type identifier.
        frame_type: u8,
        /// Raw 8-bit frame flags.
        flags: u8,
        /// Target stream identifier (`0` for connection-level).
        stream_id: u32,
        /// Frame payload bytes.
        payload: Vec<u8>,
    },
}
/// Lightweight handle referencing an HTTP/2 stream managed by [`TokioH2Driver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokioH2Stream {
    stream_id: u32,
}

impl TokioH2Stream {
    /// Creates a handle for an existing `stream_id`.
    #[inline]
    pub const fn new(stream_id: u32) -> Self {
        Self { stream_id }
    }
    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(self) -> u32 {
        self.stream_id
    }
    /// Sends up to the available flow-control window of `data` on this stream and flushes to the transport.
    pub async fn send_data<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        driver.send_data(self.stream_id, data, end_stream).await
    }
    /// Releases `bytes` of receive flow-control capacity for this stream (and connection) and flushes.
    pub async fn release_capacity<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, bytes: u32) -> Result<(), TokioH2Error> {
        driver.release_capacity(self.stream_id, bytes).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on this stream and flushes.
    pub async fn send_trailers<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        driver.send_trailers(self.stream_id, headers).await
    }
    /// Resets this stream with `error_code` and flushes.
    pub async fn reset<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        driver.reset_stream(self.stream_id, error_code).await
    }
}
struct DriverKeepalive {
    interval: Option<Duration>,
    next_ping_seq: u64,
    start: Instant,
    last_activity: Instant,
    pending_ping: Option<([u8; 8], Instant)>,
}
enum PendingEvent {
    Settings { ack: bool },
    Ping { ack: bool, opaque_data: [u8; 8] },
    WindowUpdate { stream_id: u32, increment: u32 },
    GoAway { last_stream_id: u32, error_code: ErrorCode, debug_data: Vec<u8> },
    RstStream { stream_id: u32, error_code: ErrorCode },
    Priority { stream_id: u32, priority: PrioritySpec },
    PriorityUpdate { push: bool, prioritized_element_id: u32, priority_field_value: Vec<u8> },
    AltSvc { stream_id: u32, origin: Vec<u8>, field_value: Vec<u8> },
    Origin { payload: Vec<u8> },
    RequestHeaders { stream_id: u32, head: H2RequestHead, end_stream: bool },
    InformationalResponse { stream_id: u32, head: H2ResponseHead },
    Response { stream_id: u32, head: H2ResponseHead, end_stream: bool },
    Trailers { stream_id: u32 },
    Data { stream_id: u32, data: Vec<u8>, end_stream: bool },
    Capsule { stream_id: u32, capsule_type: u64, payload: Vec<u8> },
    PushPromise { stream_id: u32, promised_stream_id: u32, head: H2RequestHead },
    PushPromiseCancelled { stream_id: u32, promised_stream_id: u32 },
    ExtensionFrame { frame_type: u8, flags: u8, stream_id: u32, payload: Vec<u8> },
}
impl PendingEvent {
    fn from_event(ev: H2Event<'_>) -> Option<Self> {
        Some(match ev {
            H2Event::Settings { ack } => Self::Settings { ack },
            H2Event::Ping { ack, opaque_data } => Self::Ping { ack, opaque_data },
            H2Event::WindowUpdate { stream_id, increment } => Self::WindowUpdate { stream_id, increment },
            H2Event::GoAway { last_stream_id, error_code, debug_data } => Self::GoAway { last_stream_id, error_code, debug_data: debug_data.to_vec() },
            H2Event::RstStream { stream_id, error_code } => Self::RstStream { stream_id, error_code },
            H2Event::Priority { stream_id, priority } => Self::Priority { stream_id, priority },
            H2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value } => Self::PriorityUpdate { push, prioritized_element_id, priority_field_value: priority_field_value.to_vec() },
            H2Event::AltSvc { stream_id, origin, field_value } => Self::AltSvc { stream_id, origin: origin.to_vec(), field_value: field_value.to_vec() },
            H2Event::Origin { payload } => Self::Origin { payload: payload.to_vec() },
            H2Event::RequestHeaders { stream_id, head, end_stream } => Self::RequestHeaders { stream_id, head, end_stream },
            H2Event::InformationalResponse { stream_id, head } => Self::InformationalResponse { stream_id, head },
            H2Event::Response { stream_id, head, end_stream } => Self::Response { stream_id, head, end_stream },
            H2Event::Trailers { stream_id } => Self::Trailers { stream_id },
            H2Event::Data { stream_id, data, end_stream } => Self::Data { stream_id, data: data.to_vec(), end_stream },
            H2Event::Capsule { stream_id, capsule } => Self::Capsule { stream_id, capsule_type: capsule.capsule_type(), payload: capsule.payload().to_vec() },
            H2Event::PushPromise { stream_id, promised_stream_id, head } => Self::PushPromise { stream_id, promised_stream_id, head },
            H2Event::PushPromiseCancelled { stream_id, promised_stream_id } => Self::PushPromiseCancelled { stream_id, promised_stream_id },
            H2Event::ExtensionFrame { frame_type, flags, stream_id, payload } => Self::ExtensionFrame { frame_type, flags, stream_id, payload: payload.to_vec() },
            H2Event::ContinuationPending { .. } | H2Event::Ignored { .. } => return None,
        })
    }
    fn as_h2_event(&self) -> H2Event<'_> {
        match self {
            Self::Settings { ack } => H2Event::Settings { ack: *ack },
            Self::Ping { ack, opaque_data } => H2Event::Ping { ack: *ack, opaque_data: *opaque_data },
            Self::WindowUpdate { stream_id, increment } => H2Event::WindowUpdate { stream_id: *stream_id, increment: *increment },
            Self::GoAway { last_stream_id, error_code, debug_data } => H2Event::GoAway { last_stream_id: *last_stream_id, error_code: *error_code, debug_data },
            Self::RstStream { stream_id, error_code } => H2Event::RstStream { stream_id: *stream_id, error_code: *error_code },
            Self::Priority { stream_id, priority } => H2Event::Priority { stream_id: *stream_id, priority: *priority },
            Self::PriorityUpdate { push, prioritized_element_id, priority_field_value } => H2Event::PriorityUpdate { push: *push, prioritized_element_id: *prioritized_element_id, priority_field_value },
            Self::AltSvc { stream_id, origin, field_value } => H2Event::AltSvc { stream_id: *stream_id, origin, field_value },
            Self::Origin { payload } => H2Event::Origin { payload },
            Self::RequestHeaders { stream_id, head, end_stream } => H2Event::RequestHeaders { stream_id: *stream_id, head: *head, end_stream: *end_stream },
            Self::InformationalResponse { stream_id, head } => H2Event::InformationalResponse { stream_id: *stream_id, head: *head },
            Self::Response { stream_id, head, end_stream } => H2Event::Response { stream_id: *stream_id, head: *head, end_stream: *end_stream },
            Self::Trailers { stream_id } => H2Event::Trailers { stream_id: *stream_id },
            Self::Data { stream_id, data, end_stream } => H2Event::Data { stream_id: *stream_id, data, end_stream: *end_stream },
            Self::Capsule { stream_id, capsule_type, payload } => H2Event::Capsule { stream_id: *stream_id, capsule: Capsule::from_raw(*capsule_type, payload) },
            Self::PushPromise { stream_id, promised_stream_id, head } => H2Event::PushPromise { stream_id: *stream_id, promised_stream_id: *promised_stream_id, head: *head },
            Self::PushPromiseCancelled { stream_id, promised_stream_id } => H2Event::PushPromiseCancelled { stream_id: *stream_id, promised_stream_id: *promised_stream_id },
            Self::ExtensionFrame { frame_type, flags, stream_id, payload } => H2Event::ExtensionFrame { frame_type: *frame_type, flags: *flags, stream_id: *stream_id, payload },
        }
    }
}
/// Async Tokio transport driver wrapping [`H2Connection`] over any [`AsyncRead`] + [`AsyncWrite`] I/O stream.
pub struct TokioH2Driver<IO> {
    io: IO,
    conn: H2Connection,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    needs_io_flush: bool,
    preface_done: bool,
    handshake_sent: bool,
    ka: DriverKeepalive,
    pending_event: Option<PendingEvent>,
    split_caps: [usize; 3],
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TokioH2Driver<IO> {
    /// Creates a new async HTTP/2 driver from `io` and `config`.
    pub fn new(io: IO, config: H2Config) -> Self {
        Self::from_conn(io, H2Connection::new(config))
    }
    /// Wraps an existing [`H2Connection`] and async I/O transport.
    pub fn from_conn(io: IO, conn: H2Connection) -> Self {
        let (now, preface_done) = (Instant::now(), conn.role() != H2Role::Server);
        let (read_buf, write_buf) = (alloc::vec![0u8; if preface_done { READ_BUF_INIT_CAP } else { CLIENT_PREFACE.len() }], Vec::with_capacity(WRITE_BUF_INIT_CAP));
        let ka = DriverKeepalive { interval: None, next_ping_seq: 1, start: now, last_activity: now, pending_ping: None };
        let split_caps = [DEFAULT_CMD_QUEUE_CAP, DEFAULT_STREAM_RECV_QUEUE_CAP, DEFAULT_SERVER_ACCEPT_QUEUE_CAP];
        Self { io, conn, read_buf, read_pos: 0, read_len: 0, write_buf, write_pos: 0, needs_io_flush: false, preface_done, handshake_sent: false, ka, pending_event: None, split_caps }
    }
    /// Configures bounded command, per-stream receive, and server-accept queue capacities for [`Self::split`] and [`Self::split_server`].
    #[inline]
    pub const fn with_split_capacities(mut self, cmd_cap: usize, stream_recv_cap: usize, server_accept_cap: usize) -> Self {
        self.split_caps = [if cmd_cap == 0 { 1 } else { cmd_cap }, if stream_recv_cap == 0 { 1 } else { stream_recv_cap }, if server_accept_cap == 0 { 1 } else { server_accept_cap }];
        self
    }
    fn split_inner(self, separate_accept: bool) -> (TokioH2Handle, Option<TokioH2ServerAccept>, TokioH2Connection<IO>) {
        let [cmd_cap, stream_recv_cap, accept_cap] = self.split_caps;
        let ((cmd_tx, cmd_rx), (drop_tx, drop_rx), alive) = (mpsc::channel(cmd_cap), mpsc::unbounded_channel(), Arc::new(AtomicBool::new(true)));
        let (accept_tx, accept_rx, server_accept) = if separate_accept || self.conn.role() == H2Role::Server {
            let (atx, arx) = mpsc::channel(accept_cap);
            if separate_accept {
                (Some(atx), None, Some(TokioH2ServerAccept { rx: arx, _cmd_tx: cmd_tx.clone() }))
            } else {
                (Some(atx), Some(Arc::new(tokio::sync::Mutex::new(arx))), None)
            }
        } else {
            (None, None, None)
        };
        let (cmd_tx, handle) = (cmd_tx.downgrade(), TokioH2Handle { cmd_tx, alive: Arc::clone(&alive), accept_rx });
        let (streams, pending_opens, pending_sends, priority_sched, pending_pings, ctrl) = (HashMap::new(), VecDeque::new(), HashMap::new(), PriorityScheduler::new(), HashMap::new(), ConnControl::default());
        (handle, server_accept, TokioH2Connection { driver: self, cmd_tx, cmd_rx, drop_tx, drop_rx, alive, stream_recv_cap, accept_tx, streams, pending_opens, pending_sends, priority_sched, pending_pings, ctrl })
    }
    /// Splits this driver into a cloneable [`TokioH2Handle`] (`Clone + Send + Sync`) for concurrent
    /// stream multiplexing and pooling, plus a background [`TokioH2Connection`] I/O driver future.
    ///
    /// For server connections (`H2Role::Server`), incoming requests are surfaced via [`TokioH2Handle::accept_request`].
    pub fn split(self) -> (TokioH2Handle, TokioH2Connection<IO>) {
        let (handle, _, conn) = self.split_inner(false);
        (handle, conn)
    }
    /// Splits a server driver into a cloneable [`TokioH2Handle`], a dedicated bounded [`TokioH2ServerAccept`]
    /// request channel, and a background [`TokioH2Connection`] I/O driver future.
    pub fn split_server(self) -> (TokioH2Handle, TokioH2ServerAccept, TokioH2Connection<IO>) {
        let (handle, accept, conn) = self.split_inner(true);
        let accept = accept.unwrap_or_else(|| TokioH2ServerAccept { rx: mpsc::channel(1).1, _cmd_tx: handle.cmd_tx.clone() });
        (handle, accept, conn)
    }
    /// Enables periodic keepalive `PING` emission when [`Self::next_event`] is idle for `interval`.
    #[inline]
    pub const fn with_keepalive(mut self, interval: Duration) -> Self {
        self.ka.interval = Some(interval);
        self
    }
    pub_getters! {
        #[inline] const conn(&self) -> &H2Connection => &self.conn, "Returns a shared reference to the underlying [`H2Connection`].";
    }
    /// Returns a mutable reference to the underlying [`H2Connection`].
    #[inline]
    pub fn conn_mut(&mut self) -> &mut H2Connection {
        &mut self.conn
    }
    /// Consumes the driver and returns the underlying `(io, conn)` pair.
    #[inline]
    pub fn into_inner(self) -> (IO, H2Connection) {
        (self.io, self.conn)
    }
    #[inline]
    fn now_us_at(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.ka.start).as_micros().min(u64::MAX as u128) as u64
    }
    #[inline]
    fn now_us(&self) -> u64 {
        self.now_us_at(Instant::now())
    }
    #[inline]
    fn has_timers_or_keepalive(&self) -> bool {
        self.conn.next_timeout_us().is_some() || self.ka.pending_ping.is_some() || self.ka.interval.is_some()
    }
    #[inline]
    fn queue_handshake(&mut self) -> Result<(), H2Error> {
        if !self.handshake_sent {
            if self.conn.role() == H2Role::Client {
                self.write_buf.extend_from_slice(CLIENT_PREFACE);
            }
            self.conn.send_local_settings(&mut self.write_buf)?;
            self.conn.poll_timers(self.now_us(), &mut self.write_buf)?;
            self.handshake_sent = true;
        }
        Ok(())
    }
    /// Writes the initial client preface (when in [`H2Role::Client`] role) and local `SETTINGS` frame, then flushes.
    pub async fn handshake(&mut self) -> Result<(), TokioH2Error> {
        self.queue_handshake()?;
        self.flush().await
    }
    #[inline]
    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len() || self.needs_io_flush
    }
    /// Flushes all queued outbound HTTP/2 wire bytes to the underlying transport in a cancellation-safe manner.
    pub async fn flush(&mut self) -> Result<(), TokioH2Error> {
        while self.write_pos < self.write_buf.len() {
            let n = self.io.write(&self.write_buf[self.write_pos..]).await?;
            if n == 0 {
                return Err(io_err(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport"));
            }
            (self.write_pos, self.needs_io_flush) = (self.write_pos + n, true);
        }
        self.needs_io_flush |= self.finish_write_buf();
        if self.needs_io_flush {
            self.io.flush().await?;
            self.needs_io_flush = false;
        }
        Ok(())
    }
    fn finish_write_buf(&mut self) -> bool {
        if self.write_buf.is_empty() {
            return false;
        }
        (self.write_pos, _) = (0, self.write_buf.clear());
        if self.write_buf.capacity() > MAX_IDLE_WRITE_CAP {
            self.write_buf.shrink_to(WRITE_BUF_INIT_CAP);
        }
        true
    }
    #[inline]
    async fn maybe_flush_threshold(&mut self) -> Result<(), TokioH2Error> {
        if self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_FLUSH_THRESHOLD {
            self.flush().await?;
        }
        Ok(())
    }
    #[inline]
    async fn finish_write<T>(&mut self, flush_now: bool, val: T) -> Result<T, TokioH2Error> {
        if flush_now {
            self.flush().await?
        } else {
            self.maybe_flush_threshold().await?
        }
        Ok(val)
    }
    /// Queues a new client request stream with `headers` into the outbound buffer without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_open_stream(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<TokioH2Stream, TokioH2Error> {
        let sid = self.conn.send_request(headers, end_stream, &mut self.write_buf)?;
        self.finish_write(false, TokioH2Stream::new(sid)).await
    }
    /// Queues response `headers` on `stream_id` into the outbound buffer without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf)?;
        self.finish_write(false, ()).await
    }
    /// Queues up to the available flow-control window of `data` on `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        let (sent, _) = self.conn.send_data_partial(stream_id, data, end_stream, &mut self.write_buf)?;
        self.finish_write(false, sent).await
    }
    /// Queues receive flow-control capacity release for `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        self.conn.release_capacity(stream_id, bytes, &mut self.write_buf)?;
        self.finish_write(false, ()).await
    }
    /// Queues trailing `HEADERS` (`END_STREAM`) on `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.conn.send_trailers(stream_id, headers, &mut self.write_buf)?;
        self.finish_write(false, ()).await
    }
    /// Queues an `RST_STREAM` frame for `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.conn.send_rst_stream(stream_id, error_code, &mut self.write_buf)?;
        self.finish_write(false, ()).await
    }
    /// Opens a new client request stream with `headers` and returns its [`TokioH2Stream`] handle.
    pub async fn open_stream(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<TokioH2Stream, TokioH2Error> {
        let sid = self.conn.send_request(headers, end_stream, &mut self.write_buf)?;
        self.finish_write(true, TokioH2Stream::new(sid)).await
    }
    /// Sends response `headers` on `stream_id` and flushes.
    pub async fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends up to the available flow-control window of `data` on `stream_id` and flushes, returning payload bytes sent.
    pub async fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        let (sent, _) = self.conn.send_data_partial(stream_id, data, end_stream, &mut self.write_buf)?;
        self.finish_write(true, sent).await
    }
    /// Releases `bytes` of receive flow-control capacity for `stream_id` (emitting `WINDOW_UPDATE` frames as needed) and flushes.
    pub async fn release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        self.conn.release_capacity(stream_id, bytes, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on `stream_id` and flushes.
    pub async fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.conn.send_trailers(stream_id, headers, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends an `RST_STREAM` frame for `stream_id` with `error_code` and flushes.
    pub async fn reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.conn.send_rst_stream(stream_id, error_code, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    #[inline]
    fn next_ping_opaque(&mut self) -> [u8; 8] {
        let opaque = self.ka.next_ping_seq.to_be_bytes();
        self.ka.next_ping_seq = self.ka.next_ping_seq.wrapping_add(1);
        opaque
    }
    fn queue_keepalive_ping(&mut self, now: Instant) -> Result<[u8; 8], H2Error> {
        let opaque = self.next_ping_opaque();
        self.conn.send_ping(opaque, false, &mut self.write_buf)?;
        let dur = match self.conn.config().keep_alive_timeout_us {
            0 => self.ka.interval,
            us => Some(Duration::from_micros(us)),
        };
        if self.ka.pending_ping.is_none()
            && let Some(d) = dur
        {
            self.ka.pending_ping = Some((opaque, now + d));
        }
        Ok(opaque)
    }
    /// Emits a keepalive `PING` frame and flushes, returning the 8-byte opaque payload.
    pub async fn send_keepalive_ping(&mut self) -> Result<[u8; 8], TokioH2Error> {
        let opaque = self.queue_keepalive_ping(Instant::now())?;
        self.flush().await.map(|()| opaque)
    }
    /// Initiates Phase 1 of RFC 9113 §6.8 2-phase graceful shutdown (`GOAWAY(2^31 - 1, NO_ERROR)` + `PING`) and flushes.
    ///
    /// Phase 2 (`GOAWAY(last_remote_stream_id, NO_ERROR)`) is automatically emitted when the matching `PING ACK` arrives.
    pub async fn begin_graceful_shutdown(&mut self) -> Result<[u8; 8], TokioH2Error> {
        let opaque = self.next_ping_opaque();
        self.conn.record_activity(self.now_us());
        self.conn.begin_graceful_shutdown(opaque, &mut self.write_buf)?;
        self.flush().await.map(|()| opaque)
    }
    /// Completes Phase 2 of RFC 9113 §6.8 graceful shutdown (`GOAWAY(last_remote_stream_id, NO_ERROR)`) and flushes.
    pub async fn finish_graceful_shutdown(&mut self) -> Result<(), TokioH2Error> {
        self.conn.finish_graceful_shutdown(&mut self.write_buf)?;
        self.flush().await
    }
    /// Initiates graceful shutdown: uses 2-phase `GOAWAY` + `PING` when `error_code == ErrorCode::NoError && debug_data.is_empty()`, otherwise sends an immediate `GOAWAY`.
    pub async fn shutdown_graceful(&mut self, error_code: ErrorCode, debug_data: &[u8]) -> Result<(), TokioH2Error> {
        if error_code == ErrorCode::NoError && debug_data.is_empty() {
            return self.begin_graceful_shutdown().await.map(|_| ());
        }
        self.conn.send_goaway(self.conn.last_remote_stream_id, error_code, debug_data, &mut self.write_buf)?;
        self.flush().await
    }
    fn poll_timers_sync(&mut self, now: Instant) -> Result<(), H2Error> {
        self.conn.poll_timers(self.now_us_at(now), &mut self.write_buf)?;
        if let Some((_, deadline)) = self.ka.pending_ping {
            ensure!(now < deadline, H2Error::KeepAliveTimeout);
        } else if self.conn.config().keep_alive_interval_us == 0
            && let Some(interval) = self.ka.interval
            && now.saturating_duration_since(self.ka.last_activity) >= interval
        {
            let _ = self.queue_keepalive_ping(now)?;
        }
        Ok(())
    }
    fn next_read_timeout_at(&self, now: Instant) -> Option<Duration> {
        let conn_dur = self.conn.next_timeout_us().map(|dl| Duration::from_micros(dl.saturating_sub(self.now_us_at(now))));
        let idle_ka = || (self.conn.config().keep_alive_interval_us == 0).then(|| self.ka.interval.map(|i| i.saturating_sub(now.saturating_duration_since(self.ka.last_activity)))).flatten();
        conn_dur.into_iter().chain(self.ka.pending_ping.map(|(_, dl)| dl.saturating_duration_since(now)).or_else(idle_ka)).min()
    }
    #[inline]
    fn max_read_buf_len(&self) -> usize {
        if self.preface_done {
            FRAME_HEADER_LEN.saturating_add(self.conn.active_max_frame_size() as usize)
        } else {
            CLIENT_PREFACE.len()
        }
    }
    fn reset_empty_read_buf(&mut self) {
        (self.read_pos, self.read_len) = (0, 0);
        if self.read_buf.len() > MAX_IDLE_READ_CAP {
            self.read_buf.resize(READ_BUF_INIT_CAP, 0);
            self.read_buf.shrink_to(READ_BUF_INIT_CAP);
        }
    }
    fn shift_unread_to_front(&mut self) {
        let rem = self.read_len - self.read_pos;
        self.read_buf.copy_within(self.read_pos..self.read_len, 0);
        (self.read_pos, self.read_len) = (0, rem);
    }
    fn prepare_read_space(&mut self, max_unread: usize) {
        if self.read_pos >= self.read_len {
            self.reset_empty_read_buf();
            if self.preface_done && self.read_buf.len() < READ_BUF_INIT_CAP {
                self.read_buf.resize(READ_BUF_INIT_CAP.min(max_unread), 0);
            }
            return;
        }
        if self.read_buf.len() - self.read_len < READ_CHUNK_MIN {
            if self.read_pos > 0 {
                self.shift_unread_to_front();
            }
            if self.read_buf.len() < max_unread && self.read_buf.len() - self.read_len < READ_CHUNK_MIN {
                let target = if self.preface_done { READ_BUF_INIT_CAP } else { CLIENT_PREFACE.len() };
                self.read_buf.resize((self.read_buf.len() * 2).max(self.read_len + READ_CHUNK_MIN).max(target).min(max_unread), 0);
            }
        }
    }
    fn read_window_end(&mut self) -> usize {
        let max_unread = self.max_read_buf_len();
        self.prepare_read_space(max_unread);
        let allowed = max_unread.saturating_sub(self.read_len.saturating_sub(self.read_pos));
        self.read_len.saturating_add(allowed).min(self.read_buf.len())
    }
    fn compact_read_buf(&mut self) {
        if self.read_pos >= self.read_len {
            self.reset_empty_read_buf();
        } else if self.read_pos >= READ_BUF_INIT_CAP && self.read_pos * 2 >= self.read_len {
            self.shift_unread_to_front();
        }
    }
    fn consume_read(&mut self, n: usize) {
        self.read_pos += n;
        self.compact_read_buf();
    }
    fn record_read(&mut self, n: usize, now: Instant) {
        (self.read_len, self.ka.last_activity) = (self.read_len + n, now);
        self.conn.record_activity(self.now_us_at(now));
    }
    fn try_feed_preface(&mut self) -> Result<bool, H2Error> {
        let avail = &self.read_buf[self.read_pos..self.read_len];
        if avail.is_empty() {
            return Ok(false);
        }
        match self.conn.feed_preface(avail) {
            Ok(n) => Ok((self.preface_done = true, self.consume_read(n), true).2),
            Err(H2Error::Incomplete) => Ok(false),
            Err(e) => Err(e),
        }
    }
    async fn read_more_into_buf(&mut self, timeout: Option<Duration>) -> Result<Option<usize>, TokioH2Error> {
        let read_end = self.read_window_end();
        if read_end <= self.read_len {
            return Err(TokioH2Error::H2(H2Error::FrameSizeError));
        }
        let n = match timeout {
            Some(wait) => match tokio::time::timeout(wait, self.io.read(&mut self.read_buf[self.read_len..read_end])).await {
                Ok(res) => res?,
                Err(_) => return Ok(Some(0)),
            },
            None => self.io.read(&mut self.read_buf[self.read_len..read_end]).await?,
        };
        if n == 0 {
            return if self.read_pos < self.read_len || self.conn.has_continuation() { Err(unexpected_eof_err()) } else { Ok(None) };
        }
        self.record_read(n, Instant::now());
        Ok(Some(n))
    }
    /// Reads and processes incoming frames until the next high-level event is ready, invoking `f` with a zero-copy
    /// borrowed [`H2Event`] and [`HeaderBlockScratch`] before advancing the read buffer, or returns `Ok(None)` on clean EOF.
    ///
    /// Cancellation-safe across pending flushes: if a queued control reply must be flushed before returning the event,
    /// the decoded event is buffered internally until the flush completes and `f` is invoked at most once.
    /// Unlike [`Self::next_event`], this method avoids per-event owned `Vec` allocations for header pairs and `DATA` payloads on the non-flushing fast path.
    pub async fn next_event_with<R>(&mut self, mut f: impl FnMut(H2Event<'_>, &HeaderBlockScratch) -> R) -> Result<Option<R>, TokioH2Error> {
        if self.pending_event.is_some() {
            if self.has_pending_write() {
                self.flush().await?;
            }
            if let Some(ev) = self.pending_event.take() {
                return Ok(Some(f(ev.as_h2_event(), self.conn.header_scratch())));
            }
        }
        loop {
            let mut cached_now = None;
            if self.has_timers_or_keepalive() {
                let now = Instant::now();
                cached_now = Some(now);
                if let Err(err) = self.poll_timers_sync(now) {
                    if self.has_pending_write() {
                        let _ = self.flush().await;
                    }
                    return Err(TokioH2Error::H2(err));
                }
            }
            if !self.preface_done {
                if self.try_feed_preface()? {
                    continue;
                }
            } else if self.read_pos < self.read_len {
                match self.conn.feed_frame_into(&self.read_buf[self.read_pos..self.read_len], &mut self.write_buf) {
                    Ok(outcome) => {
                        if let H2Event::Ping { opaque_data, ack: true } = outcome.event
                            && self.ka.pending_ping.is_some_and(|(p, _)| p == opaque_data)
                        {
                            self.ka.pending_ping = None;
                        }
                        if !matches!(outcome.event, H2Event::ContinuationPending { .. } | H2Event::Ignored { .. }) {
                            let need_flush = self.has_pending_write() && (self.read_pos + outcome.consumed >= self.read_len || self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_FLUSH_THRESHOLD);
                            if need_flush {
                                self.pending_event = PendingEvent::from_event(outcome.event);
                                self.consume_read(outcome.consumed);
                                self.flush().await?;
                                if let Some(ev) = self.pending_event.take() {
                                    return Ok(Some(f(ev.as_h2_event(), self.conn.header_scratch())));
                                }
                            } else {
                                let val = f(outcome.event, self.conn.header_scratch());
                                self.consume_read(outcome.consumed);
                                return Ok(Some(val));
                            }
                        } else {
                            self.consume_read(outcome.consumed);
                        }
                        self.maybe_flush_threshold().await?;
                        continue;
                    }
                    Err(e) if e.error == H2Error::Incomplete => {}
                    Err(e) => {
                        if e.consumed > 0 {
                            self.consume_read(e.consumed);
                        }
                        if self.has_pending_write() {
                            let _ = self.flush().await;
                        }
                        return Err(TokioH2Error::H2(e.error));
                    }
                }
            }
            if self.has_pending_write() {
                self.flush().await?;
            }
            let timeout = self.has_timers_or_keepalive().then(|| self.next_read_timeout_at(cached_now.unwrap_or_else(Instant::now))).flatten();
            if self.read_more_into_buf(timeout).await?.is_none() {
                return Ok(None);
            }
        }
    }
    /// Reads and processes incoming frames until the next high-level [`TokioH2Event`] is ready, or returns `Ok(None)` on clean EOF.
    ///
    /// Automatically polls protocol timers, batches and flushes queued control replies (`SETTINGS ACK`, `PING ACK`, Phase-2 `GOAWAY`, `WINDOW_UPDATE`)
    /// before blocking on I/O or returning decoded events in a cancellation-safe manner, and enforces keepalive `PING` ACK timeouts.
    pub async fn next_event(&mut self) -> Result<Option<TokioH2Event>, TokioH2Error> {
        Ok(self.next_event_with(Self::convert_event).await?.flatten())
    }
    fn convert_event(ev: H2Event<'_>, scratch: &HeaderBlockScratch) -> Option<TokioH2Event> {
        let headers = || scratch.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        match ev {
            H2Event::RequestHeaders { stream_id, end_stream, .. } => Some(TokioH2Event::RequestHeaders { stream_id, headers: headers(), end_stream }),
            H2Event::InformationalResponse { stream_id, head } => Some(TokioH2Event::InformationalResponse { stream_id, status: head.status, headers: headers() }),
            H2Event::Response { stream_id, end_stream, .. } => Some(TokioH2Event::ResponseHeaders { stream_id, headers: headers(), end_stream }),
            H2Event::Trailers { stream_id } => Some(TokioH2Event::Trailers { stream_id, headers: headers() }),
            H2Event::Data { stream_id, data, end_stream } => Some(TokioH2Event::Data { stream_id, data: data.to_vec(), end_stream }),
            H2Event::PushPromise { stream_id, promised_stream_id, .. } => Some(TokioH2Event::PushPromise { stream_id, promised_stream_id, headers: headers() }),
            H2Event::PushPromiseCancelled { stream_id, promised_stream_id } => Some(TokioH2Event::PushPromiseCancelled { stream_id, promised_stream_id }),
            H2Event::Capsule { stream_id, capsule } => Some(TokioH2Event::Capsule { stream_id, capsule_type: capsule.capsule_type(), payload: capsule.payload().to_vec() }),
            H2Event::RstStream { stream_id, error_code } => Some(TokioH2Event::Reset { stream_id, error_code }),
            H2Event::GoAway { last_stream_id, error_code, .. } => Some(TokioH2Event::GoAway { last_stream_id, error_code }),
            H2Event::Ping { opaque_data, ack: true } => Some(TokioH2Event::PingAck(opaque_data)),
            H2Event::Ping { opaque_data, ack: false } => Some(TokioH2Event::Ping(opaque_data)),
            H2Event::Settings { ack: true } => Some(TokioH2Event::SettingsAck),
            H2Event::Settings { ack: false } => Some(TokioH2Event::Settings),
            H2Event::WindowUpdate { stream_id, increment } => Some(TokioH2Event::WindowUpdate { stream_id, increment }),
            H2Event::Priority { stream_id, priority } => Some(TokioH2Event::Priority { stream_id, priority }),
            H2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value } => Some(TokioH2Event::PriorityUpdate { push, prioritized_element_id, priority_field_value: priority_field_value.to_vec() }),
            H2Event::AltSvc { stream_id, origin, field_value } => Some(TokioH2Event::AltSvc { stream_id, origin: origin.to_vec(), field_value: field_value.to_vec() }),
            H2Event::Origin { payload } => Some(TokioH2Event::Origin { payload: payload.to_vec() }),
            H2Event::ExtensionFrame { frame_type, flags, stream_id, payload } => Some(TokioH2Event::ExtensionFrame { frame_type, flags, stream_id, payload: payload.to_vec() }),
            H2Event::ContinuationPending { .. } | H2Event::Ignored { .. } => None,
        }
    }
}
type StreamDropNotice = (u32, bool, bool);
enum HeaderCmdKind {
    Info,
    Response(bool),
    Trailers,
}
struct PackedHeaders {
    buf: Vec<u8>,
    lens: Vec<(u32, u32)>,
}
impl PackedHeaders {
    fn from_slice(headers: &[(&[u8], &[u8])]) -> Self {
        let total: usize = headers.iter().map(|&(k, v)| k.len() + v.len()).sum();
        let (mut buf, mut lens) = (Vec::with_capacity(total), Vec::with_capacity(headers.len()));
        for &(k, v) in headers {
            buf.extend_from_slice(k);
            buf.extend_from_slice(v);
            lens.push((k.len() as u32, v.len() as u32));
        }
        Self { buf, lens }
    }
    fn with_pairs<R>(&self, f: impl FnOnce(&[(&[u8], &[u8])]) -> R) -> R {
        const INLINE: usize = 32;
        let (n, mut off) = (self.lens.len(), 0usize);
        let mut next = |&(nl, vl): &(u32, u32)| {
            let (nl, vl, start) = (nl as usize, vl as usize, off);
            off += nl + vl;
            (&self.buf[start..start + nl], &self.buf[start + nl..off])
        };
        if n <= INLINE {
            let mut stack = [(&b""[..], &b""[..]); INLINE];
            for (dst, l) in stack[..n].iter_mut().zip(&self.lens) {
                *dst = next(l);
            }
            return f(&stack[..n]);
        }
        let pairs: Vec<_> = self.lens.iter().map(next).collect();
        f(&pairs)
    }
}
type UnitReply = oneshot::Sender<Result<(), TokioH2Error>>;
enum DriverCmd {
    OpenStream { headers: PackedHeaders, end_stream: bool, reply: oneshot::Sender<Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error>> },
    SendHeaders { stream_id: u32, kind: HeaderCmdKind, headers: PackedHeaders, reply: UnitReply },
    SendData { stream_id: u32, data: Vec<u8>, end_stream: bool, reply: UnitReply },
    ResetStream { stream_id: u32, error_code: ErrorCode, reply: UnitReply },
    ReleaseCapacity { stream_id: u32, bytes: u32, reply: UnitReply },
    Ping { reply: oneshot::Sender<Result<[u8; 8], TokioH2Error>> },
    BeginGracefulShutdown { reply: oneshot::Sender<Result<[u8; 8], TokioH2Error>> },
    GoAway { error_code: ErrorCode, debug_data: Vec<u8>, reply: UnitReply },
}
type PendingOpen = (PackedHeaders, bool, oneshot::Sender<Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error>>);
enum PendingSend {
    Data { data: Vec<u8>, pos: usize, end_stream: bool, reply: UnitReply },
    Trailers { headers: PackedHeaders, reply: UnitReply },
}
impl PendingSend {
    fn fail(self, err: TokioH2Error) {
        match self {
            Self::Data { reply, .. } | Self::Trailers { reply, .. } => _ = reply.send(Err(err)),
        }
    }
}
type StreamTrack = (Option<mpsc::Sender<Result<TokioH2Event, TokioH2Error>>>, u32);
type ReserveFut<T> = Pin<Box<dyn Future<Output = Result<mpsc::OwnedPermit<T>, mpsc::error::SendError<()>>> + Send>>;
struct BlockedSend<T>(Option<T>, ReserveFut<T>);
impl<T: Send + 'static> BlockedSend<T> {
    fn new(tx: mpsc::Sender<T>, item: T) -> Self {
        Self(Some(item), Box::pin(tx.reserve_owned()))
    }
    fn poll_deliver(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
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
type BlockedDelivery = (u32, bool, BlockedSend<Result<TokioH2Event, TokioH2Error>>);
enum ConnAction {
    None,
    RequestHeaders(u32, Vec<(Vec<u8>, Vec<u8>)>, bool),
    RejectRequest(u32),
    PingAck([u8; 8]),
    WindowUpdate(u32),
    Settings,
    PriorityUpdate(u32),
    StreamEvent(u32, Option<TokioH2Event>, u32, bool, bool),
    GoAway(u32),
}
fn io_err(kind: std::io::ErrorKind, msg: &'static str) -> TokioH2Error {
    TokioH2Error::Io(std::io::Error::new(kind, msg))
}
fn conn_closed_err() -> TokioH2Error {
    io_err(std::io::ErrorKind::BrokenPipe, "H2 connection driver closed")
}
fn unexpected_eof_err() -> TokioH2Error {
    io_err(std::io::ErrorKind::UnexpectedEof, "unexpected EOF with incomplete HTTP/2 frame or continuation")
}
async fn send_cmd<T>(cmd_tx: &mpsc::Sender<DriverCmd>, build: impl FnOnce(oneshot::Sender<Result<T, TokioH2Error>>) -> DriverCmd) -> Result<T, TokioH2Error> {
    let (tx, rx) = oneshot::channel();
    cmd_tx.send(build(tx)).await.map_err(|_| conn_closed_err())?;
    rx.await.map_err(|_| conn_closed_err())?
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
/// Bounded server request acceptance channel returned by [`TokioH2Driver::split_server`].
#[derive(Debug)]
pub struct TokioH2ServerAccept {
    rx: mpsc::Receiver<TokioH2ServerRequest>,
    _cmd_tx: mpsc::Sender<DriverCmd>,
}
impl TokioH2ServerAccept {
    /// Awaits the next incoming HTTP/2 server request, or `None` once the connection closes.
    pub async fn accept_request(&mut self) -> Option<TokioH2ServerRequest> {
        self.rx.recv().await
    }
}
/// Cloneable, `Send + Sync` handle to a split HTTP/2 connection ([`TokioH2Driver::split`] or [`TokioH2Driver::split_server`]) for multiplexing streams or pooling in [`TokioH2ClientPool<TokioH2Handle>`].
#[derive(Clone, Debug)]
pub struct TokioH2Handle {
    cmd_tx: mpsc::Sender<DriverCmd>,
    alive: Arc<AtomicBool>,
    accept_rx: Option<Arc<tokio::sync::Mutex<mpsc::Receiver<TokioH2ServerRequest>>>>,
}
impl TokioH2Handle {
    /// Returns `true` if the underlying [`TokioH2Connection`] driver is still active and accepting new streams.
    #[inline]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.cmd_tx.is_closed()
    }
    /// Opens a new client request stream, asynchronously awaiting peer `MAX_CONCURRENT_STREAMS` capacity if currently full.
    pub async fn open_stream(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::OpenStream { headers: PackedHeaders::from_slice(headers), end_stream, reply }).await
    }
    /// Alias for [`Self::open_stream`] to initiate a multiplexed HTTP/2 request.
    pub async fn send_request(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        self.open_stream(headers, end_stream).await
    }
    /// Awaits the next incoming server request when created via [`TokioH2Driver::split`] on a server connection.
    pub async fn accept_request(&self) -> Option<TokioH2ServerRequest> {
        let rx = self.accept_rx.as_ref()?;
        rx.lock().await.recv().await
    }
    /// Sends `1xx` informational response `headers` on server `stream_id`.
    pub async fn send_informational_response(&self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Info, headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends final response `headers` on server `stream_id`.
    pub async fn send_response(&self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Response(end_stream), headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends `DATA` bytes on `stream_id`, awaiting flow-control window capacity and respecting RFC 9218 stream priority.
    pub async fn send_data(&self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendData { stream_id, data: data.to_vec(), end_stream, reply }).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on `stream_id`.
    pub async fn send_trailers(&self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Trailers, headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends `RST_STREAM` with `error_code` on `stream_id`.
    pub async fn reset_stream(&self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ResetStream { stream_id, error_code, reply }).await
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
/// Outbound half of a multiplexed HTTP/2 stream returned by [`TokioH2Handle::open_stream`] or [`TokioH2ServerRequest`]; dropping unfinished emits `RST_STREAM(CANCEL)` and reclaims connection window.
#[derive(Debug)]
pub struct TokioH2SendStream {
    stream_id: u32,
    cmd_tx: mpsc::Sender<DriverCmd>,
    drop_tx: mpsc::UnboundedSender<StreamDropNotice>,
    local_closed: bool,
}
impl TokioH2SendStream {
    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    async fn send_closing(&mut self, close: bool, build: impl FnOnce(u32, oneshot::Sender<Result<(), TokioH2Error>>) -> DriverCmd) -> Result<(), TokioH2Error> {
        let sid = self.stream_id;
        let res = send_cmd(&self.cmd_tx, |reply| build(sid, reply)).await;
        if close && res.is_ok() {
            self.local_closed = true;
        }
        res
    }
    /// Sends `1xx` informational response `headers` on this server stream.
    pub async fn send_informational_response(&mut self, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_closing(false, |stream_id, reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Info, headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends final response `headers` on this server stream.
    pub async fn send_response(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.send_closing(end_stream, |stream_id, reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Response(end_stream), headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends all bytes of `data` on this stream, awaiting connection and stream flow-control window updates whenever exhausted.
    pub async fn send_data(&mut self, data: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        self.send_closing(end_stream, |stream_id, reply| DriverCmd::SendData { stream_id, data: data.to_vec(), end_stream, reply }).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on this stream.
    pub async fn send_trailers(&mut self, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.send_closing(true, |stream_id, reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Trailers, headers: PackedHeaders::from_slice(headers), reply }).await
    }
    /// Sends `RST_STREAM` with `error_code` on this stream.
    pub async fn reset(&mut self, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.local_closed = true;
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ResetStream { stream_id: self.stream_id, error_code, reply }).await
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
    remote_closed: bool,
}
impl TokioH2RecvStream {
    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    /// Awaits the next inbound [`TokioH2Event`] for this stream, or `None` once the stream closes cleanly.
    pub async fn recv_event(&mut self) -> Option<Result<TokioH2Event, TokioH2Error>> {
        let item = self.rx.recv().await;
        if matches!(item, None | Some(Err(_)) | Some(Ok(TokioH2Event::ResponseHeaders { end_stream: true, .. } | TokioH2Event::Data { end_stream: true, .. } | TokioH2Event::Trailers { .. } | TokioH2Event::Reset { .. })))
        {
            self.remote_closed = true;
        }
        item
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply }).await
    }
}
impl Drop for TokioH2RecvStream {
    fn drop(&mut self) {
        let _ = self.drop_tx.send((self.stream_id, !self.remote_closed, true));
    }
}
#[derive(Default)]
struct ConnControl {
    blocked_delivery: Option<BlockedDelivery>,
    blocked_accept: Option<BlockedSend<TokioH2ServerRequest>>,
    graceful_ping: Option<[u8; 8]>,
    timer_sleep: Option<Pin<Box<Sleep>>>,
    closing: bool,
    read_eof: bool,
}
/// Background I/O driver future for a split HTTP/2 connection ([`TokioH2Driver::split`] or [`TokioH2Driver::split_server`]); spawn via `tokio::spawn(conn.drive())` while sharing [`TokioH2Handle`]s.
pub struct TokioH2Connection<IO> {
    driver: TokioH2Driver<IO>,
    cmd_tx: mpsc::WeakSender<DriverCmd>,
    cmd_rx: mpsc::Receiver<DriverCmd>,
    drop_tx: mpsc::UnboundedSender<StreamDropNotice>,
    drop_rx: mpsc::UnboundedReceiver<StreamDropNotice>,
    alive: Arc<AtomicBool>,
    stream_recv_cap: usize,
    accept_tx: Option<mpsc::Sender<TokioH2ServerRequest>>,
    streams: HashMap<u32, StreamTrack>,
    pending_opens: VecDeque<PendingOpen>,
    pending_sends: HashMap<u32, VecDeque<PendingSend>>,
    priority_sched: PriorityScheduler,
    pending_pings: HashMap<[u8; 8], oneshot::Sender<Result<[u8; 8], TokioH2Error>>>,
    ctrl: ConnControl,
}
impl<IO: AsyncRead + AsyncWrite + Unpin> TokioH2Connection<IO> {
    /// Drives the HTTP/2 connection to completion, multiplexing outbound commands, flow-control backpressure, inbound demultiplexing, RFC 9218 priority scheduling, and protocol timers.
    pub async fn drive(self) -> Result<(), TokioH2Error> {
        self.await
    }
    fn make_stream_pair(&mut self, sid: u32, local_closed: bool, remote_closed: bool) -> Option<(TokioH2SendStream, TokioH2RecvStream)> {
        let cmd_tx = self.cmd_tx.upgrade()?;
        let (tx, rx) = mpsc::channel(self.stream_recv_cap);
        self.streams.insert(sid, ((!remote_closed).then_some(tx), 0));
        Some((TokioH2SendStream { stream_id: sid, cmd_tx: cmd_tx.clone(), drop_tx: self.drop_tx.clone(), local_closed }, TokioH2RecvStream { stream_id: sid, rx, cmd_tx, drop_tx: self.drop_tx.clone(), remote_closed }))
    }
    fn try_open_stream(&mut self, headers: &PackedHeaders, end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), H2Error> {
        let sid = headers.with_pairs(|pairs| self.driver.conn.send_request(pairs, end_stream, &mut self.driver.write_buf))?;
        self.make_stream_pair(sid, end_stream, false).ok_or(H2Error::StreamClosed)
    }
    fn try_progress_send(driver: &mut TokioH2Driver<IO>, sid: u32, data: &[u8], pos: &mut usize, end_stream: bool, max_frame: usize, inc: bool) -> Result<bool, H2Error> {
        loop {
            let end = if inc { (*pos + max_frame).min(data.len()) } else { data.len() };
            let (n, _) = driver.conn.send_data_partial(sid, &data[*pos..end], end_stream && end >= data.len(), &mut driver.write_buf)?;
            *pos += n;
            if *pos >= data.len() {
                return Ok(true);
            }
            if inc || n == 0 {
                return Ok(false);
            }
        }
    }
    fn cleanup_closed_stream(&mut self, sid: u32) {
        if matches!(self.driver.conn.stream_state(sid), StreamState::Closed)
            && self.streams.get(&sid).is_some_and(|st| st.0.is_none())
            && let Some((_, r)) = self.streams.remove(&sid)
        {
            self.reclaim_conn_window(r);
        }
    }
    fn resume_pending_sends(&mut self) {
        let (max_frame, mut closed_any) = (self.driver.conn.active_max_frame_size() as usize, false);
        while let Some(sid) = self.priority_sched.next_stream(&self.driver.conn, true) {
            let std::collections::hash_map::Entry::Occupied(mut occ) = self.pending_sends.entry(sid) else {
                self.priority_sched.remove(sid);
                continue;
            };
            let inc = self.driver.conn.stream_priority(sid).incremental;
            let step = match occ.get_mut().front_mut() {
                None => {
                    occ.remove();
                    self.priority_sched.remove(sid);
                    continue;
                }
                Some(PendingSend::Data { data, pos, end_stream, .. }) => {
                    let before = *pos;
                    Self::try_progress_send(&mut self.driver, sid, data, pos, *end_stream, max_frame, inc).map(|done| (done, *pos == before))
                }
                Some(PendingSend::Trailers { .. }) => Ok((true, false)),
            };
            match step {
                Ok((true, _)) => {
                    if let Some(item) = occ.get_mut().pop_front() {
                        match item {
                            PendingSend::Data { reply, .. } => _ = reply.send(Ok(())),
                            PendingSend::Trailers { headers, reply } => Self::reply_unit(reply, headers.with_pairs(|pairs| self.driver.conn.send_trailers(sid, pairs, &mut self.driver.write_buf))),
                        }
                    }
                    // Immediately drain any queued trailers or zero-byte DATA behind completed DATA so zero-window frames never stall.
                    while match occ.get().front() {
                        Some(PendingSend::Trailers { .. }) => true,
                        Some(PendingSend::Data { data, pos, .. }) => *pos >= data.len(),
                        None => false,
                    } {
                        match occ.get_mut().pop_front() {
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
                    if occ.get().is_empty() {
                        occ.remove();
                        self.priority_sched.remove(sid);
                    } else {
                        self.priority_sched.push(sid, self.driver.conn.stream_priority(sid));
                    }
                    self.cleanup_closed_stream(sid);
                }
                Ok((false, true)) => {
                    self.priority_sched.on_stream_blocked(sid);
                    if self.driver.conn.conn_send_window() <= 0 {
                        break;
                    }
                }
                Ok((false, false)) => self.priority_sched.push(sid, self.driver.conn.stream_priority(sid)),
                Err(e) => {
                    let mut q = occ.remove();
                    self.priority_sched.remove(sid);
                    q.drain(..).for_each(|p| p.fail(TokioH2Error::H2(e)));
                }
            }
        }
        if closed_any {
            self.resume_pending_opens();
        }
    }
    fn resume_pending_opens(&mut self) {
        while let Some(p) = self.pending_opens.pop_front() {
            match self.try_open_stream(&p.0, p.1) {
                Ok(pair) => _ = p.2.send(Ok(pair)),
                Err(H2Error::MaxConcurrentStreamsExceeded) => {
                    self.pending_opens.push_front(p);
                    break;
                }
                Err(e) => _ = p.2.send(Err(TokioH2Error::H2(e))),
            }
        }
    }
    fn reply_unit(reply: UnitReply, res: Result<usize, H2Error>) {
        let _ = reply.send(res.map(|_| ()).map_err(TokioH2Error::H2));
    }
    fn start_two_phase_goaway(&mut self, now: Instant) -> Result<[u8; 8], H2Error> {
        (self.ctrl.closing, _) = (true, self.alive.store(false, Ordering::Release));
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
        }
    }
    fn remove_stream_track(&mut self, sid: u32) -> u32 {
        self.ctrl.blocked_delivery.take_if(|b| b.0 == sid);
        self.fail_stream_sends(sid, H2Error::StreamClosed);
        self.streams.remove(&sid).map_or(0, |s| s.1)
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
            self.streams.remove(&sid).filter(|_| is_recv).map_or(0, |s| s.1)
        } else if is_recv {
            self.streams.get_mut(&sid).map_or(0, |st| (st.0 = None, core::mem::take(&mut st.1)).1)
        } else {
            0
        };
        self.reclaim_conn_window(reclaim);
    }
    fn handle_cmd(&mut self, cmd: DriverCmd, now: Instant) {
        match cmd {
            DriverCmd::OpenStream { reply, .. } if self.ctrl.closing => _ = reply.send(Err(TokioH2Error::H2(H2Error::RefusedStream))),
            DriverCmd::OpenStream { headers, end_stream, reply } => (self.pending_opens.push_back((headers, end_stream, reply)), self.resume_pending_opens()).0,
            DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Trailers, headers, reply } if self.pending_sends.contains_key(&stream_id) => {
                if let Some(q) = self.pending_sends.get_mut(&stream_id) {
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
            DriverCmd::SendData { stream_id, data, end_stream, reply } => {
                if data.is_empty() && !self.pending_sends.contains_key(&stream_id) {
                    Self::reply_unit(reply, self.driver.conn.send_data_partial(stream_id, &[], end_stream, &mut self.driver.write_buf).map(|(n, _)| n));
                    if end_stream {
                        self.cleanup_closed_stream(stream_id);
                    }
                } else {
                    self.pending_sends.entry(stream_id).or_default().push_back(PendingSend::Data { data, pos: 0, end_stream, reply });
                    self.priority_sched.push(stream_id, self.driver.conn.stream_priority(stream_id));
                }
            }
            DriverCmd::ResetStream { stream_id, error_code, reply } => {
                let reclaim = self.remove_stream_track(stream_id);
                Self::reply_unit(reply, self.driver.conn.send_rst_stream(stream_id, error_code, &mut self.driver.write_buf));
                self.reclaim_conn_window(reclaim);
                self.resume_pending_opens();
            }
            DriverCmd::ReleaseCapacity { stream_id, bytes, reply } => {
                let _ = self.streams.get_mut(&stream_id).map(|st| st.1 = st.1.saturating_sub(bytes));
                Self::reply_unit(reply, self.driver.conn.release_capacity(stream_id, bytes, &mut self.driver.write_buf));
            }
            DriverCmd::Ping { reply } => match self.driver.queue_keepalive_ping(now) {
                Ok(opaque) => _ = self.pending_pings.insert(opaque, reply),
                Err(e) => _ = reply.send(Err(TokioH2Error::H2(e))),
            },
            DriverCmd::BeginGracefulShutdown { reply } => _ = reply.send(self.start_two_phase_goaway(now).map_err(TokioH2Error::H2)),
            DriverCmd::GoAway { error_code: ErrorCode::NoError, debug_data, reply } if debug_data.is_empty() => _ = reply.send(self.start_two_phase_goaway(now).map(|_| ()).map_err(TokioH2Error::H2)),
            DriverCmd::GoAway { error_code, debug_data, reply } => {
                (self.ctrl.closing, _) = (true, self.alive.store(false, Ordering::Release));
                Self::reply_unit(reply, self.driver.conn.send_goaway(self.driver.conn.last_remote_stream_id, error_code, &debug_data, &mut self.driver.write_buf));
            }
        }
    }
    fn fail_stream_sends(&mut self, stream_id: u32, err: H2Error) {
        self.priority_sched.remove(stream_id);
        if let Some(mut q) = self.pending_sends.remove(&stream_id) {
            q.drain(..).for_each(|p| p.fail(TokioH2Error::H2(err)));
        }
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
        if let Some(st) = self.streams.get_mut(&sid) {
            if data_len > 0 {
                st.1 = st.1.saturating_add(data_len);
            }
            if let Some(ev) = ev
                && let Some(tx) = st.0.as_ref()
            {
                match tx.try_send(Ok(ev)) {
                    Ok(()) if close => st.0 = None,
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(item)) => {
                        if let Some(tx) = if close { st.0.take() } else { st.0.clone() } {
                            self.ctrl.blocked_delivery = Some((sid, close, BlockedSend::new(tx, item)));
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        st.0 = None;
                        reclaim = core::mem::take(&mut st.1);
                    }
                }
            } else {
                if st.0.is_none() {
                    reclaim = core::mem::take(&mut st.1);
                }
                if close {
                    st.0 = None;
                }
            }
        } else {
            reclaim = data_len;
        }
        self.reclaim_conn_window(reclaim);
        if fail_sends {
            self.fail_stream_sends(sid, H2Error::StreamClosed);
        }
        if close {
            self.resume_pending_opens();
        }
    }
    fn extract_conn_action(ev: H2Event<'_>, scratch: &HeaderBlockScratch, streams: &HashMap<u32, StreamTrack>, has_accept: bool) -> ConnAction {
        let copy_hdrs = || scratch.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        let rx = |s: u32| streams.get(&s).is_some_and(|st| st.0.is_some());
        match ev {
            H2Event::RequestHeaders { stream_id, end_stream, .. } if has_accept => ConnAction::RequestHeaders(stream_id, copy_hdrs(), end_stream),
            H2Event::RequestHeaders { stream_id, .. } => ConnAction::RejectRequest(stream_id),
            H2Event::Ping { opaque_data, ack: true } => ConnAction::PingAck(opaque_data),
            H2Event::WindowUpdate { stream_id, .. } => ConnAction::WindowUpdate(stream_id),
            H2Event::Settings { ack: false } => ConnAction::Settings,
            H2Event::PriorityUpdate { prioritized_element_id, .. } => ConnAction::PriorityUpdate(prioritized_element_id),
            H2Event::GoAway { last_stream_id, .. } => ConnAction::GoAway(last_stream_id),
            H2Event::Response { stream_id: s, end_stream: e, .. } => ConnAction::StreamEvent(s, rx(s).then(|| TokioH2Event::ResponseHeaders { stream_id: s, headers: copy_hdrs(), end_stream: e }), 0, e, false),
            H2Event::Data { stream_id: s, data, end_stream: e } => ConnAction::StreamEvent(s, rx(s).then(|| TokioH2Event::Data { stream_id: s, data: data.to_vec(), end_stream: e }), data.len() as u32, e, false),
            H2Event::InformationalResponse { stream_id: s, head } => {
                ConnAction::StreamEvent(s, rx(s).then(|| TokioH2Event::InformationalResponse { stream_id: s, status: head.status, headers: copy_hdrs() }), 0, false, false)
            }
            H2Event::Capsule { stream_id: s, capsule: c } => {
                ConnAction::StreamEvent(s, rx(s).then(|| TokioH2Event::Capsule { stream_id: s, capsule_type: c.capsule_type(), payload: c.payload().to_vec() }), 0, false, false)
            }
            H2Event::Trailers { stream_id: s } => ConnAction::StreamEvent(s, rx(s).then(|| TokioH2Event::Trailers { stream_id: s, headers: copy_hdrs() }), 0, true, false),
            H2Event::RstStream { stream_id: s, error_code } => ConnAction::StreamEvent(s, rx(s).then_some(TokioH2Event::Reset { stream_id: s, error_code }), 0, true, true),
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
                let _ = self.pending_pings.remove(&opaque).map(|tx| tx.send(Ok(opaque)));
            }
            ConnAction::WindowUpdate(stream_id) => {
                if stream_id != 0 {
                    self.priority_sched.on_window_update(stream_id);
                }
                self.resume_pending_sends();
                self.resume_pending_opens();
            }
            ConnAction::Settings => (self.resume_pending_sends(), self.resume_pending_opens()).0,
            ConnAction::PriorityUpdate(pid) if self.pending_sends.contains_key(&pid) => self.priority_sched.reprioritize(pid, self.driver.conn.stream_priority(pid)),
            ConnAction::PriorityUpdate(_) => {}
            ConnAction::StreamEvent(sid, ev, data_len, close, fail_sends) => self.deliver_stream_event(sid, ev, data_len, close, fail_sends),
            ConnAction::GoAway(last_stream_id) => {
                self.alive.store(false, Ordering::Release);
                let is_client = self.driver.conn.role() == H2Role::Client;
                let is_evicted = |sid: u32| ((sid & 1 == 1) == is_client) && sid > last_stream_id;
                self.ctrl.blocked_delivery.take_if(|b| is_evicted(b.0));
                let (pending_sends, priority_sched, mut reclaim) = (&mut self.pending_sends, &mut self.priority_sched, 0u32);
                self.streams.retain(|&sid, st| {
                    !is_evicted(sid) || {
                        reclaim = reclaim.saturating_add(st.1);
                        let _ = st.0.take().map(|tx| tx.try_send(Err(TokioH2Error::H2(H2Error::RefusedStream))));
                        priority_sched.remove(sid);
                        if let Some(mut q) = pending_sends.remove(&sid) {
                            q.drain(..).for_each(|p| p.fail(TokioH2Error::H2(H2Error::RefusedStream)));
                        }
                        false
                    }
                });
                self.reclaim_conn_window(reclaim);
                self.pending_opens.drain(..).for_each(|p| _ = p.2.send(Err(TokioH2Error::H2(H2Error::RefusedStream))));
            }
        }
    }
    fn poll_blocked_channels(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progress = false;
        if let Some((sid, close, mut b)) = self.ctrl.blocked_delivery.take() {
            if let Poll::Ready(sent) = b.poll_deliver(cx) {
                if !sent {
                    let reclaim = self.streams.get_mut(&sid).map_or(0, |st| (st.0 = None, core::mem::take(&mut st.1)).1);
                    self.reclaim_conn_window(reclaim);
                } else if close {
                    let _ = self.streams.get_mut(&sid).map(|st| st.0 = None);
                }
                progress = true;
            } else {
                self.ctrl.blocked_delivery = Some((sid, close, b));
            }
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
    fn shutdown_all_waiters(&mut self, err_code: Option<H2Error>) {
        self.alive.store(false, Ordering::Release);
        (self.accept_tx, self.ctrl.blocked_accept, self.ctrl.blocked_delivery) = (None, None, None);
        let mk_err = || err_code.map_or_else(conn_closed_err, TokioH2Error::H2);
        self.pending_opens.drain(..).for_each(|p| _ = p.2.send(Err(mk_err())));
        self.pending_sends.drain().for_each(|(_, mut q)| q.drain(..).for_each(|p| p.fail(mk_err())));
        self.pending_pings.drain().for_each(|(_, tx)| _ = tx.send(Err(mk_err())));
        if let Some(e) = err_code {
            self.streams.drain().filter_map(|(_, st)| st.0).for_each(|tx| _ = tx.try_send(Err(TokioH2Error::H2(e))));
        } else {
            self.streams.clear();
        }
    }
    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TokioH2Error>> {
        while self.driver.write_pos < self.driver.write_buf.len() {
            match Pin::new(&mut self.driver.io).poll_write(cx, &self.driver.write_buf[self.driver.write_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io_err(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport"))),
                Poll::Ready(Ok(n)) => (self.driver.write_pos, self.driver.needs_io_flush) = (self.driver.write_pos + n, true),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(TokioH2Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.driver.needs_io_flush |= self.driver.finish_write_buf();
        if self.driver.needs_io_flush {
            match Pin::new(&mut self.driver.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.driver.needs_io_flush = false,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(TokioH2Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
    fn finish_poll(&mut self, h2_err: Option<H2Error>, res: Result<(), TokioH2Error>) -> Poll<Result<(), TokioH2Error>> {
        self.shutdown_all_waiters(h2_err);
        Poll::Ready(res)
    }
}
impl<IO: AsyncRead + AsyncWrite + Unpin> Future for TokioH2Connection<IO> {
    type Output = Result<(), TokioH2Error>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Err(e) = this.driver.queue_handshake() {
            return this.finish_poll(Some(e), Err(TokioH2Error::H2(e)));
        }
        let (mut cached_now, mut poll_iters, mut poll_read_bytes) = (None::<Instant>, 0usize, 0usize);
        loop {
            let (mut made_progress, mut cmd_closed, mut cmd_iters) = (this.poll_blocked_channels(cx), false, 0usize);
            while let Poll::Ready(Some(notice)) = this.drop_rx.poll_recv(cx) {
                this.handle_stream_drop(notice);
                made_progress = true;
            }
            while cmd_iters < MAX_POLL_ITERS {
                match this.cmd_rx.poll_recv(cx) {
                    Poll::Ready(Some(cmd)) => (this.handle_cmd(cmd, *cached_now.get_or_insert_with(Instant::now)), made_progress = true, cmd_iters += 1).0,
                    Poll::Ready(None) => {
                        cmd_closed = true;
                        break;
                    }
                    Poll::Pending => break,
                }
            }
            if !this.pending_sends.is_empty() {
                this.resume_pending_sends();
            }
            if this.driver.has_timers_or_keepalive() {
                if let Err(e) = this.driver.poll_timers_sync(*cached_now.get_or_insert_with(Instant::now)) {
                    let _ = this.poll_flush_write_buf(cx);
                    return this.finish_poll(Some(e), Err(TokioH2Error::H2(e)));
                }
                this.ctrl.graceful_ping.take_if(|_| this.driver.conn.is_drained());
            }
            if this.driver.has_pending_write() {
                match this.poll_flush_write_buf(cx) {
                    Poll::Ready(Ok(())) => made_progress = true,
                    Poll::Ready(Err(e)) => return this.finish_poll(None, Err(e)),
                    Poll::Pending => {}
                }
            }
            let mut read_budget_hit = false;
            if !this.ctrl.read_eof && this.ctrl.blocked_delivery.is_none() && this.ctrl.blocked_accept.is_none() {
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
                            Poll::Ready(Err(e)) => return this.finish_poll(None, Err(TokioH2Error::Io(e))),
                            Poll::Pending => {}
                        }
                    }
                }
            }
            let mut frame_iters = 0usize;
            while frame_iters < MAX_FRAMES_PER_POLL && this.ctrl.blocked_delivery.is_none() && this.ctrl.blocked_accept.is_none() {
                if !this.driver.preface_done {
                    match this.driver.try_feed_preface() {
                        Ok(true) => {
                            made_progress = true;
                            continue;
                        }
                        Ok(false) => break,
                        Err(e) => return this.finish_poll(Some(e), Err(TokioH2Error::H2(e))),
                    }
                }
                if this.driver.read_pos >= this.driver.read_len {
                    break;
                }
                match this.driver.conn.feed_frame_into(&this.driver.read_buf[this.driver.read_pos..this.driver.read_len], &mut this.driver.write_buf) {
                    Ok(outcome) => {
                        let action = Self::extract_conn_action(outcome.event, this.driver.conn.header_scratch(), &this.streams, this.accept_tx.is_some());
                        this.driver.consume_read(outcome.consumed);
                        this.apply_conn_action(action);
                        (made_progress, frame_iters) = (true, frame_iters + 1);
                    }
                    Err(e) if e.error == H2Error::Incomplete => break,
                    Err(e) => {
                        let _ = this.poll_flush_write_buf(cx);
                        return this.finish_poll(Some(e.error), Err(TokioH2Error::H2(e.error)));
                    }
                }
            }
            if this.driver.has_pending_write() {
                match this.poll_flush_write_buf(cx) {
                    Poll::Ready(Ok(())) => made_progress = true,
                    Poll::Ready(Err(e)) => return this.finish_poll(None, Err(e)),
                    Poll::Pending => {}
                }
            }
            if this.ctrl.read_eof
                && this.ctrl.blocked_delivery.is_none()
                && this.ctrl.blocked_accept.is_none()
                && !(frame_iters >= MAX_FRAMES_PER_POLL && this.driver.read_pos < this.driver.read_len)
                && !this.driver.has_pending_write()
            {
                if this.driver.read_pos < this.driver.read_len || this.driver.conn.has_continuation() {
                    return this.finish_poll(None, Err(unexpected_eof_err()));
                }
                let has_outbound_streams = !cmd_closed && this.streams.keys().any(|&sid| this.driver.conn.stream_state(sid) == StreamState::HalfClosedRemote);
                if !has_outbound_streams {
                    return this.finish_poll(None, Ok(()));
                }
            }
            let drained = (cmd_closed || this.ctrl.closing) && this.ctrl.graceful_ping.is_none() && this.driver.conn.active_stream_count() == 0;
            if drained && this.pending_opens.is_empty() && this.pending_sends.is_empty() && this.ctrl.blocked_delivery.is_none() && this.ctrl.blocked_accept.is_none() && !this.driver.has_pending_write() {
                return this.finish_poll(None, Ok(()));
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

/// Error returned by [`TokioH2ClientPool`] operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum TokioH2PoolError<E> {
    /// Pool admission, capacity, or draining error from [`ConnectionPool`].
    Pool(PoolError),
    /// Transport/handshake dial error returned by the caller's dial closure.
    Dial(E),
}
impl<E: fmt::Display> fmt::Display for TokioH2PoolError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pool(e) => write!(f, "H2 pool error: {e}"),
            Self::Dial(e) => write!(f, "H2 dial error: {e}"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for TokioH2PoolError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Pool(e) => Some(e),
            Self::Dial(e) => Some(e),
        }
    }
}
fn parse_port_nonzero(port_bytes: &[u8]) -> Option<u16> {
    core::str::from_utf8(port_bytes).ok()?.parse::<u16>().ok().filter(|&p| p != 0)
}
fn parse_https_origin_host_port(raw: &[u8]) -> Option<(&[u8], u16)> {
    let rest = raw.strip_prefix(b"https://")?;
    if rest.is_empty() || rest.iter().any(|&b| matches!(b, b'/' | b'?' | b'#' | b'@') || b.is_ascii_whitespace()) {
        return None;
    }
    if let Some(after_open) = rest.strip_prefix(b"[") {
        let close = after_open.iter().position(|&b| b == b']')?;
        let (host, rem) = (&rest[..=close + 1], &after_open[close + 1..]);
        return Some((host, if rem.is_empty() { 443 } else { parse_port_nonzero(rem.strip_prefix(b":")?)? }));
    }
    if let Some(colon) = rest.iter().rposition(|&b| b == b':') {
        let (host, port_bytes) = (&rest[..colon], &rest[colon + 1..]);
        return (!host.is_empty()).then(|| parse_port_nonzero(port_bytes).map(|p| (host, p))).flatten();
    }
    Some((rest, 443))
}
fn coalesced_sni_compatible(req: &PoolKey, cand: &PoolKey) -> bool {
    req.sni().is_none_or(|s| cand.effective_sni().eq_ignore_ascii_case(s)) && cand.sni().is_none_or(|s| s.eq_ignore_ascii_case(cand.origin().host()) || req.effective_sni().eq_ignore_ascii_case(s))
}
struct TokioH2PoolInner<C> {
    pool: ConnectionPool<C>,
    alt_svc: AltSvcCache,
    mux_keys: HashMap<MuxConnId, PoolKey>,
    idle_timeout_secs: u64,
    epoch: std::time::Instant,
}
impl<C> TokioH2PoolInner<C> {
    #[inline]
    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }
    fn prune_mux_keys(&mut self) {
        let pool = &self.pool;
        self.mux_keys.retain(|id, _| pool.mux_conn(*id).is_some());
    }
}
struct H2DialGuard<'a, C> {
    inner: &'a Mutex<TokioH2PoolInner<C>>,
    key: &'a PoolKey,
    armed: bool,
}
impl<C> Drop for H2DialGuard<'_, C> {
    fn drop(&mut self) {
        if self.armed {
            self.inner.lock().unwrap_or_else(|e| e.into_inner()).pool.cancel_dial(self.key);
        }
    }
}
/// Async HTTP/2 client connection pool integrating [`ConnectionPool`]
/// (singleflight [`core::task::Waker`] dial coalescing, multiplexed stream accounting, and liveness checks)
/// with [`AltSvcCache`] RFC 7838 discovery and failure backoff.
pub struct TokioH2ClientPool<C> {
    inner: Mutex<TokioH2PoolInner<C>>,
}
impl<C> TokioH2ClientPool<C> {
    #[inline]
    fn lock_inner(&self) -> MutexGuard<'_, TokioH2PoolInner<C>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn with_now<R>(&self, f: impl FnOnce(&mut TokioH2PoolInner<C>, u64) -> R) -> R {
        let mut g = self.lock_inner();
        let now = g.now_secs();
        f(&mut g, now)
    }
    fn remove_mux_with(&self, id: MuxConnId, f: impl FnOnce(&mut ConnectionPool<C>, MuxConnId) -> Option<C>) -> Option<C> {
        let mut g = self.lock_inner();
        f(&mut g.pool, id).inspect(|_| _ = g.mux_keys.remove(&id))
    }
    /// Creates a new [`TokioH2ClientPool`] with the given pool and `Alt-Svc` cache configurations.
    #[inline]
    pub fn new(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig) -> Self {
        let idle_timeout_secs = pool_config.idle_timeout_secs;
        Self { inner: Mutex::new(TokioH2PoolInner { pool: ConnectionPool::new(pool_config), alt_svc: AltSvcCache::new(alt_svc_config), mux_keys: HashMap::new(), idle_timeout_secs, epoch: std::time::Instant::now() }) }
    }
    /// Returns the configured idle timeout in seconds for pooled connections.
    #[inline]
    pub fn idle_timeout_secs(&self) -> u64 {
        self.lock_inner().idle_timeout_secs
    }
    /// Ingests an RFC 7838 `Alt-Svc` header value or HTTP/2 `ALTSVC` frame payload for `origin`.
    pub fn record_alt_svc(&self, origin: &OriginKey, raw_header: &[u8]) -> Result<(), AltSvcError> {
        self.with_now(|g, now| g.alt_svc.ingest_header(origin, raw_header, now))
    }
    /// Records a dial/handshake failure for an `Alt-Svc` alternative, applying exponential backoff and returning the cooldown timestamp.
    pub fn report_alt_svc_failure(&self, origin: &OriginKey, failed_key: &PoolKey) -> u64 {
        self.with_now(|g, now| g.pool.report_alt_svc_failure(origin, failed_key, &mut g.alt_svc, now))
    }
    /// Parses an RFC 8336 `ORIGIN` frame payload and registers only those `https` origins verified by
    /// `tls_san_matches(host, port)` against the peer's TLS certificate SANs.
    ///
    /// Unverified or non-`https` origins are excluded so an `ORIGIN` frame can never break TLS origin isolation.
    pub fn register_coalesced_origin_frame<F>(&self, id: MuxConnId, origin_frame_payload: &[u8], mut tls_san_matches: F) -> Result<usize, OriginPayloadError>
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        let mut verified = Vec::with_capacity(origin_frame_payload.len());
        for item in OriginPayloadIter::new(origin_frame_payload) {
            let raw = item?;
            if let Some((host, port)) = parse_https_origin_host_port(raw)
                && tls_san_matches(host, port)
                && let Ok(len) = u16::try_from(raw.len())
            {
                verified.extend_from_slice(&len.to_be_bytes());
                verified.extend_from_slice(raw);
            }
        }
        self.lock_inner().pool.register_coalesced_origin_frame(id, &verified)
    }
    /// Finds a non-draining HTTPS multiplexed connection coalesced for `key` via RFC 8336 `ORIGIN`,
    /// enforcing SNI/origin compatibility so coalescing never crosses mismatched TLS SNI contexts.
    pub fn find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> {
        let g = self.lock_inner();
        let id = g.pool.find_coalesced_mux(key)?;
        g.mux_keys.get(&id).is_none_or(|cand| coalesced_sni_compatible(key, cand)).then_some(id)
    }
    /// Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing.
    pub fn select_target(&self, base_key: &PoolKey, preferred_protocols: &[&[u8]]) -> Result<AltSvcPoolDecision, PoolError> {
        self.with_now(|g, now| g.pool.select_and_acquire_mux(base_key, &g.alt_svc, preferred_protocols, now))
    }
    /// Releases one active stream slot on multiplexed connection `id`, dropping any drained connection outside the pool lock.
    pub fn release_stream(&self, id: MuxConnId) {
        let evicted = self.with_now(|g, now| match g.pool.release_mux_stream(id, now) {
            MuxReleaseOutcome::Drained(c) => (g.mux_keys.remove(&id), Some(c)).1,
            _ => None,
        });
        drop(evicted);
    }
    /// Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active.
    pub fn mark_goaway(&self, id: MuxConnId) -> Option<C> {
        self.remove_mux_with(id, ConnectionPool::mark_mux_goaway)
    }
    /// Removes multiplexed connection `id` from the pool and returns it if present.
    pub fn remove_mux_conn(&self, id: MuxConnId) -> Option<C> {
        self.remove_mux_with(id, ConnectionPool::remove_mux_conn)
    }
    /// Updates the advertised maximum concurrent streams limit for pooled multiplexed connection `id`.
    pub fn update_mux_max_streams(&self, id: MuxConnId, max_streams: usize) -> bool {
        self.lock_inner().pool.update_mux_max_streams(id, max_streams)
    }
    /// Transitions the pool into graceful draining mode and returns all immediately idle connections.
    pub fn start_drain(&self) -> Vec<C> {
        let mut g = self.lock_inner();
        let drained = g.pool.start_drain();
        (g.prune_mux_keys(), drained).1
    }
    /// Returns `true` when the pool is draining and has no remaining active, idle, or in-flight connections.
    pub fn is_drained(&self) -> bool {
        self.lock_inner().pool.is_drained()
    }
    /// Evicts expired idle connections and returns them for clean closure outside the pool lock.
    pub fn evict_expired(&self) -> Vec<C> {
        self.with_now(|g, now| {
            let evicted = g.pool.evict_expired(now);
            if !evicted.is_empty() {
                g.prune_mux_keys();
            }
            evicted
        })
    }
    /// Returns a snapshot of multiplexed connection pool statistics.
    pub fn mux_stats(&self) -> MuxPoolStats {
        self.lock_inner().pool.mux_stats()
    }
}
impl<C: Clone> TokioH2ClientPool<C> {
    /// Acquires a stream slot on an alive pooled H2 connection for `key`, or coalesces concurrent callers
    /// behind a singleflight async dial using [`ConnectionPool::begin_dial_with_waker`].
    pub async fn acquire_or_dial<E, F, Fut>(&self, key: &PoolKey, max_streams: usize, mut is_alive: impl FnMut(&mut C) -> bool, dial: F) -> Result<(MuxConnId, C), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, E>>,
    {
        let mut joined = false;
        let reused = core::future::poll_fn(|cx| {
            let mut evicted = None;
            let poll = {
                let mut g = self.lock_inner();
                let now = g.now_secs();
                match g.pool.acquire_mux_stream_if(key, now, &mut is_alive) {
                    Ok(MuxAcquireOutcome::Reused { id, .. }) => {
                        if let Some(conn) = g.pool.mux_conn(id).cloned() {
                            return Poll::Ready(Ok(Some((id, conn))));
                        }
                        if let MuxReleaseOutcome::Drained(c) = g.pool.release_mux_stream(id, now) {
                            g.mux_keys.remove(&id);
                            evicted = Some(c);
                        }
                    }
                    Ok(MuxAcquireOutcome::NeedNew) => g.pool.discard_mux_dial(key),
                    Err(PoolError::OriginLimitReached) => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
                if joined && g.pool.register_dial_waker_ref(key.as_ref_key(), cx.waker()) {
                    return Poll::Pending;
                }
                joined = false;
                match g.pool.begin_dial_with_waker(key, cx.waker()) {
                    Ok(DialOutcome::StartDial) => Poll::Ready(Ok(None)),
                    Ok(DialOutcome::JoinInFlight { .. }) => (joined = true, Poll::Pending).1,
                    Err(e) => Poll::Ready(Err(e)),
                }
            };
            drop(evicted);
            poll
        })
        .await
        .map_err(TokioH2PoolError::Pool)?;
        if let Some(pair) = reused {
            return Ok(pair);
        }
        let mut guard = H2DialGuard { inner: &self.inner, key, armed: true };
        let conn = dial().await.map_err(TokioH2PoolError::Dial)?;
        guard.armed = false;
        let (res, evicted) = {
            let mut g = self.lock_inner();
            let (now, conn_clone) = (g.now_secs(), conn.clone());
            match g.pool.finish_dial(key, conn, max_streams.max(1), 1, now) {
                Ok(out) => {
                    g.mux_keys.insert(out.id, key.clone());
                    if out.evicted_idle.is_some() {
                        g.prune_mux_keys();
                    }
                    (Ok((out.id, conn_clone)), out.evicted_idle)
                }
                Err(returned) => (Err(TokioH2PoolError::Pool(PoolError::OriginLimitReached)), Some(returned)),
            }
        };
        drop(evicted);
        res
    }
}
