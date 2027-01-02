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

use crate::{ErrorCode, H2Config, H2Connection, H2Error, H2Event, H2Role, HeaderBlockScratch, PrioritySpec, CLIENT_PREFACE};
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
const DEFAULT_READ_BUF_EXTRA_CAP: usize = 256 * 1024;

const fn default_max_read_buf_size(cfg: &H2Config) -> usize {
    let extra_raw = if cfg.max_header_list_size > cfg.initial_connection_window_size as usize { cfg.max_header_list_size } else { cfg.initial_connection_window_size as usize };
    let extra = if extra_raw > DEFAULT_READ_BUF_EXTRA_CAP { DEFAULT_READ_BUF_EXTRA_CAP } else { extra_raw };
    (crate::FRAME_HEADER_LEN + (cfg.max_frame_size as usize)).saturating_add(extra)
}
/// Unified error returned by [`TokioH2Driver`] operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum TokioH2Error {
    /// Underlying async I/O transport error.
    Io(std::io::Error),
    /// Protocol or state-machine error from [`H2Connection`].
    H2(H2Error),
    /// Inbound read buffer reached its configured maximum capacity without forming a complete frame.
    ReadBufferLimitExceeded {
        /// Number of unread bytes currently buffered.
        buffered: usize,
        /// Configured maximum read buffer limit in bytes.
        limit: usize,
    },
}

impl fmt::Display for TokioH2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "H2 transport I/O error: {e}"),
            Self::H2(e) => write!(f, "H2 protocol error: {e}"),
            Self::ReadBufferLimitExceeded { buffered, limit } => write!(f, "H2 read buffer limit exceeded: {buffered} bytes buffered (limit {limit})"),
        }
    }
}

impl std::error::Error for TokioH2Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::H2(e) => Some(e),
            Self::ReadBufferLimitExceeded { .. } => None,
        }
    }
}

impl From<std::io::Error> for TokioH2Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<H2Error> for TokioH2Error {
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
    pub const fn new(stream_id: u32) -> Self {
        Self { stream_id }
    }
    /// Returns the HTTP/2 stream identifier.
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
/// Async Tokio transport driver wrapping [`H2Connection`] over any [`AsyncRead`] + [`AsyncWrite`] I/O stream.
pub struct TokioH2Driver<IO> {
    io: IO,
    conn: H2Connection,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_len: usize,
    max_read_buf_size: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    needs_io_flush: bool,
    preface_done: bool,
    handshake_sent: bool,
    keepalive_interval: Option<Duration>,
    next_ping_seq: u64,
    start_instant: Instant,
    last_activity: Instant,
    pending_keepalive_ping: Option<([u8; 8], Instant)>,
    pending_event: Option<TokioH2Event>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TokioH2Driver<IO> {
    /// Creates a new async HTTP/2 driver from `io` and `config`.
    pub fn new(io: IO, config: H2Config) -> Self {
        Self::from_conn(io, H2Connection::new(config))
    }
    /// Wraps an existing [`H2Connection`] and async I/O transport.
    pub fn from_conn(io: IO, conn: H2Connection) -> Self {
        let (now, max_read_buf_size) = (Instant::now(), default_max_read_buf_size(conn.config()));
        let read_buf = alloc::vec![0u8; READ_BUF_INIT_CAP.min(max_read_buf_size)];
        let (preface_done, write_buf) = (conn.role() != H2Role::Server, Vec::with_capacity(WRITE_BUF_INIT_CAP));
        let (read_pos, read_len, write_pos, needs_io_flush, handshake_sent) = (0, 0, 0, false, false);
        let (keepalive_interval, next_ping_seq, start_instant, last_activity, pending_keepalive_ping, pending_event) = (None, 1, now, now, None, None);
        Self {
            io,
            conn,
            read_buf,
            read_pos,
            read_len,
            max_read_buf_size,
            write_buf,
            write_pos,
            needs_io_flush,
            preface_done,
            handshake_sent,
            keepalive_interval,
            next_ping_seq,
            start_instant,
            last_activity,
            pending_keepalive_ping,
            pending_event,
        }
    }
    /// Splits this driver into a cloneable [`TokioH2Handle`] (`Clone + Send + Sync`) for concurrent
    /// stream multiplexing and pooling, plus a background [`TokioH2Connection`] I/O driver future.
    pub fn split(self) -> (TokioH2Handle, TokioH2Connection<IO>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let alive = Arc::new(AtomicBool::new(true));
        let handle = TokioH2Handle { cmd_tx, alive: Arc::clone(&alive) };
        let conn =
            TokioH2Connection { driver: self, cmd_rx, alive, streams: HashMap::new(), pending_opens: VecDeque::new(), pending_sends: VecDeque::new(), pending_pings: VecDeque::new(), timer_sleep: None, closing: false };
        (handle, conn)
    }
    /// Enables periodic keepalive `PING` emission when [`Self::next_event`] is idle for `interval`.
    pub const fn with_keepalive(mut self, interval: Duration) -> Self {
        self.keepalive_interval = Some(interval);
        self
    }
    /// Configures the maximum inbound read buffer size in bytes (clamped to at least [`crate::FRAME_HEADER_LEN`]).
    ///
    /// Prevents unbounded read buffer growth from adversarial incomplete, oversized, or pipelined peer streams.
    pub fn with_max_read_buf_size(mut self, max_bytes: usize) -> Self {
        let cap = max_bytes.max(crate::FRAME_HEADER_LEN);
        self.max_read_buf_size = cap;
        if self.read_buf.len() > cap && self.read_len <= cap {
            self.read_buf.truncate(cap);
            self.read_buf.shrink_to(cap);
        }
        self
    }
    pub_getters! {
        #[inline] const conn(&self) -> &H2Connection => &self.conn, "Returns a shared reference to the underlying [`H2Connection`].";
        #[inline] const max_read_buf_size(&self) -> usize => self.max_read_buf_size, "Returns the configured maximum inbound read buffer size in bytes.";
    }
    /// Returns a mutable reference to the underlying [`H2Connection`].
    pub fn conn_mut(&mut self) -> &mut H2Connection {
        &mut self.conn
    }
    /// Consumes the driver and returns the underlying `(io, conn)` pair.
    pub fn into_inner(self) -> (IO, H2Connection) {
        (self.io, self.conn)
    }
    fn now_us_at(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.start_instant).as_micros().min(u64::MAX as u128) as u64
    }
    fn now_us(&self) -> u64 {
        self.now_us_at(Instant::now())
    }
    fn has_timers_or_keepalive(&self) -> bool {
        self.conn.next_timeout_us().is_some() || self.pending_keepalive_ping.is_some() || self.keepalive_interval.is_some()
    }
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
    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len() || self.needs_io_flush
    }
    fn clear_write_buf(&mut self) -> bool {
        if self.write_buf.is_empty() {
            return false;
        }
        (self.write_pos, _) = (0, self.write_buf.clear());
        if self.write_buf.capacity() > MAX_IDLE_WRITE_CAP {
            self.write_buf.shrink_to(WRITE_BUF_INIT_CAP);
        }
        true
    }
    /// Flushes all queued outbound HTTP/2 wire bytes to the underlying transport in a cancellation-safe manner.
    pub async fn flush(&mut self) -> Result<(), TokioH2Error> {
        while self.write_pos < self.write_buf.len() {
            let n = self.io.write(&self.write_buf[self.write_pos..]).await?;
            if n == 0 {
                return Err(io_err(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport"));
            }
            self.write_pos += n;
            self.needs_io_flush = true;
        }
        let _ = self.clear_write_buf();
        if self.needs_io_flush {
            self.io.flush().await?;
            self.needs_io_flush = false;
        }
        Ok(())
    }
    async fn maybe_flush_threshold(&mut self) -> Result<(), TokioH2Error> {
        if self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_FLUSH_THRESHOLD {
            self.flush().await?;
        }
        Ok(())
    }
    async fn queue_or_flush<T>(&mut self, flush: bool, f: impl FnOnce(&mut H2Connection, &mut Vec<u8>) -> Result<T, H2Error>) -> Result<T, TokioH2Error> {
        let val = f(&mut self.conn, &mut self.write_buf)?;
        if flush {
            self.flush().await?
        } else {
            self.maybe_flush_threshold().await?
        }
        Ok(val)
    }
    /// Queues a new client request stream with `headers` into the outbound buffer without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_open_stream(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<TokioH2Stream, TokioH2Error> {
        self.queue_or_flush(false, |c, w| c.send_request(headers, end_stream, w).map(TokioH2Stream::new)).await
    }
    /// Queues response `headers` on `stream_id` into the outbound buffer without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.queue_or_flush(false, |c, w| c.send_response(stream_id, headers, end_stream, w).map(|_| ())).await
    }
    /// Queues up to the available flow-control window of `data` on `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        self.queue_or_flush(false, |c, w| c.send_data_partial(stream_id, data, end_stream, w).map(|(s, _)| s)).await
    }
    /// Queues receive flow-control capacity release for `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        self.queue_or_flush(false, |c, w| c.release_capacity(stream_id, bytes, w).map(|_| ())).await
    }
    /// Queues trailing `HEADERS` (`END_STREAM`) on `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.queue_or_flush(false, |c, w| c.send_trailers(stream_id, headers, w).map(|_| ())).await
    }
    /// Queues an `RST_STREAM` frame for `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.queue_or_flush(false, |c, w| c.send_rst_stream(stream_id, error_code, w).map(|_| ())).await
    }
    /// Opens a new client request stream with `headers` and returns its [`TokioH2Stream`] handle.
    pub async fn open_stream(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<TokioH2Stream, TokioH2Error> {
        self.queue_or_flush(true, |c, w| c.send_request(headers, end_stream, w).map(TokioH2Stream::new)).await
    }
    /// Sends response `headers` on `stream_id` and flushes.
    pub async fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.queue_or_flush(true, |c, w| c.send_response(stream_id, headers, end_stream, w).map(|_| ())).await
    }
    /// Sends up to the available flow-control window of `data` on `stream_id` and flushes, returning payload bytes sent.
    pub async fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        self.queue_or_flush(true, |c, w| c.send_data_partial(stream_id, data, end_stream, w).map(|(s, _)| s)).await
    }
    /// Releases `bytes` of receive flow-control capacity for `stream_id` (emitting `WINDOW_UPDATE` frames as needed) and flushes.
    pub async fn release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        self.queue_or_flush(true, |c, w| c.release_capacity(stream_id, bytes, w).map(|_| ())).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on `stream_id` and flushes.
    pub async fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.queue_or_flush(true, |c, w| c.send_trailers(stream_id, headers, w).map(|_| ())).await
    }
    /// Sends an `RST_STREAM` frame for `stream_id` with `error_code` and flushes.
    pub async fn reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.queue_or_flush(true, |c, w| c.send_rst_stream(stream_id, error_code, w).map(|_| ())).await
    }
    fn next_ping_opaque(&mut self) -> [u8; 8] {
        let opaque = self.next_ping_seq.to_be_bytes();
        self.next_ping_seq = self.next_ping_seq.wrapping_add(1);
        opaque
    }
    fn queue_keepalive_ping(&mut self, now: Instant) -> Result<[u8; 8], H2Error> {
        let opaque = self.next_ping_opaque();
        self.conn.send_ping(opaque, false, &mut self.write_buf)?;
        if self.pending_keepalive_ping.is_none() {
            let ka_to_us = self.conn.config().keep_alive_timeout_us;
            let timeout = if ka_to_us > 0 { Some(Duration::from_micros(ka_to_us)) } else { self.keepalive_interval };
            if let Some(dur) = timeout {
                self.pending_keepalive_ping = Some((opaque, now + dur));
            }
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
        if let Some((_, deadline)) = self.pending_keepalive_ping {
            if now >= deadline {
                return Err(H2Error::KeepAliveTimeout);
            }
        } else if self.conn.config().keep_alive_interval_us == 0
            && let Some(interval) = self.keepalive_interval
            && now.saturating_duration_since(self.last_activity) >= interval
        {
            let _ = self.queue_keepalive_ping(now)?;
        }
        Ok(())
    }
    fn next_read_timeout_at(&self, now: Instant) -> Option<Duration> {
        let conn_dur = self.conn.next_timeout_us().map(|dl| Duration::from_micros(dl.saturating_sub(self.now_us_at(now))));
        let ka_dur = self
            .pending_keepalive_ping
            .map(|(_, dl)| dl.saturating_duration_since(now))
            .or_else(|| (self.conn.config().keep_alive_interval_us == 0).then_some(self.keepalive_interval).flatten().map(|i| i.saturating_sub(now.saturating_duration_since(self.last_activity))));
        [conn_dur, ka_dur].into_iter().flatten().min()
    }
    fn unread_len(&self) -> usize {
        self.read_len.saturating_sub(self.read_pos)
    }
    fn shift_unread_to_front(&mut self) {
        let rem = self.read_len - self.read_pos;
        self.read_buf.copy_within(self.read_pos..self.read_len, 0);
        (self.read_pos, self.read_len) = (0, rem);
    }
    fn reset_empty_read_buf(&mut self) {
        (self.read_pos, self.read_len) = (0, 0);
        let idle_cap = MAX_IDLE_READ_CAP.min(self.max_read_buf_size);
        let init_cap = READ_BUF_INIT_CAP.min(self.max_read_buf_size);
        if self.read_buf.len() > idle_cap {
            self.read_buf.truncate(init_cap);
            self.read_buf.shrink_to(init_cap);
        }
    }
    fn prepare_read_space(&mut self) -> bool {
        if self.read_pos >= self.read_len {
            self.reset_empty_read_buf();
            return self.read_len < self.read_buf.len();
        }
        if self.read_buf.len() - self.read_len < READ_CHUNK_MIN {
            if self.read_pos > 0 {
                self.shift_unread_to_front();
            }
            if self.read_buf.len() - self.read_len < READ_CHUNK_MIN && self.read_buf.len() < self.max_read_buf_size {
                let next_cap = self.read_buf.len().saturating_mul(2).max(self.read_len.saturating_add(READ_CHUNK_MIN)).min(self.max_read_buf_size);
                if next_cap > self.read_buf.len() {
                    self.read_buf.reserve_exact(next_cap - self.read_buf.len());
                    self.read_buf.resize(next_cap, 0);
                }
            }
        }
        self.read_len < self.read_buf.len()
    }
    fn compact_read_buf(&mut self) {
        let compact_thresh = READ_BUF_INIT_CAP.min(self.max_read_buf_size);
        if self.read_pos >= self.read_len {
            self.reset_empty_read_buf();
        } else if self.read_pos >= compact_thresh && self.read_pos * 2 >= self.read_len {
            self.shift_unread_to_front();
        }
    }
    fn record_read_bytes(&mut self, n: usize, now: Instant) {
        self.read_len += n;
        self.last_activity = now;
        self.conn.record_activity(self.now_us_at(now));
    }
    async fn read_more_into_buf(&mut self, timeout: Option<Duration>) -> Result<Option<usize>, TokioH2Error> {
        ensure!(self.prepare_read_space(), TokioH2Error::ReadBufferLimitExceeded { buffered: self.unread_len(), limit: self.max_read_buf_size });
        let n = match timeout {
            Some(wait) => match tokio::time::timeout(wait, self.io.read(&mut self.read_buf[self.read_len..])).await {
                Ok(res) => res?,
                Err(_) => return Ok(Some(0)),
            },
            None => self.io.read(&mut self.read_buf[self.read_len..]).await?,
        };
        if n == 0 {
            ensure!(self.read_pos >= self.read_len && !self.conn.has_continuation(), io_err(std::io::ErrorKind::UnexpectedEof, "unexpected EOF with incomplete HTTP/2 frame or continuation"));
            return Ok(None);
        }
        self.record_read_bytes(n, Instant::now());
        Ok(Some(n))
    }
    fn try_parse_next<R>(&mut self, mut map: impl FnMut(H2Event<'_>, &HeaderBlockScratch) -> Option<R>) -> Result<Option<Option<R>>, (H2Error, bool)> {
        if !self.preface_done {
            let avail = &self.read_buf[self.read_pos..self.read_len];
            if avail.is_empty() {
                return Ok(None);
            }
            return match self.conn.feed_preface(avail) {
                Ok(n) => {
                    (self.read_pos, self.preface_done) = (self.read_pos + n, true);
                    self.compact_read_buf();
                    Ok(Some(None))
                }
                Err(H2Error::Incomplete) => Ok(None),
                Err(e) => Err((e, false)),
            };
        }
        if self.read_pos >= self.read_len {
            return Ok(None);
        }
        match self.conn.feed_frame_into(&self.read_buf[self.read_pos..self.read_len], &mut self.write_buf) {
            Ok(outcome) => {
                if let H2Event::Ping { opaque_data, ack: true } = outcome.event
                    && self.pending_keepalive_ping.is_some_and(|(p, _)| p == opaque_data)
                {
                    self.pending_keepalive_ping = None;
                }
                let mapped = map(outcome.event, self.conn.header_scratch());
                self.read_pos += outcome.consumed;
                self.compact_read_buf();
                Ok(Some(mapped))
            }
            Err(e) if e.error == H2Error::Incomplete => Ok(None),
            Err(e) => {
                if e.consumed > 0 {
                    self.read_pos += e.consumed;
                    self.compact_read_buf();
                }
                Err((e.error, true))
            }
        }
    }
    async fn flush_best_effort(&mut self) {
        if self.has_pending_write() {
            let _ = self.flush().await;
        }
    }
    async fn poll_event_loop<R>(&mut self, mut map: impl FnMut(H2Event<'_>, &HeaderBlockScratch) -> Option<R>, mut on_emit: impl FnMut(&mut Self, R) -> Option<R>) -> Result<Option<R>, TokioH2Error> {
        loop {
            let mut cached_now = None;
            if self.has_timers_or_keepalive() {
                let now = *cached_now.insert(Instant::now());
                if let Err(err) = self.poll_timers_sync(now) {
                    self.flush_best_effort().await;
                    return Err(TokioH2Error::H2(err));
                }
            }
            match self.try_parse_next(&mut map) {
                Ok(Some(Some(val))) if self.has_pending_write() && (self.read_pos >= self.read_len || self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_FLUSH_THRESHOLD) => {
                    let kept = on_emit(self, val);
                    self.flush().await?;
                    return Ok(kept);
                }
                Ok(Some(Some(val))) => return Ok(Some(val)),
                Ok(Some(None)) => {
                    self.maybe_flush_threshold().await?;
                    continue;
                }
                Ok(None) => {}
                Err((err, flush_pending)) => {
                    if flush_pending {
                        self.flush_best_effort().await;
                    }
                    return Err(TokioH2Error::H2(err));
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
    /// Reads and processes incoming frames until the next high-level event is ready, invoking `f` with a zero-copy
    /// borrowed [`H2Event`] and [`HeaderBlockScratch`] before advancing the read buffer, or returns `Ok(None)` on clean EOF.
    ///
    /// Unlike [`Self::next_event`], this method avoids per-event owned `Vec` allocations for header pairs and `DATA` payloads.
    pub async fn next_event_with<R>(&mut self, mut f: impl FnMut(H2Event<'_>, &HeaderBlockScratch) -> R) -> Result<Option<R>, TokioH2Error> {
        self.poll_event_loop(|ev, sc| (!matches!(ev, H2Event::ContinuationPending { .. } | H2Event::Ignored { .. })).then(|| f(ev, sc)), |_, val| Some(val)).await
    }
    /// Reads and processes incoming frames until the next high-level [`TokioH2Event`] is ready, or returns `Ok(None)` on clean EOF.
    ///
    /// Automatically polls protocol timers, batches and flushes queued control replies (`SETTINGS ACK`, `PING ACK`, Phase-2 `GOAWAY`, `WINDOW_UPDATE`)
    /// before blocking on I/O or returning decoded events in a cancellation-safe manner, and enforces keepalive `PING` ACK timeouts.
    pub async fn next_event(&mut self) -> Result<Option<TokioH2Event>, TokioH2Error> {
        if self.pending_event.is_some() {
            if self.has_pending_write() {
                self.flush().await?;
            }
            return Ok(self.pending_event.take());
        }
        let res = self
            .poll_event_loop(Self::convert_event, |this, val| {
                this.pending_event = Some(val);
                None
            })
            .await?;
        Ok(res.or_else(|| self.pending_event.take()))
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

enum DriverCmd {
    OpenStream { headers: Vec<(Vec<u8>, Vec<u8>)>, end_stream: bool, cmd_tx: mpsc::UnboundedSender<DriverCmd>, reply: oneshot::Sender<Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error>> },
    SendData { stream_id: u32, data: Vec<u8>, end_stream: bool, reply: oneshot::Sender<Result<(), TokioH2Error>> },
    SendTrailers { stream_id: u32, headers: Vec<(Vec<u8>, Vec<u8>)>, reply: oneshot::Sender<Result<(), TokioH2Error>> },
    ResetStream { stream_id: u32, error_code: ErrorCode, reply: oneshot::Sender<Result<(), TokioH2Error>> },
    ReleaseCapacity { stream_id: u32, bytes: u32, reply: oneshot::Sender<Result<(), TokioH2Error>> },
    Ping { reply: oneshot::Sender<Result<[u8; 8], TokioH2Error>> },
    GoAway { error_code: ErrorCode, debug_data: Vec<u8>, reply: oneshot::Sender<Result<(), TokioH2Error>> },
}

struct PendingOpen {
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    end_stream: bool,
    cmd_tx: mpsc::UnboundedSender<DriverCmd>,
    reply: oneshot::Sender<Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error>>,
}

struct PendingSend {
    stream_id: u32,
    data: Vec<u8>,
    offset: usize,
    end_stream: bool,
    reply: oneshot::Sender<Result<(), TokioH2Error>>,
}

fn owned_headers(headers: &[(&[u8], &[u8])]) -> Vec<(Vec<u8>, Vec<u8>)> {
    headers.iter().map(|&(k, v)| (k.to_vec(), v.to_vec())).collect()
}
fn reply_h2<T>(reply: oneshot::Sender<Result<T, TokioH2Error>>, res: Result<T, H2Error>) {
    let _ = reply.send(res.map_err(TokioH2Error::H2));
}

fn io_err(kind: std::io::ErrorKind, msg: &'static str) -> TokioH2Error {
    TokioH2Error::Io(std::io::Error::new(kind, msg))
}
fn conn_closed_err() -> TokioH2Error {
    io_err(std::io::ErrorKind::BrokenPipe, "H2 connection driver closed")
}

async fn send_driver_cmd<T>(cmd_tx: &mpsc::UnboundedSender<DriverCmd>, build: impl FnOnce(oneshot::Sender<Result<T, TokioH2Error>>) -> DriverCmd) -> Result<T, TokioH2Error> {
    let (tx, rx) = oneshot::channel();
    cmd_tx.send(build(tx)).map_err(|_| conn_closed_err())?;
    rx.await.map_err(|_| conn_closed_err())?
}

/// Cloneable, `Send + Sync` handle to a split HTTP/2 connection ([`TokioH2Driver::split`]).
///
/// Multiple concurrent tasks can clone this handle and multiplex streams over a single
/// [`TokioH2Connection`], or store it directly inside [`TokioH2ClientPool<TokioH2Handle>`].
#[derive(Clone, Debug)]
pub struct TokioH2Handle {
    cmd_tx: mpsc::UnboundedSender<DriverCmd>,
    alive: Arc<AtomicBool>,
}

impl TokioH2Handle {
    pub_getters! { is_alive(&self) -> bool => self.alive.load(Ordering::Acquire) && !self.cmd_tx.is_closed(), "Returns `true` if the underlying [`TokioH2Connection`] driver is still active and accepting new streams.";
    }
    /// Opens a new client request stream, asynchronously awaiting peer `MAX_CONCURRENT_STREAMS` capacity if currently full.
    pub async fn open_stream(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::OpenStream { headers: owned_headers(headers), end_stream, cmd_tx: self.cmd_tx.clone(), reply }).await
    }
    /// Alias for [`Self::open_stream`] to initiate a multiplexed HTTP/2 request.
    pub async fn send_request(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        self.open_stream(headers, end_stream).await
    }
    /// Sends a `PING` frame and asynchronously awaits the matching peer `PING ACK`.
    pub async fn ping(&self) -> Result<[u8; 8], TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::Ping { reply }).await
    }
    /// Initiates graceful shutdown (`GOAWAY`) on the connection.
    pub async fn goaway(&self, error_code: ErrorCode, debug_data: &[u8]) -> Result<(), TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::GoAway { error_code, debug_data: debug_data.to_vec(), reply }).await
    }
}

/// Outbound half of a multiplexed HTTP/2 stream returned by [`TokioH2Handle::open_stream`].
#[derive(Debug)]
pub struct TokioH2SendStream {
    stream_id: u32,
    cmd_tx: mpsc::UnboundedSender<DriverCmd>,
}

impl TokioH2SendStream {
    pub_getters! { const stream_id(&self) -> u32 => self.stream_id, "Returns the HTTP/2 stream identifier."; }
    /// Sends all bytes of `data` on this stream, asynchronously awaiting connection and stream flow-control
    /// window updates (`WINDOW_UPDATE` / `SETTINGS`) whenever the available send window is exhausted.
    pub async fn send_data(&mut self, data: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::SendData { stream_id: self.stream_id, data: data.to_vec(), end_stream, reply }).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on this stream.
    pub async fn send_trailers(&mut self, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::SendTrailers { stream_id: self.stream_id, headers: owned_headers(headers), reply }).await
    }
    /// Sends `RST_STREAM` with `error_code` on this stream.
    pub async fn reset(&mut self, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::ResetStream { stream_id: self.stream_id, error_code, reply }).await
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply }).await
    }
}

/// Inbound half of a multiplexed HTTP/2 stream returned by [`TokioH2Handle::open_stream`].
#[derive(Debug)]
pub struct TokioH2RecvStream {
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<Result<TokioH2Event, TokioH2Error>>,
    cmd_tx: mpsc::UnboundedSender<DriverCmd>,
}

impl TokioH2RecvStream {
    pub_getters! { const stream_id(&self) -> u32 => self.stream_id, "Returns the HTTP/2 stream identifier."; }
    /// Awaits the next inbound [`TokioH2Event`] for this stream, or `None` once the stream closes cleanly.
    pub async fn recv_event(&mut self) -> Option<Result<TokioH2Event, TokioH2Error>> {
        self.rx.recv().await
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        send_driver_cmd(&self.cmd_tx, |reply| DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply }).await
    }
}

type PendingPing = ([u8; 8], oneshot::Sender<Result<[u8; 8], TokioH2Error>>);

/// Background I/O driver future for a split HTTP/2 connection ([`TokioH2Driver::split`]).
///
/// Spawn this future on a Tokio task (e.g. `tokio::spawn(conn.drive())` or `tokio::spawn(conn)`)
/// while concurrent tasks share cloned [`TokioH2Handle`]s.
pub struct TokioH2Connection<IO> {
    driver: TokioH2Driver<IO>,
    cmd_rx: mpsc::UnboundedReceiver<DriverCmd>,
    alive: Arc<AtomicBool>,
    streams: HashMap<u32, mpsc::UnboundedSender<Result<TokioH2Event, TokioH2Error>>>,
    pending_opens: VecDeque<PendingOpen>,
    pending_sends: VecDeque<PendingSend>,
    pending_pings: VecDeque<PendingPing>,
    timer_sleep: Option<Pin<Box<Sleep>>>,
    closing: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> TokioH2Connection<IO> {
    /// Drives the HTTP/2 connection to completion, multiplexing outbound commands, flow-control
    /// backpressure, inbound frame demultiplexing, and protocol timers.
    pub async fn drive(self) -> Result<(), TokioH2Error> {
        self.await
    }
    fn try_open_stream(&mut self, headers: &[(Vec<u8>, Vec<u8>)], end_stream: bool, cmd_tx: &mpsc::UnboundedSender<DriverCmd>) -> Result<(TokioH2SendStream, TokioH2RecvStream), H2Error> {
        let pairs: Vec<(&[u8], &[u8])> = headers.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let sid = self.driver.conn.send_request(&pairs, end_stream, &mut self.driver.write_buf)?;
        let (tx, rx) = mpsc::unbounded_channel();
        self.streams.insert(sid, tx);
        Ok((TokioH2SendStream { stream_id: sid, cmd_tx: cmd_tx.clone() }, TokioH2RecvStream { stream_id: sid, rx, cmd_tx: cmd_tx.clone() }))
    }
    fn try_progress_send(&mut self, pending: &mut PendingSend) -> Result<bool, H2Error> {
        loop {
            let rem = &pending.data[pending.offset..];
            let (sent, _) = self.driver.conn.send_data_partial(pending.stream_id, rem, pending.end_stream, &mut self.driver.write_buf)?;
            pending.offset += sent;
            if pending.offset >= pending.data.len() {
                return Ok(true);
            }
            if sent == 0 {
                return Ok(false);
            }
        }
    }
    fn try_open_or_queue(&mut self, p: PendingOpen, push_front: bool) -> bool {
        match self.try_open_stream(&p.headers, p.end_stream, &p.cmd_tx) {
            Err(H2Error::MaxConcurrentStreamsExceeded) => ((if push_front { self.pending_opens.push_front(p) } else { self.pending_opens.push_back(p) }), false).1,
            res => (reply_h2(p.reply, res), true).1,
        }
    }
    fn try_send_or_queue(&mut self, mut p: PendingSend) {
        match self.try_progress_send(&mut p) {
            Ok(false) => self.pending_sends.push_back(p),
            res => reply_h2(p.reply, res.map(|_| ())),
        }
    }
    fn resume_pending_opens(&mut self) {
        while let Some(p) = self.pending_opens.pop_front() {
            if !self.try_open_or_queue(p, true) {
                break;
            }
        }
    }
    fn resume_pending_sends(&mut self) {
        for _ in 0..self.pending_sends.len() {
            let Some(p) = self.pending_sends.pop_front() else { break };
            self.try_send_or_queue(p);
        }
    }
    fn handle_cmd(&mut self, cmd: DriverCmd, now: Instant) {
        match cmd {
            DriverCmd::OpenStream { reply, .. } if self.closing => reply_h2(reply, Err(H2Error::RefusedStream)),
            DriverCmd::OpenStream { headers, end_stream, cmd_tx, reply } => {
                let p = PendingOpen { headers, end_stream, cmd_tx, reply };
                if !self.pending_opens.is_empty() {
                    self.pending_opens.push_back(p)
                } else {
                    let _ = self.try_open_or_queue(p, false);
                }
            }
            DriverCmd::SendData { stream_id, data, end_stream, reply } => {
                let p = PendingSend { stream_id, data, offset: 0, end_stream, reply };
                if self.pending_sends.iter().any(|s| s.stream_id == stream_id) {
                    self.pending_sends.push_back(p)
                } else {
                    self.try_send_or_queue(p)
                }
            }
            DriverCmd::SendTrailers { stream_id, headers, reply } => {
                let pairs: Vec<(&[u8], &[u8])> = headers.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                reply_h2(reply, self.driver.conn.send_trailers(stream_id, &pairs, &mut self.driver.write_buf).map(|_| ()));
            }
            DriverCmd::ResetStream { stream_id, error_code, reply } => {
                self.streams.remove(&stream_id);
                self.fail_stream_sends(stream_id, H2Error::StreamClosed);
                reply_h2(reply, self.driver.conn.send_rst_stream(stream_id, error_code, &mut self.driver.write_buf).map(|_| ()));
                self.resume_pending_opens();
            }
            DriverCmd::ReleaseCapacity { stream_id, bytes, reply } => reply_h2(reply, self.driver.conn.release_capacity(stream_id, bytes, &mut self.driver.write_buf).map(|_| ())),
            DriverCmd::Ping { reply } => match self.driver.queue_keepalive_ping(now) {
                Ok(opaque) => self.pending_pings.push_back((opaque, reply)),
                Err(e) => reply_h2(reply, Err(e)),
            },
            DriverCmd::GoAway { error_code, debug_data, reply } => {
                (self.closing, _) = (true, self.alive.store(false, Ordering::Release));
                reply_h2(reply, self.driver.conn.send_goaway(self.driver.conn.last_remote_stream_id, error_code, &debug_data, &mut self.driver.write_buf).map(|_| ()));
            }
        }
    }
    fn fail_stream_sends(&mut self, stream_id: u32, err: H2Error) {
        let mut kept = VecDeque::with_capacity(self.pending_sends.len());
        for p in self.pending_sends.drain(..) {
            if p.stream_id == stream_id {
                reply_h2(p.reply, Err(err));
            } else {
                kept.push_back(p);
            }
        }
        self.pending_sends = kept;
    }
    fn dispatch_event(&mut self, ev: TokioH2Event) {
        match &ev {
            TokioH2Event::PingAck(opaque) => {
                if self.driver.pending_keepalive_ping.is_some_and(|(p, _)| p == *opaque) {
                    self.driver.pending_keepalive_ping = None;
                }
                if let Some((_, tx)) = self.pending_pings.iter().position(|(p, _)| p == opaque).and_then(|pos| self.pending_pings.remove(pos)) {
                    let _ = tx.send(Ok(*opaque));
                }
            }
            TokioH2Event::WindowUpdate { .. } | TokioH2Event::Settings => (self.resume_pending_sends(), self.resume_pending_opens()).1,
            TokioH2Event::ResponseHeaders { stream_id, end_stream, .. } | TokioH2Event::Data { stream_id, end_stream, .. } => {
                let (sid, end) = (*stream_id, *end_stream);
                if let Some(tx) = if end { self.streams.remove(&sid) } else { self.streams.get(&sid).cloned() } {
                    let _ = tx.send(Ok(ev));
                }
                if end {
                    self.resume_pending_opens();
                }
            }
            TokioH2Event::InformationalResponse { stream_id, .. } | TokioH2Event::Capsule { stream_id, .. } => {
                if let Some(tx) = self.streams.get(stream_id) {
                    let _ = tx.send(Ok(ev));
                }
            }
            TokioH2Event::Trailers { stream_id, .. } | TokioH2Event::Reset { stream_id, .. } => {
                let (sid, is_reset) = (*stream_id, matches!(ev, TokioH2Event::Reset { .. }));
                if let Some(tx) = self.streams.remove(&sid) {
                    let _ = tx.send(Ok(ev));
                }
                if is_reset {
                    self.fail_stream_sends(sid, H2Error::StreamClosed);
                }
                self.resume_pending_opens();
            }
            TokioH2Event::GoAway { last_stream_id, .. } => {
                self.alive.store(false, Ordering::Release);
                let last = *last_stream_id;
                for sid in self.streams.keys().copied().filter(|&s| s > last).collect::<Vec<_>>() {
                    if let Some(tx) = self.streams.remove(&sid) {
                        let _ = tx.send(Err(TokioH2Error::H2(H2Error::RefusedStream)));
                    }
                    self.fail_stream_sends(sid, H2Error::RefusedStream);
                }
                self.pending_opens.drain(..).for_each(|p| drop(p.reply.send(Err(TokioH2Error::H2(H2Error::RefusedStream)))));
            }
            _ => {}
        }
    }
    fn shutdown_all_waiters(&mut self, err_code: Option<H2Error>) {
        self.alive.store(false, Ordering::Release);
        let mk = || err_code.map_or_else(conn_closed_err, TokioH2Error::H2);
        self.pending_opens.drain(..).for_each(|p| drop(p.reply.send(Err(mk()))));
        self.pending_sends.drain(..).for_each(|p| drop(p.reply.send(Err(mk()))));
        self.pending_pings.drain(..).for_each(|(_, tx)| drop(tx.send(Err(mk()))));
        if let Some(e) = err_code {
            self.streams.drain().for_each(|(_, tx)| drop(tx.send(Err(TokioH2Error::H2(e)))));
        } else {
            self.streams.clear();
        }
    }
    fn fail_conn(&mut self, cx: &mut Context<'_>, flush: bool, h2_err: Option<H2Error>, err: TokioH2Error) -> Poll<Result<(), TokioH2Error>> {
        if flush {
            let _ = self.poll_flush_write_buf(cx);
        }
        self.shutdown_all_waiters(h2_err);
        Poll::Ready(Err(err))
    }
    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TokioH2Error>> {
        while self.driver.write_pos < self.driver.write_buf.len() {
            match Pin::new(&mut self.driver.io).poll_write(cx, &self.driver.write_buf[self.driver.write_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io_err(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport"))),
                Poll::Ready(Ok(n)) => self.driver.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(TokioH2Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.driver.clear_write_buf() {
            return Pin::new(&mut self.driver.io).poll_flush(cx).map_err(TokioH2Error::Io);
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Future for TokioH2Connection<IO> {
    type Output = Result<(), TokioH2Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Err(e) = this.driver.queue_handshake() {
            return this.fail_conn(cx, false, Some(e), TokioH2Error::H2(e));
        }
        let mut cached_now: Option<Instant> = None;
        loop {
            let (mut made_progress, mut cmd_closed) = (false, false);
            while let Poll::Ready(opt) = this.cmd_rx.poll_recv(cx) {
                let Some(cmd) = opt else {
                    cmd_closed = true;
                    break;
                };
                this.handle_cmd(cmd, *cached_now.get_or_insert_with(Instant::now));
                made_progress = true;
            }
            if this.driver.has_timers_or_keepalive() {
                let now = *cached_now.get_or_insert_with(Instant::now);
                if let Err(e) = this.driver.poll_timers_sync(now) {
                    return this.fail_conn(cx, true, Some(e), TokioH2Error::H2(e));
                }
            }
            if let Poll::Ready(Err(e)) = this.poll_flush_write_buf(cx) {
                return this.fail_conn(cx, false, None, e);
            }
            let (mut eof, mut read_capped) = (false, false);
            loop {
                if !this.driver.prepare_read_space() {
                    read_capped = true;
                    break;
                }
                let mut rbuf = ReadBuf::new(&mut this.driver.read_buf[this.driver.read_len..]);
                match Pin::new(&mut this.driver.io).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            eof = true;
                            break;
                        }
                        let now = *cached_now.get_or_insert_with(Instant::now);
                        this.driver.record_read_bytes(n, now);
                        made_progress = true;
                    }
                    Poll::Ready(Err(e)) => return this.fail_conn(cx, false, None, TokioH2Error::Io(e)),
                    Poll::Pending => break,
                }
            }
            let mut parsed_any = false;
            while let Some(mapped) = match this.driver.try_parse_next(TokioH2Driver::<IO>::convert_event) {
                Ok(v) => v,
                Err((e, flush_pending)) => return this.fail_conn(cx, flush_pending, Some(e), TokioH2Error::H2(e)),
            } {
                if let Some(ev) = mapped {
                    this.dispatch_event(ev);
                }
                (made_progress, parsed_any) = (true, true);
            }
            if !parsed_any && (read_capped || this.driver.unread_len() >= this.driver.max_read_buf_size) && !this.driver.prepare_read_space() {
                let err = TokioH2Error::ReadBufferLimitExceeded { buffered: this.driver.unread_len(), limit: this.driver.max_read_buf_size };
                return this.fail_conn(cx, true, Some(H2Error::FrameSizeError), err);
            }
            if this.driver.write_pos < this.driver.write_buf.len() {
                match this.poll_flush_write_buf(cx) {
                    Poll::Ready(Ok(())) => made_progress = true,
                    Poll::Ready(Err(e)) => return this.fail_conn(cx, false, None, e),
                    Poll::Pending => {}
                }
            }
            if eof {
                if this.driver.read_pos < this.driver.read_len || this.driver.conn.has_continuation() {
                    return this.fail_conn(cx, false, None, io_err(std::io::ErrorKind::UnexpectedEof, "unexpected EOF with incomplete HTTP/2 frame or continuation"));
                }
                this.shutdown_all_waiters(None);
                return Poll::Ready(Ok(()));
            }
            if (cmd_closed || this.closing) && this.streams.is_empty() && this.pending_opens.is_empty() && this.pending_sends.is_empty() && this.driver.write_pos >= this.driver.write_buf.len() {
                this.shutdown_all_waiters(None);
                return Poll::Ready(Ok(()));
            }
            if !made_progress {
                if this.driver.has_timers_or_keepalive() {
                    let now = *cached_now.get_or_insert_with(Instant::now);
                    if let Some(wait) = this.driver.next_read_timeout_at(now) {
                        let deadline = now + wait;
                        let sleep = this.timer_sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                        sleep.as_mut().reset(deadline);
                        if sleep.as_mut().poll(cx).is_ready() {
                            cached_now = None;
                            continue;
                        }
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
fn parse_https_origin_host_port(raw: &[u8]) -> Option<(&[u8], u16)> {
    let rest = raw.strip_prefix(b"https://")?;
    if rest.is_empty() || rest.iter().any(|&b| matches!(b, b'/' | b'?' | b'#' | b'@') || b.is_ascii_whitespace()) {
        return None;
    }
    let (host, port_opt) = match rest.strip_prefix(b"[") {
        Some(after_open) => {
            let close = after_open.iter().position(|&b| b == b']')?;
            let rem = &after_open[close + 1..];
            (&rest[..=close + 1], if rem.is_empty() { None } else { Some(rem.strip_prefix(b":")?) })
        }
        None => rest.iter().rposition(|&b| b == b':').map_or((rest, None), |c| (&rest[..c], Some(&rest[c + 1..]))),
    };
    let port = match port_opt {
        None => 443,
        Some([]) => return None,
        Some(pb) => core::str::from_utf8(pb).ok()?.parse::<u16>().ok()?,
    };
    (!host.is_empty() && port != 0).then_some((host, port))
}
fn coalesced_sni_compatible(req: &PoolKey, cand: &PoolKey) -> bool {
    req.sni().is_none_or(|rs| cand.effective_sni().eq_ignore_ascii_case(rs)) && cand.sni().is_none_or(|cs| cs.eq_ignore_ascii_case(cand.origin().host()) || req.effective_sni().eq_ignore_ascii_case(cs))
}
struct TokioH2PoolInner<C> {
    pool: ConnectionPool<C>,
    alt_svc: AltSvcCache,
    mux_keys: HashMap<MuxConnId, PoolKey>,
    idle_timeout_secs: u64,
    epoch: std::time::Instant,
}
impl<C> TokioH2PoolInner<C> {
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
    fn lock_inner(&self) -> MutexGuard<'_, TokioH2PoolInner<C>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn with_inner_now<R>(&self, f: impl FnOnce(&mut TokioH2PoolInner<C>, u64) -> R) -> R {
        let mut g = self.lock_inner();
        let now = g.epoch.elapsed().as_secs();
        f(&mut g, now)
    }
    fn take_mux_conn(&self, id: MuxConnId, f: impl FnOnce(&mut ConnectionPool<C>, MuxConnId) -> Option<C>) -> Option<C> {
        let mut g = self.lock_inner();
        let removed = f(&mut g.pool, id);
        if removed.is_some() {
            g.mux_keys.remove(&id);
        }
        removed
    }
    /// Creates a new [`TokioH2ClientPool`] with the given pool and `Alt-Svc` cache configurations.
    pub fn new(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig) -> Self {
        let idle_timeout_secs = pool_config.idle_timeout_secs;
        Self { inner: Mutex::new(TokioH2PoolInner { pool: ConnectionPool::new(pool_config), alt_svc: AltSvcCache::new(alt_svc_config), mux_keys: HashMap::new(), idle_timeout_secs, epoch: std::time::Instant::now() }) }
    }
    pub_getters! {
        idle_timeout_secs(&self) -> u64 => self.lock_inner().idle_timeout_secs, "Returns the configured idle timeout in seconds for pooled connections.";
        record_alt_svc(&self, origin: &OriginKey, raw_header: &[u8]) -> Result<(), AltSvcError> => self.with_inner_now(|g, now| g.alt_svc.ingest_header(origin, raw_header, now)),
            "Ingests an RFC 7838 `Alt-Svc` header value or HTTP/2 `ALTSVC` frame payload for `origin`.";
        report_alt_svc_failure(&self, origin: &OriginKey, failed_key: &PoolKey) -> u64 => self.with_inner_now(|g, now| g.pool.report_alt_svc_failure(origin, failed_key, &mut g.alt_svc, now)),
            "Records a dial/handshake failure for an `Alt-Svc` alternative, applying exponential backoff and returning the cooldown timestamp.";
        find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> => {
            let g = self.lock_inner();
            let id = g.pool.find_coalesced_mux(key)?;
            g.mux_keys.get(&id).is_none_or(|cand| coalesced_sni_compatible(key, cand)).then_some(id)
        },
            "Finds a non-draining HTTPS multiplexed connection coalesced for `key` via RFC 8336 `ORIGIN`, enforcing SNI/origin compatibility so coalescing never crosses mismatched TLS SNI contexts.";
        select_target(&self, base_key: &PoolKey, preferred_protocols: &[&[u8]]) -> Result<AltSvcPoolDecision, PoolError> =>
            self.with_inner_now(|g, now| g.pool.select_and_acquire_mux(base_key, &g.alt_svc, preferred_protocols, now)),
            "Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing.";
        mark_goaway(&self, id: MuxConnId) -> Option<C> => self.take_mux_conn(id, ConnectionPool::mark_mux_goaway), "Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active.";
        remove_mux_conn(&self, id: MuxConnId) -> Option<C> => self.take_mux_conn(id, ConnectionPool::remove_mux_conn), "Removes multiplexed connection `id` from the pool and returns it if present.";
        update_mux_max_streams(&self, id: MuxConnId, max_streams: usize) -> bool => self.lock_inner().pool.update_mux_max_streams(id, max_streams),
            "Updates the advertised maximum concurrent streams limit for pooled multiplexed connection `id`.";
        is_drained(&self) -> bool => self.lock_inner().pool.is_drained(), "Returns `true` when the pool is draining and has no remaining active, idle, or in-flight connections.";
        mux_stats(&self) -> MuxPoolStats => self.lock_inner().pool.mux_stats(), "Returns a snapshot of multiplexed connection pool statistics.";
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
    /// Releases one active stream slot on multiplexed connection `id`, dropping any drained connection outside the pool lock.
    pub fn release_stream(&self, id: MuxConnId) {
        let evicted = self.with_inner_now(|g, now| match g.pool.release_mux_stream(id, now) {
            MuxReleaseOutcome::Drained(c) => (g.mux_keys.remove(&id), Some(c)).1,
            _ => None,
        });
        drop(evicted);
    }
    /// Transitions the pool into graceful draining mode and returns all immediately idle connections.
    pub fn start_drain(&self) -> Vec<C> {
        let mut g = self.lock_inner();
        let drained = g.pool.start_drain();
        g.prune_mux_keys();
        drained
    }
    /// Evicts expired idle connections and returns them for clean closure outside the pool lock.
    pub fn evict_expired(&self) -> Vec<C> {
        self.with_inner_now(|g, now| {
            let evicted = g.pool.evict_expired(now);
            if !evicted.is_empty() {
                g.prune_mux_keys();
            }
            evicted
        })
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
            let poll = self.with_inner_now(|g, now| {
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
                if joined {
                    if g.pool.register_dial_waker_ref(key.as_ref_key(), cx.waker()) {
                        return Poll::Pending;
                    }
                    joined = false;
                }
                match g.pool.begin_dial_with_waker(key, cx.waker()) {
                    Ok(DialOutcome::StartDial) => Poll::Ready(Ok(None)),
                    Ok(DialOutcome::JoinInFlight { .. }) => (joined = true, Poll::Pending).1,
                    Err(e) => Poll::Ready(Err(e)),
                }
            });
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
        let (res, evicted) = self.with_inner_now(|g, now| {
            let conn_clone = conn.clone();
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
        });
        drop(evicted);
        res
    }
}
