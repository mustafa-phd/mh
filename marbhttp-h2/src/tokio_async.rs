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

use crate::{ErrorCode, H2Config, H2Connection, H2Error, H2Event, H2Role, HeaderBlockScratch, PrioritySpec, CLIENT_PREFACE, FRAME_HEADER_LEN};
use alloc::{boxed::Box, vec::Vec};
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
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
        let now = Instant::now();
        let preface_done = conn.role() != H2Role::Server;
        let init_read_cap = if preface_done { READ_BUF_INIT_CAP } else { CLIENT_PREFACE.len() };
        Self {
            preface_done,
            handshake_sent: false,
            io,
            conn,
            read_buf: alloc::vec![0u8; init_read_cap],
            read_pos: 0,
            read_len: 0,
            write_buf: Vec::with_capacity(WRITE_BUF_INIT_CAP),
            write_pos: 0,
            needs_io_flush: false,
            keepalive_interval: None,
            next_ping_seq: 1,
            start_instant: now,
            last_activity: now,
            pending_keepalive_ping: None,
            pending_event: None,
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
    #[inline]
    pub const fn with_keepalive(mut self, interval: Duration) -> Self {
        self.keepalive_interval = Some(interval);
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
        now.saturating_duration_since(self.start_instant).as_micros().min(u64::MAX as u128) as u64
    }
    #[inline]
    fn now_us(&self) -> u64 {
        self.now_us_at(Instant::now())
    }
    #[inline]
    fn has_timers_or_keepalive(&self) -> bool {
        self.conn.next_timeout_us().is_some() || self.pending_keepalive_ping.is_some() || self.keepalive_interval.is_some()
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
                return Err(TokioH2Error::Io(std::io::Error::new(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport")));
            }
            self.write_pos += n;
            self.needs_io_flush = true;
        }
        if !self.write_buf.is_empty() {
            (self.write_pos, _) = (0, self.write_buf.clear());
            if self.write_buf.capacity() > MAX_IDLE_WRITE_CAP {
                self.write_buf.shrink_to(WRITE_BUF_INIT_CAP);
            }
        }
        if self.needs_io_flush {
            self.io.flush().await?;
            self.needs_io_flush = false;
        }
        Ok(())
    }
    #[inline]
    async fn maybe_flush_threshold(&mut self) -> Result<(), TokioH2Error> {
        if self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_FLUSH_THRESHOLD {
            self.flush().await?;
        }
        Ok(())
    }
    /// Queues a new client request stream with `headers` into the outbound buffer without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_open_stream(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<TokioH2Stream, TokioH2Error> {
        let sid = self.conn.send_request(headers, end_stream, &mut self.write_buf)?;
        self.maybe_flush_threshold().await.map(|()| TokioH2Stream::new(sid))
    }
    /// Queues response `headers` on `stream_id` into the outbound buffer without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf)?;
        self.maybe_flush_threshold().await
    }
    /// Queues up to the available flow-control window of `data` on `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        let (sent, _) = self.conn.send_data_partial(stream_id, data, end_stream, &mut self.write_buf)?;
        self.maybe_flush_threshold().await.map(|()| sent)
    }
    /// Queues receive flow-control capacity release for `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        self.conn.release_capacity(stream_id, bytes, &mut self.write_buf)?;
        self.maybe_flush_threshold().await
    }
    /// Queues trailing `HEADERS` (`END_STREAM`) on `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.conn.send_trailers(stream_id, headers, &mut self.write_buf)?;
        self.maybe_flush_threshold().await
    }
    /// Queues an `RST_STREAM` frame for `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.conn.send_rst_stream(stream_id, error_code, &mut self.write_buf)?;
        self.maybe_flush_threshold().await
    }
    /// Opens a new client request stream with `headers` and returns its [`TokioH2Stream`] handle.
    pub async fn open_stream(&mut self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<TokioH2Stream, TokioH2Error> {
        let sid = self.conn.send_request(headers, end_stream, &mut self.write_buf)?;
        self.flush().await.map(|()| TokioH2Stream::new(sid))
    }
    /// Sends response `headers` on `stream_id` and flushes.
    pub async fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf)?;
        self.flush().await
    }
    /// Sends up to the available flow-control window of `data` on `stream_id` and flushes, returning payload bytes sent.
    pub async fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        let (sent, _) = self.conn.send_data_partial(stream_id, data, end_stream, &mut self.write_buf)?;
        self.flush().await.map(|()| sent)
    }
    /// Releases `bytes` of receive flow-control capacity for `stream_id` (emitting `WINDOW_UPDATE` frames as needed) and flushes.
    pub async fn release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        self.conn.release_capacity(stream_id, bytes, &mut self.write_buf)?;
        self.flush().await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on `stream_id` and flushes.
    pub async fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.conn.send_trailers(stream_id, headers, &mut self.write_buf)?;
        self.flush().await
    }
    /// Sends an `RST_STREAM` frame for `stream_id` with `error_code` and flushes.
    pub async fn reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        self.conn.send_rst_stream(stream_id, error_code, &mut self.write_buf)?;
        self.flush().await
    }
    #[inline]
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
        let now_us = self.now_us_at(now);
        let conn_dur = self.conn.next_timeout_us().map(|dl| Duration::from_micros(dl.saturating_sub(now_us)));
        let ka_dur = if let Some((_, deadline)) = self.pending_keepalive_ping {
            Some(deadline.saturating_duration_since(now))
        } else if self.conn.config().keep_alive_interval_us == 0 {
            self.keepalive_interval.map(|interval| interval.saturating_sub(now.saturating_duration_since(self.last_activity)))
        } else {
            None
        };
        match (conn_dur, ka_dur) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
    #[inline]
    fn max_read_buf_len(&self) -> usize {
        if !self.preface_done {
            CLIENT_PREFACE.len()
        } else {
            FRAME_HEADER_LEN.saturating_add(self.conn.active_max_frame_size() as usize)
        }
    }
    fn prepare_read_space(&mut self, max_unread: usize) {
        if self.read_pos >= self.read_len {
            (self.read_pos, self.read_len) = (0, 0);
            if self.read_buf.len() > MAX_IDLE_READ_CAP {
                self.read_buf.resize(READ_BUF_INIT_CAP, 0);
                self.read_buf.shrink_to(READ_BUF_INIT_CAP);
            } else if self.preface_done && self.read_buf.len() < READ_BUF_INIT_CAP {
                self.read_buf.resize(READ_BUF_INIT_CAP.min(max_unread), 0);
            }
            return;
        }
        if self.read_buf.len() - self.read_len < READ_CHUNK_MIN {
            if self.read_pos > 0 {
                let rem = self.read_len - self.read_pos;
                self.read_buf.copy_within(self.read_pos..self.read_len, 0);
                (self.read_pos, self.read_len) = (0, rem);
            }
            if self.read_buf.len() < max_unread && self.read_buf.len() - self.read_len < READ_CHUNK_MIN {
                let target = if self.preface_done { READ_BUF_INIT_CAP } else { CLIENT_PREFACE.len() };
                let next_cap = (self.read_buf.len() * 2).max(self.read_len + READ_CHUNK_MIN).max(target).min(max_unread);
                self.read_buf.resize(next_cap, 0);
            }
        }
    }
    fn read_window_end(&mut self) -> usize {
        let max_unread = self.max_read_buf_len();
        self.prepare_read_space(max_unread);
        let unread = self.read_len.saturating_sub(self.read_pos);
        let allowed = max_unread.saturating_sub(unread);
        self.read_len.saturating_add(allowed).min(self.read_buf.len())
    }
    fn compact_read_buf(&mut self) {
        if self.read_pos >= self.read_len {
            (self.read_pos, self.read_len) = (0, 0);
            if self.read_buf.len() > MAX_IDLE_READ_CAP {
                self.read_buf.resize(READ_BUF_INIT_CAP, 0);
                self.read_buf.shrink_to(READ_BUF_INIT_CAP);
            }
        } else if self.read_pos >= READ_BUF_INIT_CAP && self.read_pos * 2 >= self.read_len {
            let rem = self.read_len - self.read_pos;
            self.read_buf.copy_within(self.read_pos..self.read_len, 0);
            (self.read_pos, self.read_len) = (0, rem);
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
            if self.read_pos < self.read_len || self.conn.has_continuation() {
                return Err(TokioH2Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "unexpected EOF with incomplete HTTP/2 frame or continuation")));
            }
            return Ok(None);
        }
        self.read_len += n;
        let now = Instant::now();
        self.last_activity = now;
        self.conn.record_activity(self.now_us_at(now));
        Ok(Some(n))
    }
    /// Reads and processes incoming frames until the next high-level event is ready, invoking `f` with a zero-copy
    /// borrowed [`H2Event`] and [`HeaderBlockScratch`] before advancing the read buffer, or returns `Ok(None)` on clean EOF.
    ///
    /// Unlike [`Self::next_event`], this method avoids per-event owned `Vec` allocations for header pairs and `DATA` payloads.
    pub async fn next_event_with<R>(&mut self, mut f: impl FnMut(H2Event<'_>, &HeaderBlockScratch) -> R) -> Result<Option<R>, TokioH2Error> {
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
                let avail = &self.read_buf[self.read_pos..self.read_len];
                if !avail.is_empty() {
                    match self.conn.feed_preface(avail) {
                        Ok(n) => {
                            (self.read_pos, self.preface_done) = (self.read_pos + n, true);
                            self.compact_read_buf();
                            continue;
                        }
                        Err(H2Error::Incomplete) => {}
                        Err(e) => return Err(TokioH2Error::H2(e)),
                    }
                }
            } else if self.read_pos < self.read_len {
                match self.conn.feed_frame_into(&self.read_buf[self.read_pos..self.read_len], &mut self.write_buf) {
                    Ok(outcome) => {
                        let consumed = outcome.consumed;
                        if let H2Event::Ping { opaque_data, ack: true } = outcome.event
                            && self.pending_keepalive_ping.is_some_and(|(p, _)| p == opaque_data)
                        {
                            self.pending_keepalive_ping = None;
                        }
                        let skip = matches!(outcome.event, H2Event::ContinuationPending { .. } | H2Event::Ignored { .. });
                        let mapped = (!skip).then(|| f(outcome.event, self.conn.header_scratch()));
                        self.read_pos += consumed;
                        self.compact_read_buf();
                        if let Some(val) = mapped {
                            if self.has_pending_write() && (self.read_pos >= self.read_len || self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_FLUSH_THRESHOLD) {
                                self.flush().await?;
                            }
                            return Ok(Some(val));
                        }
                        self.maybe_flush_threshold().await?;
                        continue;
                    }
                    Err(e) if e.error == H2Error::Incomplete => {}
                    Err(e) => {
                        if e.consumed > 0 {
                            self.read_pos += e.consumed;
                            self.compact_read_buf();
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
            let timeout = if self.has_timers_or_keepalive() {
                let now = cached_now.unwrap_or_else(Instant::now);
                self.next_read_timeout_at(now)
            } else {
                None
            };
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
        if self.pending_event.is_some() {
            if self.has_pending_write() {
                self.flush().await?;
            }
            return Ok(self.pending_event.take());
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
                let avail = &self.read_buf[self.read_pos..self.read_len];
                if !avail.is_empty() {
                    match self.conn.feed_preface(avail) {
                        Ok(n) => {
                            (self.read_pos, self.preface_done) = (self.read_pos + n, true);
                            self.compact_read_buf();
                            continue;
                        }
                        Err(H2Error::Incomplete) => {}
                        Err(e) => return Err(TokioH2Error::H2(e)),
                    }
                }
            } else if self.read_pos < self.read_len {
                match self.conn.feed_frame_into(&self.read_buf[self.read_pos..self.read_len], &mut self.write_buf) {
                    Ok(outcome) => {
                        let out = Self::convert_event(outcome.event, self.conn.header_scratch());
                        self.read_pos += outcome.consumed;
                        self.compact_read_buf();
                        if let Some(mapped) = out {
                            if let TokioH2Event::PingAck(opaque) = mapped
                                && self.pending_keepalive_ping.is_some_and(|(p, _)| p == opaque)
                            {
                                self.pending_keepalive_ping = None;
                            }
                            if self.has_pending_write() && (self.read_pos >= self.read_len || self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_FLUSH_THRESHOLD) {
                                self.pending_event = Some(mapped);
                                self.flush().await?;
                                return Ok(self.pending_event.take());
                            }
                            return Ok(Some(mapped));
                        }
                        self.maybe_flush_threshold().await?;
                        continue;
                    }
                    Err(e) if e.error == H2Error::Incomplete => {}
                    Err(e) => {
                        if e.consumed > 0 {
                            self.read_pos += e.consumed;
                            self.compact_read_buf();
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
            let timeout = if self.has_timers_or_keepalive() {
                let now = cached_now.unwrap_or_else(Instant::now);
                self.next_read_timeout_at(now)
            } else {
                None
            };
            if self.read_more_into_buf(timeout).await?.is_none() {
                return Ok(None);
            }
        }
    }
    fn convert_event(ev: H2Event<'_>, scratch: &HeaderBlockScratch) -> Option<TokioH2Event> {
        let headers = || {
            let mut out = Vec::with_capacity(scratch.len());
            for (k, v) in scratch.iter() {
                out.push((k.to_vec(), v.to_vec()));
            }
            out
        };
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
    let mut out = Vec::with_capacity(headers.len());
    for &(k, v) in headers {
        out.push((k.to_vec(), v.to_vec()));
    }
    out
}

fn conn_closed_err() -> TokioH2Error {
    TokioH2Error::Io(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "H2 connection driver closed"))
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
    /// Returns `true` if the underlying [`TokioH2Connection`] driver is still active and accepting new streams.
    #[inline]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.cmd_tx.is_closed()
    }
    /// Opens a new client request stream, asynchronously awaiting peer `MAX_CONCURRENT_STREAMS` capacity if currently full.
    pub async fn open_stream(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::OpenStream { headers: owned_headers(headers), end_stream, cmd_tx: self.cmd_tx.clone(), reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
    }
    /// Alias for [`Self::open_stream`] to initiate a multiplexed HTTP/2 request.
    pub async fn send_request(&self, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error> {
        self.open_stream(headers, end_stream).await
    }
    /// Sends a `PING` frame and asynchronously awaits the matching peer `PING ACK`.
    pub async fn ping(&self) -> Result<[u8; 8], TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::Ping { reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
    }
    /// Initiates graceful shutdown (`GOAWAY`) on the connection.
    pub async fn goaway(&self, error_code: ErrorCode, debug_data: &[u8]) -> Result<(), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::GoAway { error_code, debug_data: debug_data.to_vec(), reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
    }
}

/// Outbound half of a multiplexed HTTP/2 stream returned by [`TokioH2Handle::open_stream`].
#[derive(Debug)]
pub struct TokioH2SendStream {
    stream_id: u32,
    cmd_tx: mpsc::UnboundedSender<DriverCmd>,
}

impl TokioH2SendStream {
    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    /// Sends all bytes of `data` on this stream, asynchronously awaiting connection and stream flow-control
    /// window updates (`WINDOW_UPDATE` / `SETTINGS`) whenever the available send window is exhausted.
    pub async fn send_data(&mut self, data: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::SendData { stream_id: self.stream_id, data: data.to_vec(), end_stream, reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on this stream.
    pub async fn send_trailers(&mut self, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::SendTrailers { stream_id: self.stream_id, headers: owned_headers(headers), reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
    }
    /// Sends `RST_STREAM` with `error_code` on this stream.
    pub async fn reset(&mut self, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::ResetStream { stream_id: self.stream_id, error_code, reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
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
    /// Returns the HTTP/2 stream identifier.
    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
    /// Awaits the next inbound [`TokioH2Event`] for this stream, or `None` once the stream closes cleanly.
    pub async fn recv_event(&mut self) -> Option<Result<TokioH2Event, TokioH2Error>> {
        self.rx.recv().await
    }
    /// Releases `bytes` of receive flow-control capacity for this stream and connection.
    pub async fn release_capacity(&self, bytes: u32) -> Result<(), TokioH2Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::ReleaseCapacity { stream_id: self.stream_id, bytes, reply: tx }).map_err(|_| conn_closed_err())?;
        rx.await.map_err(|_| conn_closed_err())?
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
    fn resume_pending_opens(&mut self) {
        while let Some(p) = self.pending_opens.pop_front() {
            match self.try_open_stream(&p.headers, p.end_stream, &p.cmd_tx) {
                Ok(pair) => {
                    let _ = p.reply.send(Ok(pair));
                }
                Err(H2Error::MaxConcurrentStreamsExceeded) => {
                    self.pending_opens.push_front(p);
                    break;
                }
                Err(e) => {
                    let _ = p.reply.send(Err(TokioH2Error::H2(e)));
                }
            }
        }
    }
    fn resume_pending_sends(&mut self) {
        let mut n = self.pending_sends.len();
        while n > 0 {
            n -= 1;
            let Some(mut p) = self.pending_sends.pop_front() else { break };
            match self.try_progress_send(&mut p) {
                Ok(true) => {
                    let _ = p.reply.send(Ok(()));
                }
                Ok(false) => self.pending_sends.push_back(p),
                Err(e) => {
                    let _ = p.reply.send(Err(TokioH2Error::H2(e)));
                }
            }
        }
    }
    fn handle_cmd(&mut self, cmd: DriverCmd, now: Instant) {
        match cmd {
            DriverCmd::OpenStream { headers, end_stream, cmd_tx, reply } => {
                if self.closing {
                    let _ = reply.send(Err(TokioH2Error::H2(H2Error::RefusedStream)));
                    return;
                }
                if !self.pending_opens.is_empty() {
                    self.pending_opens.push_back(PendingOpen { headers, end_stream, cmd_tx, reply });
                    return;
                }
                match self.try_open_stream(&headers, end_stream, &cmd_tx) {
                    Ok(pair) => {
                        let _ = reply.send(Ok(pair));
                    }
                    Err(H2Error::MaxConcurrentStreamsExceeded) => self.pending_opens.push_back(PendingOpen { headers, end_stream, cmd_tx, reply }),
                    Err(e) => {
                        let _ = reply.send(Err(TokioH2Error::H2(e)));
                    }
                }
            }
            DriverCmd::SendData { stream_id, data, end_stream, reply } => {
                let mut p = PendingSend { stream_id, data, offset: 0, end_stream, reply };
                if self.pending_sends.iter().any(|s| s.stream_id == stream_id) {
                    self.pending_sends.push_back(p);
                    return;
                }
                match self.try_progress_send(&mut p) {
                    Ok(true) => {
                        let _ = p.reply.send(Ok(()));
                    }
                    Ok(false) => self.pending_sends.push_back(p),
                    Err(e) => {
                        let _ = p.reply.send(Err(TokioH2Error::H2(e)));
                    }
                }
            }
            DriverCmd::SendTrailers { stream_id, headers, reply } => {
                let pairs: Vec<(&[u8], &[u8])> = headers.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
                let _ = reply.send(self.driver.conn.send_trailers(stream_id, &pairs, &mut self.driver.write_buf).map(|_| ()).map_err(TokioH2Error::H2));
            }
            DriverCmd::ResetStream { stream_id, error_code, reply } => {
                self.streams.remove(&stream_id);
                self.fail_stream_sends(stream_id, H2Error::StreamClosed);
                let _ = reply.send(self.driver.conn.send_rst_stream(stream_id, error_code, &mut self.driver.write_buf).map(|_| ()).map_err(TokioH2Error::H2));
                self.resume_pending_opens();
            }
            DriverCmd::ReleaseCapacity { stream_id, bytes, reply } => {
                let _ = reply.send(self.driver.conn.release_capacity(stream_id, bytes, &mut self.driver.write_buf).map(|_| ()).map_err(TokioH2Error::H2));
            }
            DriverCmd::Ping { reply } => match self.driver.queue_keepalive_ping(now) {
                Ok(opaque) => self.pending_pings.push_back((opaque, reply)),
                Err(e) => {
                    let _ = reply.send(Err(TokioH2Error::H2(e)));
                }
            },
            DriverCmd::GoAway { error_code, debug_data, reply } => {
                self.closing = true;
                self.alive.store(false, Ordering::Release);
                let res = self.driver.conn.send_goaway(self.driver.conn.last_remote_stream_id, error_code, &debug_data, &mut self.driver.write_buf).map(|_| ());
                let _ = reply.send(res.map_err(TokioH2Error::H2));
            }
        }
    }
    fn fail_stream_sends(&mut self, stream_id: u32, err: H2Error) {
        let mut kept = VecDeque::with_capacity(self.pending_sends.len());
        while let Some(p) = self.pending_sends.pop_front() {
            if p.stream_id == stream_id {
                let _ = p.reply.send(Err(TokioH2Error::H2(err)));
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
                if let Some(pos) = self.pending_pings.iter().position(|(p, _)| p == opaque)
                    && let Some((_, tx)) = self.pending_pings.remove(pos)
                {
                    let _ = tx.send(Ok(*opaque));
                }
            }
            TokioH2Event::WindowUpdate { .. } | TokioH2Event::Settings => {
                self.resume_pending_sends();
                self.resume_pending_opens();
            }
            TokioH2Event::ResponseHeaders { stream_id, end_stream, .. } | TokioH2Event::Data { stream_id, end_stream, .. } => {
                let sid = *stream_id;
                let end = *end_stream;
                if let Some(tx) = self.streams.get(&sid) {
                    let _ = tx.send(Ok(ev));
                }
                if end {
                    self.streams.remove(&sid);
                    self.resume_pending_opens();
                }
            }
            TokioH2Event::InformationalResponse { stream_id, .. } | TokioH2Event::Capsule { stream_id, .. } => {
                if let Some(tx) = self.streams.get(stream_id) {
                    let _ = tx.send(Ok(ev));
                }
            }
            TokioH2Event::Trailers { stream_id, .. } => {
                let sid = *stream_id;
                if let Some(tx) = self.streams.remove(&sid) {
                    let _ = tx.send(Ok(ev));
                }
                self.resume_pending_opens();
            }
            TokioH2Event::Reset { stream_id, .. } => {
                let sid = *stream_id;
                if let Some(tx) = self.streams.remove(&sid) {
                    let _ = tx.send(Ok(ev));
                }
                self.fail_stream_sends(sid, H2Error::StreamClosed);
                self.resume_pending_opens();
            }
            TokioH2Event::GoAway { last_stream_id, .. } => {
                self.alive.store(false, Ordering::Release);
                let last = *last_stream_id;
                let aborted: Vec<u32> = self.streams.keys().copied().filter(|&s| s > last).collect();
                for sid in aborted {
                    if let Some(tx) = self.streams.remove(&sid) {
                        let _ = tx.send(Err(TokioH2Error::H2(H2Error::RefusedStream)));
                    }
                    self.fail_stream_sends(sid, H2Error::RefusedStream);
                }
                while let Some(p) = self.pending_opens.pop_front() {
                    let _ = p.reply.send(Err(TokioH2Error::H2(H2Error::RefusedStream)));
                }
            }
            _ => {}
        }
    }
    fn shutdown_all_waiters(&mut self, err_code: Option<H2Error>) {
        self.alive.store(false, Ordering::Release);
        while let Some(p) = self.pending_opens.pop_front() {
            let _ = p.reply.send(Err(err_code.map_or_else(conn_closed_err, TokioH2Error::H2)));
        }
        while let Some(p) = self.pending_sends.pop_front() {
            let _ = p.reply.send(Err(err_code.map_or_else(conn_closed_err, TokioH2Error::H2)));
        }
        while let Some((_, tx)) = self.pending_pings.pop_front() {
            let _ = tx.send(Err(err_code.map_or_else(conn_closed_err, TokioH2Error::H2)));
        }
        if let Some(e) = err_code {
            for (_, tx) in self.streams.drain() {
                let _ = tx.send(Err(TokioH2Error::H2(e)));
            }
        } else {
            self.streams.clear();
        }
    }
    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TokioH2Error>> {
        while self.driver.write_pos < self.driver.write_buf.len() {
            match Pin::new(&mut self.driver.io).poll_write(cx, &self.driver.write_buf[self.driver.write_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(TokioH2Error::Io(std::io::Error::new(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport")))),
                Poll::Ready(Ok(n)) => self.driver.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(TokioH2Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.driver.write_buf.is_empty() {
            (self.driver.write_pos, _) = (0, self.driver.write_buf.clear());
            if self.driver.write_buf.capacity() > MAX_IDLE_WRITE_CAP {
                self.driver.write_buf.shrink_to(WRITE_BUF_INIT_CAP);
            }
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
            this.shutdown_all_waiters(Some(e));
            return Poll::Ready(Err(TokioH2Error::H2(e)));
        }
        let mut cached_now: Option<Instant> = None;
        let mut poll_iters = 0usize;
        let mut poll_read_bytes = 0usize;
        loop {
            let mut made_progress = false;
            let mut cmd_closed = false;
            let mut cmd_iters = 0usize;
            while cmd_iters < MAX_POLL_ITERS {
                match this.cmd_rx.poll_recv(cx) {
                    Poll::Ready(Some(cmd)) => {
                        let now = *cached_now.get_or_insert_with(Instant::now);
                        this.handle_cmd(cmd, now);
                        made_progress = true;
                        cmd_iters += 1;
                    }
                    Poll::Ready(None) => {
                        cmd_closed = true;
                        break;
                    }
                    Poll::Pending => break,
                }
            }
            if this.driver.has_timers_or_keepalive() {
                let now = *cached_now.get_or_insert_with(Instant::now);
                if let Err(e) = this.driver.poll_timers_sync(now) {
                    let _ = this.poll_flush_write_buf(cx);
                    this.shutdown_all_waiters(Some(e));
                    return Poll::Ready(Err(TokioH2Error::H2(e)));
                }
            }
            match this.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.shutdown_all_waiters(None);
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {}
            }
            let mut eof = false;
            let mut read_budget_hit = false;
            let read_end = this.driver.read_window_end();
            if read_end > this.driver.read_len {
                let remaining_budget = MAX_READ_BYTES_PER_POLL.saturating_sub(poll_read_bytes);
                if remaining_budget == 0 {
                    read_budget_hit = true;
                } else {
                    let capped_end = read_end.min(this.driver.read_len.saturating_add(remaining_budget));
                    let mut rbuf = ReadBuf::new(&mut this.driver.read_buf[this.driver.read_len..capped_end]);
                    match Pin::new(&mut this.driver.io).poll_read(cx, &mut rbuf) {
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                eof = true;
                            } else {
                                this.driver.read_len += n;
                                poll_read_bytes += n;
                                let now = *cached_now.get_or_insert_with(Instant::now);
                                this.driver.last_activity = now;
                                this.driver.conn.record_activity(this.driver.now_us_at(now));
                                made_progress = true;
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            this.shutdown_all_waiters(None);
                            return Poll::Ready(Err(TokioH2Error::Io(e)));
                        }
                        Poll::Pending => {}
                    }
                }
            }
            let mut frame_iters = 0usize;
            while frame_iters < MAX_FRAMES_PER_POLL {
                if !this.driver.preface_done {
                    let avail = &this.driver.read_buf[this.driver.read_pos..this.driver.read_len];
                    if avail.is_empty() {
                        break;
                    }
                    match this.driver.conn.feed_preface(avail) {
                        Ok(n) => {
                            (this.driver.read_pos, this.driver.preface_done) = (this.driver.read_pos + n, true);
                            this.driver.compact_read_buf();
                            made_progress = true;
                            continue;
                        }
                        Err(H2Error::Incomplete) => break,
                        Err(e) => {
                            this.shutdown_all_waiters(Some(e));
                            return Poll::Ready(Err(TokioH2Error::H2(e)));
                        }
                    }
                }
                if this.driver.read_pos >= this.driver.read_len {
                    break;
                }
                match this.driver.conn.feed_frame_into(&this.driver.read_buf[this.driver.read_pos..this.driver.read_len], &mut this.driver.write_buf) {
                    Ok(outcome) => {
                        let mapped = TokioH2Driver::<IO>::convert_event(outcome.event, this.driver.conn.header_scratch());
                        this.driver.read_pos += outcome.consumed;
                        this.driver.compact_read_buf();
                        if let Some(ev) = mapped {
                            this.dispatch_event(ev);
                        }
                        made_progress = true;
                        frame_iters += 1;
                    }
                    Err(e) if e.error == H2Error::Incomplete => break,
                    Err(e) => {
                        let _ = this.poll_flush_write_buf(cx);
                        this.shutdown_all_waiters(Some(e.error));
                        return Poll::Ready(Err(TokioH2Error::H2(e.error)));
                    }
                }
            }
            if this.driver.write_pos < this.driver.write_buf.len() {
                match this.poll_flush_write_buf(cx) {
                    Poll::Ready(Ok(())) => made_progress = true,
                    Poll::Ready(Err(e)) => {
                        this.shutdown_all_waiters(None);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {}
                }
            }
            if frame_iters >= MAX_FRAMES_PER_POLL && this.driver.read_pos < this.driver.read_len {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if eof {
                if this.driver.read_pos < this.driver.read_len || this.driver.conn.has_continuation() {
                    let err = TokioH2Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "unexpected EOF with incomplete HTTP/2 frame or continuation"));
                    this.shutdown_all_waiters(None);
                    return Poll::Ready(Err(err));
                }
                this.shutdown_all_waiters(None);
                return Poll::Ready(Ok(()));
            }
            if (cmd_closed || this.closing) && this.streams.is_empty() && this.pending_opens.is_empty() && this.pending_sends.is_empty() && this.driver.write_pos >= this.driver.write_buf.len() {
                this.shutdown_all_waiters(None);
                return Poll::Ready(Ok(()));
            }
            poll_iters += 1;
            if read_budget_hit || cmd_iters >= MAX_POLL_ITERS || (made_progress && poll_iters >= MAX_POLL_ITERS) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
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
    /// Pool admission, capacity, or draining error from [`marbhttp_header_secure::pool::ConnectionPool`].
    Pool(marbhttp_header_secure::pool::PoolError),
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
    if rest.is_empty() || rest.iter().any(|&b| b == b'/' || b == b'?' || b == b'#' || b == b'@' || b.is_ascii_whitespace()) {
        return None;
    }
    if let Some(after_open) = rest.strip_prefix(b"[") {
        let close = after_open.iter().position(|&b| b == b']')?;
        let host = &rest[..=close + 1];
        let rem = &after_open[close + 1..];
        if rem.is_empty() {
            return Some((host, 443));
        }
        let port_bytes = rem.strip_prefix(b":")?;
        let port = core::str::from_utf8(port_bytes).ok()?.parse::<u16>().ok()?;
        return (port != 0).then_some((host, port));
    }
    if let Some(colon) = rest.iter().rposition(|&b| b == b':') {
        let (host, port_bytes) = (&rest[..colon], &rest[colon + 1..]);
        if host.is_empty() || port_bytes.is_empty() {
            return None;
        }
        let port = core::str::from_utf8(port_bytes).ok()?.parse::<u16>().ok()?;
        return (port != 0).then_some((host, port));
    }
    Some((rest, 443))
}
fn coalesced_sni_compatible(req: &marbhttp_header_secure::pool::PoolKey, cand: &marbhttp_header_secure::pool::PoolKey) -> bool {
    if let Some(req_sni) = req.sni()
        && !cand.effective_sni().eq_ignore_ascii_case(req_sni)
    {
        return false;
    }
    if let Some(cand_sni) = cand.sni()
        && !cand_sni.eq_ignore_ascii_case(cand.origin().host())
        && !req.effective_sni().eq_ignore_ascii_case(cand_sni)
    {
        return false;
    }
    true
}
struct TokioH2PoolInner<C> {
    pool: marbhttp_header_secure::pool::ConnectionPool<C>,
    alt_svc: marbhttp_header_secure::altsvc::AltSvcCache,
    mux_keys: HashMap<marbhttp_header_secure::pool::MuxConnId, marbhttp_header_secure::pool::PoolKey>,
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
    inner: &'a std::sync::Mutex<TokioH2PoolInner<C>>,
    key: &'a marbhttp_header_secure::pool::PoolKey,
    armed: bool,
}
impl<C> Drop for H2DialGuard<'_, C> {
    fn drop(&mut self) {
        if self.armed {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.pool.cancel_dial(self.key);
        }
    }
}
/// Async HTTP/2 client connection pool integrating [`marbhttp_header_secure::pool::ConnectionPool`]
/// (singleflight [`core::task::Waker`] dial coalescing, multiplexed stream accounting, and liveness checks)
/// with [`marbhttp_header_secure::altsvc::AltSvcCache`] RFC 7838 discovery and failure backoff.
pub struct TokioH2ClientPool<C> {
    inner: std::sync::Mutex<TokioH2PoolInner<C>>,
}
impl<C> TokioH2ClientPool<C> {
    /// Creates a new [`TokioH2ClientPool`] with the given pool and `Alt-Svc` cache configurations.
    #[inline]
    pub fn new(pool_config: marbhttp_header_secure::pool::PoolConfig, alt_svc_config: marbhttp_header_secure::altsvc::AltSvcCacheConfig) -> Self {
        let idle_timeout_secs = pool_config.idle_timeout_secs;
        Self {
            inner: std::sync::Mutex::new(TokioH2PoolInner {
                pool: marbhttp_header_secure::pool::ConnectionPool::new(pool_config),
                alt_svc: marbhttp_header_secure::altsvc::AltSvcCache::new(alt_svc_config),
                mux_keys: HashMap::new(),
                idle_timeout_secs,
                epoch: std::time::Instant::now(),
            }),
        }
    }
    /// Returns the configured idle timeout in seconds for pooled connections.
    #[inline]
    pub fn idle_timeout_secs(&self) -> u64 {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.idle_timeout_secs
    }
    /// Ingests an RFC 7838 `Alt-Svc` header value or HTTP/2 `ALTSVC` frame payload for `origin`.
    pub fn record_alt_svc(&self, origin: &marbhttp_header_secure::altsvc::OriginKey, raw_header: &[u8]) -> Result<(), marbhttp_header_secure::altsvc::AltSvcError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = g.now_secs();
        g.alt_svc.ingest_header(origin, raw_header, now)
    }
    /// Records a dial/handshake failure for an `Alt-Svc` alternative, applying exponential backoff and returning the cooldown timestamp.
    pub fn report_alt_svc_failure(&self, origin: &marbhttp_header_secure::altsvc::OriginKey, failed_key: &marbhttp_header_secure::pool::PoolKey) -> u64 {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = g.now_secs();
        let TokioH2PoolInner { pool, alt_svc, .. } = &mut *g;
        pool.report_alt_svc_failure(origin, failed_key, alt_svc, now)
    }
    /// Parses an RFC 8336 `ORIGIN` frame payload and registers only those `https` origins verified by
    /// `tls_san_matches(host, port)` against the peer's TLS certificate SANs.
    ///
    /// Unverified or non-`https` origins are excluded so an `ORIGIN` frame can never break TLS origin isolation.
    pub fn register_coalesced_origin_frame<F>(
        &self, id: marbhttp_header_secure::pool::MuxConnId, origin_frame_payload: &[u8], mut tls_san_matches: F,
    ) -> Result<usize, marbhttp_header_secure::binary_http::OriginPayloadError>
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        for item in marbhttp_header_secure::binary_http::OriginPayloadIter::new(origin_frame_payload) {
            let _ = item?;
        }
        let mut verified = Vec::with_capacity(origin_frame_payload.len());
        for item in marbhttp_header_secure::binary_http::OriginPayloadIter::new(origin_frame_payload) {
            let raw = item?;
            if let Some((host, port)) = parse_https_origin_host_port(raw)
                && tls_san_matches(host, port)
                && let Ok(len) = u16::try_from(raw.len())
            {
                verified.extend_from_slice(&len.to_be_bytes());
                verified.extend_from_slice(raw);
            }
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pool.register_coalesced_origin_frame(id, &verified)
    }
    /// Finds a non-draining HTTPS multiplexed connection coalesced for `key` via RFC 8336 `ORIGIN`,
    /// enforcing SNI/origin compatibility so coalescing never crosses mismatched TLS SNI contexts.
    pub fn find_coalesced_mux(&self, key: &marbhttp_header_secure::pool::PoolKey) -> Option<marbhttp_header_secure::pool::MuxConnId> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = g.pool.find_coalesced_mux(key)?;
        if let Some(cand_key) = g.mux_keys.get(&id)
            && !coalesced_sni_compatible(key, cand_key)
        {
            return None;
        }
        Some(id)
    }
    /// Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing.
    pub fn select_target(&self, base_key: &marbhttp_header_secure::pool::PoolKey, preferred_protocols: &[&[u8]]) -> Result<marbhttp_header_secure::pool::AltSvcPoolDecision, marbhttp_header_secure::pool::PoolError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = g.now_secs();
        let TokioH2PoolInner { pool, alt_svc, .. } = &mut *g;
        pool.select_and_acquire_mux(base_key, alt_svc, preferred_protocols, now)
    }
    /// Releases one active stream slot on multiplexed connection `id`, dropping any drained connection outside the pool lock.
    pub fn release_stream(&self, id: marbhttp_header_secure::pool::MuxConnId) {
        let evicted = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = g.now_secs();
            match g.pool.release_mux_stream(id, now) {
                marbhttp_header_secure::pool::MuxReleaseOutcome::Drained(c) => {
                    g.mux_keys.remove(&id);
                    Some(c)
                }
                _ => None,
            }
        };
        drop(evicted);
    }
    /// Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active.
    pub fn mark_goaway(&self, id: marbhttp_header_secure::pool::MuxConnId) -> Option<C> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let removed = g.pool.mark_mux_goaway(id);
        if removed.is_some() {
            g.mux_keys.remove(&id);
        }
        removed
    }
    /// Removes multiplexed connection `id` from the pool and returns it if present.
    pub fn remove_mux_conn(&self, id: marbhttp_header_secure::pool::MuxConnId) -> Option<C> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let removed = g.pool.remove_mux_conn(id);
        if removed.is_some() {
            g.mux_keys.remove(&id);
        }
        removed
    }
    /// Updates the advertised maximum concurrent streams limit for pooled multiplexed connection `id`.
    pub fn update_mux_max_streams(&self, id: marbhttp_header_secure::pool::MuxConnId, max_streams: usize) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pool.update_mux_max_streams(id, max_streams)
    }
    /// Transitions the pool into graceful draining mode and returns all immediately idle connections.
    pub fn start_drain(&self) -> Vec<C> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let drained = g.pool.start_drain();
        g.prune_mux_keys();
        drained
    }
    /// Returns `true` when the pool is draining and has no remaining active, idle, or in-flight connections.
    pub fn is_drained(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pool.is_drained()
    }
    /// Evicts expired idle connections and returns them for clean closure outside the pool lock.
    pub fn evict_expired(&self) -> Vec<C> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = g.now_secs();
        let evicted = g.pool.evict_expired(now);
        if !evicted.is_empty() {
            g.prune_mux_keys();
        }
        evicted
    }
    /// Returns a snapshot of multiplexed connection pool statistics.
    pub fn mux_stats(&self) -> marbhttp_header_secure::pool::MuxPoolStats {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pool.mux_stats()
    }
}
impl<C: Clone> TokioH2ClientPool<C> {
    /// Acquires a stream slot on an alive pooled H2 connection for `key`, or coalesces concurrent callers
    /// behind a singleflight async dial using [`marbhttp_header_secure::pool::ConnectionPool::begin_dial_with_waker`].
    pub async fn acquire_or_dial<E, F, Fut>(
        &self, key: &marbhttp_header_secure::pool::PoolKey, max_streams: usize, mut is_alive: impl FnMut(&mut C) -> bool, dial: F,
    ) -> Result<(marbhttp_header_secure::pool::MuxConnId, C), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: core::future::Future<Output = Result<C, E>>,
    {
        enum Step<C> {
            Reused(marbhttp_header_secure::pool::MuxConnId, C),
            Leader,
        }
        let mut joined = false;
        let step = core::future::poll_fn(|cx| {
            let mut evicted = None;
            let poll = {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let now = g.now_secs();
                match g.pool.acquire_mux_stream_if(key, now, &mut is_alive) {
                    Ok(marbhttp_header_secure::pool::MuxAcquireOutcome::Reused { id, .. }) => {
                        if let Some(conn) = g.pool.mux_conn(id).cloned() {
                            return core::task::Poll::Ready(Ok(Step::Reused(id, conn)));
                        }
                        if let marbhttp_header_secure::pool::MuxReleaseOutcome::Drained(c) = g.pool.release_mux_stream(id, now) {
                            g.mux_keys.remove(&id);
                            evicted = Some(c);
                        }
                    }
                    Ok(marbhttp_header_secure::pool::MuxAcquireOutcome::NeedNew) => g.pool.discard_mux_dial(key),
                    Err(marbhttp_header_secure::pool::PoolError::OriginLimitReached) => {}
                    Err(e) => return core::task::Poll::Ready(Err(e)),
                }
                if joined {
                    if g.pool.register_dial_waker_ref(key.as_ref_key(), cx.waker()) {
                        return core::task::Poll::Pending;
                    }
                    joined = false;
                }
                match g.pool.begin_dial_with_waker(key, cx.waker()) {
                    Ok(marbhttp_header_secure::pool::DialOutcome::StartDial) => core::task::Poll::Ready(Ok(Step::Leader)),
                    Ok(marbhttp_header_secure::pool::DialOutcome::JoinInFlight { .. }) => {
                        joined = true;
                        core::task::Poll::Pending
                    }
                    Err(e) => core::task::Poll::Ready(Err(e)),
                }
            };
            drop(evicted);
            poll
        })
        .await
        .map_err(TokioH2PoolError::Pool)?;
        match step {
            Step::Reused(id, conn) => Ok((id, conn)),
            Step::Leader => {
                let mut guard = H2DialGuard { inner: &self.inner, key, armed: true };
                let conn = match dial().await {
                    Ok(c) => c,
                    Err(e) => {
                        guard.armed = false;
                        self.inner.lock().unwrap_or_else(|e| e.into_inner()).pool.cancel_dial(key);
                        return Err(TokioH2PoolError::Dial(e));
                    }
                };
                guard.armed = false;
                let (res, evicted) = {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let now = g.now_secs();
                    let conn_clone = conn.clone();
                    match g.pool.finish_dial(key, conn, max_streams.max(1), 1, now) {
                        Ok(out) => {
                            g.mux_keys.insert(out.id, key.clone());
                            if out.evicted_idle.is_some() {
                                g.prune_mux_keys();
                            }
                            (Ok((out.id, conn_clone)), out.evicted_idle)
                        }
                        Err(returned) => (Err(TokioH2PoolError::Pool(marbhttp_header_secure::pool::PoolError::OriginLimitReached)), Some(returned)),
                    }
                };
                drop(evicted);
                res
            }
        }
    }
}
