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

use crate::{ErrorCode, H2Config, H2Connection, H2Error, H2Event, H2Role, PrioritySpec, CLIENT_PREFACE};
use alloc::vec::Vec;
use core::{fmt, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

const READ_BUF_INIT_CAP: usize = 8192;
const WRITE_BUF_INIT_CAP: usize = 4096;
const MAX_IDLE_READ_CAP: usize = 65_536;
const MAX_IDLE_WRITE_CAP: usize = 32_768;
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
    write_buf: Vec<u8>,
    write_pos: usize,
    preface_done: bool,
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
        Self {
            preface_done: conn.role() != H2Role::Server,
            io,
            conn,
            read_buf: Vec::with_capacity(READ_BUF_INIT_CAP),
            read_pos: 0,
            write_buf: Vec::with_capacity(WRITE_BUF_INIT_CAP),
            write_pos: 0,
            keepalive_interval: None,
            next_ping_seq: 1,
            start_instant: now,
            last_activity: now,
            pending_keepalive_ping: None,
            pending_event: None,
        }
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
    fn now_us(&self) -> u64 {
        self.start_instant.elapsed().as_micros().min(u64::MAX as u128) as u64
    }
    /// Writes the initial client preface (when in [`H2Role::Client`] role) and local `SETTINGS` frame, then flushes.
    pub async fn handshake(&mut self) -> Result<(), TokioH2Error> {
        if self.conn.role() == H2Role::Client {
            self.write_buf.extend_from_slice(CLIENT_PREFACE);
        }
        self.conn.send_local_settings(&mut self.write_buf)?;
        self.conn.poll_timers(self.now_us(), &mut self.write_buf)?;
        self.flush().await
    }
    /// Flushes all queued outbound HTTP/2 wire bytes to the underlying transport in a cancellation-safe manner.
    pub async fn flush(&mut self) -> Result<(), TokioH2Error> {
        while self.write_pos < self.write_buf.len() {
            let n = self.io.write(&self.write_buf[self.write_pos..]).await?;
            if n == 0 {
                return Err(TokioH2Error::Io(std::io::Error::new(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport")));
            }
            self.write_pos += n;
        }
        if !self.write_buf.is_empty() {
            (self.write_pos, _) = (0, self.write_buf.clear());
            if self.write_buf.capacity() > MAX_IDLE_WRITE_CAP {
                self.write_buf.shrink_to(WRITE_BUF_INIT_CAP);
            }
            self.io.flush().await?;
        }
        Ok(())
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
    /// Emits a keepalive `PING` frame and flushes, returning the 8-byte opaque payload.
    pub async fn send_keepalive_ping(&mut self) -> Result<[u8; 8], TokioH2Error> {
        let opaque = self.next_ping_opaque();
        self.conn.send_ping(opaque, false, &mut self.write_buf)?;
        if self.pending_keepalive_ping.is_none() {
            let ka_to_us = self.conn.config().keep_alive_timeout_us;
            let timeout = if ka_to_us > 0 { Some(Duration::from_micros(ka_to_us)) } else { self.keepalive_interval };
            if let Some(dur) = timeout {
                self.pending_keepalive_ping = Some((opaque, Instant::now() + dur));
            }
        }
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
    async fn poll_protocol_timers(&mut self) -> Result<(), TokioH2Error> {
        let now_us = self.now_us();
        if let Err(err) = self.conn.poll_timers(now_us, &mut self.write_buf) {
            if self.write_pos < self.write_buf.len() {
                let _ = self.flush().await;
            }
            return Err(TokioH2Error::H2(err));
        }
        if self.write_pos < self.write_buf.len() {
            self.flush().await?;
        }
        let now = Instant::now();
        if let Some((_, deadline)) = self.pending_keepalive_ping {
            if now >= deadline {
                return Err(TokioH2Error::H2(H2Error::KeepAliveTimeout));
            }
        } else if self.conn.config().keep_alive_interval_us == 0
            && let Some(interval) = self.keepalive_interval
            && now.saturating_duration_since(self.last_activity) >= interval
        {
            self.send_keepalive_ping().await?;
        }
        Ok(())
    }
    fn next_read_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        let now_us = now.saturating_duration_since(self.start_instant).as_micros().min(u64::MAX as u128) as u64;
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
    /// Reads and processes incoming frames until the next high-level [`TokioH2Event`] is ready, or returns `Ok(None)` on clean EOF.
    ///
    /// Automatically polls protocol timers, flushes queued control replies (`SETTINGS ACK`, `PING ACK`, Phase-2 `GOAWAY`, `WINDOW_UPDATE`)
    /// before returning decoded events in a cancellation-safe manner, and enforces keepalive `PING` ACK timeouts.
    pub async fn next_event(&mut self) -> Result<Option<TokioH2Event>, TokioH2Error> {
        loop {
            if self.write_pos < self.write_buf.len() {
                self.flush().await?;
            }
            if let Some(ev) = self.pending_event.take() {
                return Ok(Some(ev));
            }
            self.poll_protocol_timers().await?;
            if !self.preface_done {
                let avail = &self.read_buf[self.read_pos..];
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
            } else if self.read_pos < self.read_buf.len() {
                match self.conn.feed_frame_into(&self.read_buf[self.read_pos..], &mut self.write_buf) {
                    Ok(outcome) => {
                        let out = self.convert_event(outcome.event);
                        self.read_pos += outcome.consumed;
                        self.compact_read_buf();
                        if let Some(mapped) = out {
                            if let TokioH2Event::PingAck(opaque) = mapped
                                && self.pending_keepalive_ping.is_some_and(|(p, _)| p == opaque)
                            {
                                self.pending_keepalive_ping = None;
                            }
                            if self.write_pos < self.write_buf.len() {
                                self.pending_event = Some(mapped);
                                self.flush().await?;
                                return Ok(self.pending_event.take());
                            }
                            return Ok(Some(mapped));
                        }
                        continue;
                    }
                    Err(e) if e.error == H2Error::Incomplete => {}
                    Err(e) => {
                        if e.consumed > 0 {
                            self.read_pos += e.consumed;
                            self.compact_read_buf();
                        }
                        if self.write_pos < self.write_buf.len() {
                            let _ = self.flush().await;
                        }
                        return Err(TokioH2Error::H2(e.error));
                    }
                }
            }
            let mut tmp = [0u8; 4096];
            let n = match self.next_read_timeout() {
                Some(wait) => match tokio::time::timeout(wait, self.io.read(&mut tmp)).await {
                    Ok(res) => res?,
                    Err(_) => continue,
                },
                None => self.io.read(&mut tmp).await?,
            };
            if n == 0 {
                if self.read_pos < self.read_buf.len() || self.conn.has_continuation() {
                    return Err(TokioH2Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "unexpected EOF with incomplete HTTP/2 frame or continuation")));
                }
                return Ok(None);
            }
            self.last_activity = Instant::now();
            self.conn.record_activity(self.now_us());
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }
    fn compact_read_buf(&mut self) {
        if self.read_pos >= self.read_buf.len() {
            (self.read_pos, _) = (0, self.read_buf.clear());
            if self.read_buf.capacity() > MAX_IDLE_READ_CAP {
                self.read_buf.shrink_to(READ_BUF_INIT_CAP);
            }
        } else if self.read_pos >= READ_BUF_INIT_CAP && self.read_pos * 2 >= self.read_buf.len() {
            let rem = self.read_buf.len() - self.read_pos;
            self.read_buf.copy_within(self.read_pos.., 0);
            self.read_buf.truncate(rem);
            self.read_pos = 0;
        }
    }
    fn convert_event(&self, ev: H2Event<'_>) -> Option<TokioH2Event> {
        let headers = || self.conn.header_scratch().iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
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
struct TokioH2PoolInner<C> {
    pool: marbhttp_header_secure::pool::ConnectionPool<C>,
    alt_svc: marbhttp_header_secure::altsvc::AltSvcCache,
    epoch: std::time::Instant,
}
impl<C> TokioH2PoolInner<C> {
    #[inline]
    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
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
        Self {
            inner: std::sync::Mutex::new(TokioH2PoolInner {
                pool: marbhttp_header_secure::pool::ConnectionPool::new(pool_config),
                alt_svc: marbhttp_header_secure::altsvc::AltSvcCache::new(alt_svc_config),
                epoch: std::time::Instant::now(),
            }),
        }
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
    /// Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing.
    pub fn select_target(&self, base_key: &marbhttp_header_secure::pool::PoolKey, preferred_protocols: &[&[u8]]) -> Result<marbhttp_header_secure::pool::AltSvcPoolDecision, marbhttp_header_secure::pool::PoolError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = g.now_secs();
        let TokioH2PoolInner { pool, alt_svc, .. } = &mut *g;
        pool.select_and_acquire_mux(base_key, alt_svc, preferred_protocols, now)
    }
    /// Releases one active stream slot on multiplexed connection `id`.
    pub fn release_stream(&self, id: marbhttp_header_secure::pool::MuxConnId) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = g.now_secs();
        let _ = g.pool.release_mux_stream(id, now);
    }
    /// Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active.
    pub fn mark_goaway(&self, id: marbhttp_header_secure::pool::MuxConnId) -> Option<C> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pool.mark_mux_goaway(id)
    }
    /// Evicts expired idle connections and returns them for clean closure.
    pub fn evict_expired(&self) -> Vec<C> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = g.now_secs();
        g.pool.evict_expired(now)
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
        let step = core::future::poll_fn(|cx| {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = g.now_secs();
            match g.pool.acquire_mux_stream_if(key, now, &mut is_alive) {
                Ok(marbhttp_header_secure::pool::MuxAcquireOutcome::Reused { id, .. }) => {
                    if let Some(conn) = g.pool.mux_conn(id).cloned() {
                        return core::task::Poll::Ready(Ok(Step::Reused(id, conn)));
                    }
                    let _ = g.pool.release_mux_stream(id, now);
                }
                Ok(marbhttp_header_secure::pool::MuxAcquireOutcome::NeedNew) => g.pool.discard_mux_dial(key),
                Err(e) => return core::task::Poll::Ready(Err(e)),
            }
            match g.pool.begin_dial_with_waker(key, cx.waker()) {
                Ok(marbhttp_header_secure::pool::DialOutcome::StartDial) => core::task::Poll::Ready(Ok(Step::Leader)),
                Ok(marbhttp_header_secure::pool::DialOutcome::JoinInFlight { .. }) => core::task::Poll::Pending,
                Err(e) => core::task::Poll::Ready(Err(e)),
            }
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
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let now = g.now_secs();
                let conn_clone = conn.clone();
                match g.pool.finish_dial(key, conn, max_streams.max(1), 1, now) {
                    Ok(out) => Ok((out.id, conn_clone)),
                    Err(_) => Err(TokioH2PoolError::Pool(marbhttp_header_secure::pool::PoolError::OriginLimitReached)),
                }
            }
        }
    }
}
