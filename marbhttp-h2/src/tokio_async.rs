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

use crate::{
    encode_frame,
    h2c::{detect_cleartext_protocol, encode_config_http2_settings, validate_h2c_upgrade_response, CleartextProtocol, H2C_UPGRADE_RESPONSE},
    webtransport::{decode_wt_capsule, encode_wt_capsule, WtCapsule},
    Capsule, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, H2RequestHead, H2ResponseHead, H2Role, HeaderBlockScratch, PriorityScheduler, PrioritySpec, StreamState, CLIENT_PREFACE, FRAME_HEADER_LEN,
};
use alloc::{boxed::Box, vec::Vec};
use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
#[doc(hidden)]
pub use marbhttp_header_secure::pool::{coalesced_sni_compatible, parse_https_origin_host_port};
use marbhttp_header_secure::{
    altsvc::{AltSvcCacheConfig, AltSvcError, OriginKey},
    binary_http::{IntMap, OriginPayloadError},
    encode_http1_request_head,
    pool::{AltSvcPoolDecision, MuxClientPoolCore, MuxConnId, MuxLiveness, MuxPollStep, MuxPoolStats, PoolConfig, PoolError, PoolKey},
    Http1EncodeError,
};
use std::{
    collections::{HashMap, VecDeque},
    io::IoSlice,
    sync::{
        atomic::{AtomicU32, AtomicU8, Ordering},
        Arc, Mutex, MutexGuard,
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{broadcast, mpsc, oneshot},
    time::{Instant, Sleep},
};

const READ_BUF_INIT_CAP: usize = 16_384;
const READ_CHUNK_MIN: usize = 4096;
const WRITE_BUF_INIT_CAP: usize = 4096;
const WRITE_FLUSH_THRESHOLD: usize = 16_384;
const SMALL_NON_VECTORED_COALESCE_MAX: usize = 4096;
const DEFAULT_MAX_WRITE_BUF: usize = 262_144;
const MAX_IDLE_READ_CAP: usize = 65_536;
const MAX_IDLE_WRITE_CAP: usize = 32_768;
const MAX_POLL_ITERS: usize = 32;
const MAX_FRAMES_PER_POLL: usize = 64;
const MAX_READ_BYTES_PER_POLL: usize = 65_536;
const DEFAULT_CMD_QUEUE_CAP: usize = 64;
const DEFAULT_STREAM_RECV_QUEUE_CAP: usize = 32;
const DEFAULT_SERVER_ACCEPT_QUEUE_CAP: usize = 64;
const DEFAULT_CONTROL_EVENT_CAP: usize = 64;
const MAX_STREAM_PENDING_EVENTS: usize = 256;
const LIVENESS_ALIVE: u8 = 0;
const LIVENESS_DRAINING: u8 = 1;
const LIVENESS_DEAD: u8 = 2;
const PEER_FLAG_HAS_MCS: u8 = 1 << 0;
const PEER_FLAG_HAS_MHLS: u8 = 1 << 1;
const PEER_FLAG_CONNECT_PROTO: u8 = 1 << 2;
const PEER_FLAG_WT_NEGOTIATED: u8 = 1 << 3;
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
impl TokioH2Event {
    /// Decodes a [`TokioH2Event::Capsule`] variant into a typed WebTransport-over-HTTP/2 [`WtCapsule`], returning `None` for non-capsule events.
    #[inline]
    pub fn as_wt_capsule(&self) -> Option<Result<WtCapsule<'_>, H2Error>> {
        match self {
            Self::Capsule { capsule_type, payload, .. } => Some(decode_wt_capsule(&Capsule::from_raw(*capsule_type, payload))),
            _ => None,
        }
    }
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
    /// Zero-copy owned variant of [`Self::send_data`], moving `data` directly to the vectored transport writer without intermediate copies.
    pub async fn send_data_owned<IO: AsyncRead + AsyncWrite + Unpin>(self, driver: &mut TokioH2Driver<IO>, data: Vec<u8>, end_stream: bool) -> Result<usize, TokioH2Error> {
        driver.send_data_owned(self.stream_id, data, end_stream).await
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
enum WritePiece {
    Inline { buf: [u8; 18], pos: u8, len: u8 },
    Owned { buf: Vec<u8>, pos: usize, end: usize },
    Shared { buf: Arc<Vec<u8>>, pos: usize, end: usize },
    Static { buf: &'static [u8], pos: usize },
}
impl WritePiece {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, pos, len } => &buf[*pos as usize..*len as usize],
            Self::Owned { buf, pos, end } => &buf[*pos..*end],
            Self::Shared { buf, pos, end } => &buf[*pos..*end],
            Self::Static { buf, pos } => &buf[*pos..],
        }
    }
    #[inline]
    fn remaining(&self) -> usize {
        self.as_slice().len()
    }
    #[inline]
    fn advance(&mut self, n: usize) {
        match self {
            Self::Inline { pos, .. } => *pos = (*pos as usize + n) as u8,
            Self::Owned { pos, .. } | Self::Shared { pos, .. } | Self::Static { pos, .. } => *pos += n,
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
    write_queue: VecDeque<WritePiece>,
    write_queued_bytes: usize,
    max_write_buf: usize,
    needs_io_flush: bool,
    preface_done: bool,
    handshake_sent: bool,
    ka: DriverKeepalive,
    pending_events: VecDeque<PendingEvent>,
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
        let ka = DriverKeepalive { interval: None, next_ping_seq: 1, start: now, last_activity: now, pending_ping: None };
        let split_caps = [DEFAULT_CMD_QUEUE_CAP, DEFAULT_STREAM_RECV_QUEUE_CAP, DEFAULT_SERVER_ACCEPT_QUEUE_CAP];
        Self {
            io,
            conn,
            read_buf: Vec::new(),
            read_pos: 0,
            read_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_queue: VecDeque::new(),
            write_queued_bytes: 0,
            max_write_buf: DEFAULT_MAX_WRITE_BUF,
            needs_io_flush: false,
            preface_done,
            handshake_sent: false,
            ka,
            pending_events: VecDeque::new(),
            split_caps,
        }
    }
    /// Upgrades a server HTTP/1.1 cleartext `h2c` request into a [`TokioH2Driver`], returning `(driver, head, bytes_consumed)`.
    pub fn from_h2c_upgrade(io: IO, config: H2Config, raw_upgrade_request: &[u8]) -> Result<(Self, H2RequestHead, usize), TokioH2Error> {
        let (conn, head, consumed) = H2Connection::from_h2c_upgrade(config, raw_upgrade_request)?;
        Ok((Self::from_conn(io, conn), head, consumed))
    }
    /// Upgrades a client connection after receiving `101 Switching Protocols` for `h2c`, queuing the client preface and initial `SETTINGS`.
    pub fn from_client_h2c_upgrade(io: IO, config: H2Config) -> Result<Self, TokioH2Error> {
        let mut write_buf = Vec::with_capacity(WRITE_BUF_INIT_CAP);
        let (conn, _) = H2Connection::from_client_h2c_upgrade(config, &mut write_buf)?;
        let mut drv = Self::from_conn(io, conn);
        drv.write_buf = write_buf;
        drv.handshake_sent = true;
        Ok(drv)
    }
    fn seed_trailing_read(&mut self, trailing: &[u8]) {
        if trailing.is_empty() {
            return;
        }
        let cap = READ_BUF_INIT_CAP.max(trailing.len());
        if self.read_buf.len() < cap {
            self.read_buf.resize(cap, 0);
        }
        self.read_buf[..trailing.len()].copy_from_slice(trailing);
        (self.read_pos, self.read_len) = (0, trailing.len());
    }
    async fn read_bounded_chunk(io: &mut IO, buf: &mut Vec<u8>, max_len: usize, tmp: &mut [u8]) -> Result<(), TokioH2Error> {
        if buf.len() >= max_len {
            return Err(TokioH2Error::H2(H2Error::HeaderListTooLarge));
        }
        let want = (max_len - buf.len()).min(tmp.len());
        let n = io.read(&mut tmp[..want]).await?;
        if n == 0 {
            return Err(unexpected_eof_err());
        }
        buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }
    /// Asynchronously accepts a cleartext `h2c` server connection, auto-detecting prior knowledge (`PRI * HTTP/2.0`) vs HTTP/1.1 `Upgrade: h2c`.
    ///
    /// For `Upgrade: h2c`, writes `101 Switching Protocols` + initial server `SETTINGS` via vectored I/O and returns `(driver, Some(head))`
    /// while preserving any pipelined client preface bytes in the driver's read buffer. For prior knowledge, consumes the 24-byte preface,
    /// sends server `SETTINGS`, and returns `(driver, None)`.
    pub async fn accept_h2c(mut io: IO, config: H2Config) -> Result<(Self, Option<H2RequestHead>), TokioH2Error> {
        let max_hdr = config.max_header_list_size.clamp(4096, 65_536);
        let (mut buf, mut tmp, mut mode) = (Vec::with_capacity(1024), [0u8; 2048], CleartextProtocol::Incomplete);
        loop {
            if !buf.is_empty() {
                if mode == CleartextProtocol::Incomplete {
                    mode = detect_cleartext_protocol(&buf);
                }
                match mode {
                    CleartextProtocol::H2cPriorKnowledge => {
                        let mut conn = H2Connection::new(config.with_role(H2Role::Server));
                        let consumed = conn.feed_preface(&buf)?;
                        let mut drv = Self::from_conn(io, conn);
                        drv.preface_done = true;
                        drv.seed_trailing_read(&buf[consumed..]);
                        drv.handshake().await?;
                        return Ok((drv, None));
                    }
                    CleartextProtocol::Http1 => match H2Connection::from_h2c_upgrade(config, &buf) {
                        Ok((conn, head, consumed)) => {
                            let mut drv = Self::from_conn(io, conn);
                            drv.seed_trailing_read(&buf[consumed..]);
                            drv.push_write_piece(WritePiece::Static { buf: H2C_UPGRADE_RESPONSE, pos: 0 });
                            drv.queue_handshake()?;
                            drv.flush().await?;
                            return Ok((drv, Some(head)));
                        }
                        Err(H2Error::Incomplete) => {}
                        Err(e) => return Err(TokioH2Error::H2(e)),
                    },
                    CleartextProtocol::Invalid => return Err(TokioH2Error::H2(H2Error::InvalidPreface)),
                    CleartextProtocol::Incomplete => {}
                }
            }
            Self::read_bounded_chunk(&mut io, &mut buf, max_hdr, &mut tmp).await?;
        }
    }
    /// Asynchronously establishes a cleartext `h2c` prior-knowledge client connection, writing the 24-byte preface and initial `SETTINGS`.
    pub async fn connect_h2c_prior_knowledge(io: IO, config: H2Config) -> Result<Self, TokioH2Error> {
        let mut drv = Self::new(io, config.with_role(H2Role::Client));
        drv.handshake().await?;
        Ok(drv)
    }
    /// Asynchronously performs an HTTP/1.1 `Upgrade: h2c` client handshake (RFC 7540 §3.2), validating `101 Switching Protocols` and flushing the client preface + `SETTINGS`.
    pub async fn connect_h2c_upgrade(mut io: IO, config: H2Config, method: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])]) -> Result<Self, TokioH2Error> {
        ensure!(!method.is_empty() && !authority.is_empty() && !path.is_empty() && method != b"CONNECT" && method != b"PRI", TokioH2Error::H2(H2Error::InvalidH2cUpgrade));
        for &(k, _) in extra_headers {
            ensure!(!is_reserved_h2c_upgrade_header(k), TokioH2Error::H2(H2Error::InvalidH2cUpgrade));
        }
        let mut settings_b64 = Vec::with_capacity(64);
        encode_config_http2_settings(&config, &mut settings_b64)?;
        let mut headers = Vec::with_capacity(4 + extra_headers.len());
        headers.push((b"Host".as_slice(), authority));
        headers.push((b"Connection".as_slice(), b"Upgrade, HTTP2-Settings".as_slice()));
        headers.push((b"Upgrade".as_slice(), b"h2c".as_slice()));
        headers.push((b"HTTP2-Settings".as_slice(), settings_b64.as_slice()));
        headers.extend_from_slice(extra_headers);
        let mut req = Vec::with_capacity(160 + method.len() + path.len() + authority.len() + settings_b64.len());
        encode_http1_request_head(method, path, &headers, &config.header_security, &mut req).map_err(|e| match e {
            Http1EncodeError::Security(se) => TokioH2Error::H2(H2Error::HeaderSecurity(se)),
            Http1EncodeError::BufferTooSmall => TokioH2Error::H2(H2Error::BufferTooSmall),
            _ => TokioH2Error::H2(H2Error::InvalidH2cUpgrade),
        })?;
        io.write_all(&req).await?;
        io.flush().await?;
        let (max_resp, mut resp, mut tmp) = (config.max_header_list_size.clamp(4096, 16_384), Vec::with_capacity(512), [0u8; 1024]);
        let consumed = loop {
            if !resp.is_empty() {
                match validate_h2c_upgrade_response(&resp, &config.header_security) {
                    Ok(n) => break n,
                    Err(H2Error::Incomplete) => {}
                    Err(e) => return Err(TokioH2Error::H2(e)),
                }
            }
            Self::read_bounded_chunk(&mut io, &mut resp, max_resp, &mut tmp).await?;
        };
        let mut drv = Self::from_client_h2c_upgrade(io, config)?;
        drv.seed_trailing_read(&resp[consumed..]);
        drv.flush().await?;
        Ok(drv)
    }
    /// Sets the outbound write-buffer backpressure high-water mark in bytes (clamped to at least 16 KiB).
    #[inline]
    pub const fn with_max_write_buf(mut self, bytes: usize) -> Self {
        self.max_write_buf = if bytes < 16_384 { 16_384 } else { bytes };
        self
    }
    /// Configures bounded command, per-stream receive, and server-accept queue capacities for [`Self::split`] and [`Self::split_server`].
    #[inline]
    pub const fn with_split_capacities(mut self, cmd_cap: usize, stream_recv_cap: usize, server_accept_cap: usize) -> Self {
        self.split_caps = [if cmd_cap == 0 { 1 } else { cmd_cap }, if stream_recv_cap == 0 { 1 } else { stream_recv_cap }, if server_accept_cap == 0 { 1 } else { server_accept_cap }];
        self
    }
    fn split_inner(self, separate_accept: bool) -> (TokioH2Handle, Option<TokioH2ServerAccept>, TokioH2Connection<IO>) {
        let [cmd_cap, stream_recv_cap, accept_cap] = self.split_caps;
        let ((cmd_tx, cmd_rx), (drop_tx, drop_rx), shared) = (mpsc::channel(cmd_cap), mpsc::unbounded_channel(), Arc::new(SharedConnState::from_conn(&self.conn)));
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
        let (cmd_tx, handle) = (cmd_tx.downgrade(), TokioH2Handle { cmd_tx, shared: Arc::clone(&shared), accept_rx });
        let (streams, pending_opens, pending_sends, pending_cap_waiters, priority_sched, pending_pings, ctrl) = (IntMap::new(), VecDeque::new(), IntMap::new(), IntMap::new(), None, None, ConnControl::default());
        (
            handle,
            server_accept,
            TokioH2Connection {
                driver: self,
                cmd_tx,
                cmd_rx,
                drop_tx,
                drop_rx,
                shared,
                stream_recv_cap,
                accept_tx,
                streams,
                pending_opens,
                pending_sends,
                pending_send_bytes: 0,
                pending_cap_waiters,
                priority_sched,
                pending_pings,
                ctrl,
            },
        )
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
    fn outbound_buffered_bytes(&self) -> usize {
        self.write_queued_bytes + self.write_buf.len().saturating_sub(self.write_pos)
    }
    #[inline]
    fn has_pending_write(&self) -> bool {
        self.write_queued_bytes > 0 || self.write_pos < self.write_buf.len() || self.needs_io_flush
    }
    fn flush_write_buf_to_queue(&mut self) {
        if self.write_pos < self.write_buf.len() {
            let buf = core::mem::take(&mut self.write_buf);
            let (pos, end) = (self.write_pos, buf.len());
            self.write_pos = 0;
            self.write_queued_bytes += end - pos;
            self.write_queue.push_back(WritePiece::Owned { buf, pos, end });
        } else if !self.write_buf.is_empty() {
            self.write_pos = 0;
            self.write_buf.clear();
        }
    }
    fn push_write_piece(&mut self, piece: WritePiece) {
        let len = piece.remaining();
        if len == 0 {
            return;
        }
        self.flush_write_buf_to_queue();
        self.write_queued_bytes += len;
        self.write_queue.push_back(piece);
    }
    fn advance_write_queue(&mut self, mut n: usize) {
        while n > 0 {
            if let Some(front) = self.write_queue.front_mut() {
                let rem = front.remaining();
                if n >= rem {
                    n -= rem;
                    self.write_queued_bytes -= rem;
                    if let Some(WritePiece::Owned { mut buf, .. }) = self.write_queue.pop_front()
                        && self.write_pos >= self.write_buf.len()
                        && self.write_buf.capacity() < WRITE_BUF_INIT_CAP
                        && buf.capacity() > self.write_buf.capacity()
                        && buf.capacity() <= MAX_IDLE_WRITE_CAP
                    {
                        buf.clear();
                        self.write_buf = buf;
                        self.write_pos = 0;
                    }
                } else {
                    front.advance(n);
                    self.write_queued_bytes -= n;
                    n = 0;
                }
            } else {
                let rem = self.write_buf.len().saturating_sub(self.write_pos);
                self.write_pos += n.min(rem);
                break;
            }
        }
    }
    fn poll_flush_outbound(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TokioH2Error>> {
        while self.write_queued_bytes > 0 || self.write_pos < self.write_buf.len() {
            let mut slices = [IoSlice::new(&[]); 32];
            let mut count = 0usize;
            for piece in &self.write_queue {
                if count >= slices.len() {
                    break;
                }
                let s = piece.as_slice();
                if !s.is_empty() {
                    slices[count] = IoSlice::new(s);
                    count += 1;
                }
            }
            if count < slices.len() && self.write_pos < self.write_buf.len() {
                slices[count] = IoSlice::new(&self.write_buf[self.write_pos..]);
                count += 1;
            }
            let poll = if count > 1 && self.io.is_write_vectored() {
                Pin::new(&mut self.io).poll_write_vectored(cx, &slices[..count])
            } else if count > 1 && slices[0].len() < SMALL_NON_VECTORED_COALESCE_MAX {
                let mut coalesced = [0u8; SMALL_NON_VECTORED_COALESCE_MAX];
                let mut filled = 0usize;
                for s in &slices[..count] {
                    let take = s.len().min(coalesced.len() - filled);
                    if take == 0 {
                        break;
                    }
                    coalesced[filled..filled + take].copy_from_slice(&s[..take]);
                    filled += take;
                }
                Pin::new(&mut self.io).poll_write(cx, &coalesced[..filled])
            } else if count > 0 {
                Pin::new(&mut self.io).poll_write(cx, &slices[0])
            } else {
                break;
            };
            match poll {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io_err(std::io::ErrorKind::WriteZero, "write zero bytes to H2 transport"))),
                Poll::Ready(Ok(n)) => {
                    self.advance_write_queue(n);
                    self.needs_io_flush = true;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(TokioH2Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.needs_io_flush |= self.finish_write_buf();
        if self.needs_io_flush {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.needs_io_flush = false,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(TokioH2Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
    /// Flushes all queued outbound HTTP/2 wire bytes to the underlying transport in a cancellation-safe manner.
    pub async fn flush(&mut self) -> Result<(), TokioH2Error> {
        core::future::poll_fn(|cx| self.poll_flush_outbound(cx)).await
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
        if self.outbound_buffered_bytes() >= WRITE_FLUSH_THRESHOLD {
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
    fn push_owned_data_chunk(&mut self, stream_id: u32, data: &mut Vec<u8>, shared: &mut Option<Arc<Vec<u8>>>, pos: &mut usize, end: usize, end_stream: bool) -> Result<usize, H2Error> {
        let (has_frame, hdr, hs_len, pad, n) = {
            let slice = match shared.as_ref() {
                Some(arc) => &arc[*pos..end],
                None => &data[*pos..end],
            };
            let (segs, n) = self.conn.send_data_segments_partial(stream_id, slice, end_stream)?;
            if segs.is_empty() {
                (false, [0u8; 18], 0u8, &[][..], n)
            } else {
                let mut hdr = [0u8; 18];
                let hs = segs.header_segment();
                hdr[..hs.len()].copy_from_slice(hs);
                (true, hdr, hs.len() as u8, segs.padding_segment(), n)
            }
        };
        if has_frame {
            let inline_coalesce = !self.io.is_write_vectored()
                && self.write_queue.is_empty()
                && n <= SMALL_NON_VECTORED_COALESCE_MAX
                && self.write_buf.len().saturating_add(hs_len as usize).saturating_add(n).saturating_add(pad.len()) <= WRITE_FLUSH_THRESHOLD;
            if inline_coalesce {
                if self.write_pos >= self.write_buf.len() {
                    (self.write_pos, _) = (0, self.write_buf.clear());
                }
                self.write_buf.reserve((hs_len as usize).saturating_add(n).saturating_add(pad.len()));
                self.write_buf.extend_from_slice(&hdr[..hs_len as usize]);
                if n > 0 {
                    let slice = match shared.as_ref() {
                        Some(arc) => &arc[*pos..*pos + n],
                        None => &data[*pos..*pos + n],
                    };
                    self.write_buf.extend_from_slice(slice);
                }
                if !pad.is_empty() {
                    self.write_buf.extend_from_slice(pad);
                }
            } else {
                self.push_write_piece(WritePiece::Inline { buf: hdr, pos: 0, len: hs_len });
                if n > 0 {
                    if shared.is_none() && *pos == 0 && n == data.len() {
                        let owned = core::mem::take(data);
                        self.push_write_piece(WritePiece::Owned { buf: owned, pos: 0, end: n });
                    } else {
                        let arc = shared.get_or_insert_with(|| Arc::new(core::mem::take(data)));
                        self.push_write_piece(WritePiece::Shared { buf: Arc::clone(arc), pos: *pos, end: *pos + n });
                    }
                }
                if !pad.is_empty() {
                    self.push_write_piece(WritePiece::Static { buf: pad, pos: 0 });
                }
            }
        }
        *pos += n;
        Ok(n)
    }
    fn push_owned_data_frames(&mut self, stream_id: u32, mut data: Vec<u8>, end_stream: bool) -> Result<usize, H2Error> {
        let total = data.len();
        let (mut shared, mut pos) = (None::<Arc<Vec<u8>>>, 0usize);
        loop {
            let n = self.push_owned_data_chunk(stream_id, &mut data, &mut shared, &mut pos, total, end_stream)?;
            if pos >= total || n == 0 {
                return Ok(pos);
            }
        }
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
    /// Zero-copy owned variant of [`Self::queue_data`], moving `data` into the vectored write queue without intermediate payload copies.
    pub async fn queue_data_owned(&mut self, stream_id: u32, data: Vec<u8>, end_stream: bool) -> Result<usize, TokioH2Error> {
        let sent = self.push_owned_data_frames(stream_id, data, end_stream)?;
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
    /// Opens an RFC 8441 Extended `CONNECT` client stream (`:method: CONNECT`, `:protocol`, `:scheme`, `:authority`, `:path`) and flushes.
    pub async fn open_extended_connect(&mut self, protocol: &[u8], scheme: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])]) -> Result<TokioH2Stream, TokioH2Error> {
        let packed = extended_connect_headers(protocol, scheme, authority, path, extra_headers);
        let sid = packed.with_pairs(|pairs| self.conn.send_request(pairs, false, &mut self.write_buf))?;
        self.finish_write(true, TokioH2Stream::new(sid)).await
    }
    /// Opens a WebTransport-over-HTTP/2 session stream (`:protocol = webtransport`) once negotiated and flushes.
    pub async fn open_webtransport_session(&mut self, scheme: &[u8], authority: &[u8], path: &[u8], extra_headers: &[(&[u8], &[u8])]) -> Result<TokioH2Stream, TokioH2Error> {
        let sid = self.conn.send_webtransport_request(scheme, authority, path, extra_headers, &mut self.write_buf)?;
        self.finish_write(true, TokioH2Stream::new(sid)).await
    }
    /// Accepts an incoming WebTransport-over-HTTP/2 Extended `CONNECT` request on `stream_id` with a `200` response and flushes.
    pub async fn accept_webtransport_session(&mut self, stream_id: u32, extra_headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.conn.accept_webtransport_request(stream_id, extra_headers, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends `1xx` informational response `headers` on `stream_id` and flushes.
    pub async fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        self.conn.send_informational_response(stream_id, headers, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends an RFC 8297 `103 Early Hints` informational response with `headers` on `stream_id` and flushes.
    pub async fn send_early_hints(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        let packed = early_hints_headers(headers);
        packed.with_pairs(|pairs| self.conn.send_informational_response(stream_id, pairs, &mut self.write_buf))?;
        self.finish_write(true, ()).await
    }
    /// Sends response `headers` on `stream_id` and flushes.
    pub async fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends an RFC 8470 `425 Too Early` final response (`END_STREAM`) on `stream_id` and flushes.
    pub async fn send_too_early(&mut self, stream_id: u32) -> Result<(), TokioH2Error> {
        self.conn.send_too_early(stream_id, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends up to the available flow-control window of `data` on `stream_id` and flushes, returning payload bytes sent.
    pub async fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> Result<usize, TokioH2Error> {
        let (sent, _) = self.conn.send_data_partial(stream_id, data, end_stream, &mut self.write_buf)?;
        self.finish_write(true, sent).await
    }
    /// Zero-copy owned variant of [`Self::send_data`], moving `data` directly to the vectored transport writer and flushing.
    pub async fn send_data_owned(&mut self, stream_id: u32, data: Vec<u8>, end_stream: bool) -> Result<usize, TokioH2Error> {
        let sent = self.push_owned_data_frames(stream_id, data, end_stream)?;
        self.finish_write(true, sent).await
    }
    /// Sends an RFC 9297 HTTP Capsule on an active Extended `CONNECT` `stream_id` and flushes.
    pub async fn send_capsule(&mut self, stream_id: u32, capsule_type: u64, payload: &[u8], end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_capsule(stream_id, &Capsule::from_raw(capsule_type, payload), end_stream, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends a WebTransport-over-HTTP/2 [`WtCapsule`] on an active WebTransport session `stream_id` and flushes.
    pub async fn send_wt_capsule(&mut self, stream_id: u32, capsule: &WtCapsule<'_>, end_stream: bool) -> Result<(), TokioH2Error> {
        self.conn.send_wt_capsule(stream_id, capsule, end_stream, &mut self.write_buf)?;
        self.finish_write(true, ()).await
    }
    /// Sends an RFC 9218 `PRIORITY_UPDATE` frame (`0x10` for requests, `0x11` for push streams) and flushes.
    pub async fn send_priority_update(&mut self, push: bool, prioritized_element_id: u32, priority_field_value: &[u8]) -> Result<(), TokioH2Error> {
        if push {
            self.conn.send_push_priority_update(prioritized_element_id, priority_field_value, &mut self.write_buf)?;
        } else {
            self.conn.send_priority_update(prioritized_element_id, priority_field_value, &mut self.write_buf)?;
        }
        self.finish_write(true, ()).await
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
            let min_target = if self.preface_done { READ_BUF_INIT_CAP } else { CLIENT_PREFACE.len() };
            if self.read_buf.len() < min_target {
                self.read_buf.resize(min_target.min(max_unread), 0);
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
        if !self.pending_events.is_empty() {
            if self.has_pending_write() {
                self.flush().await?;
            }
            if let Some(ev) = self.pending_events.pop_front() {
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
                        if let H2Event::Data { stream_id, data, end_stream } = outcome.event
                            && self.conn.is_capsule_stream(stream_id)
                        {
                            let consumed = outcome.consumed;
                            let need_flush = self.has_pending_write() && (self.read_pos + consumed >= self.read_len || self.outbound_buffered_bytes() >= WRITE_FLUSH_THRESHOLD);
                            let cap_res = self.conn.feed_capsule_data(stream_id, data, end_stream, |ev, _| {
                                if let Some(pe) = PendingEvent::from_event(ev) {
                                    self.pending_events.push_back(pe);
                                }
                            });
                            self.consume_read(consumed);
                            if let Err(err) = cap_res {
                                if err.is_stream_error() {
                                    let _ = encode_frame(&Frame::RstStream { stream_id, error_code: err.error_code() }, &mut self.write_buf);
                                }
                                if self.has_pending_write() {
                                    let _ = self.flush().await;
                                }
                                return Err(TokioH2Error::H2(err));
                            }
                            if !self.pending_events.is_empty() {
                                if need_flush {
                                    self.flush().await?;
                                }
                                if let Some(ev) = self.pending_events.pop_front() {
                                    return Ok(Some(f(ev.as_h2_event(), self.conn.header_scratch())));
                                }
                            }
                            self.maybe_flush_threshold().await?;
                            continue;
                        }
                        if !matches!(outcome.event, H2Event::ContinuationPending { .. } | H2Event::Ignored { .. }) {
                            let need_flush = self.has_pending_write() && (self.read_pos + outcome.consumed >= self.read_len || self.outbound_buffered_bytes() >= WRITE_FLUSH_THRESHOLD);
                            if need_flush {
                                if let Some(pe) = PendingEvent::from_event(outcome.event) {
                                    self.pending_events.push_back(pe);
                                }
                                self.consume_read(outcome.consumed);
                                self.flush().await?;
                                if let Some(ev) = self.pending_events.pop_front() {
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
        Ok(self.next_event_with(convert_h2_event).await?.flatten())
    }
}
fn convert_h2_event(ev: H2Event<'_>, scratch: &HeaderBlockScratch) -> Option<TokioH2Event> {
    let headers = || copy_scratch_headers(scratch);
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
#[inline]
fn copy_scratch_headers(scratch: &HeaderBlockScratch) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::with_capacity(scratch.len());
    for (k, v) in scratch.iter() {
        out.push((k.to_vec(), v.to_vec()));
    }
    out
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
    fn from_prefixed(prefix: &[(&[u8], &[u8])], extra: &[(&[u8], &[u8])]) -> Self {
        let total: usize = prefix.iter().chain(extra.iter()).map(|&(k, v)| k.len() + v.len()).sum();
        let (mut buf, mut lens) = (Vec::with_capacity(total), Vec::with_capacity(prefix.len() + extra.len()));
        for &(k, v) in prefix.iter().chain(extra.iter()) {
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
type OpenReply = oneshot::Sender<Result<(TokioH2SendStream, TokioH2RecvStream), TokioH2Error>>;
enum OpenKind {
    Standard { headers: PackedHeaders, end_stream: bool },
    WebTransport { scheme: Vec<u8>, authority: Vec<u8>, path: Vec<u8>, extra: PackedHeaders },
}
enum DriverCmd {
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
type PendingOpen = (OpenKind, OpenReply);
enum PendingSend {
    Data { data: Vec<u8>, shared: Option<Arc<Vec<u8>>>, pos: usize, end_stream: bool, reply: UnitReply },
    Trailers { headers: PackedHeaders, reply: UnitReply },
}
impl PendingSend {
    #[inline]
    fn remaining_bytes(&self) -> usize {
        match self {
            Self::Data { data, shared, pos, .. } => shared.as_ref().map_or_else(|| data.len(), |s| s.len()).saturating_sub(*pos),
            Self::Trailers { .. } => 0,
        }
    }
    fn fail(self, err: TokioH2Error) {
        match self {
            Self::Data { reply, .. } | Self::Trailers { reply, .. } => _ = reply.send(Err(err)),
        }
    }
}
#[derive(Debug, Default)]
struct StreamShared {
    used_capacity: AtomicU32,
    terminal_error: Mutex<Option<TokioH2Error>>,
}
impl StreamShared {
    fn set_terminal_error(&self, err: TokioH2Error) {
        let mut guard = self.terminal_error.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(err);
        }
    }
    fn take_terminal_error(&self) -> Option<TokioH2Error> {
        self.terminal_error.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}
struct StreamTrack {
    tx: Option<mpsc::Sender<Result<TokioH2Event, TokioH2Error>>>,
    shared: Arc<StreamShared>,
    unreleased: u32,
    pending_events: VecDeque<Result<TokioH2Event, TokioH2Error>>,
    blocked: Option<BlockedSend<Result<TokioH2Event, TokioH2Error>>>,
    terminal_error: Option<TokioH2Error>,
    close_after_drain: bool,
    recv_dropped: bool,
}
impl StreamTrack {
    fn new(tx: Option<mpsc::Sender<Result<TokioH2Event, TokioH2Error>>>, shared: Arc<StreamShared>) -> Self {
        Self { tx, shared, unreleased: 0, pending_events: VecDeque::new(), blocked: None, terminal_error: None, close_after_drain: false, recv_dropped: false }
    }
    #[inline]
    fn has_receiver(&self) -> bool {
        self.tx.is_some()
    }
    #[inline]
    fn has_pending_delivery(&self) -> bool {
        self.blocked.is_some() || !self.pending_events.is_empty()
    }
    fn deliver_terminal_error(&mut self, err: TokioH2Error) {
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
enum ConnAction {
    None,
    RequestHeaders(u32, Vec<(Vec<u8>, Vec<u8>)>, bool),
    RejectRequest(u32),
    PingAck([u8; 8]),
    WindowUpdate(u32),
    Settings,
    Origin(Vec<u8>),
    AltSvc(u32, Vec<u8>, Vec<u8>),
    PriorityUpdate(u32),
    StreamEvent(u32, Option<TokioH2Event>, u32, bool, bool),
    GoAway(u32, ErrorCode),
}
fn is_reserved_h2c_upgrade_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"host")
        || name.eq_ignore_ascii_case(b"connection")
        || name.eq_ignore_ascii_case(b"upgrade")
        || name.eq_ignore_ascii_case(b"http2-settings")
        || name.eq_ignore_ascii_case(b"content-length")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
        || name.eq_ignore_ascii_case(b"te")
        || name.eq_ignore_ascii_case(b"keep-alive")
        || name.eq_ignore_ascii_case(b"proxy-connection")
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
fn extended_connect_headers(protocol: &[u8], scheme: &[u8], authority: &[u8], path: &[u8], extra: &[(&[u8], &[u8])]) -> PackedHeaders {
    let base = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", protocol), (b":scheme", scheme), (b":authority", authority), (b":path", path)];
    PackedHeaders::from_prefixed(&base, extra)
}
fn early_hints_headers(headers: &[(&[u8], &[u8])]) -> PackedHeaders {
    PackedHeaders::from_prefixed(&[(b":status", b"103")], headers)
}
fn encode_wt_capsule_vec(capsule: &WtCapsule<'_>) -> Result<Vec<u8>, TokioH2Error> {
    let mut data = Vec::new();
    encode_wt_capsule(capsule, &mut data)?;
    Ok(data)
}
fn encode_raw_capsule_vec(capsule_type: u64, payload: &[u8]) -> Result<Vec<u8>, TokioH2Error> {
    let mut hdr = [0u8; 16];
    let hdr_len = marbhttp_header_secure::capsule::encode_raw_capsule_header(capsule_type, payload.len() as u64, &mut hdr).map_err(|_| TokioH2Error::H2(H2Error::CapsuleError))?;
    let mut out = Vec::with_capacity(hdr_len.saturating_add(payload.len()));
    out.extend_from_slice(&hdr[..hdr_len]);
    out.extend_from_slice(payload);
    Ok(out)
}
fn sub_atomic_u32(a: &AtomicU32, delta: u32) {
    let mut cur = a.load(Ordering::Relaxed);
    while let Err(next) = a.compare_exchange_weak(cur, cur.saturating_sub(delta), Ordering::Relaxed, Ordering::Relaxed) {
        cur = next;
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
/// Snapshot of live peer HTTP/2 `SETTINGS` parameters observed by a split [`TokioH2Connection`].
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
/// Connection-level HTTP/2 control event emitted by a split [`TokioH2Connection`].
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
/// Live subscription stream of [`TokioH2ControlEvent`]s from a split [`TokioH2Connection`].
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
struct SharedConnState {
    liveness: AtomicU8,
    remote_mcs: AtomicU32,
    remote_mfs: AtomicU32,
    remote_iws: AtomicU32,
    remote_mhls: AtomicU32,
    eff_max_send_frame: AtomicU32,
    peer_flags: AtomicU8,
    ctrl_tx: Mutex<Option<broadcast::Sender<TokioH2ControlEvent>>>,
}
impl SharedConnState {
    fn from_conn(conn: &H2Connection) -> Self {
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
    fn sync_from_conn(&self, conn: &H2Connection) -> TokioH2PeerSettings {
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
    fn has_ctrl_subscribers(&self) -> bool {
        self.ctrl_tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|tx| tx.receiver_count() > 0)
    }
    fn emit_control(&self, ev: TokioH2ControlEvent) {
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
    fn close_control(&self) {
        let _ = self.ctrl_tx.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}
/// Cloneable, `Send + Sync` handle to a split HTTP/2 connection ([`TokioH2Driver::split`] or [`TokioH2Driver::split_server`]) for multiplexing streams or pooling in [`TokioH2ClientPool<TokioH2Handle>`].
#[derive(Clone, Debug)]
pub struct TokioH2Handle {
    cmd_tx: mpsc::Sender<DriverCmd>,
    shared: Arc<SharedConnState>,
    accept_rx: Option<Arc<tokio::sync::Mutex<mpsc::Receiver<TokioH2ServerRequest>>>>,
}
impl TokioH2Handle {
    /// Returns the current [`MuxLiveness`] state (`Alive`, `Draining`, or `Dead`) of the underlying [`TokioH2Connection`] driver.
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
    /// Returns `true` if the underlying [`TokioH2Connection`] driver is still active and accepting new streams.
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
        send_cmd(&self.cmd_tx, |reply| DriverCmd::OpenStream {
            kind: OpenKind::WebTransport { scheme: scheme.to_vec(), authority: authority.to_vec(), path: path.to_vec(), extra: PackedHeaders::from_slice(extra_headers) },
            reply,
        })
        .await
    }
    /// Accepts an incoming WebTransport-over-HTTP/2 Extended `CONNECT` request on `stream_id` with a `200` response.
    pub async fn accept_webtransport_session(&self, stream_id: u32, extra_headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::AcceptWebTransport { stream_id, extra: PackedHeaders::from_slice(extra_headers), reply }).await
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
    /// Sends an RFC 8297 `103 Early Hints` informational response with `headers` on server `stream_id`.
    pub async fn send_early_hints(&self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Info, headers: early_hints_headers(headers), reply }).await
    }
    /// Sends final response `headers` on server `stream_id`.
    pub async fn send_response(&self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Response(end_stream), headers: PackedHeaders::from_slice(headers), reply }).await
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
        send_cmd(&self.cmd_tx, |reply| DriverCmd::SendHeaders { stream_id, kind: HeaderCmdKind::Trailers, headers: PackedHeaders::from_slice(headers), reply }).await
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
    Sending(BlockedSend<DriverCmd>, Option<oneshot::Receiver<Result<usize, TokioH2Error>>>),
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
    local_closed: bool,
    reserved_capacity: usize,
    cap_wait: Option<CapWaitState>,
}
impl TokioH2SendStream {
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
                Err(mpsc::error::TrySendError::Full(cmd)) => self.cap_wait = Some(CapWaitState::Sending(BlockedSend::new(self.cmd_tx.clone(), cmd), Some(rx))),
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
        self.reserved_capacity = self.reserved_capacity.saturating_sub(data.len());
        self.send_closing(end_stream, |stream_id, reply| DriverCmd::SendCapsule { stream_id, is_wt: false, data, end_stream, reply }).await
    }
    /// Sends a WebTransport-over-HTTP/2 [`WtCapsule`] on this WebTransport session stream, awaiting flow-control window capacity.
    pub async fn send_wt_capsule(&mut self, capsule: &WtCapsule<'_>, end_stream: bool) -> Result<(), TokioH2Error> {
        let data = encode_wt_capsule_vec(capsule)?;
        self.reserved_capacity = self.reserved_capacity.saturating_sub(data.len());
        self.send_closing(end_stream, |stream_id, reply| DriverCmd::SendCapsule { stream_id, is_wt: true, data, end_stream, reply }).await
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
    remote_closed: bool,
}
impl TokioH2RecvStream {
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
#[derive(Default)]
struct ConnControl {
    blocked_streams: Vec<u32>,
    blocked_accept: Option<BlockedSend<TokioH2ServerRequest>>,
    graceful_ping: Option<[u8; 8]>,
    timer_sleep: Option<Pin<Box<Sleep>>>,
    draining_error: Option<(ShutdownReason, TokioH2Error)>,
    closing: bool,
    read_eof: bool,
}
type CapWaiter = (usize, oneshot::Sender<Result<usize, TokioH2Error>>);
/// Background I/O driver future for a split HTTP/2 connection ([`TokioH2Driver::split`] or [`TokioH2Driver::split_server`]); spawn via `tokio::spawn(conn.drive())` while sharing [`TokioH2Handle`]s.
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
    priority_sched: Option<Box<PriorityScheduler>>,
    pending_pings: Option<Box<PendingPingMap>>,
    ctrl: ConnControl,
}
type PendingPingMap = HashMap<[u8; 8], oneshot::Sender<Result<[u8; 8], TokioH2Error>>>;
impl<IO: AsyncRead + AsyncWrite + Unpin> TokioH2Connection<IO> {
    /// Drives the HTTP/2 connection to completion, multiplexing outbound commands, flow-control backpressure, inbound demultiplexing, RFC 9218 priority scheduling, and protocol timers.
    pub async fn drive(self) -> Result<(), TokioH2Error> {
        self.await
    }
    fn make_stream_pair(&mut self, sid: u32, local_closed: bool, remote_closed: bool) -> Option<(TokioH2SendStream, TokioH2RecvStream)> {
        let cmd_tx = self.cmd_tx.upgrade()?;
        let (tx, rx) = mpsc::channel(self.stream_recv_cap);
        let shared = Arc::new(StreamShared::default());
        self.streams.insert(sid as u64, StreamTrack::new((!remote_closed).then_some(tx), Arc::clone(&shared)));
        Some((
            TokioH2SendStream { stream_id: sid, cmd_tx: cmd_tx.clone(), drop_tx: self.drop_tx.clone(), local_closed, reserved_capacity: 0, cap_wait: None },
            TokioH2RecvStream { stream_id: sid, rx, cmd_tx, drop_tx: self.drop_tx.clone(), shared, remote_closed },
        ))
    }
    fn try_open_stream(&mut self, kind: &OpenKind) -> Result<(TokioH2SendStream, TokioH2RecvStream), H2Error> {
        let (sid, end_stream) = match kind {
            OpenKind::Standard { headers, end_stream } => (headers.with_pairs(|pairs| self.driver.conn.send_request(pairs, *end_stream, &mut self.driver.write_buf))?, *end_stream),
            OpenKind::WebTransport { scheme, authority, path, extra } => (extra.with_pairs(|pairs| self.driver.conn.send_webtransport_request(scheme, authority, path, pairs, &mut self.driver.write_buf))?, false),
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
        if matches!(self.driver.conn.stream_state(sid), StreamState::Closed)
            && self.streams.get(sid as u64).is_some_and(|st| !st.has_receiver() && !st.has_pending_delivery() && (st.unreleased == 0 || st.recv_dropped))
            && let Some(st) = self.streams.remove(sid as u64)
        {
            self.reclaim_conn_window(st.unreleased);
        }
    }
    fn resume_pending_sends(&mut self) {
        if self.driver.outbound_buffered_bytes() >= self.driver.max_write_buf {
            return;
        }
        let mut closed_any = false;
        while self.driver.outbound_buffered_bytes() < self.driver.max_write_buf
            && let Some(sid) = self.priority_sched.as_deref_mut().and_then(|s| s.next_stream(&self.driver.conn, true))
        {
            let Some(mut q) = self.pending_sends.remove(sid as u64) else {
                if let Some(s) = self.priority_sched.as_deref_mut() {
                    s.remove(sid);
                }
                continue;
            };
            let inc = self.driver.conn.stream_priority(sid).incremental;
            let step = match q.front_mut() {
                None => {
                    if let Some(s) = self.priority_sched.as_deref_mut() {
                        s.remove(sid);
                    }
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
                    if let Some(s) = self.priority_sched.as_deref_mut() {
                        if q.is_empty() {
                            s.remove(sid);
                        } else {
                            self.pending_sends.insert(sid as u64, q);
                            s.push(sid, self.driver.conn.stream_priority(sid));
                        }
                    }
                    self.cleanup_closed_stream(sid);
                }
                Ok((false, true)) => {
                    self.pending_sends.insert(sid as u64, q);
                    if self.driver.outbound_buffered_bytes() >= self.driver.max_write_buf {
                        if let Some(s) = self.priority_sched.as_deref_mut() {
                            s.push(sid, self.driver.conn.stream_priority(sid));
                        }
                        break;
                    }
                    if let Some(s) = self.priority_sched.as_deref_mut() {
                        s.on_stream_blocked(sid);
                    }
                    if self.driver.conn.conn_send_window() <= 0 {
                        break;
                    }
                }
                Ok((false, false)) => {
                    self.pending_sends.insert(sid as u64, q);
                    if let Some(s) = self.priority_sched.as_deref_mut() {
                        s.push(sid, self.driver.conn.stream_priority(sid));
                    }
                }
                Err(e) => {
                    if let Some(s) = self.priority_sched.as_deref_mut() {
                        s.remove(sid);
                    }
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
        }
    }
    fn remove_stream_track(&mut self, sid: u32) -> u32 {
        self.ctrl.blocked_streams.retain(|&s| s != sid);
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
            self.ctrl.blocked_streams.retain(|&s| s != sid);
            self.streams.remove(sid as u64).filter(|_| is_recv).map_or(0, |s| s.unreleased)
        } else if is_recv {
            self.ctrl.blocked_streams.retain(|&s| s != sid);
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
                    crate::get_or_alloc_boxed(&mut self.priority_sched, PriorityScheduler::new).push(stream_id, self.driver.conn.stream_priority(stream_id));
                    return;
                }
            }
        }
        self.pending_send_bytes = self.pending_send_bytes.saturating_add(data.len());
        self.pending_sends.get_or_insert_with(stream_id as u64, VecDeque::new).push_back(PendingSend::Data { data, shared: None, pos: 0, end_stream, reply });
        crate::get_or_alloc_boxed(&mut self.priority_sched, PriorityScheduler::new).push(stream_id, self.driver.conn.stream_priority(stream_id));
    }
    fn fail_stream_sends(&mut self, stream_id: u32, err: H2Error) {
        if let Some(s) = self.priority_sched.as_deref_mut() {
            s.remove(stream_id);
        }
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
    #[inline]
    fn has_saturated_stream(&self) -> bool {
        self.ctrl.blocked_streams.iter().any(|&sid| self.streams.get(sid as u64).is_some_and(|st| st.pending_events.len() >= MAX_STREAM_PENDING_EVENTS))
    }
    fn deliver_stream_event(&mut self, sid: u32, ev: Option<TokioH2Event>, data_len: u32, close: bool, fail_sends: bool) {
        let mut reclaim = 0u32;
        if let Some(st) = self.streams.get_mut(sid as u64) {
            if data_len > 0 {
                st.unreleased = st.unreleased.saturating_add(data_len);
            }
            if let Some(ev) = ev
                && let Some(tx) = st.tx.as_ref()
            {
                if st.has_pending_delivery() {
                    st.pending_events.push_back(Ok(ev));
                    st.close_after_drain |= close;
                } else {
                    match tx.try_send(Ok(ev)) {
                        Ok(()) if close => st.tx = None,
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(item)) => {
                            let tx_clone = tx.clone();
                            st.blocked = Some(BlockedSend::new(tx_clone, item));
                            st.close_after_drain |= close;
                            if !self.ctrl.blocked_streams.contains(&sid) {
                                self.ctrl.blocked_streams.push(sid);
                            }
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
            H2Event::PriorityUpdate { prioritized_element_id, .. } => ConnAction::PriorityUpdate(prioritized_element_id),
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
                if stream_id != 0
                    && let Some(s) = self.priority_sched.as_deref_mut()
                {
                    s.on_window_update(stream_id);
                }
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
            ConnAction::PriorityUpdate(pid) if self.pending_sends.contains_key(pid as u64) => {
                if let Some(s) = self.priority_sched.as_deref_mut() {
                    s.reprioritize(pid, self.driver.conn.stream_priority(pid));
                }
            }
            ConnAction::PriorityUpdate(_) => {}
            ConnAction::StreamEvent(sid, ev, data_len, close, fail_sends) => self.deliver_stream_event(sid, ev, data_len, close, fail_sends),
            ConnAction::GoAway(last_stream_id, error_code) => {
                let _ = self.shared.liveness.compare_exchange(LIVENESS_ALIVE, LIVENESS_DRAINING, Ordering::AcqRel, Ordering::Acquire);
                self.shared.emit_control(TokioH2ControlEvent::GoAway { last_stream_id, error_code });
                let is_client = self.driver.conn.role() == H2Role::Client;
                let is_evicted = |sid: u32| ((sid & 1 == 1) == is_client) && sid > last_stream_id;
                let evicted: Vec<u32> = self.streams.iter().filter_map(|(k, _)| is_evicted(k as u32).then_some(k as u32)).collect();
                let mut reclaim = 0u32;
                for sid in evicted {
                    if let Some(st) = self.streams.get_mut(sid as u64) {
                        st.deliver_terminal_error(TokioH2Error::H2(H2Error::RefusedStream));
                        if !st.has_pending_delivery() && (st.unreleased == 0 || st.recv_dropped) {
                            self.ctrl.blocked_streams.retain(|&s| s != sid);
                            if let Some(st) = self.streams.remove(sid as u64) {
                                reclaim = reclaim.saturating_add(st.unreleased);
                            }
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
            let blocked = core::mem::take(&mut self.ctrl.blocked_streams);
            let mut still_blocked = Vec::new();
            let mut total_reclaim = 0u32;
            for sid in blocked {
                let mut close_check = false;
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
                                        still_blocked.push(sid);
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
                            still_blocked.push(sid);
                        }
                    }
                }
                if close_check {
                    self.cleanup_closed_stream(sid);
                }
            }
            self.ctrl.blocked_streams = still_blocked;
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
            if !this.ctrl.read_eof && this.ctrl.blocked_accept.is_none() && !this.has_saturated_stream() {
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
            while frame_iters < MAX_FRAMES_PER_POLL && this.ctrl.blocked_accept.is_none() && !this.has_saturated_stream() {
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
                match this.driver.conn.feed_frame_into(&this.driver.read_buf[this.driver.read_pos..this.driver.read_len], &mut this.driver.write_buf) {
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
                                this.isolate_stream_error(stream_id, err);
                            } else if caps.is_empty() {
                                this.deliver_stream_event(stream_id, None, data_len, end_stream, false);
                            } else {
                                let last = caps.len() - 1;
                                for (idx, cap) in caps.into_iter().enumerate() {
                                    this.deliver_stream_event(stream_id, Some(cap), if idx == 0 { data_len } else { 0 }, end_stream && idx == last, false);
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
                        if let Some(ctx) = this.driver.conn.take_last_stream_error() {
                            this.isolate_stream_error(ctx.stream_id, e.error);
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

/// Error returned by [`TokioH2ClientPool`] operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum TokioH2PoolError<E> {
    /// Pool admission, capacity, or draining error from [`marbhttp_header_secure::pool::ConnectionPool`].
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
struct TokioH2PoolInner<C> {
    core: MuxClientPoolCore<C>,
    epoch: std::time::Instant,
}
impl<C> TokioH2PoolInner<C> {
    #[inline]
    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }
}
struct H2DialGuard<'a, C> {
    inner: &'a Mutex<TokioH2PoolInner<C>>,
    key: &'a PoolKey,
    armed: bool,
}
fn wake_all(wakers: Vec<core::task::Waker>) {
    wakers.into_iter().for_each(core::task::Waker::wake);
}
impl<C> Drop for H2DialGuard<'_, C> {
    fn drop(&mut self) {
        if self.armed {
            wake_all(self.inner.lock().unwrap_or_else(|e| e.into_inner()).core.cancel_dial_taking_wakers(self.key));
        }
    }
}
/// Async HTTP/2 client connection pool integrating [`marbhttp_header_secure::pool::ConnectionPool`]
/// (singleflight [`core::task::Waker`] dial coalescing, multiplexed stream accounting, and liveness checks)
/// with [`marbhttp_header_secure::altsvc::AltSvcCache`] RFC 7838 discovery and failure backoff.
pub struct TokioH2ClientPool<C> {
    inner: Mutex<TokioH2PoolInner<C>>,
}
impl<C> TokioH2ClientPool<C> {
    #[inline]
    fn lock_inner(&self) -> MutexGuard<'_, TokioH2PoolInner<C>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn with_now<R>(&self, f: impl FnOnce(&mut MuxClientPoolCore<C>, u64) -> R) -> R {
        let mut g = self.lock_inner();
        let now = g.now_secs();
        f(&mut g.core, now)
    }
    /// Creates a new [`TokioH2ClientPool`] with the given pool and `Alt-Svc` cache configurations.
    #[inline]
    pub fn new(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig) -> Self {
        Self { inner: Mutex::new(TokioH2PoolInner { core: MuxClientPoolCore::new(pool_config, alt_svc_config), epoch: std::time::Instant::now() }) }
    }
    /// Returns the configured idle timeout in seconds for pooled connections.
    #[inline]
    pub fn idle_timeout_secs(&self) -> u64 {
        self.lock_inner().core.idle_timeout_secs()
    }
    /// Ingests an RFC 7838 `Alt-Svc` header value or HTTP/2 `ALTSVC` frame payload for `origin`.
    pub fn record_alt_svc(&self, origin: &OriginKey, raw_header: &[u8]) -> Result<(), AltSvcError> {
        self.with_now(|c, now| c.record_alt_svc(origin, raw_header, now))
    }
    /// Records a dial/handshake failure for an `Alt-Svc` alternative, applying exponential backoff and returning the cooldown timestamp.
    pub fn report_alt_svc_failure(&self, origin: &OriginKey, failed_key: &PoolKey) -> u64 {
        self.with_now(|c, now| c.report_alt_svc_failure(origin, failed_key, now))
    }
    /// Parses an RFC 8336 `ORIGIN` frame payload and registers only those `https` origins with a non-zero
    /// port verified by `tls_san_matches(host, port)` against the peer's TLS certificate SANs.
    ///
    /// Unverified, non-`https`, or zero-port origins are excluded so an `ORIGIN` frame can never break TLS origin isolation.
    pub fn register_coalesced_origin_frame<F>(&self, id: MuxConnId, origin_frame_payload: &[u8], mut tls_san_matches: F) -> Result<usize, OriginPayloadError>
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        self.lock_inner().core.register_coalesced_origin_frame(id, origin_frame_payload, |host, port| port != 0 && tls_san_matches(host, port))
    }
    /// Finds a non-draining HTTPS multiplexed connection coalesced for `key` via RFC 8336 `ORIGIN`,
    /// enforcing SNI/origin compatibility so coalescing never crosses mismatched TLS SNI contexts.
    pub fn find_coalesced_mux(&self, key: &PoolKey) -> Option<MuxConnId> {
        self.lock_inner().core.find_coalesced_mux(key)
    }
    /// Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing.
    pub fn select_target(&self, base_key: &PoolKey, preferred_protocols: &[&[u8]]) -> Result<AltSvcPoolDecision, PoolError> {
        self.with_now(|c, now| c.select_target(base_key, preferred_protocols, now))
    }
    /// Releases one active stream slot on multiplexed connection `id`, dropping any drained connection outside the pool lock.
    pub fn release_stream(&self, id: MuxConnId) {
        drop(self.with_now(|c, now| c.release_stream(id, now)));
    }
    /// Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active.
    pub fn mark_goaway(&self, id: MuxConnId) -> Option<C> {
        self.lock_inner().core.mark_goaway(id)
    }
    /// Removes multiplexed connection `id` from the pool and returns it if present.
    pub fn remove_mux_conn(&self, id: MuxConnId) -> Option<C> {
        self.lock_inner().core.remove_mux_conn(id)
    }
    /// Updates the advertised maximum concurrent streams limit for pooled multiplexed connection `id`.
    pub fn update_mux_max_streams(&self, id: MuxConnId, max_streams: usize) -> bool {
        self.lock_inner().core.update_mux_max_streams(id, max_streams)
    }
    /// Applies a live [`TokioH2ControlEvent`] for pooled connection `id` (associated with `origin`),
    /// dynamically updating `MAX_CONCURRENT_STREAMS` concurrency limits, verifying and registering RFC 8336
    /// `ORIGIN` coalescing entries via `tls_san_matches`, recording RFC 7838 `ALTSVC` discoveries, and
    /// marking `GOAWAY`-draining connections.
    pub fn apply_control_event<F>(&self, id: MuxConnId, origin: &OriginKey, event: &TokioH2ControlEvent, tls_san_matches: F)
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        match event {
            TokioH2ControlEvent::Settings(s) => {
                if let Some(mcs) = s.max_concurrent_streams {
                    let _ = self.update_mux_max_streams(id, mcs as usize);
                }
            }
            TokioH2ControlEvent::Origin { payload } => {
                let _ = self.register_coalesced_origin_frame(id, payload, tls_san_matches);
            }
            TokioH2ControlEvent::AltSvc { stream_id, origin: ev_origin, field_value } => {
                if *stream_id != 0 {
                    let _ = self.record_alt_svc(origin, field_value);
                } else if let Some(parsed) = parse_altsvc_origin_key(ev_origin) {
                    let _ = self.record_alt_svc(&parsed, field_value);
                }
            }
            TokioH2ControlEvent::GoAway { .. } => {
                drop(self.mark_goaway(id));
            }
        }
    }
    /// Synchronizes live peer `SETTINGS`, `ORIGIN`, `ALTSVC`, and `GOAWAY` events from a split
    /// [`TokioH2Handle`] into this pool until the connection closes, immediately applying any
    /// already-received peer `SETTINGS` snapshot to avoid startup races.
    pub async fn sync_control_events<F>(&self, id: MuxConnId, origin: OriginKey, handle: &TokioH2Handle, events: &mut TokioH2ControlEvents, mut tls_san_matches: F)
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        if let Some(mcs) = handle.remote_max_concurrent_streams() {
            let _ = self.update_mux_max_streams(id, mcs as usize);
        }
        while let Some(ev) = events.recv().await {
            self.apply_control_event(id, &origin, &ev, &mut tls_san_matches);
        }
    }
    /// Transitions the pool into graceful draining mode and returns all immediately idle connections.
    pub fn start_drain(&self) -> Vec<C> {
        let (drained, wakers) = self.lock_inner().core.start_drain_taking_wakers();
        wake_all(wakers);
        drained
    }
    /// Returns `true` when the pool is draining and has no remaining active, idle, or in-flight connections.
    pub fn is_drained(&self) -> bool {
        self.lock_inner().core.is_drained()
    }
    /// Evicts expired idle connections and returns them for clean closure outside the pool lock.
    pub fn evict_expired(&self) -> Vec<C> {
        self.with_now(|c, now| c.evict_expired(now))
    }
    /// Returns a snapshot of multiplexed connection pool statistics.
    pub fn mux_stats(&self) -> MuxPoolStats {
        self.lock_inner().core.mux_stats()
    }
}
impl<C: Clone> TokioH2ClientPool<C> {
    /// Constructs a security-isolated [`PoolKey`] carrying explicit origin, optional TLS SNI override, and TLS context ID.
    #[inline]
    pub fn pool_key(origin: OriginKey, sni: Option<&[u8]>, tls_context_id: u64) -> PoolKey {
        let key = PoolKey::from_origin(origin).with_tls_context_id(tls_context_id);
        match sni {
            Some(s) => key.with_sni(s),
            None => key,
        }
    }
    /// Acquires a stream slot on an alive pooled H2 connection for `key`, classifying connection health with
    /// [`MuxLiveness`] (`Alive`, `Draining`, or `Dead`) so `GOAWAY`-draining connections are preserved for
    /// in-flight streams while new requests dial a fresh connection.
    pub async fn acquire_or_dial_with_liveness<E, F, Fut>(&self, key: &PoolKey, max_streams: usize, mut liveness: impl FnMut(&mut C) -> MuxLiveness, dial: F) -> Result<(MuxConnId, C), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, E>>,
    {
        let mut joined = false;
        let reused = core::future::poll_fn(|cx| {
            let mut evicted = Vec::new();
            let poll = {
                let mut g = self.lock_inner();
                let now = g.now_secs();
                match g.core.poll_acquire_step(key, now, cx.waker(), &mut joined, &mut liveness, &mut evicted) {
                    Ok(MuxPollStep::Reused(id, conn)) => Poll::Ready(Ok(Some((id, conn)))),
                    Ok(MuxPollStep::StartDial) => Poll::Ready(Ok(None)),
                    Ok(MuxPollStep::Pending) => Poll::Pending,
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
        let (res, wakers, evicted) = self.with_now(|c, now| c.finish_dial_taking_wakers(key, conn, max_streams, now));
        wake_all(wakers);
        drop(evicted);
        res.map_err(TokioH2PoolError::Pool)
    }
    /// Acquires a stream slot on an alive pooled H2 connection for `key`, or coalesces concurrent callers
    /// behind a singleflight async dial using [`marbhttp_header_secure::pool::ConnectionPool::begin_dial_with_waker`].
    pub async fn acquire_or_dial<E, F, Fut>(&self, key: &PoolKey, max_streams: usize, mut is_alive: impl FnMut(&mut C) -> bool, dial: F) -> Result<(MuxConnId, C), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<C, E>>,
    {
        self.acquire_or_dial_with_liveness(key, max_streams, |c| if is_alive(c) { MuxLiveness::Alive } else { MuxLiveness::Dead }, dial).await
    }
}
impl TokioH2ClientPool<TokioH2Handle> {
    /// Acquires a stream slot on an alive [`TokioH2Handle`] for `key`, using [`TokioH2Handle::liveness`]
    /// so `GOAWAY`-draining handles are transitioned to [`MuxLiveness::Draining`] instead of evicted as dead,
    /// and syncing live peer `SETTINGS_MAX_CONCURRENT_STREAMS` when already advertised.
    pub async fn acquire_or_dial_h2<E, F, Fut>(&self, key: &PoolKey, max_streams: usize, dial: F) -> Result<(MuxConnId, TokioH2Handle), TokioH2PoolError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<TokioH2Handle, E>>,
    {
        let (id, handle) = self.acquire_or_dial_with_liveness(key, max_streams, |h| h.liveness(), dial).await?;
        if let Some(mcs) = handle.remote_max_concurrent_streams() {
            let _ = self.update_mux_max_streams(id, mcs as usize);
        }
        Ok((id, handle))
    }
}
fn parse_altsvc_origin_key(raw: &[u8]) -> Option<OriginKey> {
    if let Some((host, port)) = parse_https_origin_host_port(raw) {
        return (port != 0).then(|| OriginKey::new(b"https", host, port));
    }
    let rest = raw.strip_prefix(b"http://")?;
    if rest.is_empty() || rest.contains(&b'/') || rest.contains(&b'?') || rest.contains(&b'#') || rest.contains(&b'@') {
        return None;
    }
    let (host, port) = if let Some(after_open) = rest.strip_prefix(b"[") {
        let close = after_open.iter().position(|&b| b == b']')?;
        let host = &rest[..close + 2];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() { 80u16 } else { core::str::from_utf8(tail.strip_prefix(b":")?).ok()?.parse::<u16>().ok()? };
        (host, port)
    } else if let Some(colon) = rest.iter().rposition(|&b| b == b':') {
        let (host, port_b) = (&rest[..colon], &rest[colon + 1..]);
        let port = core::str::from_utf8(port_b).ok()?.parse::<u16>().ok()?;
        (host, port)
    } else {
        (rest, 80u16)
    };
    (!host.is_empty() && port != 0).then(|| OriginKey::new(b"http", host, port))
}
