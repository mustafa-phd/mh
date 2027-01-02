//! Core async HTTP/2 transport driver ([`TokioH2Driver`]), event types, and stream handles.

use super::{
    conn::TokioH2Connection,
    stream::{PackedHeaders, SharedConnState, StreamTrack, TokioH2Handle, TokioH2RecvStream, TokioH2ServerAccept},
    DEFAULT_CMD_QUEUE_CAP, DEFAULT_SERVER_ACCEPT_QUEUE_CAP, DEFAULT_STREAM_RECV_QUEUE_CAP,
};
use crate::{
    encode_frame,
    h2c::{detect_cleartext_protocol, encode_config_http2_settings, validate_h2c_upgrade_response, CleartextProtocol, H2C_UPGRADE_RESPONSE},
    validate::RequestMethod,
    webtransport::{decode_wt_capsule, encode_wt_capsule, WtCapsule},
    Capsule, ErrorCode, Frame, H2Config, H2Connection, H2Error, H2Event, H2RequestHead, H2ResponseHead, H2Role, HeaderBlockScratch, PrioritySpec, StreamState, CLIENT_PREFACE, FRAME_HEADER_LEN,
};
use alloc::vec::Vec;
use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use marbhttp_header_secure::{binary_http::IntMap, encode_http1_request_head, Http1EncodeError, SliceSink};
use std::{
    collections::VecDeque,
    io::IoSlice,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    time::Instant,
};

pub(super) const READ_BUF_INIT_CAP: usize = 16_384;
pub(super) const READ_CHUNK_MIN: usize = 4096;
pub(super) const WRITE_BUF_INIT_CAP: usize = 4096;
pub(super) const WRITE_FLUSH_THRESHOLD: usize = 16_384;
pub(super) const SMALL_NON_VECTORED_COALESCE_MAX: usize = 4096;
pub(super) const DEFAULT_MAX_WRITE_BUF: usize = 262_144;
pub(super) const MAX_IDLE_READ_CAP: usize = 65_536;
pub(super) const MAX_IDLE_WRITE_CAP: usize = 32_768;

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

pub(super) struct DriverKeepalive {
    pub(super) interval: Option<Duration>,
    pub(super) next_ping_seq: u64,
    pub(super) start: Instant,
    pub(super) last_activity: Instant,
    pub(super) pending_ping: Option<([u8; 8], Instant)>,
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

pub(super) enum WritePiece {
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
    pub(super) io: IO,
    pub(super) conn: H2Connection,
    pub(super) read_buf: Vec<u8>,
    pub(super) read_pos: usize,
    pub(super) read_len: usize,
    pub(super) write_buf: Vec<u8>,
    write_pos: usize,
    write_queue: VecDeque<WritePiece>,
    write_queued_bytes: usize,
    pub(super) max_write_buf: usize,
    needs_io_flush: bool,
    pub(super) preface_done: bool,
    handshake_sent: bool,
    pub(super) ka: DriverKeepalive,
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
        Self::from_client_h2c_upgrade_with_method(io, config, RequestMethod::Other)
    }
    /// Upgrades a client connection after receiving `101 Switching Protocols` for `h2c` with an explicit [`RequestMethod`] (e.g. [`RequestMethod::Head`]).
    pub fn from_client_h2c_upgrade_with_method(io: IO, config: H2Config, method: RequestMethod) -> Result<Self, TokioH2Error> {
        let mut write_buf = Vec::with_capacity(WRITE_BUF_INIT_CAP);
        let (conn, _) = H2Connection::from_client_h2c_upgrade_with_method(config, method, &mut write_buf)?;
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
        let mut settings_buf = [0u8; 96];
        let mut sink = SliceSink::new(&mut settings_buf);
        encode_config_http2_settings(&config, &mut sink)?;
        let settings_b64 = sink.into_written();
        let base = [(b"Host".as_slice(), authority), (b"Connection".as_slice(), b"Upgrade, HTTP2-Settings".as_slice()), (b"Upgrade".as_slice(), b"h2c".as_slice()), (b"HTTP2-Settings".as_slice(), settings_b64)];
        let mut req = Vec::with_capacity(160 + method.len() + path.len() + authority.len() + settings_b64.len());
        let map_h1_err = |e| match e {
            Http1EncodeError::Security(se) => TokioH2Error::H2(H2Error::HeaderSecurity(se)),
            Http1EncodeError::BufferTooSmall => TokioH2Error::H2(H2Error::BufferTooSmall),
            _ => TokioH2Error::H2(H2Error::InvalidH2cUpgrade),
        };
        if extra_headers.len() <= 12 {
            let mut hdrs = [(&b""[..], &b""[..]); 16];
            hdrs[..4].copy_from_slice(&base);
            hdrs[4..4 + extra_headers.len()].copy_from_slice(extra_headers);
            encode_http1_request_head(method, path, &hdrs[..4 + extra_headers.len()], &config.header_security, &mut req).map_err(map_h1_err)?;
        } else {
            let mut hdrs = Vec::with_capacity(4 + extra_headers.len());
            hdrs.extend_from_slice(&base);
            hdrs.extend_from_slice(extra_headers);
            encode_http1_request_head(method, path, &hdrs, &config.header_security, &mut req).map_err(map_h1_err)?;
        }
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
        let req_method = if method == b"HEAD" { RequestMethod::Head } else { RequestMethod::Other };
        let mut drv = Self::from_client_h2c_upgrade_with_method(io, config, req_method)?;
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
    fn split_inner(self, separate_accept: bool, take_upgraded: bool) -> (TokioH2Handle, Option<TokioH2ServerAccept>, Option<TokioH2RecvStream>, TokioH2Connection<IO>) {
        let [cmd_cap, stream_recv_cap, accept_cap] = self.split_caps;
        let ((cmd_tx, cmd_rx), (drop_tx, drop_rx), shared) = (mpsc::channel(cmd_cap), mpsc::unbounded_channel(), Arc::new(SharedConnState::from_conn(&self.conn)));
        let (accept_tx, accept_rx, server_accept) = if separate_accept || self.conn.role() == H2Role::Server {
            let (atx, arx) = mpsc::channel(accept_cap);
            if separate_accept {
                (Some(atx), None, Some(TokioH2ServerAccept::new(arx, cmd_tx.clone())))
            } else {
                (Some(atx), Some(Arc::new(tokio::sync::Mutex::new(arx))), None)
            }
        } else {
            (None, None, None)
        };
        let mut streams = IntMap::<StreamTrack>::new();
        let upgraded_recv = if self.conn.role() == H2Role::Client && !matches!(self.conn.stream_state(1), StreamState::Idle | StreamState::Closed) {
            let (tx, rx) = mpsc::channel(stream_recv_cap);
            let sshared = Arc::new(super::stream::StreamShared::default());
            streams.insert(1, StreamTrack::new(Some(tx), Arc::clone(&sshared)));
            Some(TokioH2RecvStream::new(1, rx, cmd_tx.clone(), drop_tx.clone(), sshared, false))
        } else {
            None
        };
        let (handle_upgraded, returned_upgraded) = if take_upgraded { (None, upgraded_recv) } else { (upgraded_recv.map(|r| Arc::new(Mutex::new(Some(r)))), None) };
        let weak_cmd_tx = cmd_tx.downgrade();
        let handle = TokioH2Handle::new(cmd_tx, Arc::clone(&shared), accept_rx, handle_upgraded);
        let conn = TokioH2Connection::new(self, (weak_cmd_tx, cmd_rx), (drop_tx, drop_rx), shared, stream_recv_cap, accept_tx, streams);
        (handle, server_accept, returned_upgraded, conn)
    }
    /// Splits this driver into a cloneable [`TokioH2Handle`] (`Clone + Send + Sync`) for concurrent
    /// stream multiplexing and pooling, plus a background [`TokioH2Connection`] I/O driver future.
    ///
    /// For server connections (`H2Role::Server`), incoming requests are surfaced via [`TokioH2Handle::accept_request`].
    /// For client connections created via `Upgrade: h2c`, stream `1`'s inbound response handle can be retrieved via [`TokioH2Handle::take_upgraded_stream`] or [`Self::split_client_h2c`].
    pub fn split(self) -> (TokioH2Handle, TokioH2Connection<IO>) {
        let (handle, _, _, conn) = self.split_inner(false, false);
        (handle, conn)
    }
    /// Splits a server driver into a cloneable [`TokioH2Handle`], a dedicated bounded [`TokioH2ServerAccept`]
    /// request channel, and a background [`TokioH2Connection`] I/O driver future.
    pub fn split_server(self) -> (TokioH2Handle, TokioH2ServerAccept, TokioH2Connection<IO>) {
        let (handle, accept, _, conn) = self.split_inner(true, false);
        let accept = accept.unwrap_or_else(|| TokioH2ServerAccept::new(mpsc::channel(1).1, handle.cmd_tx_clone()));
        (handle, accept, conn)
    }
    /// Splits a client driver (such as one upgraded via `Upgrade: h2c`), returning the [`TokioH2Handle`],
    /// the pre-registered [`TokioH2RecvStream`] for upgraded stream `1` (if active), and the [`TokioH2Connection`] driver future.
    pub fn split_client_h2c(self) -> (TokioH2Handle, Option<TokioH2RecvStream>, TokioH2Connection<IO>) {
        let (handle, _, upgraded, conn) = self.split_inner(false, true);
        (handle, upgraded, conn)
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
    pub(super) fn now_us_at(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.ka.start).as_micros().min(u64::MAX as u128) as u64
    }
    #[inline]
    fn now_us(&self) -> u64 {
        self.now_us_at(Instant::now())
    }
    #[inline]
    pub(super) fn has_timers_or_keepalive(&self) -> bool {
        self.conn.next_timeout_us().is_some() || self.ka.pending_ping.is_some() || self.ka.interval.is_some()
    }
    #[inline]
    pub(super) fn queue_handshake(&mut self) -> Result<(), H2Error> {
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
    pub(super) fn outbound_buffered_bytes(&self) -> usize {
        self.write_queued_bytes + self.write_buf.len().saturating_sub(self.write_pos)
    }
    #[inline]
    pub(super) fn has_pending_write(&self) -> bool {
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
    pub(super) fn poll_flush_outbound(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TokioH2Error>> {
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
    #[inline]
    async fn write_unit(&mut self, flush_now: bool, res: Result<usize, H2Error>) -> Result<(), TokioH2Error> {
        let _ = res?;
        self.finish_write(flush_now, ()).await
    }
    pub(super) fn push_owned_data_chunk(&mut self, stream_id: u32, data: &mut Vec<u8>, shared: &mut Option<Arc<Vec<u8>>>, pos: &mut usize, end: usize, end_stream: bool) -> Result<usize, H2Error> {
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
        let res = self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf);
        self.write_unit(false, res).await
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
        let res = self.conn.release_capacity(stream_id, bytes, &mut self.write_buf);
        self.write_unit(false, res).await
    }
    /// Queues trailing `HEADERS` (`END_STREAM`) on `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        let res = self.conn.send_trailers(stream_id, headers, &mut self.write_buf);
        self.write_unit(false, res).await
    }
    /// Queues an `RST_STREAM` frame for `stream_id` without forcing an immediate flush unless the batch threshold is reached.
    pub async fn queue_reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        let res = self.conn.send_rst_stream(stream_id, error_code, &mut self.write_buf);
        self.write_unit(false, res).await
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
        let res = self.conn.accept_webtransport_request(stream_id, extra_headers, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Sends `1xx` informational response `headers` on `stream_id` and flushes.
    pub async fn send_informational_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        let res = self.conn.send_informational_response(stream_id, headers, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Sends an RFC 8297 `103 Early Hints` informational response with `headers` on `stream_id` and flushes.
    pub async fn send_early_hints(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        let packed = early_hints_headers(headers);
        let res = packed.with_pairs(|pairs| self.conn.send_informational_response(stream_id, pairs, &mut self.write_buf));
        self.write_unit(true, res).await
    }
    /// Sends response `headers` on `stream_id` and flushes.
    pub async fn send_response(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])], end_stream: bool) -> Result<(), TokioH2Error> {
        let res = self.conn.send_response(stream_id, headers, end_stream, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Sends an RFC 8470 `425 Too Early` final response (`END_STREAM`) on `stream_id` and flushes.
    pub async fn send_too_early(&mut self, stream_id: u32) -> Result<(), TokioH2Error> {
        let res = self.conn.send_too_early(stream_id, &mut self.write_buf);
        self.write_unit(true, res).await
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
        let res = self.conn.send_capsule(stream_id, &Capsule::from_raw(capsule_type, payload), end_stream, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Sends a WebTransport-over-HTTP/2 [`WtCapsule`] on an active WebTransport session `stream_id` and flushes.
    pub async fn send_wt_capsule(&mut self, stream_id: u32, capsule: &WtCapsule<'_>, end_stream: bool) -> Result<(), TokioH2Error> {
        let res = self.conn.send_wt_capsule(stream_id, capsule, end_stream, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Sends an RFC 9218 `PRIORITY_UPDATE` frame (`0x10` for requests, `0x11` for push streams) and flushes.
    pub async fn send_priority_update(&mut self, push: bool, prioritized_element_id: u32, priority_field_value: &[u8]) -> Result<(), TokioH2Error> {
        let res = if push {
            self.conn.send_push_priority_update(prioritized_element_id, priority_field_value, &mut self.write_buf)
        } else {
            self.conn.send_priority_update(prioritized_element_id, priority_field_value, &mut self.write_buf)
        };
        self.write_unit(true, res).await
    }
    /// Releases `bytes` of receive flow-control capacity for `stream_id` (emitting `WINDOW_UPDATE` frames as needed) and flushes.
    pub async fn release_capacity(&mut self, stream_id: u32, bytes: u32) -> Result<(), TokioH2Error> {
        let res = self.conn.release_capacity(stream_id, bytes, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Sends trailing `HEADERS` (`END_STREAM`) on `stream_id` and flushes.
    pub async fn send_trailers(&mut self, stream_id: u32, headers: &[(&[u8], &[u8])]) -> Result<(), TokioH2Error> {
        let res = self.conn.send_trailers(stream_id, headers, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Sends an `RST_STREAM` frame for `stream_id` with `error_code` and flushes.
    pub async fn reset_stream(&mut self, stream_id: u32, error_code: ErrorCode) -> Result<(), TokioH2Error> {
        let res = self.conn.send_rst_stream(stream_id, error_code, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    #[inline]
    pub(super) fn next_ping_opaque(&mut self) -> [u8; 8] {
        let opaque = self.ka.next_ping_seq.to_be_bytes();
        self.ka.next_ping_seq = self.ka.next_ping_seq.wrapping_add(1);
        opaque
    }
    pub(super) fn queue_keepalive_ping(&mut self, now: Instant) -> Result<[u8; 8], H2Error> {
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
        let res = self.conn.finish_graceful_shutdown(&mut self.write_buf);
        self.write_unit(true, res).await
    }
    /// Initiates graceful shutdown: uses 2-phase `GOAWAY` + `PING` when `error_code == ErrorCode::NoError && debug_data.is_empty()`, otherwise sends an immediate `GOAWAY`.
    pub async fn shutdown_graceful(&mut self, error_code: ErrorCode, debug_data: &[u8]) -> Result<(), TokioH2Error> {
        if error_code == ErrorCode::NoError && debug_data.is_empty() {
            return self.begin_graceful_shutdown().await.map(|_| ());
        }
        let res = self.conn.send_goaway(self.conn.last_remote_stream_id, error_code, debug_data, &mut self.write_buf);
        self.write_unit(true, res).await
    }
    pub(super) fn poll_timers_sync(&mut self, now: Instant) -> Result<(), H2Error> {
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
    pub(super) fn next_read_timeout_at(&self, now: Instant) -> Option<Duration> {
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
    pub(super) fn read_window_end(&mut self) -> usize {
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
    pub(super) fn consume_read(&mut self, n: usize) {
        self.read_pos += n;
        self.compact_read_buf();
    }
    pub(super) fn record_read(&mut self, n: usize, now: Instant) {
        (self.read_len, self.ka.last_activity) = (self.read_len + n, now);
        self.conn.record_activity(self.now_us_at(now));
    }
    pub(super) fn try_feed_preface(&mut self) -> Result<bool, H2Error> {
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
                            let (data_len, consumed) = (data.len() as u32, outcome.consumed);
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
                                if data_len > 0 {
                                    let _ = self.conn.release_capacity(0, data_len, &mut self.write_buf);
                                    let _ = self.conn.flush_window_updates(None, &mut self.write_buf);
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

pub(super) fn convert_h2_event(ev: H2Event<'_>, scratch: &HeaderBlockScratch) -> Option<TokioH2Event> {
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
pub(super) fn copy_scratch_headers(scratch: &HeaderBlockScratch) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::with_capacity(scratch.len());
    for (k, v) in scratch.iter() {
        out.push((k.to_vec(), v.to_vec()));
    }
    out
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

pub(super) fn io_err(kind: std::io::ErrorKind, msg: &'static str) -> TokioH2Error {
    TokioH2Error::Io(std::io::Error::new(kind, msg))
}

pub(super) fn conn_closed_err() -> TokioH2Error {
    io_err(std::io::ErrorKind::BrokenPipe, "H2 connection driver closed")
}

pub(super) fn unexpected_eof_err() -> TokioH2Error {
    io_err(std::io::ErrorKind::UnexpectedEof, "unexpected EOF with incomplete HTTP/2 frame or continuation")
}

pub(super) fn extended_connect_headers(protocol: &[u8], scheme: &[u8], authority: &[u8], path: &[u8], extra: &[(&[u8], &[u8])]) -> PackedHeaders {
    let base = [(b":method".as_slice(), b"CONNECT".as_slice()), (b":protocol", protocol), (b":scheme", scheme), (b":authority", authority), (b":path", path)];
    PackedHeaders::from_prefixed(&base, extra)
}

pub(super) fn early_hints_headers(headers: &[(&[u8], &[u8])]) -> PackedHeaders {
    PackedHeaders::from_prefixed(&[(b":status", b"103")], headers)
}

pub(super) fn encode_wt_capsule_vec(capsule: &WtCapsule<'_>) -> Result<Vec<u8>, TokioH2Error> {
    let mut data = Vec::new();
    encode_wt_capsule(capsule, &mut data)?;
    Ok(data)
}

pub(super) fn encode_raw_capsule_vec(capsule_type: u64, payload: &[u8]) -> Result<Vec<u8>, TokioH2Error> {
    let mut hdr = [0u8; 16];
    let hdr_len = marbhttp_header_secure::capsule::encode_raw_capsule_header(capsule_type, payload.len() as u64, &mut hdr).map_err(|_| TokioH2Error::H2(H2Error::CapsuleError))?;
    let mut out = Vec::with_capacity(hdr_len.saturating_add(payload.len()));
    out.extend_from_slice(&hdr[..hdr_len]);
    out.extend_from_slice(payload);
    Ok(out)
}
