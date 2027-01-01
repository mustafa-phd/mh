//! Opt-in async [`quinn`] transport adapter wrapping [`quinn::Connection`] to drive [`H3Connection`].
//!
//! Enabled via the `quinn` Cargo feature (not enabled by default; default builds remain `#![no_std]` + `alloc`
//! with zero third-party runtime dependencies).
//!
//! # Overview
//!
//! - [`QuinnH3Connection`] wraps a [`quinn::Connection`] and an [`H3Connection`] state machine,
//!   validates the negotiated `h3` ALPN, opens and drives RFC 9114 critical unidirectional streams
//!   (Control, QPACK encoder, QPACK decoder), accepts/opens bidirectional request streams, exchanges
//!   RFC 9297 HTTP/3 datagrams, and supports two-phase RFC 9114 §5.2 graceful shutdown (`GOAWAY`).
//! - [`QuinnH3BidiStream`] (splittable into [`QuinnH3SendStream`] and [`QuinnH3RecvStream`]) handles
//!   sending and receiving validated `HEADERS`, `DATA`, trailers, and `1xx` informational responses
//!   with automatic RFC 9114 error propagation and QPACK stream flushing.
//!
//! # Server Example
//!
//! ```no_run
//! use marbhttp_h3::{EarlyDataPolicy, H3Config, QuinnH3Connection, QuinnH3Error, QuinnH3StreamFrame};
//!
//! async fn handle_connection(quic_conn: quinn::Connection) -> Result<(), QuinnH3Error> {
//!     let h3 = QuinnH3Connection::new_server(quic_conn, H3Config::new())?;
//!     h3.open_control_streams().await?;
//!     let uni = h3.clone();
//!     tokio::spawn(async move {
//!         let _ = uni.drive_uni_streams().await;
//!     });
//!
//!     let policy = EarlyDataPolicy::new();
//!     while let Ok(mut stream) = h3.accept_request_stream().await {
//!         if let Some(QuinnH3StreamFrame::RequestHeaders(req)) = stream.recv_frame().await? {
//!             if stream.reject_if_too_early(&req, false, &policy).await?.is_rejected() {
//!                 continue;
//!             }
//!             stream.send_response(&[(b":status", b"200")], false).await?;
//!             stream.send_data(b"hello over h3", true).await?;
//!         }
//!     }
//!     Ok(())
//! }
//! ```

use crate::{
    conn::{H3Config, H3Connection, H3Event, H3Role, PeerSettings},
    conn_state::{CursorBuf, WtFcMetric},
    error::{H3Error, H3ErrorCode},
    frame::{
        decode_webtransport_bidi_header, encode_capsule, encode_h3_datagram, encode_webtransport_bidi_header, encode_webtransport_uni_header, h3_max_datagram_payload_size, Capsule, H3FrameHeader, H3FrameHeaderBuf,
        H3FrameType, H3Priority, UniStreamType, BIDI_STREAM_WEBTRANSPORT, WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE,
    },
    masque::{
        connect_ip_request_headers, connect_udp_request_headers, decode_ip_capsule_raw, decode_masque_datagram, encode_address_assign, encode_address_request, encode_h3_masque_datagram, encode_route_advertisement,
        masque_max_datagram_payload_size, masque_response_headers, AssignedAddress, IpAddressRange, IpCapsule, RequestedAddress,
    },
    qlog::H3ConnectionStats,
    quic::{ConnectionCloseFrame, QuicPacketHeader, QUIC_VERSION_1},
    varint::{decode_varint, varint_len, MAX_VARINT},
    EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest, TOO_EARLY_H2_H3_HEADERS,
};
use alloc::{
    boxed::Box,
    collections::VecDeque,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use bytes::Bytes;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify, Semaphore};

const FRAME_HEADER_OVERHEAD: usize = 16;
const READ_CHUNK_SIZE: usize = 16 * 1024;
const CONTROL_READ_CHUNK_SIZE: usize = 4096;
const QPACK_DECODER_READ_CHUNK_SIZE: usize = 1024;
const UNI_TYPE_READ_BUF_SIZE: usize = 64;
const MAX_CONCURRENT_UNI_CLASSIFIERS: usize = 32;
const UNI_TYPE_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[inline]
fn cursor_from_vec_offset(buf: Vec<u8>, pos: usize) -> CursorBuf {
    let mut cur = CursorBuf::new();
    if pos < buf.len() {
        *cur.vec_mut() = buf;
        cur.consume(pos);
    }
    cur
}

#[derive(Clone, Copy)]
enum CriticalUniKind {
    Control,
    QpackEncoder,
    QpackDecoder,
}

/// Error type returned by async [`quinn`] HTTP/3 adapter operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum QuinnH3Error {
    /// HTTP/3 framing, QPACK, lifecycle, or header security error.
    H3(H3Error),
    /// Underlying `quinn` QUIC connection error.
    Connection(quinn::ConnectionError),
    /// Underlying `quinn` QUIC stream write error.
    Write(quinn::WriteError),
    /// Underlying `quinn` QUIC stream read error.
    Read(quinn::ReadError),
    /// Target `quinn` QUIC stream is already closed or finished.
    ClosedStream,
    /// Sending an RFC 9297 HTTP/3 datagram failed.
    SendDatagram(quinn::SendDatagramError),
    /// Attempted to send a control frame before [`QuinnH3Connection::open_control_streams`] was called.
    ControlStreamNotInitialized,
}

impl fmt::Display for QuinnH3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::H3(e) => write!(f, "HTTP/3 error: {e}"),
            Self::Connection(e) => write!(f, "quinn connection error: {e}"),
            Self::Write(e) => write!(f, "quinn stream write error: {e}"),
            Self::Read(e) => write!(f, "quinn stream read error: {e}"),
            Self::ClosedStream => f.write_str("quinn stream is closed"),
            Self::SendDatagram(e) => write!(f, "quinn send datagram error: {e}"),
            Self::ControlStreamNotInitialized => f.write_str("local HTTP/3 control stream has not been opened"),
        }
    }
}

impl core::error::Error for QuinnH3Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::H3(e) => Some(e),
            Self::Connection(e) => Some(e),
            Self::Write(e) => Some(e),
            Self::Read(e) => Some(e),
            Self::SendDatagram(e) => Some(e),
            Self::ClosedStream | Self::ControlStreamNotInitialized => None,
        }
    }
}

macro_rules! quinn_err_from {
    ($($src:ty => $arm:expr;)*) => {
        $(impl From<$src> for QuinnH3Error { #[inline] fn from(err: $src) -> Self { ($arm)(err) } })*
    };
}
quinn_err_from! {
    H3Error => Self::H3;
    quinn::ConnectionError => Self::Connection;
    quinn::WriteError => Self::Write;
    quinn::ReadError => Self::Read;
    quinn::ClosedStream => |_| Self::ClosedStream;
    quinn::SendDatagramError => Self::SendDatagram;
}

macro_rules! quinn_fwd {
    (@ref $($doc:literal => $fn:ident($s:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty = $body:expr;)*) => {
        $(#[doc = $doc] #[inline] pub fn $fn(&self $(, $arg: $ty)*) -> $ret { let $s = self; $body })*
    };
    (@mut $($doc:literal => $fn:ident($s:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty = $body:expr;)*) => {
        $(#[doc = $doc] #[inline] pub fn $fn(&mut self $(, $arg: $ty)*) -> $ret { let $s = self; $body })*
    };
    (@aref $($doc:literal => $fn:ident($s:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty = $body:expr;)*) => {
        $(#[doc = $doc] pub async fn $fn(&self $(, $arg: $ty)*) -> $ret { let $s = self; $body })*
    };
    (@amut $($doc:literal => $fn:ident($s:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty = $body:expr;)*) => {
        $(#[doc = $doc] pub async fn $fn(&mut self $(, $arg: $ty)*) -> $ret { let $s = self; $body })*
    };
    (@wt_common $ty:ident, $name:literal, $drop_fn:ident $(, buf: $buf_f:ident)?) => {
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut d = f.debug_struct($name);
                d.field("stream_id", &self.stream_id).field("session_id", &self.session_id);
                $(d.field("buffered_len", &self.$buf_f.len());)?
                d.finish_non_exhaustive()
            }
        }
        impl Drop for $ty { fn drop(&mut self) { self.$drop_fn(); } }
        impl $ty {
            #[doc = "Returns the numeric QUIC stream ID."] #[inline] pub fn stream_id(&self) -> u64 { self.stream_id }
            #[doc = "Returns the parent WebTransport session ID."] #[inline] pub fn session_id(&self) -> u64 { self.session_id }
        }
    };
}

/// Owned, security-validated HTTP/3 request headers decoded from a bidirectional stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuinnH3RequestHeaders {
    /// Request `:method` pseudo-header bytes.
    pub method: Vec<u8>,
    /// Request `:scheme` pseudo-header bytes (empty for classic `CONNECT`).
    pub scheme: Vec<u8>,
    /// Request `:authority` pseudo-header bytes (or `host` fallback).
    pub authority: Vec<u8>,
    /// Request `:path` pseudo-header bytes (empty for classic `CONNECT`).
    pub path: Vec<u8>,
    /// Optional RFC 9220 `:protocol` pseudo-header bytes for Extended `CONNECT`.
    pub protocol: Option<Vec<u8>>,
    /// Parsed `content-length` header value, if present.
    pub content_length: Option<u64>,
    /// All validated header name/value pairs in wire order.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether the QUIC stream carried `FIN` with this frame.
    pub fin: bool,
}

impl QuinnH3RequestHeaders {
    /// Returns `true` if this request carries an RFC 8470 §5.1 `Early-Data: 1` header field.
    #[inline]
    pub fn has_early_data_header(&self) -> bool {
        crate::quic::has_early_data_header(self.headers.iter().map(|(n, v)| (n.as_slice(), v.as_slice())))
    }
    /// Returns `true` if this request carries credential headers (`authorization`, `proxy-authorization`, or `cookie`).
    #[inline]
    pub fn has_credentials(&self) -> bool {
        self.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(b"authorization") || name.eq_ignore_ascii_case(b"proxy-authorization") || name.eq_ignore_ascii_case(b"cookie"))
    }
    /// Builds an RFC 8470 [`EarlyDataRequest`] view over these decoded request headers.
    #[inline]
    pub fn early_data_request(&self, received_in_early_data: bool) -> EarlyDataRequest<'_> {
        EarlyDataRequest::new(&self.method, &self.path).with_received_in_early_data(received_in_early_data).with_has_early_data_header(self.has_early_data_header()).with_has_credentials(self.has_credentials())
    }
    /// Evaluates these request headers against an RFC 8470 [`EarlyDataPolicy`].
    ///
    /// ```
    /// use marbhttp_h3::{EarlyDataDecision, EarlyDataPolicy, QuinnH3RequestHeaders, TooEarlyReason};
    ///
    /// let req = QuinnH3RequestHeaders {
    ///     method: b"POST".to_vec(),
    ///     scheme: b"https".to_vec(),
    ///     authority: b"api.example.com".to_vec(),
    ///     path: b"/orders".to_vec(),
    ///     protocol: None,
    ///     content_length: Some(0),
    ///     headers: vec![(b"early-data".to_vec(), b"1".to_vec())],
    ///     fin: true,
    /// };
    /// assert_eq!(
    ///     req.evaluate_early_data(false, &EarlyDataPolicy::new()),
    ///     EarlyDataDecision::RejectTooEarly(TooEarlyReason::UnsafeMethod),
    /// );
    /// ```
    #[inline]
    pub fn evaluate_early_data(&self, received_in_early_data: bool, policy: &EarlyDataPolicy) -> EarlyDataDecision {
        policy.evaluate(&self.early_data_request(received_in_early_data))
    }
}

/// Owned, security-validated HTTP/3 response headers decoded from a bidirectional stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuinnH3ResponseHeaders {
    /// Three-digit HTTP status code (`:status`).
    pub status: u16,
    /// Parsed `content-length` header value, if present.
    pub content_length: Option<u64>,
    /// All validated header name/value pairs in wire order.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether the QUIC stream carried `FIN` with this frame.
    pub fin: bool,
}

/// Owned HTTP/3 frame event received from a [`QuinnH3BidiStream`] or [`QuinnH3RecvStream`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuinnH3StreamFrame {
    /// Validated HTTP/3 request `HEADERS` frame (server role).
    RequestHeaders(QuinnH3RequestHeaders),
    /// Validated `1xx` informational response `HEADERS` frame (client role).
    InformationalResponse {
        /// Three-digit `1xx` status code.
        status: u16,
        /// All validated header name/value pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// Validated final HTTP/3 response `HEADERS` frame (client role).
    ResponseHeaders(QuinnH3ResponseHeaders),
    /// Validated HTTP/3 `DATA` frame payload.
    Data {
        /// Payload bytes.
        data: Vec<u8>,
        /// Whether the QUIC stream carried `FIN` with this frame.
        fin: bool,
    },
    /// Validated trailing `HEADERS` frame.
    Trailers {
        /// All validated trailer name/value pairs.
        headers: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// Validated `PUSH_PROMISE` frame (client role).
    PushPromise {
        /// Promised push ID.
        push_id: u64,
        /// Promised request headers.
        request: QuinnH3RequestHeaders,
    },
    /// Registered HTTP/3 extension frame received on a bidirectional stream.
    ExtensionFrame {
        /// Extension frame type identifier.
        frame_type: u64,
        /// Raw frame payload bytes.
        payload: Vec<u8>,
    },
    /// Stream field section is blocked awaiting QPACK dynamic table inserts.
    Blocked,
}

/// Classified peer-initiated unidirectional QUIC stream returned by [`QuinnH3Connection::accept_uni`].
#[non_exhaustive]
pub enum QuinnH3UniStream {
    /// Peer HTTP/3 Control stream (`0x00`). Pass to [`QuinnH3Connection::drive_control_stream`].
    Control {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
        /// Underlying `quinn` receive stream.
        recv: quinn::RecvStream,
        /// Unconsumed bytes read after the stream type varint.
        buffered: Vec<u8>,
    },
    /// Peer QPACK encoder stream (`0x02`). Pass to [`QuinnH3Connection::drive_qpack_encoder_stream`].
    QpackEncoder {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
        /// Underlying `quinn` receive stream.
        recv: quinn::RecvStream,
        /// Unconsumed bytes read after the stream type varint.
        buffered: Vec<u8>,
    },
    /// Peer QPACK decoder stream (`0x03`). Pass to [`QuinnH3Connection::drive_qpack_decoder_stream`].
    QpackDecoder {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
        /// Underlying `quinn` receive stream.
        recv: quinn::RecvStream,
        /// Unconsumed bytes read after the stream type varint.
        buffered: Vec<u8>,
    },
    /// Peer server-push unidirectional stream (`0x01`).
    Push {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
        /// Underlying `quinn` receive stream.
        recv: quinn::RecvStream,
        /// Unconsumed bytes read after the stream type varint.
        buffered: Vec<u8>,
    },
    /// Peer WebTransport unidirectional stream (`0x54`).
    WebTransport {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
        /// Underlying `quinn` receive stream.
        recv: quinn::RecvStream,
        /// Unconsumed bytes read after the stream type varint.
        buffered: Vec<u8>,
    },
    /// Peer unidirectional stream with a registered custom extension type or unknown GREASE type.
    ExtensionOrUnknown {
        /// QUIC unidirectional stream ID.
        stream_id: u64,
        /// Wire unidirectional stream type identifier.
        stream_type: u64,
        /// Underlying `quinn` receive stream.
        recv: quinn::RecvStream,
        /// Unconsumed bytes read after the stream type varint.
        buffered: Vec<u8>,
    },
}

impl fmt::Debug for QuinnH3UniStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, stream_id, buffered, extra_type) = match self {
            Self::Control { stream_id, buffered, .. } => ("Control", stream_id, buffered, None),
            Self::QpackEncoder { stream_id, buffered, .. } => ("QpackEncoder", stream_id, buffered, None),
            Self::QpackDecoder { stream_id, buffered, .. } => ("QpackDecoder", stream_id, buffered, None),
            Self::Push { stream_id, buffered, .. } => ("Push", stream_id, buffered, None),
            Self::WebTransport { stream_id, buffered, .. } => ("WebTransport", stream_id, buffered, None),
            Self::ExtensionOrUnknown { stream_id, stream_type, buffered, .. } => ("ExtensionOrUnknown", stream_id, buffered, Some(stream_type)),
        };
        let mut s = f.debug_struct(name);
        s.field("stream_id", stream_id);
        if let Some(ty) = extra_type {
            s.field("stream_type", ty);
        }
        s.field("buffered_len", &buffered.len()).finish_non_exhaustive()
    }
}

/// Owned RFC 9297 / WebTransport capsule decoded from an Extended CONNECT or WebTransport session stream.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuinnH3Capsule {
    /// RFC 9297 `DATAGRAM` (`0x00`) capsule payload.
    Datagram(Vec<u8>),
    /// WebTransport `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) capsule.
    DrainWebTransportSession,
    /// WebTransport `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`) capsule.
    CloseWebTransportSession {
        /// 32-bit WebTransport application error code.
        error_code: u32,
        /// UTF-8 application error message bytes.
        message: Vec<u8>,
    },
    /// Draft-15 WebTransport `WT_MAX_DATA` (`0x190b4d3d`) capsule.
    WtMaxData(u64),
    /// Draft-15 WebTransport `WT_MAX_STREAMS_BIDI` (`0x190b4d3f`) capsule.
    WtMaxStreamsBidi(u64),
    /// Draft-15 WebTransport `WT_MAX_STREAMS_UNI` (`0x190b4d40`) capsule.
    WtMaxStreamsUni(u64),
    /// Draft-15 WebTransport `WT_DATA_BLOCKED` (`0x190b4d41`) capsule.
    WtDataBlocked(u64),
    /// Draft-15 WebTransport `WT_STREAMS_BLOCKED_BIDI` (`0x190b4d42`) capsule.
    WtStreamsBlockedBidi(u64),
    /// Draft-15 WebTransport `WT_STREAMS_BLOCKED_UNI` (`0x190b4d43`) capsule.
    WtStreamsBlockedUni(u64),
    /// Unrecognized or extension capsule.
    Unknown {
        /// Capsule type varint.
        capsule_type: u64,
        /// Raw capsule value bytes.
        value: Vec<u8>,
    },
}

impl QuinnH3Capsule {
    /// Decodes an RFC 9484 `connect-ip` capsule (`ADDRESS_ASSIGN`, `ADDRESS_REQUEST`, or `ROUTE_ADVERTISEMENT`)
    /// from this capsule if it carries a recognized IP-proxying capsule type.
    #[inline]
    pub fn as_ip_capsule(&self) -> Result<IpCapsule<'_>, H3Error> {
        match self {
            Self::Unknown { capsule_type, value } => decode_ip_capsule_raw(*capsule_type, value),
            _ => Err(H3Error::CapsuleError),
        }
    }
}

/// Incoming peer-initiated WebTransport unidirectional stream associated with a validated session.
pub struct QuinnH3WebTransportUniStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    session_id: u64,
    recv: Arc<AsyncMutex<quinn::RecvStream>>,
    buf: CursorBuf,
    released: bool,
}

quinn_fwd!(@wt_common QuinnH3WebTransportUniStream, "QuinnH3WebTransportUniStream", release_state, buf: buf);

impl QuinnH3WebTransportUniStream {
    fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, recv: quinn::RecvStream, buf: CursorBuf) -> Self {
        let recv = Arc::new(AsyncMutex::new(recv));
        shared.register_wt_child(stream_id, None, Some(&recv));
        Self { shared, stream_id, session_id, recv, buf, released: false }
    }
    fn release_state(&mut self) {
        if !self.released {
            self.released = true;
            self.shared.unregister_wt_child(self.stream_id);
            let next_uni = {
                let mut h3 = self.shared.lock_h3();
                let _ = h3.close_uni_stream(self.stream_id);
                h3.release_uni_stream_state(self.stream_id);
                h3.maybe_replenish_wt_local(self.session_id, WtFcMetric::Uni)
            };
            self.shared.maybe_queue_wt_fc(self.session_id, WtFcMetric::Uni, next_uni);
        }
    }
    /// Reads payload bytes from this WebTransport unidirectional stream, enforcing session flow control.
    pub async fn read(&mut self, dst: &mut [u8]) -> Result<Option<usize>, QuinnH3Error> {
        let mut recv = self.recv.lock().await;
        let res = read_wt_stream(&self.shared, self.session_id, &mut self.buf, &mut recv, dst).await;
        drop(recv);
        if !matches!(res, Ok(Some(_))) {
            self.release_state();
        }
        res
    }
    /// Sends `STOP_SENDING` on the receive stream with an RFC 9114 [`H3ErrorCode`].
    #[inline]
    pub fn stop(&mut self, code: H3ErrorCode) -> Result<(), QuinnH3Error> {
        let res = stop_recv_arc(&self.recv, QuinnH3Shared::varint(code.as_u64()));
        self.release_state();
        res?;
        Ok(())
    }
}

/// Locally opened outbound WebTransport unidirectional stream associated with a validated session.
pub struct QuinnH3WebTransportUniSendStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    session_id: u64,
    send: Arc<AsyncMutex<quinn::SendStream>>,
    released: bool,
}

quinn_fwd!(@wt_common QuinnH3WebTransportUniSendStream, "QuinnH3WebTransportUniSendStream", release_state);

impl QuinnH3WebTransportUniSendStream {
    fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, send: quinn::SendStream) -> Self {
        let send = Arc::new(AsyncMutex::new(send));
        shared.register_wt_child(stream_id, Some(&send), None);
        Self { shared, stream_id, session_id, send, released: false }
    }
    fn release_state(&mut self) {
        if !self.released {
            self.released = true;
            self.shared.unregister_wt_child(self.stream_id);
            self.shared.lock_h3().release_uni_stream_state(self.stream_id);
        }
    }
    /// Writes payload bytes to this WebTransport unidirectional stream, waiting asynchronously if peer session flow-control credits are temporarily exhausted.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
        let mut send = self.send.lock().await;
        let res = write_wt_stream(&self.shared, self.session_id, &mut send, data).await;
        drop(send);
        if let Err(err) = res {
            if matches!(err, QuinnH3Error::Write(_)) {
                self.release_state();
            }
            return Err(err);
        }
        Ok(())
    }
    /// Writes payload bytes to this WebTransport unidirectional stream without waiting, returning `H3Error::BodyTooLarge` immediately if peer session credits are insufficient.
    pub async fn try_write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
        let mut send = self.send.lock().await;
        let res = try_write_wt_stream(&self.shared, self.session_id, &mut send, data).await;
        drop(send);
        if let Err(err) = res {
            if matches!(err, QuinnH3Error::Write(_)) {
                self.release_state();
            }
            return Err(err);
        }
        Ok(())
    }
    quinn_fwd! {
        @mut
        "Finishes the send stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = { let r = finish_send_arc(&s.send); s.release_state(); r?; Ok(()) };
        "Resets the send stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = { let r = reset_send_arc(&s.send, QuinnH3Shared::varint(code.as_u64())); s.release_state(); r?; Ok(()) };
    }
}

fn finish_wt_bidi_half(shared: &QuinnH3Shared, stream_id: u64, session_id: u64, flags: &AtomicU8, is_out: bool) {
    let bit = if is_out { STREAM_FLAG_SEND_DONE } else { STREAM_FLAG_RECV_DONE };
    let prev = flags.fetch_or(bit, Ordering::AcqRel);
    if (prev & bit) != 0 {
        return;
    }
    let next_bidi = {
        let mut h3 = shared.lock_h3();
        h3.mark_wt_bidi_fin(stream_id, is_out);
        if (prev | bit) & (STREAM_FLAG_SEND_DONE | STREAM_FLAG_RECV_DONE) == (STREAM_FLAG_SEND_DONE | STREAM_FLAG_RECV_DONE) && (flags.fetch_or(STREAM_FLAG_CLEANED_UP, Ordering::AcqRel) & STREAM_FLAG_CLEANED_UP) == 0 {
            shared.unregister_wt_child(stream_id);
            h3.release_wt_bidi_stream(stream_id);
            let is_peer = (stream_id & 0x01) == u64::from(h3.role() == H3Role::Client);
            is_peer.then(|| h3.maybe_replenish_wt_local(session_id, WtFcMetric::Bidi)).flatten()
        } else {
            None
        }
    };
    shared.maybe_queue_wt_fc(session_id, WtFcMetric::Bidi, next_bidi);
}

/// Send half of a split [`QuinnH3WebTransportBidiStream`].
pub struct QuinnH3WebTransportBidiSendStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    session_id: u64,
    send: Arc<AsyncMutex<quinn::SendStream>>,
    flags: Arc<AtomicU8>,
}

quinn_fwd!(@wt_common QuinnH3WebTransportBidiSendStream, "QuinnH3WebTransportBidiSendStream", release_send);

impl QuinnH3WebTransportBidiSendStream {
    fn release_send(&mut self) {
        finish_wt_bidi_half(&self.shared, self.stream_id, self.session_id, &self.flags, true);
    }
    /// Writes payload bytes to the send half, waiting asynchronously if peer session flow-control credits are temporarily exhausted.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
        let mut send = self.send.lock().await;
        let res = write_wt_stream(&self.shared, self.session_id, &mut send, data).await;
        drop(send);
        if let Err(err) = res {
            if matches!(err, QuinnH3Error::Write(_)) {
                self.release_send();
            }
            return Err(err);
        }
        Ok(())
    }
    /// Writes payload bytes to the send half without waiting, returning `H3Error::BodyTooLarge` immediately if peer session credits are insufficient.
    pub async fn try_write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
        let mut send = self.send.lock().await;
        let res = try_write_wt_stream(&self.shared, self.session_id, &mut send, data).await;
        drop(send);
        if let Err(err) = res {
            if matches!(err, QuinnH3Error::Write(_)) {
                self.release_send();
            }
            return Err(err);
        }
        Ok(())
    }
    quinn_fwd! {
        @mut
        "Finishes the send half of the stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = { let r = finish_send_arc(&s.send); s.release_send(); r?; Ok(()) };
        "Resets the send half of the stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = { let r = reset_send_arc(&s.send, QuinnH3Shared::varint(code.as_u64())); s.release_send(); r?; Ok(()) };
    }
}

/// Receive half of a split [`QuinnH3WebTransportBidiStream`].
pub struct QuinnH3WebTransportBidiRecvStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    session_id: u64,
    recv: Arc<AsyncMutex<quinn::RecvStream>>,
    buf: CursorBuf,
    flags: Arc<AtomicU8>,
}

quinn_fwd!(@wt_common QuinnH3WebTransportBidiRecvStream, "QuinnH3WebTransportBidiRecvStream", release_recv, buf: buf);

impl QuinnH3WebTransportBidiRecvStream {
    fn release_recv(&mut self) {
        finish_wt_bidi_half(&self.shared, self.stream_id, self.session_id, &self.flags, false);
    }
    /// Reads payload bytes from the receive half, enforcing local session flow control.
    pub async fn read(&mut self, dst: &mut [u8]) -> Result<Option<usize>, QuinnH3Error> {
        let mut recv = self.recv.lock().await;
        let res = read_wt_stream(&self.shared, self.session_id, &mut self.buf, &mut recv, dst).await;
        drop(recv);
        if !matches!(res, Ok(Some(_))) {
            self.release_recv();
        }
        res
    }
    /// Sends `STOP_SENDING` on the receive half with an RFC 9114 [`H3ErrorCode`].
    #[inline]
    pub fn stop(&mut self, code: H3ErrorCode) -> Result<(), QuinnH3Error> {
        let res = stop_recv_arc(&self.recv, QuinnH3Shared::varint(code.as_u64()));
        self.release_recv();
        res?;
        Ok(())
    }
}

/// Bidirectional WebTransport stream associated with a validated WebTransport session.
pub struct QuinnH3WebTransportBidiStream {
    send: QuinnH3WebTransportBidiSendStream,
    recv: QuinnH3WebTransportBidiRecvStream,
}

impl fmt::Debug for QuinnH3WebTransportBidiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnH3WebTransportBidiStream").field("stream_id", &self.send.stream_id).field("session_id", &self.send.session_id).field("buffered_len", &self.recv.buf.len()).finish_non_exhaustive()
    }
}

impl QuinnH3WebTransportBidiStream {
    fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, send: quinn::SendStream, recv: quinn::RecvStream, buf: CursorBuf, recv_done: bool) -> Self {
        let flags = Arc::new(AtomicU8::new(if recv_done { STREAM_FLAG_RECV_DONE } else { 0 }));
        let send = Arc::new(AsyncMutex::new(send));
        let recv = Arc::new(AsyncMutex::new(recv));
        shared.register_wt_child(stream_id, Some(&send), Some(&recv));
        Self {
            send: QuinnH3WebTransportBidiSendStream { shared: Arc::clone(&shared), stream_id, session_id, send, flags: Arc::clone(&flags) },
            recv: QuinnH3WebTransportBidiRecvStream { shared, stream_id, session_id, recv, buf, flags },
        }
    }
    /// Splits this bidirectional WebTransport stream into independent send and receive halves.
    #[inline]
    pub fn split(self) -> (QuinnH3WebTransportBidiSendStream, QuinnH3WebTransportBidiRecvStream) {
        (self.send, self.recv)
    }
    fn release_all(&mut self) {
        self.send.release_send();
        self.recv.release_recv();
    }
    quinn_fwd! {
        @ref
        "Returns the numeric QUIC stream ID." => stream_id(s) -> u64 = s.send.stream_id;
        "Returns the parent WebTransport session ID." => session_id(s) -> u64 = s.send.session_id;
    }
    quinn_fwd! {
        @amut
        "Writes payload bytes to the send half of this WebTransport bidirectional stream, waiting asynchronously if peer session flow-control credits are temporarily exhausted." => write(s, data: &[u8]) -> Result<(), QuinnH3Error> = s.send.write(data).await;
        "Writes payload bytes to the send half without waiting, returning `H3Error::BodyTooLarge` immediately if peer session credits are insufficient." => try_write(s, data: &[u8]) -> Result<(), QuinnH3Error> = s.send.try_write(data).await;
        "Reads payload bytes from the receive half of this WebTransport bidirectional stream, enforcing local session flow control." => read(s, dst: &mut [u8]) -> Result<Option<usize>, QuinnH3Error> = s.recv.read(dst).await;
    }
    quinn_fwd! {
        @mut
        "Finishes the send half of the stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = s.send.finish();
        "Resets the send half of the stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.send.reset(code);
        "Sends `STOP_SENDING` on the receive half with an RFC 9114 [`H3ErrorCode`]." => stop(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.recv.stop(code);
    }
}

#[derive(Default)]
struct CriticalSendStream {
    stream: Option<quinn::SendStream>,
    pending: Vec<u8>,
}

#[derive(Default)]
struct StreamUnblockEntry {
    queue: VecDeque<Result<QuinnH3StreamFrame, H3Error>>,
    notify: Arc<Notify>,
}

#[derive(Default)]
struct QpackUnblockState {
    entries: HashMap<u64, StreamUnblockEntry>,
    closed: bool,
}

struct QpackEncoderExitGuard<'a>(&'a QuinnH3Shared);

impl Drop for QpackEncoderExitGuard<'_> {
    fn drop(&mut self) {
        self.0.close_qpack_unblock();
    }
}

const STREAM_FLAG_SEND_DONE: u8 = 1 << 0;
const STREAM_FLAG_RECV_DONE: u8 = 1 << 1;
const STREAM_FLAG_CLEANED_UP: u8 = 1 << 2;

#[derive(Clone, Copy, Default)]
struct WtFcPending {
    max_data: Option<u64>,
    max_streams_bidi: Option<u64>,
    max_streams_uni: Option<u64>,
}

struct WtSessionQueue<T> {
    tx: mpsc::Sender<T>,
    rx: Arc<AsyncMutex<mpsc::Receiver<T>>>,
}

impl<T> WtSessionQueue<T> {
    fn new(cap: usize) -> Self {
        let (tx, rx) = mpsc::channel(cap);
        Self { tx, rx: Arc::new(AsyncMutex::new(rx)) }
    }
}

struct WtChildHandle {
    send: Option<Weak<AsyncMutex<quinn::SendStream>>>,
    recv: Option<Weak<AsyncMutex<quinn::RecvStream>>>,
}

fn finish_send_arc(send: &Arc<AsyncMutex<quinn::SendStream>>) -> Result<(), quinn::ClosedStream> {
    match send.try_lock() {
        Ok(mut guard) => guard.finish(),
        Err(_) => {
            let s = Arc::clone(send);
            tokio::spawn(async move {
                let _ = s.lock().await.finish();
            });
            Ok(())
        }
    }
}

fn reset_send_arc(send: &Arc<AsyncMutex<quinn::SendStream>>, raw: quinn::VarInt) -> Result<(), quinn::ClosedStream> {
    match send.try_lock() {
        Ok(mut guard) => guard.reset(raw),
        Err(_) => {
            let s = Arc::clone(send);
            tokio::spawn(async move {
                let _ = s.lock().await.reset(raw);
            });
            Ok(())
        }
    }
}

fn stop_recv_arc(recv: &Arc<AsyncMutex<quinn::RecvStream>>, raw: quinn::VarInt) -> Result<(), quinn::ClosedStream> {
    match recv.try_lock() {
        Ok(mut guard) => guard.stop(raw),
        Err(_) => {
            let r = Arc::clone(recv);
            tokio::spawn(async move {
                let _ = r.lock().await.stop(raw);
            });
            Ok(())
        }
    }
}

struct WtSessionDemux {
    uni: HashMap<u64, WtSessionQueue<QuinnH3WebTransportUniStream>>,
    bidi: HashMap<u64, WtSessionQueue<QuinnH3WebTransportBidiStream>>,
    active_children: HashMap<u64, WtChildHandle>,
    wt_cap: usize,
    uni_rr: usize,
    bidi_rr: usize,
    closed: bool,
}

impl WtSessionDemux {
    fn new(wt_cap: usize) -> Self {
        Self { uni: HashMap::new(), bidi: HashMap::new(), active_children: HashMap::new(), wt_cap, uni_rr: 0, bidi_rr: 0, closed: false }
    }
}

struct QuinnH3Shared {
    quic: quinn::Connection,
    h3: Mutex<H3Connection>,
    local_control: AsyncMutex<Option<quinn::SendStream>>,
    local_qpack_encoder: AsyncMutex<CriticalSendStream>,
    local_qpack_decoder: AsyncMutex<CriticalSendStream>,
    qpack_unblock: Mutex<QpackUnblockState>,
    wt_demux: Mutex<WtSessionDemux>,
    wt_uni_any_notify: Notify,
    wt_bidi_any_notify: Notify,
    bidi_demux_started: AtomicBool,
    h3_bidi_tx: mpsc::Sender<QuinnH3BidiStream>,
    h3_bidi_rx: AsyncMutex<mpsc::Receiver<QuinnH3BidiStream>>,
    wt_fc_pending: Mutex<HashMap<u64, WtFcPending>>,
    wt_max_data_notify: Notify,
    wt_peer_fc_notify: Notify,
    wt_session_notify: Notify,
    in_0rtt: AtomicBool,
}

impl QuinnH3Shared {
    #[inline]
    fn lock_mutex<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    #[inline]
    fn lock_h3(&self) -> MutexGuard<'_, H3Connection> {
        Self::lock_mutex(&self.h3)
    }
    #[inline]
    fn lock_unblock(&self) -> MutexGuard<'_, QpackUnblockState> {
        Self::lock_mutex(&self.qpack_unblock)
    }
    #[inline]
    fn varint(v: u64) -> quinn::VarInt {
        quinn::VarInt::try_from(v).unwrap_or(quinn::VarInt::MAX)
    }
    fn close_with_h3_code(&self, code: H3ErrorCode, reason: &[u8]) {
        self.quic.close(Self::varint(code.as_u64()), reason);
        let mut h3 = self.lock_h3();
        h3.lifecycle_mut().on_connection_close(&ConnectionCloseFrame::Application { error_code: code.as_u64(), reason });
        drop(h3);
        self.close_all_wt_queues();
    }
    fn register_wt_child(&self, stream_id: u64, send: Option<&Arc<AsyncMutex<quinn::SendStream>>>, recv: Option<&Arc<AsyncMutex<quinn::RecvStream>>>) {
        Self::lock_mutex(&self.wt_demux).active_children.insert(stream_id, WtChildHandle { send: send.map(Arc::downgrade), recv: recv.map(Arc::downgrade) });
    }
    fn unregister_wt_child(&self, stream_id: u64) {
        Self::lock_mutex(&self.wt_demux).active_children.remove(&stream_id);
    }
    fn drain_aborted_wt_children(&self) {
        let mut aborted = Vec::new();
        self.lock_h3().take_aborted_wt_children(&mut aborted);
        if aborted.is_empty() {
            return;
        }
        let handles: Vec<(bool, bool, WtChildHandle)> = {
            let mut demux = Self::lock_mutex(&self.wt_demux);
            aborted.into_iter().filter_map(|(sid, is_uni, is_local)| demux.active_children.remove(&sid).map(|h| (is_uni, is_local, h))).collect()
        };
        let gone = Self::varint(WT_SESSION_GONE);
        for (is_uni, is_local, handle) in handles {
            if (!is_uni || is_local)
                && let Some(send) = handle.send.and_then(|w| w.upgrade())
            {
                let _ = reset_send_arc(&send, gone);
            }
            if (!is_uni || !is_local)
                && let Some(recv) = handle.recv.and_then(|w| w.upgrade())
            {
                let _ = stop_recv_arc(&recv, gone);
            }
        }
    }
    fn enqueue_wt_uni(&self, wt_stream: QuinnH3WebTransportUniStream) {
        let session_id = wt_stream.session_id;
        let send_res = {
            let mut demux = Self::lock_mutex(&self.wt_demux);
            if demux.closed {
                Err(mpsc::error::TrySendError::Closed(wt_stream))
            } else {
                let cap = demux.wt_cap;
                demux.uni.entry(session_id).or_insert_with(|| WtSessionQueue::new(cap)).tx.try_send(wt_stream)
            }
        };
        match send_res {
            Ok(()) => self.wt_uni_any_notify.notify_waiters(),
            Err(mpsc::error::TrySendError::Full(mut rejected) | mpsc::error::TrySendError::Closed(mut rejected)) => {
                let _ = stop_recv_arc(&rejected.recv, Self::varint(WT_BUFFERED_STREAM_REJECTED));
                rejected.release_state();
            }
        }
    }
    fn enqueue_wt_bidi(&self, wt_stream: QuinnH3WebTransportBidiStream) {
        let session_id = wt_stream.session_id();
        let send_res = {
            let mut demux = Self::lock_mutex(&self.wt_demux);
            if demux.closed {
                Err(mpsc::error::TrySendError::Closed(wt_stream))
            } else {
                let cap = demux.wt_cap;
                demux.bidi.entry(session_id).or_insert_with(|| WtSessionQueue::new(cap)).tx.try_send(wt_stream)
            }
        };
        match send_res {
            Ok(()) => self.wt_bidi_any_notify.notify_waiters(),
            Err(mpsc::error::TrySendError::Full(mut rejected) | mpsc::error::TrySendError::Closed(mut rejected)) => {
                let code = Self::varint(WT_BUFFERED_STREAM_REJECTED);
                let _ = reset_send_arc(&rejected.send.send, code);
                let _ = stop_recv_arc(&rejected.recv.recv, code);
                rejected.release_all();
            }
        }
    }
    fn close_wt_session_queues(&self, session_id: u64) {
        self.drain_aborted_wt_children();
        let (uni_q, bidi_q) = {
            let mut demux = Self::lock_mutex(&self.wt_demux);
            (demux.uni.remove(&session_id), demux.bidi.remove(&session_id))
        };
        let code = Self::varint(WT_BUFFERED_STREAM_REJECTED);
        if let Some(q) = uni_q
            && let Ok(mut rx) = q.rx.try_lock()
        {
            while let Ok(mut s) = rx.try_recv() {
                let _ = stop_recv_arc(&s.recv, code);
                s.release_state();
            }
        }
        if let Some(q) = bidi_q
            && let Ok(mut rx) = q.rx.try_lock()
        {
            while let Ok(mut s) = rx.try_recv() {
                let _ = reset_send_arc(&s.send.send, code);
                let _ = stop_recv_arc(&s.recv.recv, code);
                s.release_all();
            }
        }
        self.wt_uni_any_notify.notify_waiters();
        self.wt_bidi_any_notify.notify_waiters();
        self.wt_peer_fc_notify.notify_waiters();
        self.wt_max_data_notify.notify_waiters();
        self.wt_session_notify.notify_waiters();
    }
    fn close_all_wt_queues(&self) {
        self.drain_aborted_wt_children();
        let mut demux = Self::lock_mutex(&self.wt_demux);
        demux.closed = true;
        demux.uni.clear();
        demux.bidi.clear();
        demux.active_children.clear();
        drop(demux);
        self.wt_uni_any_notify.notify_waiters();
        self.wt_bidi_any_notify.notify_waiters();
        self.wt_peer_fc_notify.notify_waiters();
        self.wt_max_data_notify.notify_waiters();
        self.wt_session_notify.notify_waiters();
    }
    fn propagate_conn_error(&self, err: H3Error) -> QuinnH3Error {
        if err.is_connection_error() {
            self.close_with_h3_code(err.h3_error_code(), b"HTTP/3 protocol error");
        }
        QuinnH3Error::H3(err)
    }
    fn maybe_queue_wt_fc(&self, session_id: u64, metric: WtFcMetric, val: Option<u64>) {
        if let Some(val) = val {
            let mut map = Self::lock_mutex(&self.wt_fc_pending);
            let entry = map.entry(session_id).or_default();
            let slot = match metric {
                WtFcMetric::Data => &mut entry.max_data,
                WtFcMetric::Bidi => &mut entry.max_streams_bidi,
                WtFcMetric::Uni => &mut entry.max_streams_uni,
            };
            if slot.is_none_or(|cur| val > cur) {
                *slot = Some(val);
                drop(map);
                self.wt_max_data_notify.notify_waiters();
            }
        }
    }
    fn take_next_wt_fc(&self, session_id: u64) -> Option<(WtFcMetric, u64)> {
        let mut map = Self::lock_mutex(&self.wt_fc_pending);
        let entry = map.get_mut(&session_id)?;
        let next = if let Some(val) = entry.max_data.take() {
            Some((WtFcMetric::Data, val))
        } else if let Some(val) = entry.max_streams_bidi.take() {
            Some((WtFcMetric::Bidi, val))
        } else {
            entry.max_streams_uni.take().map(|val| (WtFcMetric::Uni, val))
        };
        if entry.max_data.is_none() && entry.max_streams_bidi.is_none() && entry.max_streams_uni.is_none() {
            map.remove(&session_id);
        }
        next
    }
    fn requeue_wt_fc(&self, session_id: u64, metric: WtFcMetric, val: u64) {
        if !self.lock_h3().is_webtransport_session(session_id) {
            return;
        }
        self.maybe_queue_wt_fc(session_id, metric, Some(val));
    }
    async fn bind_wt_stream_with_wait(&self, stream_id: u64, session_id: u64, is_uni: bool) -> Result<(), H3Error> {
        let deadline = tokio::time::Instant::now() + UNI_TYPE_READ_TIMEOUT;
        loop {
            let notified = self.wt_session_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let res = {
                let mut h3 = self.lock_h3();
                let r = if is_uni { h3.bind_webtransport_uni_session(stream_id, session_id) } else { h3.bind_webtransport_bidi_session(stream_id, session_id) };
                if matches!(r, Err(H3Error::IdError)) && (session_id & 0x03) == 0 && h3.local_enable_webtransport() && !h3.is_webtransport_session_closed(session_id) {
                    None
                } else {
                    Some(r)
                }
            };
            if let Some(r) = res {
                return r;
            }
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep_until(deadline) => return Err(H3Error::IdError),
                _ = self.quic.closed() => return Err(H3Error::IdError),
            }
        }
    }
    async fn write_critical_chunk(&self, stream: &mut quinn::SendStream, bytes: &[u8], reason: &[u8]) -> Result<(), QuinnH3Error> {
        if !bytes.is_empty()
            && let Err(err) = stream.write_all(bytes).await
        {
            self.close_with_h3_code(H3ErrorCode::ClosedCriticalStream, reason);
            return Err(QuinnH3Error::Write(err));
        }
        Ok(())
    }
    async fn write_or_buffer_qpack(&self, state: &mut CriticalSendStream, bytes: &[u8], reason: &[u8]) -> Result<(), QuinnH3Error> {
        if let Some(stream) = state.stream.as_mut() {
            if !state.pending.is_empty() {
                let pending = core::mem::take(&mut state.pending);
                self.write_critical_chunk(stream, &pending, reason).await?;
            }
            self.write_critical_chunk(stream, bytes, reason).await?;
        } else if !bytes.is_empty() {
            state.pending.extend_from_slice(bytes);
        }
        Ok(())
    }
    async fn flush_qpack_decoder(&self) -> Result<(), QuinnH3Error> {
        let mut guard = self.local_qpack_decoder.lock().await;
        let dec_bytes = self.lock_h3().take_decoder_stream_bytes();
        self.write_or_buffer_qpack(&mut guard, &dec_bytes, b"QPACK decoder stream write failed").await
    }
    fn deliver_unblocked_frames(&self, items: Vec<(u64, Result<QuinnH3StreamFrame, H3Error>)>) {
        if items.is_empty() {
            return;
        }
        let mut notifies = Vec::with_capacity(items.len());
        {
            let mut state = self.lock_unblock();
            for (stream_id, item) in items {
                let entry = state.entries.entry(stream_id).or_default();
                entry.queue.push_back(item);
                notifies.push(Arc::clone(&entry.notify));
            }
        }
        for notify in notifies {
            notify.notify_one();
        }
    }
    fn close_qpack_unblock(&self) {
        let notifies: Vec<Arc<Notify>> = {
            let mut state = self.lock_unblock();
            state.closed = true;
            state.entries.values().map(|e| Arc::clone(&e.notify)).collect()
        };
        for notify in notifies {
            notify.notify_one();
        }
    }
    fn remove_unblock_stream(&self, stream_id: u64) {
        self.lock_unblock().entries.remove(&stream_id);
    }
    async fn wait_unblocked(&self, stream_id: u64) -> Result<Result<QuinnH3StreamFrame, H3Error>, QuinnH3Error> {
        loop {
            let notify = {
                let mut state = self.lock_unblock();
                if let Some(entry) = state.entries.get_mut(&stream_id)
                    && let Some(item) = entry.queue.pop_front()
                {
                    return Ok(item);
                }
                if state.closed {
                    return Err(QuinnH3Error::ClosedStream);
                }
                Arc::clone(&state.entries.entry(stream_id).or_default().notify)
            };
            tokio::select! {
                () = notify.notified() => {}
                conn_err = self.quic.closed() => return Err(QuinnH3Error::Connection(conn_err)),
            }
        }
    }
}

async fn read_wt_stream(shared: &QuinnH3Shared, session_id: u64, buf: &mut CursorBuf, recv: &mut quinn::RecvStream, dst: &mut [u8]) -> Result<Option<usize>, QuinnH3Error> {
    if dst.is_empty() {
        return Ok(Some(0));
    }
    let n = if !buf.is_empty() {
        let unread = buf.as_slice();
        let n = unread.len().min(dst.len());
        dst[..n].copy_from_slice(&unread[..n]);
        buf.consume(n);
        n
    } else {
        match recv.read(dst).await {
            Ok(Some(n)) => n,
            Ok(None) => return Ok(None),
            Err(err) => return Err(QuinnH3Error::Read(err)),
        }
    };
    let replenish = {
        let mut h3 = shared.lock_h3();
        if let Err(err) = h3.record_wt_local_data(session_id, n) {
            let _ = recv.stop(QuinnH3Shared::varint(err.h3_error_code().as_u64()));
            return Err(QuinnH3Error::H3(err));
        }
        h3.maybe_replenish_wt_local(session_id, WtFcMetric::Data)
    };
    shared.maybe_queue_wt_fc(session_id, WtFcMetric::Data, replenish);
    Ok(Some(n))
}

async fn write_wt_stream(shared: &QuinnH3Shared, session_id: u64, send: &mut quinn::SendStream, mut data: &[u8]) -> Result<(), QuinnH3Error> {
    while !data.is_empty() {
        let notified = shared.wt_peer_fc_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let take = {
            let mut h3 = shared.lock_h3();
            if !h3.is_webtransport_session(session_id) {
                return Err(QuinnH3Error::H3(H3Error::RequestRejected));
            }
            match h3.wt_peer_available_fc(session_id, WtFcMetric::Data) {
                None => {
                    h3.record_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64);
                    Some(data.len())
                }
                Some(0) => None,
                Some(avail) => {
                    let chunk = data.len().min(usize::try_from(avail).unwrap_or(usize::MAX));
                    h3.record_wt_peer_fc(session_id, WtFcMetric::Data, chunk as u64);
                    Some(chunk)
                }
            }
        };
        let Some(chunk_len) = take else {
            tokio::select! {
                () = notified => continue,
                conn_err = shared.quic.closed() => return Err(QuinnH3Error::Connection(conn_err)),
            }
        };
        send.write_all(&data[..chunk_len]).await?;
        data = &data[chunk_len..];
    }
    Ok(())
}

async fn try_write_wt_stream(shared: &QuinnH3Shared, session_id: u64, send: &mut quinn::SendStream, data: &[u8]) -> Result<(), QuinnH3Error> {
    if !data.is_empty() {
        {
            let mut h3 = shared.lock_h3();
            h3.check_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64)?;
            h3.record_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64);
        }
        send.write_all(data).await?;
    }
    Ok(())
}

fn abort_bidi_pair(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream, code: H3ErrorCode) {
    let raw = QuinnH3Shared::varint(code.as_u64());
    let _ = send.reset(raw);
    let _ = recv.stop(raw);
}

async fn read_bidi_prefix_chunk(recv: &mut quinn::RecvStream, buf: &mut Vec<u8>, tmp: &mut [u8]) -> Result<bool, ()> {
    match tokio::time::timeout(UNI_TYPE_READ_TIMEOUT, recv.read(tmp)).await {
        Ok(Ok(Some(n))) => {
            if n > 0 {
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(false)
        }
        Ok(Ok(None)) => Ok(true),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

fn map_capsule_event(ev: H3Event<'_>) -> Option<QuinnH3Capsule> {
    match ev {
        H3Event::Capsule { capsule, .. } => Some(match capsule {
            Capsule::Datagram { payload } => QuinnH3Capsule::Datagram(payload.to_vec()),
            Capsule::DrainWebTransportSession => QuinnH3Capsule::DrainWebTransportSession,
            Capsule::CloseWebTransportSession { error_code, message } => QuinnH3Capsule::CloseWebTransportSession { error_code, message: message.to_vec() },
            Capsule::WtMaxData { max_data } => QuinnH3Capsule::WtMaxData(max_data),
            Capsule::WtMaxStreamsBidi { max_streams } => QuinnH3Capsule::WtMaxStreamsBidi(max_streams),
            Capsule::WtMaxStreamsUni { max_streams } => QuinnH3Capsule::WtMaxStreamsUni(max_streams),
            Capsule::WtDataBlocked { limit } => QuinnH3Capsule::WtDataBlocked(limit),
            Capsule::WtStreamsBlockedBidi { limit } => QuinnH3Capsule::WtStreamsBlockedBidi(limit),
            Capsule::WtStreamsBlockedUni { limit } => QuinnH3Capsule::WtStreamsBlockedUni(limit),
            Capsule::Unknown { capsule_type, value } => QuinnH3Capsule::Unknown { capsule_type, value: value.to_vec() },
        }),
        H3Event::WebTransportSessionDrain { .. } => Some(QuinnH3Capsule::DrainWebTransportSession),
        H3Event::WebTransportSessionClose { error_code, message, .. } => Some(QuinnH3Capsule::CloseWebTransportSession { error_code, message: message.to_vec() }),
        H3Event::WebTransportMaxData { max_data, .. } => Some(QuinnH3Capsule::WtMaxData(max_data)),
        H3Event::WebTransportMaxStreamsBidi { max_streams, .. } => Some(QuinnH3Capsule::WtMaxStreamsBidi(max_streams)),
        H3Event::WebTransportMaxStreamsUni { max_streams, .. } => Some(QuinnH3Capsule::WtMaxStreamsUni(max_streams)),
        H3Event::WebTransportDataBlocked { limit, .. } => Some(QuinnH3Capsule::WtDataBlocked(limit)),
        H3Event::WebTransportStreamsBlockedBidi { limit, .. } => Some(QuinnH3Capsule::WtStreamsBlockedBidi(limit)),
        H3Event::WebTransportStreamsBlockedUni { limit, .. } => Some(QuinnH3Capsule::WtStreamsBlockedUni(limit)),
        _ => None,
    }
}

fn snapshot_headers(h3: &H3Connection) -> Vec<(Vec<u8>, Vec<u8>)> {
    let sc = h3.header_scratch();
    let buf = sc.buffer();
    sc.headers().iter().map(|h| (h.name.as_slice(buf).to_vec(), h.value.as_slice(buf).to_vec())).collect()
}

fn owned_request_headers(head: crate::validate::H3RequestHead, h3: &H3Connection, fin: bool) -> QuinnH3RequestHeaders {
    let sc = h3.header_scratch();
    QuinnH3RequestHeaders {
        method: head.method(sc).to_vec(),
        scheme: head.scheme(sc).map_or_else(Vec::new, <[u8]>::to_vec),
        authority: head.authority(sc).map_or_else(Vec::new, <[u8]>::to_vec),
        path: head.path(sc).map_or_else(Vec::new, <[u8]>::to_vec),
        protocol: head.protocol(sc).map(<[u8]>::to_vec),
        content_length: head.content_length,
        headers: snapshot_headers(h3),
        fin,
    }
}

fn map_h3_event(ev: H3Event<'_>, h3: &H3Connection) -> Option<QuinnH3StreamFrame> {
    match ev {
        H3Event::RequestHeaders { head, fin, .. } => Some(QuinnH3StreamFrame::RequestHeaders(owned_request_headers(head, h3, fin))),
        H3Event::InformationalResponse { head, .. } => Some(QuinnH3StreamFrame::InformationalResponse { status: head.status, headers: snapshot_headers(h3) }),
        H3Event::Response { head, fin, .. } => Some(QuinnH3StreamFrame::ResponseHeaders(QuinnH3ResponseHeaders { status: head.status, content_length: head.content_length, headers: snapshot_headers(h3), fin })),
        H3Event::Data { data, fin, .. } => Some(QuinnH3StreamFrame::Data { data: data.to_vec(), fin }),
        H3Event::Trailers { .. } => Some(QuinnH3StreamFrame::Trailers { headers: snapshot_headers(h3) }),
        H3Event::PushPromise { push_id, head, .. } => Some(QuinnH3StreamFrame::PushPromise { push_id, request: owned_request_headers(head, h3, false) }),
        H3Event::ExtensionFrame { frame_type, payload, .. } => Some(QuinnH3StreamFrame::ExtensionFrame { frame_type, payload: payload.to_vec() }),
        H3Event::HeadersBlocked { .. } => Some(QuinnH3StreamFrame::Blocked),
        _ => None,
    }
}

/// Async HTTP/3 connection adapter backed by a [`quinn::Connection`] and [`H3Connection`].
///
/// Cloning [`QuinnH3Connection`] is cheap (`Arc` clone) and allows driving peer unidirectional
/// streams concurrently with accepting or opening bidirectional request streams.
///
/// # Client Example
///
/// ```no_run
/// use marbhttp_h3::{H3Config, QuinnH3Connection, QuinnH3Error, QuinnH3StreamFrame};
///
/// async fn send_get(quic_conn: quinn::Connection) -> Result<u16, QuinnH3Error> {
///     let h3 = QuinnH3Connection::new_client(quic_conn, H3Config::new())?;
///     h3.open_control_streams().await?;
///     let uni = h3.clone();
///     tokio::spawn(async move {
///         let _ = uni.drive_uni_streams().await;
///     });
///
///     let mut stream = h3.open_request_stream().await?;
///     stream
///         .send_request(
///             &[(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"example.com"), (b":path", b"/")],
///             true,
///         )
///         .await?;
///     while let Some(frame) = stream.recv_frame().await? {
///         if let QuinnH3StreamFrame::ResponseHeaders(resp) = frame {
///             return Ok(resp.status);
///         }
///     }
///     Err(QuinnH3Error::ClosedStream)
/// }
/// ```
#[derive(Clone)]
pub struct QuinnH3Connection {
    shared: Arc<QuinnH3Shared>,
}

impl fmt::Debug for QuinnH3Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let h3 = self.shared.lock_h3();
        f.debug_struct("QuinnH3Connection")
            .field("role", &h3.role())
            .field("peer_settings_received", &h3.peer_settings_received())
            .field("active_streams", &h3.active_stream_count())
            .field("remote_address", &self.shared.quic.remote_address())
            .finish_non_exhaustive()
    }
}

impl QuinnH3Connection {
    /// Wraps an established server-side [`quinn::Connection`] and validates the negotiated `h3` ALPN.
    pub fn new_server(conn: quinn::Connection, config: H3Config) -> Result<Self, QuinnH3Error> {
        Self::with_seed(conn, config, H3Role::Server, crate::default_hash_seed())
    }
    /// Wraps an established client-side [`quinn::Connection`] and validates the negotiated `h3` ALPN.
    pub fn new_client(conn: quinn::Connection, config: H3Config) -> Result<Self, QuinnH3Error> {
        Self::with_seed(conn, config, H3Role::Client, crate::default_hash_seed())
    }
    fn validate_conn_alpn(conn: &quinn::Connection, h3: &mut H3Connection, require_hs: bool, confirm: bool) -> Result<(), QuinnH3Error> {
        let close_err = |code: H3ErrorCode, msg: &[u8], err: H3Error| {
            conn.close(QuinnH3Shared::varint(code.as_u64()), msg);
            Err(QuinnH3Error::H3(err))
        };
        if !h3.lifecycle().alpn_h3_negotiated() {
            if let Some(hs) = conn.handshake_data() {
                let Some(alpn) = crate::transport::extract_alpn_common(&*hs) else {
                    return close_err(H3ErrorCode::GeneralProtocolError, b"missing h3 ALPN", H3Error::InvalidAlpn);
                };
                if let Err(err) = h3.lifecycle_mut().on_handshake_alpn(alpn) {
                    return close_err(err.h3_error_code(), b"invalid ALPN", err);
                }
            } else if require_hs {
                return close_err(H3ErrorCode::GeneralProtocolError, b"missing handshake data", H3Error::InvalidAlpn);
            }
        }
        if confirm
            && !h3.lifecycle().handshake_confirmed()
            && let Err(err) = h3.lifecycle_mut().confirm_handshake()
        {
            return close_err(err.h3_error_code(), b"handshake error", err);
        }
        Ok(())
    }
    /// Wraps an established [`quinn::Connection`] with explicit [`H3Role`] and HashDoS `seed`.
    pub fn with_seed(conn: quinn::Connection, config: H3Config, role: H3Role, seed: u64) -> Result<Self, QuinnH3Error> {
        let mut h3 = H3Connection::with_seed(config.with_role(role), seed);
        Self::validate_conn_alpn(&conn, &mut h3, true, true)?;
        Ok(Self::from_parts(conn, h3))
    }
    /// Wraps a [`quinn::Connection`] and a caller-constructed [`H3Connection`] without re-running ALPN validation.
    pub fn from_parts(conn: quinn::Connection, h3: H3Connection) -> Self {
        Self::from_parts_inner(conn, h3, false)
    }
    fn from_parts_inner(conn: quinn::Connection, h3: H3Connection, in_0rtt: bool) -> Self {
        let wt_cap = h3.config().wt_max_buffered_streams.clamp(16, 1024);
        let bidi_cap = (h3.config().max_concurrent_streams as usize).clamp(64, 1024);
        let (h3_bidi_tx, h3_bidi_rx) = mpsc::channel(bidi_cap);
        Self {
            shared: Arc::new(QuinnH3Shared {
                quic: conn,
                h3: Mutex::new(h3),
                local_control: AsyncMutex::new(None),
                local_qpack_encoder: AsyncMutex::new(CriticalSendStream::default()),
                local_qpack_decoder: AsyncMutex::new(CriticalSendStream::default()),
                qpack_unblock: Mutex::new(QpackUnblockState::default()),
                wt_demux: Mutex::new(WtSessionDemux::new(wt_cap)),
                wt_uni_any_notify: Notify::new(),
                wt_bidi_any_notify: Notify::new(),
                bidi_demux_started: AtomicBool::new(false),
                h3_bidi_tx,
                h3_bidi_rx: AsyncMutex::new(h3_bidi_rx),
                wt_fc_pending: Mutex::new(HashMap::new()),
                wt_max_data_notify: Notify::new(),
                wt_peer_fc_notify: Notify::new(),
                wt_session_notify: Notify::new(),
                in_0rtt: AtomicBool::new(in_0rtt),
            }),
        }
    }
    /// Wraps a `0-RTT` [`quinn::Connection`] with explicit [`H3Role`] and HashDoS `seed`, enforcing RFC 8470 [`crate::ZeroRttPolicy`].
    pub fn from_0rtt(conn: quinn::Connection, config: H3Config, role: H3Role, seed: u64) -> Result<Self, QuinnH3Error> {
        let mut h3 = H3Connection::with_seed(config.with_role(role), seed);
        Self::validate_conn_alpn(&conn, &mut h3, false, false)?;
        if let Err(err) = h3.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }) {
            conn.close(QuinnH3Shared::varint(err.h3_error_code().as_u64()), b"0-RTT rejected");
            return Err(QuinnH3Error::H3(err));
        }
        Ok(Self::from_parts_inner(conn, h3, true))
    }
    async fn init_0rtt(connecting: quinn::Connecting, config: H3Config, role: H3Role) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> {
        let seed = crate::default_hash_seed();
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => Ok((Self::from_0rtt(conn, config, role, seed)?, Some(accepted))),
            Err(connecting) => Ok((Self::with_seed(connecting.await?, config, role, seed)?, None)),
        }
    }
    /// Accepts an incoming server [`quinn::Connecting`] with `0-RTT` early-data support if available, falling back to `1-RTT`.
    pub async fn accept_0rtt(connecting: quinn::Connecting, config: H3Config) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> {
        Self::init_0rtt(connecting, config, H3Role::Server).await
    }
    /// Establishes a client [`quinn::Connecting`] with `0-RTT` early-data support if available, falling back to `1-RTT`.
    pub async fn connect_0rtt(connecting: quinn::Connecting, config: H3Config) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> {
        Self::init_0rtt(connecting, config, H3Role::Client).await
    }
    /// Confirms a `0-RTT` connection's TLS 1.3 handshake once [`quinn::ZeroRttAccepted`] completes, validating `h3` ALPN and advancing to `1-RTT`.
    pub fn confirm_0rtt(&self) -> Result<(), QuinnH3Error> {
        let mut h3 = self.shared.lock_h3();
        if !self.shared.in_0rtt.load(Ordering::Acquire) {
            return Ok(());
        }
        Self::validate_conn_alpn(&self.shared.quic, &mut h3, true, true)?;
        self.shared.in_0rtt.store(false, Ordering::Release);
        Ok(())
    }
    /// Completes a `0-RTT` connection once [`quinn::ZeroRttAccepted`] resolves to `accepted`.
    ///
    /// When `accepted` is `true`, validates ALPN and advances to `1-RTT`. When `accepted` is `false`
    /// (server rejected `0-RTT` early data and fell back to `1-RTT`), resets local critical stream slots
    /// and QPACK state and cleanly reopens the local Control (`SETTINGS`), QPACK encoder, and QPACK decoder streams.
    pub async fn complete_0rtt(&self, accepted: bool) -> Result<(), QuinnH3Error> {
        if accepted {
            return self.confirm_0rtt();
        }
        {
            let mut h3 = self.shared.lock_h3();
            Self::validate_conn_alpn(&self.shared.quic, &mut h3, true, true)?;
            h3.reset_local_critical_for_0rtt_rejection();
            self.shared.in_0rtt.store(false, Ordering::Release);
        }
        *self.shared.local_control.lock().await = None;
        *self.shared.local_qpack_encoder.lock().await = CriticalSendStream::default();
        *self.shared.local_qpack_decoder.lock().await = CriticalSendStream::default();
        let _ = self.open_control_streams().await?;
        Ok(())
    }
    quinn_fwd! {
        @ref
        "Returns `true` if this connection is still operating in `0-RTT` early data prior to `1-RTT` handshake confirmation." => is_in_early_data(s) -> bool = s.shared.in_0rtt.load(Ordering::Acquire);
        "Returns a reference to the underlying [`quinn::Connection`]." => quic_connection(s) -> &quinn::Connection = &s.shared.quic;
        "Returns the endpoint [`H3Role`] (`Server` or `Client`)." => role(s) -> H3Role = s.shared.lock_h3().role();
        "Returns a snapshot of connection-level HTTP/3 counters and telemetry." => stats(s) -> H3ConnectionStats = s.shared.lock_h3().stats();
        "Returns the peer's advertised HTTP/3 [`PeerSettings`]." => peer_settings(s) -> PeerSettings = s.shared.lock_h3().peer_settings();
        "Returns `true` once the peer's initial `SETTINGS` frame has been validated." => peer_settings_received(s) -> bool = s.shared.lock_h3().peer_settings_received();
        "Returns the last `GOAWAY` stream/push ID received from the peer, if any." => peer_goaway_id(s) -> Option<u64> = s.shared.lock_h3().peer_goaway_id();
        "Returns the maximum QUIC datagram payload size reported by `quinn`, if datagrams are enabled." => max_datagram_size(s) -> Option<usize> = s.shared.quic.max_datagram_size();
        "Returns the effective RFC 9218 [`H3Priority`] for bidirectional request `stream_id`." => stream_priority(s, stream_id: u64) -> H3Priority = s.shared.lock_h3().stream_priority(stream_id);
        "Returns the effective RFC 9218 [`H3Priority`] for server `push_id`." => push_priority(s, push_id: u64) -> H3Priority = s.shared.lock_h3().push_priority(push_id);
        "Sets or overrides the RFC 9218 [`H3Priority`] tracked for bidirectional request `stream_id`." => set_stream_priority(s, stream_id: u64, priority: H3Priority) -> () = s.shared.lock_h3().set_stream_priority(stream_id, priority);
        "Evaluates a decoded [`QuinnH3RequestHeaders`] against an RFC 8470 [`EarlyDataPolicy`]." => evaluate_early_data(_s, req: &QuinnH3RequestHeaders, received_in_early_data: bool, policy: &EarlyDataPolicy) -> EarlyDataDecision = req.evaluate_early_data(received_in_early_data, policy);
        "Immediately closes the underlying QUIC connection with an RFC 9114 [`H3ErrorCode`] and reason phrase." => close(s, code: H3ErrorCode, reason: &[u8]) -> () = s.shared.close_with_h3_code(code, reason);
    }
    quinn_fwd! {
        @aref
        "Drives the peer's HTTP/3 Control unidirectional stream until connection close or protocol error.\n\nPer RFC 9114 §6.2.1, if the peer closes the Control stream with `FIN`, this method closes the QUIC connection with [`H3ErrorCode::ClosedCriticalStream`] and returns `Err(QuinnH3Error::H3(H3Error::ClosedCriticalStream))`." => drive_control_stream(s, stream_id: u64, recv: quinn::RecvStream, buf: Vec<u8>) -> Result<(), QuinnH3Error> = s.drive_critical_uni_stream(CriticalUniKind::Control, stream_id, recv, buf).await;
        "Drives the peer's QPACK encoder unidirectional stream until connection close or protocol error." => drive_qpack_encoder_stream(s, stream_id: u64, recv: quinn::RecvStream, buf: Vec<u8>) -> Result<(), QuinnH3Error> = s.drive_critical_uni_stream(CriticalUniKind::QpackEncoder, stream_id, recv, buf).await;
        "Drives the peer's QPACK decoder unidirectional stream until connection close or protocol error." => drive_qpack_decoder_stream(s, stream_id: u64, recv: quinn::RecvStream, buf: Vec<u8>) -> Result<(), QuinnH3Error> = s.drive_critical_uni_stream(CriticalUniKind::QpackDecoder, stream_id, recv, buf).await;
        "Sends a `GOAWAY` frame with explicit `id` on the local Control stream." => send_goaway(s, id: u64) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_goaway(id, buf).map(|_| ())).await;
        "Sends the RFC 9114 §5.2 Phase-1 graceful `GOAWAY` frame (maximum stream/push ID) on the local Control stream." => begin_graceful_shutdown(s) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_graceful_goaway_initial(buf).map(|_| ())).await;
        "Sends the RFC 9114 §5.2 Phase-2 final graceful `GOAWAY` frame on the local Control stream." => finish_graceful_shutdown(s) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_graceful_goaway_final(buf).map(|_| ())).await;
        "Sends an RFC 9218 `PRIORITY_UPDATE` frame on the local Control stream." => send_priority_update(s, is_push: bool, element_id: u64, priority_field_value: &[u8]) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_priority_update(is_push, element_id, priority_field_value, buf).map(|_| ())).await;
        "Sends an RFC 9412 `ORIGIN` frame on the local Control stream." => send_origin(s, origins: &[&[u8]]) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_origin(origins, buf).map(|_| ())).await;
        "Waits for the underlying QUIC connection to close and returns the close reason." => closed(s) -> quinn::ConnectionError = s.shared.quic.closed().await;
    }
    async fn open_qpack_uni_stream(&self, kind: UniStreamType, slot: &AsyncMutex<CriticalSendStream>, extra: Option<Vec<u8>>) -> Result<(), QuinnH3Error> {
        let mut hdr = Vec::with_capacity(2);
        kind.encode(&mut hdr)?;
        let mut stream = self.shared.quic.open_uni().await?;
        stream.write_all(&hdr).await?;
        let mut guard = slot.lock().await;
        let mut pending = core::mem::take(&mut guard.pending);
        if let Some(extra) = extra {
            pending.extend_from_slice(&extra);
        }
        if !pending.is_empty() {
            stream.write_all(&pending).await?;
        }
        guard.stream = Some(stream);
        Ok(())
    }
    /// Opens the local HTTP/3 Control unidirectional stream (sending initial `SETTINGS`) and
    /// local QPACK encoder/decoder unidirectional streams, returning the local Control stream ID.
    pub async fn open_control_streams(&self) -> Result<u64, QuinnH3Error> {
        let ctrl_bytes = {
            let h3 = self.shared.lock_h3();
            let mut buf = Vec::with_capacity(64);
            h3.encode_local_control_stream(&mut buf)?;
            buf
        };
        let mut ctrl_stream = self.shared.quic.open_uni().await?;
        let ctrl_id = u64::from(ctrl_stream.id());
        ctrl_stream.write_all(&ctrl_bytes).await?;
        *self.shared.local_control.lock().await = Some(ctrl_stream);
        self.open_qpack_uni_stream(UniStreamType::QpackEncoder, &self.shared.local_qpack_encoder, None).await?;
        let dec_extra = self.shared.lock_h3().take_decoder_stream_bytes();
        self.open_qpack_uni_stream(UniStreamType::QpackDecoder, &self.shared.local_qpack_decoder, (!dec_extra.is_empty()).then_some(dec_extra)).await?;
        Ok(ctrl_id)
    }
    /// Accepts a peer-initiated unidirectional stream, reads its RFC 9114 stream type varint,
    /// and classifies it into a [`QuinnH3UniStream`].
    pub async fn accept_uni(&self) -> Result<QuinnH3UniStream, QuinnH3Error> {
        let recv = self.shared.quic.accept_uni().await?;
        match self.classify_uni_stream(recv, None).await? {
            Some(stream) => Ok(stream),
            None => Err(QuinnH3Error::ClosedStream),
        }
    }
    async fn classify_uni_stream(&self, mut recv: quinn::RecvStream, timeout: Option<Duration>) -> Result<Option<QuinnH3UniStream>, QuinnH3Error> {
        let stream_id = u64::from(recv.id());
        let mut buf = Vec::with_capacity(16);
        let mut tmp = vec![0u8; UNI_TYPE_READ_BUF_SIZE].into_boxed_slice();
        let (uni_type, consumed) = loop {
            if !buf.is_empty() {
                let res = self.shared.lock_h3().open_uni_stream(stream_id, &buf);
                match res {
                    Ok(parsed) => break parsed,
                    Err(H3Error::Incomplete) => {}
                    Err(err) => return Err(self.shared.propagate_conn_error(err)),
                }
            }
            let read_res = match timeout {
                Some(limit) => match tokio::time::timeout(limit, recv.read(&mut tmp)).await {
                    Ok(res) => res,
                    Err(_) => {
                        let _ = recv.stop(QuinnH3Shared::varint(H3ErrorCode::NoError.as_u64()));
                        return Ok(None);
                    }
                },
                None => recv.read(&mut tmp).await,
            };
            match read_res {
                Ok(Some(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
                Ok(Some(_)) => {}
                Ok(None) => {
                    if buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(self.shared.propagate_conn_error(H3Error::FrameError));
                }
                Err(quinn::ReadError::Reset(_)) => return Ok(None),
                Err(quinn::ReadError::ConnectionLost(e)) => return Err(QuinnH3Error::Connection(e)),
                Err(err) => return Err(QuinnH3Error::Read(err)),
            }
        };
        let buffered = buf.split_off(consumed);
        Ok(Some(match uni_type {
            UniStreamType::Control => QuinnH3UniStream::Control { stream_id, recv, buffered },
            UniStreamType::QpackEncoder => QuinnH3UniStream::QpackEncoder { stream_id, recv, buffered },
            UniStreamType::QpackDecoder => QuinnH3UniStream::QpackDecoder { stream_id, recv, buffered },
            UniStreamType::Push => QuinnH3UniStream::Push { stream_id, recv, buffered },
            UniStreamType::WebTransport => QuinnH3UniStream::WebTransport { stream_id, recv, buffered },
            UniStreamType::Unknown(stream_type) => QuinnH3UniStream::ExtensionOrUnknown { stream_id, stream_type, recv, buffered },
        }))
    }
    async fn drive_critical_uni_stream(&self, kind: CriticalUniKind, stream_id: u64, mut recv: quinn::RecvStream, buffered: Vec<u8>) -> Result<(), QuinnH3Error> {
        let (max_buf, chunk_size, overflow_err) = match kind {
            CriticalUniKind::Control => (self.shared.lock_h3().config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD), CONTROL_READ_CHUNK_SIZE, H3Error::FrameTooLarge),
            CriticalUniKind::QpackEncoder => {
                (self.shared.lock_h3().config().qpack_max_table_capacity.max(4096).saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD), CONTROL_READ_CHUNK_SIZE, H3Error::QpackEncoderStreamError)
            }
            CriticalUniKind::QpackDecoder => (4096, QPACK_DECODER_READ_CHUNK_SIZE, H3Error::QpackDecoderStreamError),
        };
        let _qpack_enc_guard = matches!(kind, CriticalUniKind::QpackEncoder).then(|| QpackEncoderExitGuard(&self.shared));
        let (mut buf, mut tmp) = (cursor_from_vec_offset(buffered, 0), vec![0u8; chunk_size].into_boxed_slice());
        loop {
            if !buf.is_empty() {
                let consumed_res = match kind {
                    CriticalUniKind::Control => {
                        let mut res = Ok(0);
                        while !buf.is_empty() {
                            match self.shared.lock_h3().feed_control_frame(buf.as_slice()).map(|(_, n)| n) {
                                Ok(n) => buf.consume(n),
                                Err(H3Error::Incomplete) => break,
                                Err(err) => {
                                    res = Err(err);
                                    break;
                                }
                            }
                        }
                        res
                    }
                    CriticalUniKind::QpackEncoder => {
                        let (res, unblocked, conn_err) = {
                            let mut h3 = self.shared.lock_h3();
                            let res = h3.feed_qpack_encoder_stream(buf.as_slice());
                            let (mut unblocked, mut conn_err) = (Vec::new(), None);
                            if res.is_ok() {
                                while let Some((bsid, ev_res)) = h3.poll_unblocked_with_stream() {
                                    match ev_res {
                                        Ok(ev) => {
                                            if let Some(frame) = map_h3_event(ev, &h3) {
                                                unblocked.push((bsid, Ok(frame)));
                                            }
                                        }
                                        Err(err) if err.is_connection_error() => {
                                            conn_err = Some(err);
                                            break;
                                        }
                                        Err(err) => unblocked.push((bsid, Err(err))),
                                    }
                                }
                                h3.emit_qpack_insert_count_increment();
                            }
                            (res, unblocked, conn_err)
                        };
                        if let Ok(n) = res
                            && n > 0
                        {
                            buf.consume(n);
                        }
                        self.shared.deliver_unblocked_frames(unblocked);
                        self.shared.flush_qpack_decoder().await?;
                        if let Some(err) = conn_err {
                            return Err(self.shared.propagate_conn_error(err));
                        }
                        res.map(|_| 0)
                    }
                    CriticalUniKind::QpackDecoder => self.shared.lock_h3().feed_qpack_decoder_stream(buf.as_slice()),
                };
                match consumed_res {
                    Ok(n) if n > 0 => buf.consume(n),
                    Ok(_) | Err(H3Error::Incomplete) => {}
                    Err(err) => return Err(self.shared.propagate_conn_error(err)),
                }
            }
            if buf.len() > max_buf {
                return Err(self.shared.propagate_conn_error(overflow_err));
            }
            match recv.read(&mut tmp).await {
                Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(None) => {
                    let close_res = self.shared.lock_h3().close_uni_stream(stream_id);
                    return close_res.map_err(|err| self.shared.propagate_conn_error(err));
                }
                Err(quinn::ReadError::ConnectionLost(e)) => return Err(QuinnH3Error::Connection(e)),
                Err(quinn::ReadError::Reset(_)) => {
                    let err = self.shared.lock_h3().close_uni_stream(stream_id).err().unwrap_or(H3Error::ClosedCriticalStream);
                    return Err(self.shared.propagate_conn_error(err));
                }
                Err(err) => return Err(QuinnH3Error::Read(err)),
            }
        }
    }
    async fn read_varint_with_timeout(recv: &mut quinn::RecvStream, buf: &mut Vec<u8>) -> Result<(u64, usize), H3Error> {
        let mut tmp = [0u8; 16];
        loop {
            if !buf.is_empty() {
                match decode_varint(buf) {
                    Ok(v) => return Ok(v),
                    Err(H3Error::Incomplete) if buf.len() < 8 => {}
                    Err(err) => return Err(err),
                }
            }
            match tokio::time::timeout(UNI_TYPE_READ_TIMEOUT, recv.read(&mut tmp)).await {
                Ok(Ok(Some(n))) => buf.extend_from_slice(&tmp[..n]),
                Ok(Ok(None)) | Err(_) => return Err(H3Error::Incomplete),
                Ok(Err(_)) => return Err(H3Error::StreamCreationError),
            }
        }
    }
    fn drive_uni_stop_and_release(&self, stream_id: u64, recv: &mut quinn::RecvStream, code: H3ErrorCode, close_uni: bool) {
        let _ = recv.stop(QuinnH3Shared::varint(code.as_u64()));
        let mut h3 = self.shared.lock_h3();
        if close_uni {
            let _ = h3.close_uni_stream(stream_id);
        }
        h3.release_uni_stream_state(stream_id);
    }
    /// Continuously accepts peer unidirectional streams and spawns background tasks to classify and drive
    /// the peer's Control, QPACK encoder, and QPACK decoder streams until the connection closes.
    ///
    /// Incoming stream type varint reads execute concurrently under a bounded concurrency cap with an idle
    /// read timeout so stalled peer streams cannot head-of-line block critical streams. Per RFC 9114 §6.2,
    /// unknown/GREASE unidirectional streams are stopped cleanly with `H3_NO_ERROR`, and per-stream resets
    /// or empty closes before a stream type varint are treated as non-fatal per-stream events.
    pub async fn drive_uni_streams(&self) -> Result<(), QuinnH3Error> {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UNI_CLASSIFIERS));
        loop {
            let recv = match self.shared.quic.accept_uni().await {
                Ok(recv) => recv,
                Err(quinn::ConnectionError::ApplicationClosed(_) | quinn::ConnectionError::LocallyClosed) => return Ok(()),
                Err(err) => return Err(QuinnH3Error::Connection(err)),
            };
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                return Ok(());
            };
            let conn = self.clone();
            tokio::spawn(async move {
                match conn.classify_uni_stream(recv, Some(UNI_TYPE_READ_TIMEOUT)).await {
                    Ok(Some(QuinnH3UniStream::Control { stream_id, recv, buffered })) => {
                        drop(permit);
                        let _ = conn.drive_critical_uni_stream(CriticalUniKind::Control, stream_id, recv, buffered).await;
                    }
                    Ok(Some(QuinnH3UniStream::QpackEncoder { stream_id, recv, buffered })) => {
                        drop(permit);
                        let _ = conn.drive_critical_uni_stream(CriticalUniKind::QpackEncoder, stream_id, recv, buffered).await;
                    }
                    Ok(Some(QuinnH3UniStream::QpackDecoder { stream_id, recv, buffered })) => {
                        drop(permit);
                        let _ = conn.drive_critical_uni_stream(CriticalUniKind::QpackDecoder, stream_id, recv, buffered).await;
                    }
                    Ok(Some(QuinnH3UniStream::ExtensionOrUnknown { stream_id, mut recv, .. })) => conn.drive_uni_stop_and_release(stream_id, &mut recv, H3ErrorCode::NoError, false),
                    Ok(Some(QuinnH3UniStream::Push { stream_id, mut recv, .. })) => conn.drive_uni_stop_and_release(stream_id, &mut recv, H3ErrorCode::RequestRejected, false),
                    Ok(Some(QuinnH3UniStream::WebTransport { stream_id, mut recv, mut buffered })) => {
                        let bound = match Self::read_varint_with_timeout(&mut recv, &mut buffered).await {
                            Ok((sid, used)) => conn.shared.bind_wt_stream_with_wait(stream_id, sid, true).await.map(|()| (sid, used)),
                            Err(err) => Err(err),
                        };
                        match bound {
                            Ok((session_id, used)) => {
                                let wt_stream = QuinnH3WebTransportUniStream::new(Arc::clone(&conn.shared), stream_id, session_id, recv, cursor_from_vec_offset(buffered, used));
                                conn.shared.enqueue_wt_uni(wt_stream);
                            }
                            Err(err) => conn.drive_uni_stop_and_release(stream_id, &mut recv, if err == H3Error::Incomplete { H3ErrorCode::RequestRejected } else { err.h3_error_code() }, true),
                        }
                    }
                    Ok(None) | Err(_) => {}
                }
            });
        }
    }
    fn ensure_bidi_demuxer(&self) {
        if self.shared.bidi_demux_started.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            let conn = self.clone();
            tokio::spawn(async move {
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UNI_CLASSIFIERS));
                while let Ok((send, recv)) = conn.shared.quic.accept_bi().await {
                    let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                        break;
                    };
                    let c = conn.clone();
                    tokio::spawn(async move {
                        c.classify_and_dispatch_bidi(send, recv).await;
                        drop(permit);
                    });
                }
            });
        }
    }
    fn dispatch_h3_bidi(&self, h3_stream: QuinnH3BidiStream) {
        if let Err(mpsc::error::TrySendError::Full(mut rejected) | mpsc::error::TrySendError::Closed(mut rejected)) = self.shared.h3_bidi_tx.try_send(h3_stream) {
            let _ = rejected.reset(H3ErrorCode::RequestRejected);
            let _ = rejected.stop(H3ErrorCode::RequestRejected);
        }
    }
    async fn classify_and_dispatch_bidi(&self, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
        if !self.shared.lock_h3().local_enable_webtransport() {
            self.dispatch_h3_bidi(QuinnH3BidiStream::new(Arc::clone(&self.shared), send, recv));
            return;
        }
        let (stream_id, mut buf, mut tmp, mut eof) = (u64::from(recv.id()), Vec::with_capacity(64), [0u8; 512], false);
        let mut is_wt = false;
        let wt_parsed = loop {
            if !buf.is_empty() {
                if !is_wt {
                    match decode_varint(&buf) {
                        Ok((BIDI_STREAM_WEBTRANSPORT, _)) => is_wt = true,
                        Ok(_) => break None,
                        Err(H3Error::Incomplete) if !eof && buf.len() < 8 => {}
                        Err(_) => break None,
                    }
                }
                if is_wt {
                    match decode_webtransport_bidi_header(&buf) {
                        Ok(v) => break Some(Ok(v)),
                        Err(H3Error::Incomplete) if !eof && buf.len() < 16 => {}
                        Err(err) => break Some(Err(err)),
                    }
                }
            }
            match read_bidi_prefix_chunk(&mut recv, &mut buf, &mut tmp).await {
                Ok(false) => {}
                Ok(true) => {
                    eof = true;
                    if is_wt {
                        break Some(Err(H3Error::Incomplete));
                    }
                    break None;
                }
                Err(()) => {
                    abort_bidi_pair(&mut send, &mut recv, H3ErrorCode::RequestRejected);
                    return;
                }
            }
        };
        if let Some(parsed) = wt_parsed {
            match parsed {
                Ok((session_id, used)) => {
                    if let Err(err) = self.shared.bind_wt_stream_with_wait(stream_id, session_id, false).await {
                        abort_bidi_pair(&mut send, &mut recv, err.h3_error_code());
                        return;
                    }
                    let wt_stream = QuinnH3WebTransportBidiStream::new(Arc::clone(&self.shared), stream_id, session_id, send, recv, cursor_from_vec_offset(buf, used), eof);
                    self.shared.enqueue_wt_bidi(wt_stream);
                }
                Err(err) => abort_bidi_pair(&mut send, &mut recv, err.h3_error_code()),
            }
            return;
        }
        self.dispatch_h3_bidi(QuinnH3BidiStream::with_buffered(Arc::clone(&self.shared), send, recv, cursor_from_vec_offset(buf, 0), eof));
    }
    /// Accepts an incoming peer-initiated bidirectional HTTP/3 request stream, using a zero-spawn
    /// direct `quinn::Connection::accept_bi` fast path when WebTransport is disabled and demuxing
    /// concurrently from WebTransport bidirectional streams when enabled.
    pub async fn accept_request_stream(&self) -> Result<QuinnH3BidiStream, QuinnH3Error> {
        if !self.shared.bidi_demux_started.load(Ordering::Acquire) && !self.shared.lock_h3().local_enable_webtransport() {
            let (send, recv) = self.shared.quic.accept_bi().await?;
            return Ok(QuinnH3BidiStream::new(Arc::clone(&self.shared), send, recv));
        }
        self.accept_demuxed_bidi(&self.shared.h3_bidi_rx).await
    }
    async fn accept_demuxed_bidi<T>(&self, rx: &AsyncMutex<mpsc::Receiver<T>>) -> Result<T, QuinnH3Error> {
        self.ensure_bidi_demuxer();
        let mut guard = rx.lock().await;
        if let Ok(stream) = guard.try_recv() {
            return Ok(stream);
        }
        tokio::select! {
            stream = guard.recv() => stream.ok_or(QuinnH3Error::ClosedStream),
            conn_err = self.shared.quic.closed() => Err(QuinnH3Error::Connection(conn_err)),
        }
    }
    /// Accepts the next incoming peer-initiated WebTransport unidirectional stream belonging to `session_id`,
    /// isolated from other sessions on the same QUIC connection.
    pub async fn accept_webtransport_uni_for_session(&self, session_id: u64) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> {
        let rx = {
            let mut demux = QuinnH3Shared::lock_mutex(&self.shared.wt_demux);
            if let Some(q) = demux.uni.get(&session_id) {
                Arc::clone(&q.rx)
            } else if demux.closed || self.shared.lock_h3().is_webtransport_session_closed(session_id) {
                return Ok(None);
            } else {
                let cap = demux.wt_cap;
                Arc::clone(&demux.uni.entry(session_id).or_insert_with(|| WtSessionQueue::new(cap)).rx)
            }
        };
        let mut guard = rx.lock().await;
        if let Ok(stream) = guard.try_recv() {
            return Ok(Some(stream));
        }
        tokio::select! {
            stream = guard.recv() => Ok(stream),
            _ = self.shared.quic.closed() => Ok(None),
        }
    }
    /// Accepts the next incoming peer-initiated WebTransport bidirectional stream belonging to `session_id`,
    /// isolated from other sessions on the same QUIC connection.
    pub async fn accept_webtransport_bidi_for_session(&self, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> {
        self.ensure_bidi_demuxer();
        let rx = {
            let mut demux = QuinnH3Shared::lock_mutex(&self.shared.wt_demux);
            if let Some(q) = demux.bidi.get(&session_id) {
                Arc::clone(&q.rx)
            } else if demux.closed || self.shared.lock_h3().is_webtransport_session_closed(session_id) {
                return Err(QuinnH3Error::ClosedStream);
            } else {
                let cap = demux.wt_cap;
                Arc::clone(&demux.bidi.entry(session_id).or_insert_with(|| WtSessionQueue::new(cap)).rx)
            }
        };
        let mut guard = rx.lock().await;
        if let Ok(stream) = guard.try_recv() {
            return Ok(stream);
        }
        tokio::select! {
            stream = guard.recv() => stream.ok_or(QuinnH3Error::ClosedStream),
            conn_err = self.shared.quic.closed() => Err(QuinnH3Error::Connection(conn_err)),
        }
    }
    /// Accepts the next incoming peer-initiated WebTransport unidirectional stream across active sessions using round-robin polling.
    pub async fn accept_webtransport_uni(&self) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> {
        loop {
            let notified = self.shared.wt_uni_any_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let rxs: Vec<Arc<AsyncMutex<mpsc::Receiver<QuinnH3WebTransportUniStream>>>> = {
                let mut demux = QuinnH3Shared::lock_mutex(&self.shared.wt_demux);
                if demux.closed && demux.uni.is_empty() {
                    return Ok(None);
                }
                let mut list: Vec<_> = demux.uni.values().map(|q| Arc::clone(&q.rx)).collect();
                if !list.is_empty() {
                    let start = demux.uni_rr % list.len();
                    list.rotate_left(start);
                    demux.uni_rr = demux.uni_rr.wrapping_add(1);
                }
                list
            };
            for rx in rxs {
                if let Ok(mut guard) = rx.try_lock()
                    && let Ok(stream) = guard.try_recv()
                {
                    return Ok(Some(stream));
                }
            }
            tokio::select! {
                () = notified => {}
                _ = self.shared.quic.closed() => return Ok(None),
            }
        }
    }
    /// Accepts the next incoming peer-initiated WebTransport bidirectional stream across active sessions using round-robin polling.
    pub async fn accept_webtransport_bidi(&self) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> {
        self.ensure_bidi_demuxer();
        loop {
            let notified = self.shared.wt_bidi_any_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let rxs: Vec<Arc<AsyncMutex<mpsc::Receiver<QuinnH3WebTransportBidiStream>>>> = {
                let mut demux = QuinnH3Shared::lock_mutex(&self.shared.wt_demux);
                if demux.closed && demux.bidi.is_empty() {
                    return Err(QuinnH3Error::ClosedStream);
                }
                let mut list: Vec<_> = demux.bidi.values().map(|q| Arc::clone(&q.rx)).collect();
                if !list.is_empty() {
                    let start = demux.bidi_rr % list.len();
                    list.rotate_left(start);
                    demux.bidi_rr = demux.bidi_rr.wrapping_add(1);
                }
                list
            };
            for rx in rxs {
                if let Ok(mut guard) = rx.try_lock()
                    && let Ok(stream) = guard.try_recv()
                {
                    return Ok(stream);
                }
            }
            tokio::select! {
                () = notified => {}
                conn_err = self.shared.quic.closed() => return Err(QuinnH3Error::Connection(conn_err)),
            }
        }
    }
    fn precheck_wt_open(&self, session_id: u64, metric: WtFcMetric) -> Result<(), QuinnH3Error> {
        let h3 = self.shared.lock_h3();
        if !h3.is_webtransport_session(session_id) {
            return Err(QuinnH3Error::H3(H3Error::RequestRejected));
        }
        h3.check_wt_peer_fc(session_id, metric, 1)?;
        Ok(())
    }
    async fn wait_wt_stream_credit(&self, session_id: u64, metric: WtFcMetric) -> Result<(), QuinnH3Error> {
        loop {
            let notified = self.shared.wt_peer_fc_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let ready = {
                let h3 = self.shared.lock_h3();
                if !h3.is_webtransport_session(session_id) {
                    return Err(QuinnH3Error::H3(H3Error::RequestRejected));
                }
                h3.wt_peer_available_fc(session_id, metric).is_none_or(|avail| avail > 0)
            };
            if ready {
                return Ok(());
            }
            tokio::select! {
                () = notified => {}
                conn_err = self.shared.quic.closed() => return Err(QuinnH3Error::Connection(conn_err)),
            }
        }
    }
    fn wt_local_stream_id(&self, idx: u64, is_uni: bool) -> Result<u64, QuinnH3Error> {
        let low = u64::from(self.role() != H3Role::Client) | (u64::from(is_uni) << 1);
        idx.checked_mul(4).and_then(|v| v.checked_add(low)).ok_or(QuinnH3Error::H3(H3Error::IdError))
    }
    /// Opens a new client-initiated bidirectional HTTP/3 request stream.
    pub async fn open_request_stream(&self) -> Result<QuinnH3BidiStream, QuinnH3Error> {
        let (send, recv) = self.shared.quic.open_bi().await?;
        Ok(QuinnH3BidiStream::new(Arc::clone(&self.shared), send, recv))
    }
    async fn init_wt_outbound_stream(&self, session_id: u64, is_uni: bool, wait_fc: bool, send: &mut quinn::SendStream, mut recv: Option<&mut quinn::RecvStream>) -> Result<u64, QuinnH3Error> {
        let stream_id = self.wt_local_stream_id(send.id().index(), is_uni)?;
        let mut hdr = Vec::with_capacity(16);
        let metric = if is_uni {
            encode_webtransport_uni_header(session_id, &mut hdr)?;
            WtFcMetric::Uni
        } else {
            encode_webtransport_bidi_header(session_id, &mut hdr)?;
            WtFcMetric::Bidi
        };
        loop {
            let notified = self.shared.wt_peer_fc_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let err_opt = {
                let mut h3 = self.shared.lock_h3();
                if !h3.is_webtransport_session(session_id) {
                    Some(H3Error::RequestRejected)
                } else if let Err(err) = h3.check_wt_peer_fc(session_id, metric, 1) {
                    Some(err)
                } else {
                    h3.record_wt_peer_fc(session_id, metric, 1);
                    if is_uni {
                        h3.register_wt_out_uni_stream(stream_id, session_id);
                    } else {
                        h3.register_wt_bidi_stream(stream_id, session_id);
                    }
                    None
                }
            };
            match err_opt {
                None => break,
                Some(H3Error::MaxConcurrentStreamsExceeded) if wait_fc => {
                    tokio::select! {
                        () = notified => continue,
                        conn_err = self.shared.quic.closed() => {
                            if let Some(r) = recv.as_deref_mut() {
                                abort_bidi_pair(send, r, H3ErrorCode::RequestCancelled);
                            } else {
                                let _ = send.reset(QuinnH3Shared::varint(H3ErrorCode::RequestCancelled.as_u64()));
                            }
                            return Err(QuinnH3Error::Connection(conn_err));
                        }
                    }
                }
                Some(err) => {
                    if let Some(r) = recv.as_deref_mut() {
                        abort_bidi_pair(send, r, err.h3_error_code());
                    } else {
                        let _ = send.reset(QuinnH3Shared::varint(err.h3_error_code().as_u64()));
                    }
                    return Err(QuinnH3Error::H3(err));
                }
            }
        }
        if let Err(err) = send.write_all(&hdr).await {
            let mut h3 = self.shared.lock_h3();
            if is_uni {
                h3.release_uni_stream_state(stream_id);
            } else {
                h3.release_wt_bidi_stream(stream_id);
            }
            return Err(QuinnH3Error::Write(err));
        }
        Ok(stream_id)
    }
    /// Opens a new locally initiated WebTransport unidirectional stream bound to active `session_id`, waiting asynchronously if peer stream credits are exhausted.
    pub async fn open_webtransport_uni(&self, session_id: u64) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> {
        self.wait_wt_stream_credit(session_id, WtFcMetric::Uni).await?;
        let mut send = self.shared.quic.open_uni().await?;
        let stream_id = self.init_wt_outbound_stream(session_id, true, true, &mut send, None).await?;
        Ok(QuinnH3WebTransportUniSendStream::new(Arc::clone(&self.shared), stream_id, session_id, send))
    }
    /// Attempts to open a new locally initiated WebTransport unidirectional stream without waiting, returning `H3Error::MaxConcurrentStreamsExceeded` immediately if peer stream credits are exhausted.
    pub async fn try_open_webtransport_uni(&self, session_id: u64) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> {
        self.precheck_wt_open(session_id, WtFcMetric::Uni)?;
        let mut send = self.shared.quic.open_uni().await?;
        let stream_id = self.init_wt_outbound_stream(session_id, true, false, &mut send, None).await?;
        Ok(QuinnH3WebTransportUniSendStream::new(Arc::clone(&self.shared), stream_id, session_id, send))
    }
    /// Opens a new locally initiated WebTransport bidirectional stream bound to active `session_id`, waiting asynchronously if peer stream credits are exhausted.
    pub async fn open_webtransport_bidi(&self, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> {
        self.wait_wt_stream_credit(session_id, WtFcMetric::Bidi).await?;
        let (mut send, mut recv) = self.shared.quic.open_bi().await?;
        let stream_id = self.init_wt_outbound_stream(session_id, false, true, &mut send, Some(&mut recv)).await?;
        Ok(QuinnH3WebTransportBidiStream::new(Arc::clone(&self.shared), stream_id, session_id, send, recv, CursorBuf::new(), false))
    }
    /// Attempts to open a new locally initiated WebTransport bidirectional stream without waiting, returning `H3Error::MaxConcurrentStreamsExceeded` immediately if peer stream credits are exhausted.
    pub async fn try_open_webtransport_bidi(&self, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> {
        self.precheck_wt_open(session_id, WtFcMetric::Bidi)?;
        let (mut send, mut recv) = self.shared.quic.open_bi().await?;
        let stream_id = self.init_wt_outbound_stream(session_id, false, false, &mut send, Some(&mut recv)).await?;
        Ok(QuinnH3WebTransportBidiStream::new(Arc::clone(&self.shared), stream_id, session_id, send, recv, CursorBuf::new(), false))
    }
    /// Returns the maximum RFC 9297 HTTP/3 datagram payload size in bytes currently writable for client-initiated bidirectional `stream_id`,
    /// or `None` if datagrams are not negotiated, `stream_id` is invalid, or the peer reports no datagram MTU.
    #[inline]
    pub fn max_datagram_payload_size(&self, stream_id: u64) -> Option<usize> {
        if (stream_id & 0x03) != 0 || stream_id > MAX_VARINT || !self.shared.lock_h3().h3_datagram_enabled() {
            return None;
        }
        h3_max_datagram_payload_size(self.shared.quic.max_datagram_size()?, stream_id)
    }
    /// Encodes and sends an RFC 9297 HTTP/3 datagram associated with client-initiated bidirectional `stream_id`.
    ///
    /// Enforces RFC 9297 `SETTINGS_H3_DATAGRAM` negotiation, active stream/session validation, and
    /// QUIC datagram MTU bounds before allocating the wire buffer.
    pub fn send_datagram(&self, stream_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error> {
        if (stream_id & 0x03) != 0 || stream_id > MAX_VARINT {
            return Err(QuinnH3Error::H3(H3Error::IdError));
        }
        let qid_len = self.shared.lock_h3().validate_outbound_datagram(stream_id, payload.len(), self.shared.quic.max_datagram_size())?;
        let mut wire = Vec::with_capacity(qid_len.saturating_add(payload.len()));
        encode_h3_datagram(stream_id, payload, &mut wire)?;
        self.shared.quic.send_datagram(Bytes::from(wire))?;
        Ok(())
    }
    /// Receives and validates the next RFC 9297 HTTP/3 datagram, returning `(stream_id, payload)`.
    ///
    /// Per RFC 9297 §2.1, datagrams referencing inactive, closed, or unknown request streams are silently
    /// dropped without closing the connection.
    pub async fn recv_datagram(&self) -> Result<(u64, Vec<u8>), QuinnH3Error> {
        {
            let h3 = self.shared.lock_h3();
            if !h3.h3_datagram_enabled() {
                return Err(QuinnH3Error::H3(H3Error::SettingsError));
            }
        }
        loop {
            let raw = self.shared.quic.read_datagram().await?;
            let parsed = {
                let h3 = self.shared.lock_h3();
                if raw.len() > h3.config().max_frame_payload_size {
                    Err(H3Error::FrameTooLarge)
                } else {
                    match h3.feed_datagram(&raw) {
                        Ok(H3Event::Datagram { stream_id, payload }) => Ok(Some((stream_id, payload.to_vec()))),
                        Ok(H3Event::DatagramDropped { .. }) => Ok(None),
                        Ok(_) => Err(H3Error::FrameError),
                        Err(err) => Err(err),
                    }
                }
            };
            match parsed {
                Ok(Some(dg)) => return Ok(dg),
                Ok(None) => continue,
                Err(err) => return Err(self.shared.propagate_conn_error(err)),
            }
        }
    }
    /// Opens a client-initiated MASQUE RFC 9298 `connect-udp` Extended CONNECT stream.
    pub async fn open_connect_udp(&self, authority: &[u8], path: &[u8]) -> Result<QuinnH3BidiStream, QuinnH3Error> {
        let mut stream = self.open_request_stream().await?;
        stream.send_request(&connect_udp_request_headers(authority, path), false).await?;
        Ok(stream)
    }
    /// Opens a client-initiated MASQUE RFC 9484 `connect-ip` Extended CONNECT stream.
    pub async fn open_connect_ip(&self, authority: &[u8], path: &[u8]) -> Result<QuinnH3BidiStream, QuinnH3Error> {
        let mut stream = self.open_request_stream().await?;
        stream.send_request(&connect_ip_request_headers(authority, path), false).await?;
        Ok(stream)
    }
    /// Returns the maximum MASQUE datagram payload size in bytes currently writable for `stream_id` and `context_id`.
    #[inline]
    pub fn max_masque_datagram_payload_size(&self, stream_id: u64, context_id: u64) -> Option<usize> {
        if (stream_id & 0x03) != 0 || stream_id > MAX_VARINT || !self.shared.lock_h3().h3_datagram_enabled() {
            return None;
        }
        masque_max_datagram_payload_size(self.shared.quic.max_datagram_size()?, stream_id, context_id)
    }
    /// Encodes and sends an RFC 9298 / RFC 9484 MASQUE HTTP/3 datagram with `context_id` on client-initiated bidirectional `stream_id`.
    pub fn send_masque_datagram(&self, stream_id: u64, context_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error> {
        if (stream_id & 0x03) != 0 || stream_id > MAX_VARINT {
            return Err(QuinnH3Error::H3(H3Error::IdError));
        }
        let ctx_len = varint_len(context_id).ok_or(H3Error::VarIntOverflow)?;
        let inner_len = ctx_len.checked_add(payload.len()).ok_or(H3Error::FrameTooLarge)?;
        let qid_len = self.shared.lock_h3().validate_outbound_datagram(stream_id, inner_len, self.shared.quic.max_datagram_size())?;
        let mut wire = Vec::with_capacity(qid_len.saturating_add(inner_len));
        encode_h3_masque_datagram(stream_id, context_id, payload, &mut wire)?;
        self.shared.quic.send_datagram(Bytes::from(wire))?;
        Ok(())
    }
    /// Receives and decodes the next RFC 9298 / RFC 9484 MASQUE HTTP/3 datagram, returning `(stream_id, context_id, payload)`.
    pub async fn recv_masque_datagram(&self) -> Result<(u64, u64, Vec<u8>), QuinnH3Error> {
        let (stream_id, raw_payload) = self.recv_datagram().await?;
        let (context_id, body) = decode_masque_datagram(&raw_payload)?;
        Ok((stream_id, context_id, body.to_vec()))
    }
    async fn encode_and_write_control<F>(&self, encode: F) -> Result<(), QuinnH3Error>
    where
        F: FnOnce(&mut H3Connection, &mut Vec<u8>) -> Result<(), H3Error>,
    {
        let mut guard = self.shared.local_control.lock().await;
        let Some(stream) = guard.as_mut() else {
            return Err(QuinnH3Error::ControlStreamNotInitialized);
        };
        let wire = {
            let mut h3 = self.shared.lock_h3();
            let mut buf = Vec::with_capacity(64);
            encode(&mut h3, &mut buf)?;
            buf
        };
        self.shared.write_critical_chunk(stream, &wire, b"control stream write failed").await
    }
}

/// Async bidirectional HTTP/3 stream wrapping a `quinn` `(SendStream, RecvStream)` pair.
///
/// ```no_run
/// use bytes::Bytes;
/// use marbhttp_h3::{EarlyDataPolicy, QuinnH3BidiStream, QuinnH3Error, QuinnH3StreamFrame};
///
/// async fn respond(mut stream: QuinnH3BidiStream, received_in_0rtt: bool) -> Result<(), QuinnH3Error> {
///     if let Some(QuinnH3StreamFrame::RequestHeaders(req)) = stream.recv_frame().await? {
///         if stream.reject_if_too_early(&req, received_in_0rtt, &EarlyDataPolicy::strict()).await?.is_rejected() {
///             return Ok(());
///         }
///         let (mut send, _recv) = stream.split();
///         send.send_headers(&[(b":status", b"200")], false).await?;
///         send.send_data_bytes(Bytes::from_static(b"ok"), true).await?;
///     }
///     Ok(())
/// }
/// ```
pub struct QuinnH3BidiStream {
    send: QuinnH3SendStream,
    recv: QuinnH3RecvStream,
}

impl fmt::Debug for QuinnH3BidiStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnH3BidiStream").field("stream_id", &self.stream_id()).finish_non_exhaustive()
    }
}

impl QuinnH3BidiStream {
    fn new(shared: Arc<QuinnH3Shared>, send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self::with_buffered(shared, send, recv, CursorBuf::new(), false)
    }
    fn with_buffered(shared: Arc<QuinnH3Shared>, send: quinn::SendStream, recv: quinn::RecvStream, buf: CursorBuf, eof: bool) -> Self {
        let stream_id = u64::from(send.id());
        let flags = Arc::new(AtomicU8::new(0));
        let early_data = Arc::new(AtomicBool::new(shared.in_0rtt.load(Ordering::Acquire)));
        let shared_send = Arc::new(AsyncMutex::new(send));
        let wt_fc_send = Arc::downgrade(&shared_send);
        Self {
            send: QuinnH3SendStream { shared: Arc::clone(&shared), stream_id, send: shared_send, flags: Arc::clone(&flags), early_data: Arc::clone(&early_data), last_synced_prio: None },
            recv: QuinnH3RecvStream { shared, stream_id, recv, buf, read_buf: None, eof, remaining_data: 0, pending_blocked: 0, pending_frame: None, flags, early_data, wt_fc_send },
        }
    }
    /// Splits this bidirectional stream into independent send and receive halves.
    #[inline]
    pub fn split(self) -> (QuinnH3SendStream, QuinnH3RecvStream) {
        (self.send, self.recv)
    }
    quinn_fwd! {
        @ref
        "Returns `true` if this stream was accepted or received during `0-RTT` early data (synchronized against concurrent `1-RTT` confirmation)." => is_early_data(s) -> bool = s.send.is_early_data();
        "Returns the numeric QUIC bidirectional stream ID." => stream_id(s) -> u64 = s.send.stream_id;
        "Applies an RFC 9218 [`H3Priority`] urgency mapping to the underlying `quinn::SendStream`." => set_priority(s, priority: H3Priority) -> Result<(), QuinnH3Error> = s.send.set_priority(priority);
    }
    quinn_fwd! {
        @mut
        "Finishes the send half of the stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = s.send.finish();
        "Resets the send half of the stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.send.reset(code);
        "Sends `STOP_SENDING` on the receive half with an RFC 9114 [`H3ErrorCode`]." => stop(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.recv.stop(code);
    }
    quinn_fwd! {
        @amut
        "Encodes and sends an HTTP/3 `HEADERS` frame (request, response, or `1xx` informational), optionally finishing the send side (`fin = true`). Returns wire bytes written." => send_headers(s, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_headers(headers, fin).await;
        "Client-side alias for [`Self::send_headers`]." => send_request(s, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_headers(headers, fin).await;
        "Server-side alias for [`Self::send_headers`]." => send_response(s, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_headers(headers, fin).await;
        "Encodes and sends an HTTP/3 `DATA` frame without copying `payload` into an intermediate heap buffer, optionally finishing the send side (`fin = true`)." => send_data(s, payload: &[u8], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_data(payload, fin).await;
        "Encodes and sends an HTTP/3 `DATA` frame from a [`Bytes`] payload using vectored zero-copy chunks, optionally finishing the send side (`fin = true`)." => send_data_bytes(s, payload: Bytes, fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_data_bytes(payload, fin).await;
        "Sends an RFC 8470 §5.2 `425 Too Early` response (`:status: 425`, `content-length: 0`) and finishes the send side." => send_too_early(s) -> Result<usize, QuinnH3Error> = s.send.send_too_early().await;
        "Encodes and sends an HTTP/3 trailing `HEADERS` frame and finishes the send side." => send_trailers(s, trailers: &[(&[u8], &[u8])]) -> Result<usize, QuinnH3Error> = s.send.send_trailers(trailers).await;
        "Encodes and sends an RFC 9297 / WebTransport [`Capsule`] wrapped in an HTTP/3 `DATA` frame on this Extended CONNECT stream." => send_capsule(s, capsule: &Capsule<'_>, fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_capsule(capsule, fin).await;
        "Sends a `DRAIN_WEBTRANSPORT_SESSION` capsule on this WebTransport session stream and marks the local session as draining." => drain_webtransport_session(s) -> Result<usize, QuinnH3Error> = s.send.drain_webtransport_session().await;
        "Sends a `CLOSE_WEBTRANSPORT_SESSION` capsule with `FIN` on this WebTransport session stream and closes local session state." => close_webtransport_session(s, error_code: u32, message: &[u8]) -> Result<usize, QuinnH3Error> = s.send.close_webtransport_session(error_code, message).await;
        "Sends any pending `WT_MAX_DATA` flow-control replenishment capsule queued for this WebTransport session stream." => flush_wt_max_data(s) -> Result<bool, QuinnH3Error> = s.send.flush_wt_max_data().await;
        "Sends a `200` MASQUE response (`capsule-protocol: ?1`) on this Extended CONNECT stream." => send_masque_response(s) -> Result<usize, QuinnH3Error> = s.send.send_masque_response().await;
        "Encodes and sends an RFC 9484 `ADDRESS_ASSIGN` (`0x01`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream." => send_masque_address_assign(s, entries: &[AssignedAddress], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_masque_address_assign(entries, fin).await;
        "Encodes and sends an RFC 9484 `ADDRESS_REQUEST` (`0x02`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream." => send_masque_address_request(s, entries: &[RequestedAddress], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_masque_address_request(entries, fin).await;
        "Encodes and sends an RFC 9484 `ROUTE_ADVERTISEMENT` (`0x03`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream." => send_masque_route_advertisement(s, ranges: &[IpAddressRange], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_masque_route_advertisement(ranges, fin).await;
    }
    /// Evaluates `req` against `policy`; if rejected with `425 Too Early`, sends the RFC 8470 §5.2 response
    /// with `FIN` automatically and returns the [`EarlyDataDecision`].
    pub async fn reject_if_too_early(&mut self, req: &QuinnH3RequestHeaders, received_in_early_data: bool, policy: &EarlyDataPolicy) -> Result<EarlyDataDecision, QuinnH3Error> {
        let decision = req.evaluate_early_data(received_in_early_data, policy);
        if decision.is_rejected() {
            self.send.send_too_early().await?;
        }
        Ok(decision)
    }
    /// Reads and validates the next HTTP/3 frame from the receive half, returning `Ok(None)` on clean `FIN`.
    pub async fn recv_frame(&mut self) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> {
        let frame = self.recv.recv_frame().await?;
        if matches!(frame, Some(QuinnH3StreamFrame::RequestHeaders(_) | QuinnH3StreamFrame::ResponseHeaders(_))) {
            self.send.sync_priority_from_conn();
        }
        Ok(frame)
    }
    /// Reads the next HTTP/3 `DATA` frame from this Extended CONNECT stream and decodes its RFC 9297 / WebTransport capsules,
    /// automatically flushing any queued `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules on the send half.
    pub async fn recv_capsules(&mut self) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> {
        self.recv.recv_capsules().await
    }
}

async fn write_capsule_on_send(shared: &QuinnH3Shared, stream_id: u64, send: &AsyncMutex<quinn::SendStream>, capsule: &Capsule<'_>) -> Result<usize, QuinnH3Error> {
    shared.lock_h3().validate_outbound_capsule(stream_id, capsule, true)?;
    let mut stack_cap = [0u8; 240];
    let mut sink = marbhttp_header_secure::SliceSink::new(&mut stack_cap);
    let total = match encode_capsule(capsule, &mut sink) {
        Ok(cap_len) => {
            let hdr = H3FrameHeaderBuf::encode_data_header(cap_len as u64)?;
            let mut frame = [0u8; 256];
            let hlen = hdr.len();
            let total = hlen + cap_len;
            frame[..hlen].copy_from_slice(hdr.as_bytes());
            frame[hlen..total].copy_from_slice(&stack_cap[..cap_len]);
            send.lock().await.write_all(&frame[..total]).await?;
            total
        }
        Err(H3Error::BufferTooSmall) => {
            let mut cap_bytes = Vec::with_capacity(256);
            encode_capsule(capsule, &mut cap_bytes)?;
            let hdr = H3FrameHeaderBuf::encode_data_header(cap_bytes.len() as u64)?;
            let total = hdr.len().saturating_add(cap_bytes.len());
            let mut s = send.lock().await;
            s.write_all(hdr.as_bytes()).await?;
            if !cap_bytes.is_empty() {
                s.write_all(&cap_bytes).await?;
            }
            total
        }
        Err(err) => return Err(QuinnH3Error::H3(err)),
    };
    if shared.lock_h3().commit_outbound_capsule(stream_id, capsule) {
        QuinnH3Shared::lock_mutex(&shared.wt_fc_pending).remove(&stream_id);
        shared.close_wt_session_queues(stream_id);
    }
    Ok(total)
}

struct WtFcInFlightGuard<'a> {
    shared: &'a QuinnH3Shared,
    stream_id: u64,
    pending: Option<(WtFcMetric, u64)>,
}

impl Drop for WtFcInFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some((metric, val)) = self.pending.take() {
            self.shared.requeue_wt_fc(self.stream_id, metric, val);
        }
    }
}

async fn flush_wt_fc_for_stream(shared: &QuinnH3Shared, stream_id: u64, send: &AsyncMutex<quinn::SendStream>) -> Result<bool, QuinnH3Error> {
    let mut sent = false;
    while let Some((metric, val)) = shared.take_next_wt_fc(stream_id) {
        let cap = match metric {
            WtFcMetric::Data => Capsule::WtMaxData { max_data: val },
            WtFcMetric::Bidi => Capsule::WtMaxStreamsBidi { max_streams: val },
            WtFcMetric::Uni => Capsule::WtMaxStreamsUni { max_streams: val },
        };
        let mut guard = WtFcInFlightGuard { shared, stream_id, pending: Some((metric, val)) };
        let _ = write_capsule_on_send(shared, stream_id, send, &cap).await?;
        guard.pending = None;
        sent = true;
    }
    Ok(sent)
}

#[inline]
fn update_stream_flags(flags: &AtomicU8, f: impl Fn(u8) -> u8) -> u8 {
    let mut cur = flags.load(Ordering::Acquire);
    loop {
        let next = f(cur);
        match flags.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(prev) => return prev,
            Err(actual) => cur = actual,
        }
    }
}

fn cleanup_request_stream(shared: &QuinnH3Shared, stream_id: u64, only_if_wt_or_datagram: bool) {
    let was_wt = {
        let mut h3 = shared.lock_h3();
        let was_wt = h3.is_webtransport_session(stream_id);
        if !only_if_wt_or_datagram || was_wt || h3.is_active_datagram_stream(stream_id) {
            h3.reset_request_stream(stream_id);
        }
        was_wt
    };
    if was_wt {
        QuinnH3Shared::lock_mutex(&shared.wt_fc_pending).remove(&stream_id);
        shared.close_wt_session_queues(stream_id);
    }
    shared.remove_unblock_stream(stream_id);
}

/// Send half of a [`QuinnH3BidiStream`].
pub struct QuinnH3SendStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    send: Arc<AsyncMutex<quinn::SendStream>>,
    flags: Arc<AtomicU8>,
    early_data: Arc<AtomicBool>,
    last_synced_prio: Option<H3Priority>,
}

impl fmt::Debug for QuinnH3SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnH3SendStream").field("stream_id", &self.stream_id).finish_non_exhaustive()
    }
}

impl QuinnH3SendStream {
    fn release_if_recv_done(&self) {
        let prev = update_stream_flags(&self.flags, |cur| {
            let mut next = cur | STREAM_FLAG_SEND_DONE;
            if (cur & STREAM_FLAG_RECV_DONE) != 0 && (cur & STREAM_FLAG_CLEANED_UP) == 0 {
                next |= STREAM_FLAG_CLEANED_UP;
            }
            next
        });
        if (prev & STREAM_FLAG_RECV_DONE) != 0 && (prev & STREAM_FLAG_CLEANED_UP) == 0 {
            cleanup_request_stream(&self.shared, self.stream_id, true);
        }
    }
    fn handle_write_err(&self, err: quinn::WriteError) -> QuinnH3Error {
        if let quinn::WriteError::Stopped(code) = err {
            self.shared.lock_h3().on_stream_stop_sending(self.stream_id, H3ErrorCode::from_u64(code.into_inner()));
        }
        self.release_if_recv_done();
        QuinnH3Error::Write(err)
    }
    async fn write_all_checked(&mut self, wire: &[u8]) -> Result<(), QuinnH3Error> {
        let res = self.send.lock().await.write_all(wire).await;
        res.map_err(|err| self.handle_write_err(err))
    }
    async fn send_qpack_wire<F>(&mut self, cap: usize, fin: bool, encode: F) -> Result<usize, QuinnH3Error>
    where
        F: FnOnce(&mut H3Connection, &mut Vec<u8>, &mut Vec<u8>) -> Result<usize, H3Error>,
    {
        let sid = self.stream_id;
        let (wire, prio) = {
            let mut enc_guard = self.shared.local_qpack_encoder.lock().await;
            let (wire, enc_bytes, prio) = {
                let mut h3 = self.shared.lock_h3();
                let (mut wire, mut enc) = (Vec::with_capacity(cap), Vec::new());
                encode(&mut h3, &mut wire, &mut enc)?;
                let prio = h3.stream_priority(sid);
                (wire, enc, prio)
            };
            self.shared.write_or_buffer_qpack(&mut enc_guard, &enc_bytes, b"QPACK encoder stream write failed").await?;
            (wire, prio)
        };
        self.apply_priority(prio);
        self.write_all_checked(&wire).await?;
        if fin {
            self.finish()?;
        }
        Ok(wire.len())
    }
    /// Returns the numeric QUIC stream ID.
    #[inline]
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
    /// Returns `true` if this stream was accepted or received during `0-RTT` early data.
    #[inline]
    pub fn is_early_data(&self) -> bool {
        self.early_data.load(Ordering::Acquire)
    }
    #[inline]
    fn apply_priority(&mut self, prio: H3Priority) {
        if self.last_synced_prio != Some(prio) && (prio != H3Priority::DEFAULT || self.last_synced_prio.is_some()) {
            let _ = self.set_priority(prio);
            self.last_synced_prio = Some(prio);
        }
    }
    #[inline]
    fn sync_priority_from_conn(&mut self) {
        let prio = self.shared.lock_h3().stream_priority(self.stream_id);
        self.apply_priority(prio);
    }
    /// Encodes and writes an HTTP/3 `HEADERS` frame, flushing any QPACK encoder stream instructions first.
    pub async fn send_headers(&mut self, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> {
        let sid = self.stream_id;
        let written = self
            .send_qpack_wire(256, fin, |h3, wire, enc| {
                let (n, _, _, merged_prio) = h3.encode_headers_checked(sid, headers, 0, fin, wire, Some(enc))?;
                if let Some(p) = merged_prio {
                    h3.set_stream_priority(sid, p);
                }
                Ok(n)
            })
            .await?;
        self.shared.wt_session_notify.notify_waiters();
        Ok(written)
    }
    async fn prepare_data_send(&mut self, is_empty: bool) -> Result<Result<usize, usize>, QuinnH3Error> {
        let (prio, max) = {
            let h3 = self.shared.lock_h3();
            (h3.stream_priority(self.stream_id), h3.check_data_frame_limit()?)
        };
        self.apply_priority(prio);
        if is_empty {
            let hdr = H3FrameHeaderBuf::encode_data_header(0)?;
            self.write_all_checked(hdr.as_bytes()).await?;
            return Ok(Err(hdr.len()));
        }
        if max == 0 {
            return Err(QuinnH3Error::H3(H3Error::FrameTooLarge));
        }
        Ok(Ok(max))
    }
    fn finish_if(&mut self, fin: bool, total: usize) -> Result<usize, QuinnH3Error> {
        if fin {
            self.finish()?;
        }
        Ok(total)
    }
    /// Encodes and writes an HTTP/3 `DATA` frame without copying `payload` into an intermediate heap buffer,
    /// auto-chunking to `max_frame_payload_size` and optionally finishing the stream.
    pub async fn send_data(&mut self, payload: &[u8], fin: bool) -> Result<usize, QuinnH3Error> {
        const STACK_FRAME_CAP: usize = 1024;
        let total = match self.prepare_data_send(payload.is_empty()).await? {
            Err(n) => n,
            Ok(max) => {
                let mut total = 0usize;
                let res: Result<(), quinn::WriteError> = async {
                    let mut s = self.send.lock().await;
                    let mut stack = [0u8; STACK_FRAME_CAP];
                    for chunk in payload.chunks(max) {
                        let hdr = H3FrameHeaderBuf::encode_data_header(chunk.len() as u64).map_err(|_| quinn::WriteError::ClosedStream)?;
                        let hlen = hdr.len();
                        let frame_len = hlen.saturating_add(chunk.len());
                        if frame_len <= STACK_FRAME_CAP {
                            stack[..hlen].copy_from_slice(hdr.as_bytes());
                            stack[hlen..frame_len].copy_from_slice(chunk);
                            s.write_all(&stack[..frame_len]).await?;
                        } else {
                            s.write_all(hdr.as_bytes()).await?;
                            s.write_all(chunk).await?;
                        }
                        total = total.saturating_add(frame_len);
                    }
                    Ok(())
                }
                .await;
                if let Err(err) = res {
                    return Err(self.handle_write_err(err));
                }
                total
            }
        };
        self.finish_if(fin, total)
    }
    /// Encodes and writes an HTTP/3 `DATA` frame from a [`Bytes`] payload using vectored zero-copy chunks
    /// (`quinn::SendStream::write_all_chunks`), auto-chunking to `max_frame_payload_size`.
    pub async fn send_data_bytes(&mut self, mut payload: Bytes, fin: bool) -> Result<usize, QuinnH3Error> {
        let total = match self.prepare_data_send(payload.is_empty()).await? {
            Err(n) => n,
            Ok(max) => {
                let mut total = 0usize;
                let res: Result<(), quinn::WriteError> = async {
                    let mut s = self.send.lock().await;
                    while !payload.is_empty() {
                        let take = payload.len().min(max);
                        let chunk = payload.split_to(take);
                        let hdr = H3FrameHeaderBuf::encode_data_header(chunk.len() as u64).map_err(|_| quinn::WriteError::ClosedStream)?;
                        let hdr_len = hdr.len();
                        s.write_all(hdr.as_bytes()).await?;
                        let mut bufs = [chunk];
                        s.write_all_chunks(&mut bufs).await?;
                        total = total.saturating_add(hdr_len).saturating_add(take);
                    }
                    Ok(())
                }
                .await;
                if let Err(err) = res {
                    return Err(self.handle_write_err(err));
                }
                total
            }
        };
        self.finish_if(fin, total)
    }
    quinn_fwd! {
        @amut
        "Sends an RFC 8470 §5.2 `425 Too Early` response (`:status: 425`, `content-length: 0`) and finishes the send stream." => send_too_early(s) -> Result<usize, QuinnH3Error> = s.send_headers(&TOO_EARLY_H2_H3_HEADERS, true).await;
        "Encodes and writes an HTTP/3 trailing `HEADERS` frame and finishes the stream." => send_trailers(s, trailers: &[(&[u8], &[u8])]) -> Result<usize, QuinnH3Error> = { let sid = s.stream_id; s.send_qpack_wire(128, true, |h3, wire, enc| h3.send_trailers(sid, trailers, wire, Some(enc))).await };
        "Sends a `DRAIN_WEBTRANSPORT_SESSION` capsule on this WebTransport session stream and marks the local session as draining." => drain_webtransport_session(s) -> Result<usize, QuinnH3Error> = s.send_capsule(&Capsule::DrainWebTransportSession, false).await;
        "Sends a `CLOSE_WEBTRANSPORT_SESSION` capsule with `FIN` on this WebTransport session stream and closes local session state." => close_webtransport_session(s, error_code: u32, message: &[u8]) -> Result<usize, QuinnH3Error> = s.send_capsule(&Capsule::CloseWebTransportSession { error_code, message }, true).await;
    }
    /// Encodes and writes an RFC 9297 / WebTransport [`Capsule`] inside an HTTP/3 `DATA` frame on this Extended CONNECT stream.
    pub async fn send_capsule(&mut self, capsule: &Capsule<'_>, fin: bool) -> Result<usize, QuinnH3Error> {
        let total = write_capsule_on_send(&self.shared, self.stream_id, &self.send, capsule).await.map_err(|err| match err {
            QuinnH3Error::Write(w) => self.handle_write_err(w),
            other => other,
        })?;
        if fin {
            self.finish()?;
        }
        Ok(total)
    }
    /// Sends any pending `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules queued for this WebTransport session stream.
    pub async fn flush_wt_max_data(&mut self) -> Result<bool, QuinnH3Error> {
        flush_wt_fc_for_stream(&self.shared, self.stream_id, &self.send).await
    }
    /// Continuously flushes pending `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules for this WebTransport session stream until the session or connection closes.
    pub async fn drive_wt_flow_control(&mut self) -> Result<(), QuinnH3Error> {
        let shared = Arc::clone(&self.shared);
        loop {
            let notified = shared.wt_max_data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = self.flush_wt_max_data().await?;
            if shared.lock_h3().is_webtransport_session_closed(self.stream_id) {
                return Ok(());
            }
            tokio::select! {
                () = notified => {}
                _ = shared.quic.closed() => return Ok(()),
            }
        }
    }
    /// Sends a `200` MASQUE response (`capsule-protocol: ?1`) on this Extended CONNECT stream.
    pub async fn send_masque_response(&mut self) -> Result<usize, QuinnH3Error> {
        self.send_headers(&masque_response_headers(), false).await
    }
    async fn send_masque_capsule_wire(&mut self, fin: bool, encode: impl FnOnce(&mut Vec<u8>) -> Result<usize, H3Error>) -> Result<usize, QuinnH3Error> {
        if !self.shared.lock_h3().is_extended_connect_stream(self.stream_id) {
            return Err(QuinnH3Error::H3(H3Error::FrameUnexpected));
        }
        let mut wire = Vec::with_capacity(64);
        encode(&mut wire)?;
        self.send_data(&wire, fin).await
    }
    /// Encodes and sends an RFC 9484 `ADDRESS_ASSIGN` (`0x01`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream.
    pub async fn send_masque_address_assign(&mut self, entries: &[AssignedAddress], fin: bool) -> Result<usize, QuinnH3Error> {
        self.send_masque_capsule_wire(fin, |out| encode_address_assign(entries, out)).await
    }
    /// Encodes and sends an RFC 9484 `ADDRESS_REQUEST` (`0x02`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream.
    pub async fn send_masque_address_request(&mut self, entries: &[RequestedAddress], fin: bool) -> Result<usize, QuinnH3Error> {
        self.send_masque_capsule_wire(fin, |out| encode_address_request(entries, out)).await
    }
    /// Encodes and sends an RFC 9484 `ROUTE_ADVERTISEMENT` (`0x03`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream.
    pub async fn send_masque_route_advertisement(&mut self, ranges: &[IpAddressRange], fin: bool) -> Result<usize, QuinnH3Error> {
        self.send_masque_capsule_wire(fin, |out| encode_route_advertisement(ranges, out)).await
    }
    /// Finishes the send stream (`FIN`).
    #[inline]
    pub fn finish(&mut self) -> Result<(), QuinnH3Error> {
        let res = finish_send_arc(&self.send);
        {
            let mut h3 = self.shared.lock_h3();
            if h3.role() == H3Role::Server {
                h3.clear_active_datagram_stream(self.stream_id);
            }
        }
        self.release_if_recv_done();
        res?;
        Ok(())
    }
    /// Resets the send stream with an RFC 9114 [`H3ErrorCode`].
    #[inline]
    pub fn reset(&mut self, code: H3ErrorCode) -> Result<(), QuinnH3Error> {
        let res = reset_send_arc(&self.send, QuinnH3Shared::varint(code.as_u64()));
        self.shared.lock_h3().on_stream_stop_sending(self.stream_id, code);
        self.release_if_recv_done();
        res?;
        Ok(())
    }
    /// Maps RFC 9218 urgency (`0..=7`) to `quinn` stream priority (`7` highest .. `0` lowest).
    #[inline]
    pub fn set_priority(&self, priority: H3Priority) -> Result<(), QuinnH3Error> {
        let prio = crate::transport::h3_priority_to_quinn(priority);
        match self.send.try_lock() {
            Ok(guard) => guard.set_priority(prio)?,
            Err(_) => {
                let send = Arc::clone(&self.send);
                tokio::spawn(async move {
                    let _ = send.lock().await.set_priority(prio);
                });
            }
        }
        Ok(())
    }
}

impl Drop for QuinnH3SendStream {
    fn drop(&mut self) {
        if (self.flags.load(Ordering::Acquire) & STREAM_FLAG_SEND_DONE) == 0 {
            self.release_if_recv_done();
        }
    }
}

/// Receive half of a [`QuinnH3BidiStream`].
pub struct QuinnH3RecvStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    recv: quinn::RecvStream,
    buf: CursorBuf,
    read_buf: Option<Box<[u8]>>,
    eof: bool,
    remaining_data: u64,
    pending_blocked: usize,
    pending_frame: Option<QuinnH3StreamFrame>,
    flags: Arc<AtomicU8>,
    early_data: Arc<AtomicBool>,
    wt_fc_send: Weak<AsyncMutex<quinn::SendStream>>,
}

impl fmt::Debug for QuinnH3RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnH3RecvStream").field("stream_id", &self.stream_id).field("buffered_len", &self.buf.len()).field("eof", &self.eof).finish_non_exhaustive()
    }
}

impl QuinnH3RecvStream {
    #[inline]
    fn mark_recv_done(&self) {
        let prev = update_stream_flags(&self.flags, |cur| {
            let mut next = cur | STREAM_FLAG_RECV_DONE;
            if (cur & STREAM_FLAG_SEND_DONE) != 0 && (cur & STREAM_FLAG_CLEANED_UP) == 0 {
                next |= STREAM_FLAG_CLEANED_UP;
            }
            next
        });
        if (prev & STREAM_FLAG_SEND_DONE) != 0 && (prev & STREAM_FLAG_CLEANED_UP) == 0 {
            cleanup_request_stream(&self.shared, self.stream_id, true);
        } else {
            self.shared.remove_unblock_stream(self.stream_id);
        }
    }
    fn release_stream_state(&self) {
        let prev = update_stream_flags(&self.flags, |cur| {
            let mut next = cur | STREAM_FLAG_RECV_DONE;
            if (cur & STREAM_FLAG_CLEANED_UP) == 0 && ((cur & STREAM_FLAG_RECV_DONE) == 0 || (cur & STREAM_FLAG_SEND_DONE) != 0) {
                next |= STREAM_FLAG_CLEANED_UP;
            }
            next
        });
        if (prev & STREAM_FLAG_CLEANED_UP) == 0 {
            if (prev & STREAM_FLAG_RECV_DONE) == 0 {
                cleanup_request_stream(&self.shared, self.stream_id, false);
            } else if (prev & STREAM_FLAG_SEND_DONE) != 0 {
                cleanup_request_stream(&self.shared, self.stream_id, true);
            }
        }
    }
    fn mark_done_if_frame_fin(&self, frame: &QuinnH3StreamFrame) {
        let is_fin = match frame {
            QuinnH3StreamFrame::RequestHeaders(h) => h.fin,
            QuinnH3StreamFrame::ResponseHeaders(h) => h.fin,
            QuinnH3StreamFrame::Data { fin, .. } => *fin,
            _ => false,
        };
        if is_fin {
            self.mark_recv_done();
        }
    }
    /// Returns the numeric QUIC stream ID.
    #[inline]
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
    /// Returns `true` if this stream was accepted or received during `0-RTT` early data.
    #[inline]
    pub fn is_early_data(&self) -> bool {
        self.early_data.load(Ordering::Acquire)
    }
    /// Sends `STOP_SENDING` on the receive stream with an RFC 9114 [`H3ErrorCode`].
    #[inline]
    pub fn stop(&mut self, code: H3ErrorCode) -> Result<(), QuinnH3Error> {
        let res = self.recv.stop(QuinnH3Shared::varint(code.as_u64()));
        self.release_stream_state();
        res?;
        Ok(())
    }
    fn handle_h3_error(&mut self, err: H3Error) -> QuinnH3Error {
        if err.is_connection_error() {
            self.shared.close_with_h3_code(err.h3_error_code(), b"HTTP/3 protocol error");
        } else if err.is_stream_error() {
            let _ = self.recv.stop(QuinnH3Shared::varint(err.h3_error_code().as_u64()));
        }
        self.release_stream_state();
        QuinnH3Error::H3(err)
    }
    async fn handle_read_err(&mut self, err: quinn::ReadError) -> QuinnH3Error {
        self.release_stream_state();
        if matches!(err, quinn::ReadError::Reset(_)) {
            let _ = self.shared.flush_qpack_decoder().await;
        }
        QuinnH3Error::Read(err)
    }
    async fn read_into_buf(&mut self) -> Result<(), QuinnH3Error> {
        let tmp = self.read_buf.get_or_insert_with(|| vec![0u8; READ_CHUNK_SIZE].into_boxed_slice());
        match self.recv.read(tmp).await {
            Ok(Some(n)) => {
                self.buf.extend_from_slice(&tmp[..n]);
                Ok(())
            }
            Ok(None) => {
                self.eof = true;
                Ok(())
            }
            Err(err) => Err(self.handle_read_err(err).await),
        }
    }
    fn deliver_data_chunk(&mut self, data: Vec<u8>, is_last: bool) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> {
        let feed_res = self.shared.lock_h3().feed_request_data_chunk(self.stream_id, &data, is_last).map(|_| ());
        if let Err(err) = feed_res {
            return Err(self.handle_h3_error(err));
        }
        if is_last {
            self.mark_recv_done();
        }
        Ok(Some(QuinnH3StreamFrame::Data { data, fin: is_last }))
    }
    /// Reads and validates the next HTTP/3 frame from this stream, returning `Ok(None)` on clean `FIN`.
    pub async fn recv_frame(&mut self) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> {
        let max_buf = self.shared.lock_h3().config().max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD);
        loop {
            if self.pending_frame.is_some() {
                if self.shared.lock_h3().has_decoder_stream_bytes() {
                    self.shared.flush_qpack_decoder().await?;
                }
                if let Some(frame) = self.pending_frame.take() {
                    return Ok(Some(frame));
                }
            }
            if self.pending_blocked > 0 {
                let unblocked = self.shared.wait_unblocked(self.stream_id).await.inspect_err(|_| self.release_stream_state())?;
                self.pending_blocked -= 1;
                let frame = unblocked.map_err(|err| self.handle_h3_error(err))?;
                self.mark_done_if_frame_fin(&frame);
                return Ok(Some(frame));
            }
            if self.remaining_data > 0 {
                if !self.buf.is_empty() {
                    let take = (self.buf.len() as u64).min(self.remaining_data) as usize;
                    let rem_after = self.remaining_data - take as u64;
                    let is_last = self.eof && take == self.buf.len() && rem_after == 0;
                    let data = if take == self.buf.len() {
                        self.buf.take_vec()
                    } else {
                        let v = self.buf.as_slice()[..take].to_vec();
                        self.buf.consume(take);
                        v
                    };
                    self.remaining_data = rem_after;
                    return self.deliver_data_chunk(data, is_last);
                }
                if self.eof {
                    return Err(self.handle_h3_error(H3Error::FrameError));
                }
                let mut data = vec![0u8; self.remaining_data.min(READ_CHUNK_SIZE as u64) as usize];
                match self.recv.read(&mut data).await {
                    Ok(Some(n)) => {
                        data.truncate(n);
                        self.remaining_data -= n as u64;
                        return self.deliver_data_chunk(data, false);
                    }
                    Ok(None) => {
                        self.eof = true;
                        return Err(self.handle_h3_error(H3Error::FrameError));
                    }
                    Err(err) => return Err(self.handle_read_err(err).await),
                }
            }
            if !self.buf.is_empty() {
                match H3FrameHeader::decode(self.buf.as_slice()) {
                    Ok((hdr, hdr_len)) if hdr.frame_type == H3FrameType::Data => {
                        self.buf.consume(hdr_len);
                        if hdr.length == 0 {
                            return self.deliver_data_chunk(Vec::new(), self.eof && self.buf.is_empty());
                        }
                        self.remaining_data = hdr.length;
                        continue;
                    }
                    Ok((hdr, hdr_len)) => {
                        let total = usize::try_from(hdr.length).ok().and_then(|n| hdr_len.checked_add(n)).ok_or_else(|| self.handle_h3_error(H3Error::FrameTooLarge))?;
                        if hdr.length > self.shared.lock_h3().config().max_frame_payload_size as u64 {
                            return Err(self.handle_h3_error(H3Error::FrameTooLarge));
                        }
                        if self.buf.len() >= total {
                            let (step, has_dec_bytes) = {
                                let mut h3 = self.shared.lock_h3();
                                if self.shared.in_0rtt.load(Ordering::Acquire) {
                                    self.early_data.store(true, Ordering::Release);
                                }
                                let payload = &self.buf.as_slice()[hdr_len..total];
                                let res = h3.feed_request_frame_parsed(self.stream_id, hdr.frame_type, payload, self.eof && total == self.buf.len()).map(|ev| map_h3_event(ev, &h3));
                                (res, h3.has_decoder_stream_bytes())
                            };
                            self.buf.consume(total);
                            match step.map_err(|err| self.handle_h3_error(err))? {
                                Some(QuinnH3StreamFrame::Blocked) => {
                                    self.pending_blocked += 1;
                                    if has_dec_bytes {
                                        self.shared.flush_qpack_decoder().await?;
                                    }
                                    continue;
                                }
                                Some(frame) => {
                                    self.mark_done_if_frame_fin(&frame);
                                    if matches!(frame, QuinnH3StreamFrame::ResponseHeaders(_)) {
                                        self.shared.wt_session_notify.notify_waiters();
                                    }
                                    if has_dec_bytes {
                                        self.pending_frame = Some(frame);
                                        self.shared.flush_qpack_decoder().await?;
                                        return Ok(self.pending_frame.take());
                                    }
                                    return Ok(Some(frame));
                                }
                                None => {
                                    if has_dec_bytes {
                                        self.shared.flush_qpack_decoder().await?;
                                    }
                                    continue;
                                }
                            }
                        } else if self.eof {
                            return Err(self.handle_h3_error(H3Error::FrameError));
                        }
                    }
                    Err(H3Error::Incomplete) if self.eof => return Err(self.handle_h3_error(H3Error::FrameError)),
                    Err(H3Error::Incomplete) => {}
                    Err(err) => return Err(self.handle_h3_error(err)),
                }
            }
            if self.eof {
                let res = self.shared.lock_h3().finish_request_stream(self.stream_id);
                res.map_err(|err| self.handle_h3_error(err))?;
                self.mark_recv_done();
                return Ok(None);
            }
            if self.buf.len() > max_buf {
                return Err(self.handle_h3_error(H3Error::FrameTooLarge));
            }
            self.read_into_buf().await?;
        }
    }
    /// Reads the next HTTP/3 `DATA` frame from this Extended CONNECT / WebTransport session stream and decodes its RFC 9297 capsules,
    /// automatically flushing any queued `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules even when the session stream has been split.
    ///
    /// Returns `Ok(None)` on clean `FIN` with no remaining capsules.
    pub async fn recv_capsules(&mut self) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> {
        let shared = Arc::clone(&self.shared);
        loop {
            let notified = shared.wt_max_data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(send) = self.wt_fc_send.upgrade() {
                let _ = flush_wt_fc_for_stream(&shared, self.stream_id, &send).await?;
            }
            tokio::select! {
                res = self.recv_capsules_once() => return res,
                () = notified => {}
            }
        }
    }
    async fn recv_capsules_once(&mut self) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> {
        loop {
            match self.recv_frame().await? {
                Some(QuinnH3StreamFrame::Data { data, fin }) => {
                    let mut out = Vec::new();
                    let mut notify_fc = false;
                    let mut closed_wt = false;
                    let res = {
                        let mut h3 = self.shared.lock_h3();
                        h3.feed_capsule_data(self.stream_id, &data, fin, |ev, _| {
                            if let Some(cap) = map_capsule_event(ev) {
                                if matches!(cap, QuinnH3Capsule::WtMaxData(_) | QuinnH3Capsule::WtMaxStreamsBidi(_) | QuinnH3Capsule::WtMaxStreamsUni(_)) {
                                    notify_fc = true;
                                } else if matches!(cap, QuinnH3Capsule::CloseWebTransportSession { .. }) {
                                    closed_wt = true;
                                }
                                out.push(cap);
                            }
                        })
                    };
                    if let Err(err) = res {
                        return Err(self.handle_h3_error(err));
                    }
                    if closed_wt {
                        self.shared.close_wt_session_queues(self.stream_id);
                    } else if notify_fc {
                        self.shared.wt_peer_fc_notify.notify_waiters();
                    }
                    if !out.is_empty() {
                        return Ok(Some(out));
                    }
                    if fin {
                        return Ok(None);
                    }
                }
                Some(_) => continue,
                None => return Ok(None),
            }
        }
    }
}

impl Drop for QuinnH3RecvStream {
    fn drop(&mut self) {
        self.release_stream_state();
    }
}
