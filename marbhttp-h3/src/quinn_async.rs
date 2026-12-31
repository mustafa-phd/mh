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
        H3FrameType, H3Priority, UniStreamType, BIDI_STREAM_WEBTRANSPORT, WT_BUFFERED_STREAM_REJECTED,
    },
    qlog::H3ConnectionStats,
    quic::{ConnectionCloseFrame, QuicPacketHeader, QUIC_VERSION_1},
    varint::{decode_varint, MAX_VARINT},
    EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest, TOO_EARLY_H2_H3_HEADERS,
};
use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec, vec::Vec};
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

/// Incoming peer-initiated WebTransport unidirectional stream associated with a validated session.
pub struct QuinnH3WebTransportUniStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    session_id: u64,
    recv: quinn::RecvStream,
    buf: CursorBuf,
    released: bool,
}

quinn_fwd!(@wt_common QuinnH3WebTransportUniStream, "QuinnH3WebTransportUniStream", release_state, buf: buf);

impl QuinnH3WebTransportUniStream {
    fn release_state(&mut self) {
        if !self.released {
            self.released = true;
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
        let res = read_wt_stream(&self.shared, self.session_id, &mut self.buf, &mut self.recv, dst).await;
        if !matches!(res, Ok(Some(_))) {
            self.release_state();
        }
        res
    }
    /// Sends `STOP_SENDING` on the receive stream with an RFC 9114 [`H3ErrorCode`].
    #[inline]
    pub fn stop(&mut self, code: H3ErrorCode) -> Result<(), QuinnH3Error> {
        let res = self.recv.stop(QuinnH3Shared::varint(code.as_u64()));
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
    send: quinn::SendStream,
    released: bool,
}

quinn_fwd!(@wt_common QuinnH3WebTransportUniSendStream, "QuinnH3WebTransportUniSendStream", release_state);

impl QuinnH3WebTransportUniSendStream {
    fn release_state(&mut self) {
        if !self.released {
            self.released = true;
            self.shared.lock_h3().release_uni_stream_state(self.stream_id);
        }
    }
    /// Writes payload bytes to this WebTransport unidirectional stream, enforcing peer session flow control.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
        if let Err(err) = write_wt_stream(&self.shared, self.session_id, &mut self.send, data).await {
            if matches!(err, QuinnH3Error::Write(_)) {
                self.release_state();
            }
            return Err(err);
        }
        Ok(())
    }
    quinn_fwd! {
        @mut
        "Finishes the send stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = { let r = s.send.finish(); s.release_state(); r?; Ok(()) };
        "Resets the send stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = { let r = s.send.reset(QuinnH3Shared::varint(code.as_u64())); s.release_state(); r?; Ok(()) };
    }
}

/// Bidirectional WebTransport stream associated with a validated WebTransport session.
pub struct QuinnH3WebTransportBidiStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    session_id: u64,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    buf: CursorBuf,
    send_done: bool,
    recv_done: bool,
    released: bool,
}

quinn_fwd!(@wt_common QuinnH3WebTransportBidiStream, "QuinnH3WebTransportBidiStream", release_all, buf: buf);

impl QuinnH3WebTransportBidiStream {
    fn finish_bidi_release(&mut self, mark_out: Option<bool>) {
        if self.released {
            return;
        }
        let next_bidi = {
            let mut h3 = self.shared.lock_h3();
            let fully_done = match mark_out {
                Some(is_out) => {
                    h3.mark_wt_bidi_fin(self.stream_id, is_out);
                    self.send_done && self.recv_done
                }
                None => {
                    h3.release_wt_bidi_stream(self.stream_id);
                    true
                }
            };
            if fully_done {
                self.released = true;
                let is_peer = (self.stream_id & 0x01) == u64::from(h3.role() == H3Role::Client);
                is_peer.then(|| h3.maybe_replenish_wt_local(self.session_id, WtFcMetric::Bidi)).flatten()
            } else {
                None
            }
        };
        self.shared.maybe_queue_wt_fc(self.session_id, WtFcMetric::Bidi, next_bidi);
    }
    fn mark_half_done(&mut self, is_out: bool) {
        if is_out {
            self.send_done = true;
        } else {
            self.recv_done = true;
        }
        self.finish_bidi_release(Some(is_out));
    }
    fn release_all(&mut self) {
        (self.send_done, self.recv_done) = (true, true);
        self.finish_bidi_release(None);
    }
    /// Writes payload bytes to the send half of this WebTransport bidirectional stream, enforcing peer session flow control.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
        if let Err(err) = write_wt_stream(&self.shared, self.session_id, &mut self.send, data).await {
            if matches!(err, QuinnH3Error::Write(_)) {
                self.mark_half_done(true);
            }
            return Err(err);
        }
        Ok(())
    }
    /// Reads payload bytes from the receive half of this WebTransport bidirectional stream, enforcing local session flow control.
    pub async fn read(&mut self, dst: &mut [u8]) -> Result<Option<usize>, QuinnH3Error> {
        let res = read_wt_stream(&self.shared, self.session_id, &mut self.buf, &mut self.recv, dst).await;
        if !matches!(res, Ok(Some(_))) {
            self.mark_half_done(false);
        }
        res
    }
    quinn_fwd! {
        @mut
        "Finishes the send half of the stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = { let r = s.send.finish(); s.mark_half_done(true); r?; Ok(()) };
        "Resets the send half of the stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = { let r = s.send.reset(QuinnH3Shared::varint(code.as_u64())); s.mark_half_done(true); r?; Ok(()) };
        "Sends `STOP_SENDING` on the receive half with an RFC 9114 [`H3ErrorCode`]." => stop(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = { let r = s.recv.stop(QuinnH3Shared::varint(code.as_u64())); s.mark_half_done(false); r?; Ok(()) };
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

struct QuinnH3Shared {
    quic: quinn::Connection,
    h3: Mutex<H3Connection>,
    local_control: AsyncMutex<Option<quinn::SendStream>>,
    local_qpack_encoder: AsyncMutex<CriticalSendStream>,
    local_qpack_decoder: AsyncMutex<CriticalSendStream>,
    qpack_unblock: Mutex<QpackUnblockState>,
    wt_uni_tx: mpsc::Sender<QuinnH3WebTransportUniStream>,
    wt_uni_rx: AsyncMutex<mpsc::Receiver<QuinnH3WebTransportUniStream>>,
    bidi_demux_started: AtomicBool,
    h3_bidi_tx: mpsc::Sender<QuinnH3BidiStream>,
    h3_bidi_rx: AsyncMutex<mpsc::Receiver<QuinnH3BidiStream>>,
    wt_bidi_tx: mpsc::Sender<QuinnH3WebTransportBidiStream>,
    wt_bidi_rx: AsyncMutex<mpsc::Receiver<QuinnH3WebTransportBidiStream>>,
    wt_fc_pending: Mutex<HashMap<u64, WtFcPending>>,
    wt_max_data_notify: Notify,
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
        self.wt_session_notify.notify_waiters();
    }
    fn propagate_conn_error(&self, err: H3Error) -> QuinnH3Error {
        if err.is_connection_error() {
            self.close_with_h3_code(err.h3_error_code(), b"HTTP/3 protocol error");
        }
        QuinnH3Error::H3(err)
    }
    fn charge_wt_peer_data(&self, session_id: u64, len: usize) -> Result<(), QuinnH3Error> {
        let mut h3 = self.lock_h3();
        h3.check_wt_peer_fc(session_id, WtFcMetric::Data, len as u64)?;
        h3.record_wt_peer_fc(session_id, WtFcMetric::Data, len as u64);
        Ok(())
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
    fn take_wt_fc(&self, session_id: u64) -> Option<WtFcPending> {
        Self::lock_mutex(&self.wt_fc_pending).remove(&session_id)
    }
    fn clear_wt_max_data(&self, session_id: u64) {
        let _ = self.take_wt_fc(session_id);
        self.wt_session_notify.notify_waiters();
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

async fn write_wt_stream(shared: &QuinnH3Shared, session_id: u64, send: &mut quinn::SendStream, data: &[u8]) -> Result<(), QuinnH3Error> {
    if !data.is_empty() {
        shared.charge_wt_peer_data(session_id, data.len())?;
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
    let mut out = Vec::with_capacity(sc.headers().len());
    for hdr in sc.headers() {
        let name = hdr.name.as_slice(buf).to_vec();
        let value = hdr.value.as_slice(buf).to_vec();
        out.push((name, value));
    }
    out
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
        let (wt_uni_tx, wt_uni_rx) = mpsc::channel(wt_cap);
        let (h3_bidi_tx, h3_bidi_rx) = mpsc::channel(bidi_cap);
        let (wt_bidi_tx, wt_bidi_rx) = mpsc::channel(wt_cap);
        Self {
            shared: Arc::new(QuinnH3Shared {
                quic: conn,
                h3: Mutex::new(h3),
                local_control: AsyncMutex::new(None),
                local_qpack_encoder: AsyncMutex::new(CriticalSendStream::default()),
                local_qpack_decoder: AsyncMutex::new(CriticalSendStream::default()),
                qpack_unblock: Mutex::new(QpackUnblockState::default()),
                wt_uni_tx,
                wt_uni_rx: AsyncMutex::new(wt_uni_rx),
                bidi_demux_started: AtomicBool::new(false),
                h3_bidi_tx,
                h3_bidi_rx: AsyncMutex::new(h3_bidi_rx),
                wt_bidi_tx,
                wt_bidi_rx: AsyncMutex::new(wt_bidi_rx),
                wt_fc_pending: Mutex::new(HashMap::new()),
                wt_max_data_notify: Notify::new(),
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
        if !self.shared.in_0rtt.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut h3 = self.shared.lock_h3();
        Self::validate_conn_alpn(&self.shared.quic, &mut h3, true, true)?;
        self.shared.in_0rtt.store(false, Ordering::Release);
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
        "Accepts an incoming peer-initiated bidirectional HTTP/3 request stream, demuxed concurrently from WebTransport bidirectional streams." => accept_request_stream(s) -> Result<QuinnH3BidiStream, QuinnH3Error> = s.accept_demuxed_bidi(&s.shared.h3_bidi_rx).await;
        "Accepts the next incoming peer-initiated WebTransport unidirectional stream dispatched by [`Self::drive_uni_streams`]." => accept_webtransport_uni(s) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> = Ok(s.shared.wt_uni_rx.lock().await.recv().await);
        "Accepts an incoming peer-initiated WebTransport bidirectional stream, validating its `0x41` signal and session ID without head-of-line blocking on stalled peer streams." => accept_webtransport_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.accept_demuxed_bidi(&s.shared.wt_bidi_rx).await;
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
        let mut buf = cursor_from_vec_offset(buffered, 0);
        let mut tmp = vec![0u8; chunk_size].into_boxed_slice();
        loop {
            match kind {
                CriticalUniKind::Control => {
                    while !buf.is_empty() {
                        let step = self.shared.lock_h3().feed_control_frame(buf.as_slice()).map(|(_, consumed)| consumed);
                        match step {
                            Ok(consumed) => buf.consume(consumed),
                            Err(H3Error::Incomplete) => break,
                            Err(err) => return Err(self.shared.propagate_conn_error(err)),
                        }
                    }
                }
                CriticalUniKind::QpackEncoder => {
                    if !buf.is_empty() {
                        let (consumed_res, unblocked, conn_err) = {
                            let mut h3 = self.shared.lock_h3();
                            let res = h3.feed_qpack_encoder_stream(buf.as_slice());
                            let mut unblocked = Vec::new();
                            let mut conn_err = None;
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
                        self.shared.deliver_unblocked_frames(unblocked);
                        self.shared.flush_qpack_decoder().await?;
                        if let Some(err) = conn_err {
                            return Err(self.shared.propagate_conn_error(err));
                        }
                        match consumed_res {
                            Ok(consumed) => {
                                if consumed > 0 {
                                    buf.consume(consumed);
                                }
                            }
                            Err(H3Error::Incomplete) => {}
                            Err(err) => return Err(self.shared.propagate_conn_error(err)),
                        }
                    }
                }
                CriticalUniKind::QpackDecoder => {
                    if !buf.is_empty() {
                        let res = self.shared.lock_h3().feed_qpack_decoder_stream(buf.as_slice());
                        match res {
                            Ok(consumed) => {
                                if consumed > 0 {
                                    buf.consume(consumed);
                                }
                            }
                            Err(H3Error::Incomplete) => {}
                            Err(err) => return Err(self.shared.propagate_conn_error(err)),
                        }
                    }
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
                    Ok(Some(stream @ (QuinnH3UniStream::Control { .. } | QuinnH3UniStream::QpackEncoder { .. } | QuinnH3UniStream::QpackDecoder { .. }))) => {
                        let (kind, stream_id, recv, buffered) = match stream {
                            QuinnH3UniStream::Control { stream_id, recv, buffered } => (CriticalUniKind::Control, stream_id, recv, buffered),
                            QuinnH3UniStream::QpackEncoder { stream_id, recv, buffered } => (CriticalUniKind::QpackEncoder, stream_id, recv, buffered),
                            QuinnH3UniStream::QpackDecoder { stream_id, recv, buffered } => (CriticalUniKind::QpackDecoder, stream_id, recv, buffered),
                            _ => return,
                        };
                        drop(permit);
                        let _ = conn.drive_critical_uni_stream(kind, stream_id, recv, buffered).await;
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
                                let wt_stream = QuinnH3WebTransportUniStream { shared: Arc::clone(&conn.shared), stream_id, session_id, recv, buf: cursor_from_vec_offset(buffered, used), released: false };
                                if let Err(mpsc::error::TrySendError::Full(mut rejected) | mpsc::error::TrySendError::Closed(mut rejected)) = conn.shared.wt_uni_tx.try_send(wt_stream) {
                                    let _ = rejected.recv.stop(QuinnH3Shared::varint(WT_BUFFERED_STREAM_REJECTED));
                                    rejected.release_state();
                                }
                            }
                            Err(err) => {
                                let code = if err == H3Error::Incomplete { H3ErrorCode::RequestRejected } else { err.h3_error_code() };
                                conn.drive_uni_stop_and_release(stream_id, &mut recv, code, true);
                            }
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
        let stream_id = u64::from(recv.id());
        let mut buf = Vec::with_capacity(64);
        let mut tmp = [0u8; 512];
        let mut eof = false;
        let first_type = loop {
            if !buf.is_empty() {
                match decode_varint(&buf) {
                    Ok((ty, _)) => break Some(ty),
                    Err(H3Error::Incomplete) if buf.len() < 8 => {}
                    Err(_) => break None,
                }
            }
            match read_bidi_prefix_chunk(&mut recv, &mut buf, &mut tmp).await {
                Ok(false) => {}
                Ok(true) => {
                    eof = true;
                    break None;
                }
                Err(()) => {
                    abort_bidi_pair(&mut send, &mut recv, H3ErrorCode::RequestRejected);
                    return;
                }
            }
        };
        if first_type == Some(BIDI_STREAM_WEBTRANSPORT) {
            let parsed = loop {
                match decode_webtransport_bidi_header(&buf) {
                    Ok(v) => break Ok(v),
                    Err(H3Error::Incomplete) if !eof && buf.len() < 16 => {}
                    Err(err) => break Err(err),
                }
                match read_bidi_prefix_chunk(&mut recv, &mut buf, &mut tmp).await {
                    Ok(false) => {}
                    Ok(true) => {
                        eof = true;
                        break Err(H3Error::Incomplete);
                    }
                    Err(()) => break Err(H3Error::RequestRejected),
                }
            };
            match parsed {
                Ok((session_id, used)) => {
                    let bind_res = self.shared.bind_wt_stream_with_wait(stream_id, session_id, false).await;
                    if let Err(err) = bind_res {
                        abort_bidi_pair(&mut send, &mut recv, err.h3_error_code());
                        return;
                    }
                    let wt_stream =
                        QuinnH3WebTransportBidiStream { shared: Arc::clone(&self.shared), stream_id, session_id, send, recv, buf: cursor_from_vec_offset(buf, used), send_done: false, recv_done: eof, released: false };
                    if let Err(mpsc::error::TrySendError::Full(mut rejected) | mpsc::error::TrySendError::Closed(mut rejected)) = self.shared.wt_bidi_tx.try_send(wt_stream) {
                        abort_bidi_pair(&mut rejected.send, &mut rejected.recv, H3ErrorCode::from_u64(WT_BUFFERED_STREAM_REJECTED));
                        rejected.release_all();
                    }
                }
                Err(err) => {
                    abort_bidi_pair(&mut send, &mut recv, err.h3_error_code());
                }
            }
            return;
        }
        self.dispatch_h3_bidi(QuinnH3BidiStream::with_buffered(Arc::clone(&self.shared), send, recv, cursor_from_vec_offset(buf, 0), eof));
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
    fn precheck_wt_open(&self, session_id: u64, metric: WtFcMetric) -> Result<(), QuinnH3Error> {
        let h3 = self.shared.lock_h3();
        if !h3.is_webtransport_session(session_id) {
            return Err(QuinnH3Error::H3(H3Error::RequestRejected));
        }
        h3.check_wt_peer_fc(session_id, metric, 1)?;
        Ok(())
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
    async fn init_wt_outbound_stream(&self, session_id: u64, is_uni: bool, send: &mut quinn::SendStream, recv: Option<&mut quinn::RecvStream>) -> Result<u64, QuinnH3Error> {
        let stream_id = self.wt_local_stream_id(send.id().index(), is_uni)?;
        let mut hdr = Vec::with_capacity(16);
        let metric = if is_uni {
            encode_webtransport_uni_header(session_id, &mut hdr)?;
            WtFcMetric::Uni
        } else {
            encode_webtransport_bidi_header(session_id, &mut hdr)?;
            WtFcMetric::Bidi
        };
        {
            let mut h3 = self.shared.lock_h3();
            if let Err(err) = h3.check_wt_peer_fc(session_id, metric, 1) {
                if let Some(r) = recv {
                    abort_bidi_pair(send, r, err.h3_error_code());
                } else {
                    let _ = send.reset(QuinnH3Shared::varint(err.h3_error_code().as_u64()));
                }
                return Err(QuinnH3Error::H3(err));
            }
            h3.record_wt_peer_fc(session_id, metric, 1);
            if is_uni {
                h3.register_wt_out_uni_stream(stream_id, session_id);
            } else {
                h3.register_wt_bidi_stream(stream_id, session_id);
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
    /// Opens a new locally initiated WebTransport unidirectional stream bound to active `session_id`.
    pub async fn open_webtransport_uni(&self, session_id: u64) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> {
        self.precheck_wt_open(session_id, WtFcMetric::Uni)?;
        let mut send = self.shared.quic.open_uni().await?;
        let stream_id = self.init_wt_outbound_stream(session_id, true, &mut send, None).await?;
        Ok(QuinnH3WebTransportUniSendStream { shared: Arc::clone(&self.shared), stream_id, session_id, send, released: false })
    }
    /// Opens a new locally initiated WebTransport bidirectional stream bound to active `session_id`.
    pub async fn open_webtransport_bidi(&self, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> {
        self.precheck_wt_open(session_id, WtFcMetric::Bidi)?;
        let (mut send, mut recv) = self.shared.quic.open_bi().await?;
        let stream_id = self.init_wt_outbound_stream(session_id, false, &mut send, Some(&mut recv)).await?;
        Ok(QuinnH3WebTransportBidiStream { shared: Arc::clone(&self.shared), stream_id, session_id, send, recv, buf: CursorBuf::new(), send_done: false, recv_done: false, released: false })
    }
    /// Returns the maximum RFC 9297 HTTP/3 datagram payload size in bytes currently writable for `quarter_stream_id`,
    /// or `None` if datagrams are not negotiated, `quarter_stream_id` is invalid, or the peer reports no datagram MTU.
    #[inline]
    pub fn max_datagram_payload_size(&self, quarter_stream_id: u64) -> Option<usize> {
        let stream_id = quarter_stream_id.checked_mul(4).filter(|&s| s <= MAX_VARINT)?;
        if !self.shared.lock_h3().h3_datagram_enabled() {
            return None;
        }
        h3_max_datagram_payload_size(self.shared.quic.max_datagram_size()?, stream_id)
    }
    /// Encodes and sends an RFC 9297 HTTP/3 datagram associated with `quarter_stream_id` (`stream_id / 4`).
    ///
    /// Enforces RFC 9297 `SETTINGS_H3_DATAGRAM` negotiation, active stream/session validation, and
    /// QUIC datagram MTU bounds before allocating the wire buffer.
    pub fn send_datagram(&self, quarter_stream_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error> {
        let stream_id = quarter_stream_id.checked_mul(4).filter(|&s| s <= MAX_VARINT).ok_or(H3Error::IdError)?;
        let qid_len = self.shared.lock_h3().validate_outbound_datagram(stream_id, payload.len(), self.shared.quic.max_datagram_size())?;
        let mut wire = Vec::with_capacity(qid_len.saturating_add(payload.len()));
        encode_h3_datagram(stream_id, payload, &mut wire)?;
        self.shared.quic.send_datagram(Bytes::from(wire))?;
        Ok(())
    }
    /// Receives and validates the next RFC 9297 HTTP/3 datagram, returning `(stream_id, payload)`.
    ///
    /// Enforces RFC 9297 `SETTINGS_H3_DATAGRAM` negotiation, active stream/session validation, and
    /// payload-size bounds before allocating the owned payload buffer.
    pub async fn recv_datagram(&self) -> Result<(u64, Vec<u8>), QuinnH3Error> {
        {
            let h3 = self.shared.lock_h3();
            if !h3.h3_datagram_enabled() {
                return Err(QuinnH3Error::H3(H3Error::SettingsError));
            }
        }
        let raw = self.shared.quic.read_datagram().await?;
        let parsed = {
            let h3 = self.shared.lock_h3();
            if raw.len() > h3.config().max_frame_payload_size {
                Err(H3Error::FrameTooLarge)
            } else {
                match h3.feed_datagram(&raw) {
                    Ok(H3Event::Datagram { stream_id, payload }) => Ok((stream_id, payload.to_vec())),
                    Ok(_) => Err(H3Error::FrameError),
                    Err(err) => Err(err),
                }
            }
        };
        parsed.map_err(|err| self.shared.propagate_conn_error(err))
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
        if let Err(err) = stream.write_all(&wire).await {
            self.shared.close_with_h3_code(H3ErrorCode::ClosedCriticalStream, b"control stream write failed");
            return Err(QuinnH3Error::Write(err));
        }
        Ok(())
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
        Self {
            send: QuinnH3SendStream { shared: Arc::clone(&shared), stream_id, send, flags: Arc::clone(&flags), last_synced_prio: None },
            recv: QuinnH3RecvStream { shared, stream_id, recv, buf, read_buf: None, eof, remaining_data: 0, pending_blocked: 0, flags },
        }
    }
    /// Splits this bidirectional stream into independent send and receive halves.
    #[inline]
    pub fn split(self) -> (QuinnH3SendStream, QuinnH3RecvStream) {
        (self.send, self.recv)
    }
    quinn_fwd! {
        @ref
        "Returns `true` if the parent connection is currently in `0-RTT` early data." => is_early_data(s) -> bool = s.send.shared.in_0rtt.load(Ordering::Acquire);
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
    /// automatically flushing any queued `WT_MAX_DATA` flow-control replenishment capsules on the send half.
    pub async fn recv_capsules(&mut self) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> {
        loop {
            let _ = self.send.flush_wt_max_data().await?;
            tokio::select! {
                res = self.recv.recv_capsules() => return res,
                () = self.send.shared.wt_max_data_notify.notified() => {}
            }
        }
    }
}

/// Send half of a [`QuinnH3BidiStream`].
pub struct QuinnH3SendStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    send: quinn::SendStream,
    flags: Arc<AtomicU8>,
    last_synced_prio: Option<H3Priority>,
}

impl fmt::Debug for QuinnH3SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnH3SendStream").field("stream_id", &self.stream_id).finish_non_exhaustive()
    }
}

impl QuinnH3SendStream {
    fn release_if_recv_done(&self) {
        let prev = self.flags.fetch_or(STREAM_FLAG_SEND_DONE, Ordering::AcqRel);
        if (prev & STREAM_FLAG_RECV_DONE) != 0 && (prev & STREAM_FLAG_CLEANED_UP) == 0 {
            let prev2 = self.flags.fetch_or(STREAM_FLAG_CLEANED_UP, Ordering::AcqRel);
            if (prev2 & STREAM_FLAG_CLEANED_UP) == 0 {
                let mut h3 = self.shared.lock_h3();
                if h3.is_webtransport_session(self.stream_id) || h3.is_active_datagram_stream(self.stream_id) {
                    h3.reset_request_stream(self.stream_id);
                }
                self.shared.remove_unblock_stream(self.stream_id);
            }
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
        self.send.write_all(wire).await.map_err(|err| self.handle_write_err(err))
    }
    async fn write_all_chunks_checked(&mut self, chunks: &mut [Bytes]) -> Result<(), QuinnH3Error> {
        self.send.write_all_chunks(chunks).await.map_err(|err| self.handle_write_err(err))
    }
    async fn send_qpack_wire<F>(&mut self, cap: usize, fin: bool, encode: F) -> Result<usize, QuinnH3Error>
    where
        F: FnOnce(&mut H3Connection, &mut Vec<u8>, &mut Vec<u8>) -> Result<usize, H3Error>,
    {
        let wire = {
            let mut enc_guard = self.shared.local_qpack_encoder.lock().await;
            let (wire, enc_bytes) = {
                let mut h3 = self.shared.lock_h3();
                let (mut wire, mut enc) = (Vec::with_capacity(cap), Vec::new());
                encode(&mut h3, &mut wire, &mut enc)?;
                (wire, enc)
            };
            self.shared.write_or_buffer_qpack(&mut enc_guard, &enc_bytes, b"QPACK encoder stream write failed").await?;
            wire
        };
        self.sync_priority_from_conn();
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
    fn sync_priority_from_conn(&mut self) {
        let prio = self.shared.lock_h3().stream_priority(self.stream_id);
        if self.last_synced_prio != Some(prio) && (prio != H3Priority::DEFAULT || self.last_synced_prio.is_some()) {
            let _ = self.set_priority(prio);
            self.last_synced_prio = Some(prio);
        }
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
        self.sync_priority_from_conn();
        let max = self.shared.lock_h3().check_data_frame_limit()?;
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
        let total = match self.prepare_data_send(payload.is_empty()).await? {
            Err(n) => n,
            Ok(max) => {
                let mut total = 0usize;
                for chunk in payload.chunks(max) {
                    let hdr = H3FrameHeaderBuf::encode_data_header(chunk.len() as u64)?;
                    self.write_all_checked(hdr.as_bytes()).await?;
                    self.write_all_checked(chunk).await?;
                    total = total.saturating_add(hdr.len()).saturating_add(chunk.len());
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
                while !payload.is_empty() {
                    let take = payload.len().min(max);
                    let chunk = payload.split_to(take);
                    let hdr = H3FrameHeaderBuf::encode_data_header(chunk.len() as u64)?;
                    let hdr_len = hdr.len();
                    let mut bufs = [Bytes::copy_from_slice(hdr.as_bytes()), chunk];
                    self.write_all_chunks_checked(&mut bufs).await?;
                    total = total.saturating_add(hdr_len).saturating_add(take);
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
        self.shared.lock_h3().validate_outbound_capsule(self.stream_id, capsule, true)?;
        let mut cap_bytes = Vec::with_capacity(32);
        encode_capsule(capsule, &mut cap_bytes)?;
        let hdr = H3FrameHeaderBuf::encode_data_header(cap_bytes.len() as u64)?;
        let total = hdr.len().saturating_add(cap_bytes.len());
        self.write_all_checked(hdr.as_bytes()).await?;
        if !cap_bytes.is_empty() {
            self.write_all_checked(&cap_bytes).await?;
        }
        if self.shared.lock_h3().commit_outbound_capsule(self.stream_id, capsule) {
            self.shared.clear_wt_max_data(self.stream_id);
        }
        if fin {
            self.finish()?;
        }
        Ok(total)
    }
    /// Sends any pending `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules queued for this WebTransport session stream.
    pub async fn flush_wt_max_data(&mut self) -> Result<bool, QuinnH3Error> {
        let Some(p) = self.shared.take_wt_fc(self.stream_id) else {
            return Ok(false);
        };
        let mut sent = false;
        for cap in [
            p.max_data.map(|max_data| Capsule::WtMaxData { max_data }),
            p.max_streams_bidi.map(|max_streams| Capsule::WtMaxStreamsBidi { max_streams }),
            p.max_streams_uni.map(|max_streams| Capsule::WtMaxStreamsUni { max_streams }),
        ]
        .into_iter()
        .flatten()
        {
            self.send_capsule(&cap, false).await?;
            sent = true;
        }
        Ok(sent)
    }
    /// Finishes the send stream (`FIN`).
    #[inline]
    pub fn finish(&mut self) -> Result<(), QuinnH3Error> {
        let res = self.send.finish();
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
        let res = self.send.reset(QuinnH3Shared::varint(code.as_u64()));
        self.shared.lock_h3().on_stream_stop_sending(self.stream_id, code);
        self.release_if_recv_done();
        res?;
        Ok(())
    }
    /// Maps RFC 9218 urgency (`0..=7`) to `quinn` stream priority (`7` highest .. `0` lowest).
    #[inline]
    pub fn set_priority(&self, priority: H3Priority) -> Result<(), QuinnH3Error> {
        let quinn_prio = i32::from(7u8.saturating_sub(priority.urgency.min(7)));
        self.send.set_priority(quinn_prio)?;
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
    flags: Arc<AtomicU8>,
}

impl fmt::Debug for QuinnH3RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuinnH3RecvStream").field("stream_id", &self.stream_id).field("buffered_len", &self.buf.len()).field("eof", &self.eof).finish_non_exhaustive()
    }
}

impl QuinnH3RecvStream {
    #[inline]
    fn mark_recv_done(&self) {
        self.flags.fetch_or(STREAM_FLAG_RECV_DONE, Ordering::AcqRel);
        self.shared.remove_unblock_stream(self.stream_id);
    }
    fn release_stream_state(&self) {
        let prev = self.flags.fetch_or(STREAM_FLAG_RECV_DONE | STREAM_FLAG_CLEANED_UP, Ordering::AcqRel);
        if (prev & STREAM_FLAG_CLEANED_UP) == 0 && (prev & STREAM_FLAG_RECV_DONE) == 0 {
            self.shared.lock_h3().reset_request_stream(self.stream_id);
            self.shared.remove_unblock_stream(self.stream_id);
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
            if self.pending_blocked > 0 {
                let unblocked = match self.shared.wait_unblocked(self.stream_id).await {
                    Ok(item) => item,
                    Err(err) => {
                        self.release_stream_state();
                        return Err(err);
                    }
                };
                self.pending_blocked -= 1;
                match unblocked {
                    Ok(frame) => {
                        self.mark_done_if_frame_fin(&frame);
                        return Ok(Some(frame));
                    }
                    Err(err) => return Err(self.handle_h3_error(err)),
                }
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
                let want = (self.remaining_data.min(READ_CHUNK_SIZE as u64)) as usize;
                let mut data = vec![0u8; want];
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
                            let is_last = self.eof && self.buf.is_empty();
                            return self.deliver_data_chunk(Vec::new(), is_last);
                        }
                        self.remaining_data = hdr.length;
                        continue;
                    }
                    Ok(_) => {}
                    Err(H3Error::Incomplete) => {
                        if self.eof {
                            return Err(self.handle_h3_error(H3Error::FrameError));
                        }
                    }
                    Err(err) => return Err(self.handle_h3_error(err)),
                }
                let (step, has_dec_bytes) = {
                    let mut h3 = self.shared.lock_h3();
                    let role = h3.role();
                    let unread = self.buf.as_slice();
                    let feed_res = if role == H3Role::Server { h3.feed_request_frame(self.stream_id, unread, self.eof) } else { h3.feed_response_frame(self.stream_id, unread, self.eof) };
                    let mapped = match feed_res {
                        Ok((ev, consumed)) => Ok((map_h3_event(ev, &h3), consumed)),
                        Err(err) => Err(err),
                    };
                    (mapped, h3.has_decoder_stream_bytes())
                };
                if has_dec_bytes {
                    self.shared.flush_qpack_decoder().await?;
                }
                match step {
                    Ok((Some(QuinnH3StreamFrame::Blocked), consumed)) => {
                        self.buf.consume(consumed);
                        self.pending_blocked += 1;
                        continue;
                    }
                    Ok((Some(frame), consumed)) => {
                        self.buf.consume(consumed);
                        self.mark_done_if_frame_fin(&frame);
                        if matches!(frame, QuinnH3StreamFrame::ResponseHeaders(_)) {
                            self.shared.wt_session_notify.notify_waiters();
                        }
                        return Ok(Some(frame));
                    }
                    Ok((None, consumed)) => {
                        self.buf.consume(consumed);
                        continue;
                    }
                    Err(H3Error::Incomplete) => {
                        if self.eof {
                            return Err(self.handle_h3_error(H3Error::FrameError));
                        }
                    }
                    Err(err) => return Err(self.handle_h3_error(err)),
                }
            }
            if self.eof {
                let res = self.shared.lock_h3().finish_request_stream(self.stream_id);
                return match res {
                    Ok(()) => {
                        self.mark_recv_done();
                        Ok(None)
                    }
                    Err(err) => Err(self.handle_h3_error(err)),
                };
            }
            if self.buf.len() > max_buf {
                return Err(self.handle_h3_error(H3Error::FrameTooLarge));
            }
            self.read_into_buf().await?;
        }
    }
    /// Reads the next HTTP/3 `DATA` frame from this Extended CONNECT / WebTransport session stream and decodes its RFC 9297 capsules.
    ///
    /// Returns `Ok(None)` on clean `FIN` with no remaining capsules.
    pub async fn recv_capsules(&mut self) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> {
        loop {
            match self.recv_frame().await? {
                Some(QuinnH3StreamFrame::Data { data, fin }) => {
                    let mut out = Vec::new();
                    let res = {
                        let mut h3 = self.shared.lock_h3();
                        h3.feed_capsule_data(self.stream_id, &data, fin, |ev, _| {
                            if let Some(cap) = map_capsule_event(ev) {
                                out.push(cap);
                            }
                        })
                    };
                    if let Err(err) = res {
                        return Err(self.handle_h3_error(err));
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
