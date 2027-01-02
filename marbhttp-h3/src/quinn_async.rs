//! Opt-in async [`quinn`] transport adapter wrapping [`quinn::Connection`] to drive [`H3Connection`].
//! Enabled via the `quinn` Cargo feature (default builds remain `#![no_std]` + `alloc` with zero third-party deps).
use crate::{
    conn::{H3Config, H3Connection, H3Event, H3Role, PeerSettings},
    conn_state::{CursorBuf, WtFcMetric},
    error::{H3Error, H3ErrorCode},
    frame::{h3_max_datagram_payload_size, Capsule, H3FrameHeader, H3FrameHeaderBuf, H3FrameType, H3Priority, UniStreamType, WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE},
    masque::{
        connect_ip_request_headers, connect_udp_request_headers, decode_ip_capsule_raw, decode_masque_datagram, encode_address_assign, encode_address_request, encode_route_advertisement,
        masque_max_datagram_payload_size, masque_response_headers, AssignedAddress, ConnectIpSession, IpAddressRange, IpCapsule, RequestedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST,
        CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
    },
    qlog::H3ConnectionStats,
    quic::{ConnectionCloseFrame, QuicPacketHeader, QUIC_VERSION_1},
    varint::{decode_varint, varint_len, MAX_VARINT},
    EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest, SliceSink, TOO_EARLY_H2_H3_HEADERS,
};
use alloc::{
    boxed::Box,
    collections::VecDeque,
    string::String,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use bytes::Bytes;
use core::fmt;
use core::future::Future;
use core::ops::ControlFlow;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use marbhttp_header_secure::{
    altsvc::{AltSvcCache, AltSvcCacheConfig, AltSvcError, OriginKey},
    origin::{OriginPayloadError, OriginPayloadIter},
    pool::{parse_https_origin_host_port, AltSvcPoolDecision, ConnectionPool, DialOutcome, MuxAcquireOutcome, MuxConnId, MuxLiveness, MuxPoolStats, MuxReleaseOutcome, PoolConfig, PoolError, PoolKey},
    ByteSink,
};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify, Semaphore};
const FRAME_HEADER_OVERHEAD: usize = 16;
const READ_CHUNK_SIZE: usize = 16 * 1024;
const INCREMENTAL_CHUNK_SIZE: usize = 16 * 1024;
const DATA_COALESCE_BUF_LIMIT: usize = 16 * 1024;
const DATA_LARGE_PREFIX_COALESCE: usize = 256;
const CONTROL_READ_CHUNK_SIZE: usize = 4096;
const QPACK_DECODER_READ_CHUNK_SIZE: usize = 1024;
const UNI_TYPE_READ_BUF_SIZE: usize = 64;
const MAX_CONCURRENT_UNI_CLASSIFIERS: usize = 32;
const UNI_TYPE_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_EARLY_DATAGRAMS: usize = 64;
const CONTROL_EVENT_CHANNEL_CAP: usize = 64;
const ZERO_RTT_STATE_IDLE: u8 = 0;
const ZERO_RTT_STATE_RESET_ONLY: u8 = 1;
const ZERO_RTT_STATE_RESET_AND_REOPEN: u8 = 2;
const ZERO_RTT_STATE_REOPEN: u8 = 3;
fn lock_mutex<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
fn is_clean_close(err: &quinn::ConnectionError) -> bool {
    matches!(err, quinn::ConnectionError::ApplicationClosed(_) | quinn::ConnectionError::LocallyClosed)
}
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
macro_rules! define_quinn_error {
    (tuple: { $($tdoc:literal => $tvar:ident($tty:ty) : $tmsg:literal;)* } unit: { $($udoc:literal => $uvar:ident : $umsg:literal $(, from: $ufrom:ty)?;)* }) => {
        /// Error type returned by async [`quinn`] HTTP/3 adapter operations.
        #[non_exhaustive] #[derive(Debug)]
        pub enum QuinnH3Error { $(#[doc = $tdoc] $tvar($tty),)* $(#[doc = $udoc] $uvar,)* }
        impl fmt::Display for QuinnH3Error {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { match self { $(Self::$tvar(e) => write!(f, "{}: {e}", $tmsg),)* $(Self::$uvar => f.write_str($umsg),)* } }
        }
        impl core::error::Error for QuinnH3Error {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { match self { $(Self::$tvar(e) => Some(e),)* $(Self::$uvar => None,)* } }
        }
        $(impl From<$tty> for QuinnH3Error { #[inline] fn from(err: $tty) -> Self { Self::$tvar(err) } })*
        $($(impl From<$ufrom> for QuinnH3Error { #[inline] fn from(_: $ufrom) -> Self { Self::$uvar } })?)*
    };
}
define_quinn_error! {
    tuple: {
        "HTTP/3 framing, QPACK, lifecycle, or header security error." => H3(H3Error) : "HTTP/3 error";
        "Underlying `quinn` QUIC connection error." => Connection(quinn::ConnectionError) : "quinn connection error";
        "Underlying `quinn` QUIC stream write error." => Write(quinn::WriteError) : "quinn stream write error";
        "Underlying `quinn` QUIC stream read error." => Read(quinn::ReadError) : "quinn stream read error";
        "Sending an RFC 9297 HTTP/3 datagram failed." => SendDatagram(quinn::SendDatagramError) : "quinn send datagram error";
    }
    unit: {
        "Target `quinn` QUIC stream is already closed or finished." => ClosedStream : "quinn stream is closed", from: quinn::ClosedStream;
        "Attempted to send a control frame before [`QuinnH3Connection::open_control_streams`] was called." => ControlStreamNotInitialized : "local HTTP/3 control stream has not been opened";
    }
}
impl QuinnH3Error {
    /// Returns `true` if this error indicates that QUIC 0-RTT early data was rejected by the peer.
    #[inline]
    pub const fn is_zero_rtt_rejected(&self) -> bool {
        matches!(self, Self::Write(quinn::WriteError::ZeroRttRejected) | Self::Read(quinn::ReadError::ZeroRttRejected) | Self::H3(H3Error::ZeroRttReplayRejected))
    }
    /// Returns `true` if RFC 9114 §8.1 / RFC 8470 guarantees the request was not processed and is safe to retry for an idempotent method.
    #[inline]
    pub fn is_retryable_request_error(&self) -> bool {
        match self {
            Self::H3(e) => e.is_retryable_request_error(),
            Self::Write(quinn::WriteError::ZeroRttRejected) | Self::Read(quinn::ReadError::ZeroRttRejected) => true,
            Self::Write(quinn::WriteError::Stopped(code)) | Self::Read(quinn::ReadError::Reset(code)) => H3ErrorCode::from_u64(code.into_inner()).is_retryable_request_error(),
            _ => false,
        }
    }
}
macro_rules! quinn_fwd {
    (@fn $($doc:literal => $fn:ident($($arg:ident: $ty:ty),*) -> $ret:ty = $body:expr;)*) => {
        $(#[doc = $doc] #[inline] pub fn $fn($($arg: $ty),*) -> $ret { $body })*
    };
    (@afn $($doc:literal => $fn:ident($($arg:ident: $ty:ty),*) -> $ret:ty = $body:expr;)*) => {
        $(#[doc = $doc] pub async fn $fn($($arg: $ty),*) -> $ret { $body })*
    };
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
    (@priv_fn $($fn:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)? = $body:expr;)*) => {
        $(fn $fn($($arg: $ty),*) $(-> $ret)? { $body })*
    };
    (@priv_ref $($fn:ident($s:ident $(, $arg:ident: $ty:ty)*) $(-> $ret:ty)? = $body:expr;)*) => {
        $(fn $fn(&self $(, $arg: $ty)*) $(-> $ret)? { let $s = self; $body })*
    };
    (@priv_mut $($fn:ident($s:ident $(, $arg:ident: $ty:ty)*) $(-> $ret:ty)? = $body:expr;)*) => {
        $(fn $fn(&mut self $(, $arg: $ty)*) $(-> $ret)? { let $s = self; $body })*
    };
    (@priv_amut $($fn:ident($s:ident $(, $arg:ident: $ty:ty)*) $(-> $ret:ty)? = $body:expr;)*) => {
        $(async fn $fn(&mut self $(, $arg: $ty)*) $(-> $ret)? { let $s = self; $body })*
    };
    (@priv_aref $($fn:ident($s:ident $(, $arg:ident: $ty:ty)*) $(-> $ret:ty)? = $body:expr;)*) => {
        $(async fn $fn(&self $(, $arg: $ty)*) $(-> $ret)? { let $s = self; $body })*
    };
    (@priv_afn $($fn:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? = $body:expr;)*) => {
        $(async fn $fn($($arg: $ty),*) $(-> $ret)? { $body })*
    };
    (@drop $($ty:ty, $s:ident => $body:expr;)*) => {
        $(impl Drop for $ty { fn drop(&mut self) { let $s = self; $body } })*
    };
    (@debug $ty:ident, $s:ident => $($k:literal : $v:expr),* $(,)?) => {
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let $s = self;
                f.debug_struct(stringify!($ty))$(.field($k, &$v))*.finish_non_exhaustive()
            }
        }
    };
    (@wt_struct $doc:literal => $ty:ident, $drop_fn:ident $(, buf: $buf_f:ident)? { $($f:ident: $fty:ty,)* }) => {
        #[doc = $doc]
        pub struct $ty { shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, $($f: $fty,)* }
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { let mut d = f.debug_struct(stringify!($ty)); d.field("stream_id", &self.stream_id).field("session_id", &self.session_id);
                $(d.field("buffered_len", &self.$buf_f.len());)? d.finish_non_exhaustive() }
        }
        impl Drop for $ty { fn drop(&mut self) { self.$drop_fn(); } }
        impl $ty {
            #[doc = "Returns the numeric QUIC stream ID."] #[inline] pub fn stream_id(&self) -> u64 { self.stream_id }
            #[doc = "Returns the parent WebTransport session ID."] #[inline] pub fn session_id(&self) -> u64 { self.session_id }
        }
    };
    (@wt_send $ty:ident, $rel:ident) => {
        impl $ty {
            #[doc = "Writes payload bytes to this WebTransport stream, waiting asynchronously if peer session flow-control credits are temporarily exhausted."]
            pub async fn write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
                let (shared, sid, send) = (Arc::clone(&self.shared), self.session_id, Arc::clone(&self.send));
                wt_write_arc(&shared, sid, &send, data, true, || self.$rel()).await
            }
            #[doc = "Writes payload bytes to this WebTransport stream without waiting, returning `H3Error::BodyTooLarge` immediately if peer session credits are insufficient."]
            pub async fn try_write(&mut self, data: &[u8]) -> Result<(), QuinnH3Error> {
                let (shared, sid, send) = (Arc::clone(&self.shared), self.session_id, Arc::clone(&self.send));
                wt_write_arc(&shared, sid, &send, data, false, || self.$rel()).await
            }
            #[doc = "Finishes the send stream (`FIN`)."] #[inline] pub fn finish(&mut self) -> Result<(), QuinnH3Error> { let r = finish_send_arc(&self.send); self.$rel(); r }
            #[doc = "Resets the send stream with an RFC 9114 [`H3ErrorCode`]."]
            #[inline] pub fn reset(&mut self, code: H3ErrorCode) -> Result<(), QuinnH3Error> { let r = reset_send_arc(&self.send, QuinnH3Shared::varint(code.as_u64())); self.$rel(); r }
        }
        impl AsyncWrite for $ty {
            fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
                let this = self.get_mut();
                let (shared, sid, send) = (Arc::clone(&this.shared), this.session_id, Arc::clone(&this.send));
                let mut write_err = false;
                let res = wt_poll_write(&shared, sid, &send, this.fc_wait.get_mut().unwrap_or_else(|e| e.into_inner()), cx, buf, || write_err = true);
                if write_err { this.$rel(); }
                res
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Pin::new(&mut *lock_mutex(&self.get_mut().send)).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                let this = self.get_mut();
                let res = Pin::new(&mut *lock_mutex(&this.send)).poll_shutdown(cx);
                if matches!(res, Poll::Ready(_)) { this.$rel(); }
                res
            }
        }
    };
    (@wt_recv $ty:ident, $rel:ident) => {
        impl $ty {
            #[doc = "Reads payload bytes from this WebTransport stream, enforcing local session flow control."]
            pub async fn read(&mut self, dst: &mut [u8]) -> Result<Option<usize>, QuinnH3Error> {
                let (shared, sid, recv) = (Arc::clone(&self.shared), self.session_id, Arc::clone(&self.recv));
                let mut done = false;
                let res = wt_read_arc(&shared, sid, &mut self.buf, &recv, dst, || done = true).await;
                if done { self.$rel(); }
                res
            }
            #[doc = "Sends `STOP_SENDING` on the receive stream with an RFC 9114 [`H3ErrorCode`]."]
            #[inline] pub fn stop(&mut self, code: H3ErrorCode) -> Result<(), QuinnH3Error> { let res = stop_recv_arc(&self.recv, QuinnH3Shared::varint(code.as_u64())); self.$rel(); res }
        }
        impl AsyncRead for $ty {
            fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, dst: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
                let this = self.get_mut();
                let (shared, sid, recv) = (Arc::clone(&this.shared), this.session_id, Arc::clone(&this.recv));
                let mut done = false;
                let res = wt_poll_read(&shared, sid, &mut this.buf, &recv, cx, dst, || done = true);
                if done { this.$rel(); }
                res
            }
        }
    };
}
/// Owned HTTP/3 header block stored in a single contiguous byte buffer with `(name, value)` offset spans.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuinnH3Headers {
    buf: Vec<u8>,
    spans: Vec<(u32, u32, u32, u32)>,
}
impl QuinnH3Headers {
    quinn_fwd! {
        @priv_ref slice(s, span: (u32, u32)) -> &[u8] = &s.buf[span.0 as usize..span.1 as usize];
    }
    quinn_fwd! {
        @ref "Returns the number of header fields." => len(s) -> usize = s.spans.len();
        "Returns `true` if there are no header fields." => is_empty(s) -> bool = s.spans.is_empty();
        "Returns the `(name, value)` byte slices at `index`, if present." => get(s, index: usize) -> Option<(&[u8], &[u8])> = s.spans.get(index).map(|&(ns, ne, vs, ve)| (s.slice((ns, ne)), s.slice((vs, ve))));
    }
    /// Iterates over all `(name, value)` header pairs in wire order.
    #[inline]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&[u8], &[u8])> + '_ {
        self.spans.iter().map(|&(ns, ne, vs, ve)| (self.slice((ns, ne)), self.slice((vs, ve))))
    }
}
/// Owned, security-validated HTTP/3 request headers decoded from a bidirectional stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuinnH3RequestHeaders {
    method: (u32, u32),
    scheme: (u32, u32),
    authority: (u32, u32),
    path: (u32, u32),
    protocol: Option<(u32, u32)>,
    #[doc = "Parsed `content-length` header value, if present."]
    pub content_length: Option<u64>,
    #[doc = "All validated header name/value pairs in wire order."]
    pub headers: QuinnH3Headers,
    #[doc = "Whether the QUIC stream carried `FIN` with this frame."]
    pub fin: bool,
}
impl QuinnH3RequestHeaders {
    quinn_fwd! {
        @ref
        "Request `:method` pseudo-header bytes." => method(s) -> &[u8] = s.headers.slice(s.method);
        "Request `:scheme` pseudo-header bytes (empty for classic `CONNECT`)." => scheme(s) -> &[u8] = s.headers.slice(s.scheme);
        "Request `:authority` pseudo-header bytes (or `host` fallback)." => authority(s) -> &[u8] = s.headers.slice(s.authority);
        "Request `:path` pseudo-header bytes (empty for classic `CONNECT`)." => path(s) -> &[u8] = s.headers.slice(s.path);
        "Optional RFC 9220 `:protocol` pseudo-header bytes for Extended `CONNECT`." => protocol(s) -> Option<&[u8]> = s.protocol.map(|sp| s.headers.slice(sp));
        "Returns `true` if this request carries an RFC 8470 §5.1 `Early-Data: 1` header field."
            => has_early_data_header(s) -> bool = crate::quic::has_early_data_header(s.headers.iter());
        "Returns `true` if this request carries credential headers (`authorization`, `proxy-authorization`, or `cookie`)."
            => has_credentials(s) -> bool = s.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(b"authorization") || n.eq_ignore_ascii_case(b"proxy-authorization") || n.eq_ignore_ascii_case(b"cookie"));
        "Builds an RFC 8470 [`EarlyDataRequest`] view over these decoded request headers."
            => early_data_request(s, received_in_early_data: bool) -> EarlyDataRequest<'_> = {
                let (e, c) = crate::quic::scan_early_data_and_credentials(s.headers.iter());
                EarlyDataRequest::new(s.method(), s.path()).with_received_in_early_data(received_in_early_data).with_has_early_data_header(e).with_has_credentials(c)
            };
        "Evaluates these request headers against an RFC 8470 [`EarlyDataPolicy`]."
            => evaluate_early_data(s, received_in_early_data: bool, policy: &EarlyDataPolicy) -> EarlyDataDecision = policy.evaluate(&s.early_data_request(received_in_early_data));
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
    pub headers: QuinnH3Headers,
    /// Whether the QUIC stream carried `FIN` with this frame.
    pub fin: bool,
}
define_doc_enum! {
    /// Owned HTTP/3 frame event received from a [`QuinnH3BidiStream`] or [`QuinnH3RecvStream`].
    #[non_exhaustive]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum QuinnH3StreamFrame {
        "Validated HTTP/3 request `HEADERS` frame (server role)." => RequestHeaders(QuinnH3RequestHeaders);
        "Validated `1xx` informational response `HEADERS` frame (client role)."
            => InformationalResponse { "Three-digit `1xx` status code." => status: u16, "All validated header name/value pairs." => headers: QuinnH3Headers };
        "Validated final HTTP/3 response `HEADERS` frame (client role)." => ResponseHeaders(QuinnH3ResponseHeaders);
        "Validated HTTP/3 `DATA` frame payload." => Data { "Payload bytes." => data: Vec<u8>, "Whether the QUIC stream carried `FIN` with this frame." => fin: bool };
        "Validated trailing `HEADERS` frame." => Trailers { "All validated trailer name/value pairs." => headers: QuinnH3Headers };
        "Validated `PUSH_PROMISE` frame (client role)." => PushPromise { "Promised push ID." => push_id: u64, "Promised request headers." => request: QuinnH3RequestHeaders };
        "Registered HTTP/3 extension frame received on a bidirectional stream." => ExtensionFrame { "Extension frame type identifier." => frame_type: u64, "Raw frame payload bytes." => payload: Vec<u8> };
        "Stream field section is blocked awaiting QPACK dynamic table inserts." => Blocked;
    }
}
impl QuinnH3StreamFrame {
    quinn_fwd!(@priv_ref is_fin(s) -> bool = matches!(s, Self::RequestHeaders(QuinnH3RequestHeaders { fin: true, .. }) | Self::ResponseHeaders(QuinnH3ResponseHeaders { fin: true, .. }) | Self::Data { fin: true, .. }););
}
macro_rules! define_quinn_uni_stream {
    ($($vdoc:literal => $var:ident $(+ $edoc:literal => $ef:ident: $ety:ty)?;)*) => {
        /// Classified peer-initiated unidirectional QUIC stream returned by [`QuinnH3Connection::accept_uni`].
        #[non_exhaustive]
        pub enum QuinnH3UniStream {
            $(#[doc = $vdoc] $var {
                /// QUIC unidirectional stream ID.
                stream_id: u64,
                $(#[doc = $edoc] $ef: $ety,)?
                /// Underlying `quinn` receive stream.
                recv: quinn::RecvStream,
                /// Unconsumed bytes read after the stream type varint.
                buffered: Vec<u8>,
            },)*
        }
        impl fmt::Debug for QuinnH3UniStream {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$var { stream_id, $($ef,)? buffered, .. } => {
                        let mut s = f.debug_struct(stringify!($var));
                        s.field("stream_id", stream_id);
                        $(s.field(stringify!($ef), $ef);)?
                        s.field("buffered_len", &buffered.len()).finish_non_exhaustive()
                    })*
                }
            }
        }
    };
}
define_quinn_uni_stream! {
    "Peer HTTP/3 Control stream (`0x00`). Pass to [`QuinnH3Connection::drive_control_stream`]." => Control;
    "Peer QPACK encoder stream (`0x02`). Pass to [`QuinnH3Connection::drive_qpack_encoder_stream`]." => QpackEncoder;
    "Peer QPACK decoder stream (`0x03`). Pass to [`QuinnH3Connection::drive_qpack_decoder_stream`]." => QpackDecoder;
    "Peer server-push unidirectional stream (`0x01`)." => Push;
    "Peer WebTransport unidirectional stream (`0x54`)." => WebTransport;
    "Peer unidirectional stream with a registered custom extension type or unknown GREASE type." => ExtensionOrUnknown + "Wire unidirectional stream type identifier." => stream_type: u64;
}
define_doc_enum! {
    /// Owned RFC 9297 / WebTransport capsule decoded from an Extended CONNECT or WebTransport session stream.
    #[non_exhaustive]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum QuinnH3Capsule {
        "RFC 9297 `DATAGRAM` (`0x00`) capsule payload." => Datagram(Vec<u8>);
        "WebTransport `DRAIN_WEBTRANSPORT_SESSION` (`0x78ae`) capsule." => DrainWebTransportSession;
        "WebTransport `CLOSE_WEBTRANSPORT_SESSION` (`0x2843`) capsule."
            => CloseWebTransportSession { "32-bit WebTransport application error code." => error_code: u32, "UTF-8 application error message bytes." => message: Vec<u8> };
        "Draft-15 WebTransport `WT_MAX_DATA` (`0x190b4d3d`) capsule." => WtMaxData(u64);
        "Draft-15 WebTransport `WT_MAX_STREAMS_BIDI` (`0x190b4d3f`) capsule." => WtMaxStreamsBidi(u64);
        "Draft-15 WebTransport `WT_MAX_STREAMS_UNI` (`0x190b4d40`) capsule." => WtMaxStreamsUni(u64);
        "Draft-15 WebTransport `WT_DATA_BLOCKED` (`0x190b4d41`) capsule." => WtDataBlocked(u64);
        "Draft-15 WebTransport `WT_STREAMS_BLOCKED_BIDI` (`0x190b4d42`) capsule." => WtStreamsBlockedBidi(u64);
        "Draft-15 WebTransport `WT_STREAMS_BLOCKED_UNI` (`0x190b4d43`) capsule." => WtStreamsBlockedUni(u64);
        "Unrecognized or extension capsule." => Unknown { "Capsule type varint." => capsule_type: u64, "Raw capsule value bytes." => value: Vec<u8> };
    }
}
impl QuinnH3Capsule {
    quinn_fwd! {
        @ref "Decodes an RFC 9484 `connect-ip` capsule (`ADDRESS_ASSIGN`, `ADDRESS_REQUEST`, or `ROUTE_ADVERTISEMENT`) from this capsule if it carries a recognized IP-proxying capsule type."
            => as_ip_capsule(s) -> Result<IpCapsule<'_>, H3Error> = match s { Self::Unknown { capsule_type, value } => decode_ip_capsule_raw(*capsule_type, value), _ => Err(H3Error::CapsuleError) };
    }
}
fn io_err_to_read(err: std::io::Error) -> QuinnH3Error {
    match err.into_inner().and_then(|e| e.downcast::<quinn::ReadError>().ok()) {
        Some(r) => QuinnH3Error::Read(*r),
        None => QuinnH3Error::ClosedStream,
    }
}
struct WtFcReserveGuard<'a> {
    shared: &'a QuinnH3Shared,
    session_id: u64,
    remaining: u64,
}
impl Drop for WtFcReserveGuard<'_> {
    fn drop(&mut self) {
        if self.remaining > 0 {
            self.shared.lock_h3().rollback_wt_peer_fc(self.session_id, WtFcMetric::Data, self.remaining);
            self.shared.wt_peer_fc_notify.notify_waiters();
        }
    }
}
type WtFcWaitFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
fn new_wt_fc_wait(shared: &QuinnH3Shared) -> WtFcWaitFuture {
    let notify = Arc::clone(&shared.wt_peer_fc_notify);
    let quic = shared.quic.clone();
    Box::pin(async move {
        let notified = notify.notified_owned();
        tokio::pin!(notified);
        notified.as_mut().enable();
        tokio::select! {
            () = notified => {}
            _ = quic.closed() => {}
        }
    })
}
fn wt_poll_write(
    shared: &QuinnH3Shared, session_id: u64, send: &Mutex<quinn::SendStream>, fc_wait: &mut Option<WtFcWaitFuture>, cx: &mut Context<'_>, data: &[u8], on_write_err: impl FnOnce(),
) -> Poll<std::io::Result<usize>> {
    if data.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let (reserved, tracked) = loop {
        if shared.conn_closed.load(Ordering::Acquire) || shared.quic.close_reason().is_some() {
            *fc_wait = None;
            shared.mark_closed_and_wake();
            on_write_err();
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, H3Error::ConnectionClosed)));
        }
        let state = {
            let mut h3 = shared.lock_h3();
            if !h3.is_webtransport_session(session_id) {
                *fc_wait = None;
                drop(h3);
                on_write_err();
                return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, H3Error::RequestRejected)));
            }
            match h3.wt_peer_available_fc(session_id, WtFcMetric::Data) {
                Some(0) => Err(h3.wt_peer_limit_fc(session_id, WtFcMetric::Data)),
                Some(a) => {
                    let take = data.len().min(usize::try_from(a).unwrap_or(usize::MAX));
                    h3.record_wt_peer_fc(session_id, WtFcMetric::Data, take as u64);
                    Ok((take, true))
                }
                None => Ok((data.len(), false)),
            }
        };
        match state {
            Ok(pair) => {
                *fc_wait = None;
                break pair;
            }
            Err(lim) => {
                shared.maybe_queue_wt_blocked(session_id, WtFcMetric::Data, lim);
                let waiter = fc_wait.get_or_insert_with(|| new_wt_fc_wait(shared));
                if waiter.as_mut().poll(cx).is_ready() {
                    *fc_wait = None;
                    continue;
                }
                if shared.conn_closed.load(Ordering::Acquire) || shared.quic.close_reason().is_some() {
                    *fc_wait = None;
                    shared.mark_closed_and_wake();
                    on_write_err();
                    return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, H3Error::ConnectionClosed)));
                }
                let recheck_ready = {
                    let h3 = shared.lock_h3();
                    !h3.is_webtransport_session(session_id) || h3.wt_peer_available_fc(session_id, WtFcMetric::Data) != Some(0)
                };
                if recheck_ready {
                    *fc_wait = None;
                    continue;
                }
                return Poll::Pending;
            }
        }
    };
    let mut guard = WtFcReserveGuard { shared, session_id, remaining: if tracked { reserved as u64 } else { 0 } };
    let res = Pin::new(&mut *lock_mutex(send)).poll_write(cx, &data[..reserved]);
    match res {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Ok(n)) => {
            guard.remaining = guard.remaining.saturating_sub(n as u64);
            Poll::Ready(Ok(n))
        }
        Poll::Ready(Err(e)) => {
            drop(guard);
            on_write_err();
            Poll::Ready(Err(std::io::Error::from(e)))
        }
    }
}
fn wt_poll_read(shared: &QuinnH3Shared, session_id: u64, buf: &mut CursorBuf, recv: &Mutex<quinn::RecvStream>, cx: &mut Context<'_>, dst: &mut ReadBuf<'_>, on_done: impl FnOnce()) -> Poll<std::io::Result<()>> {
    if dst.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    let n = if !buf.is_empty() {
        let n = buf.len().min(dst.remaining());
        dst.put_slice(&buf.as_slice()[..n]);
        buf.consume(n);
        n
    } else {
        let before = dst.filled().len();
        match Pin::new(&mut *lock_mutex(recv)).poll_read(cx, dst) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {
                let read_n = dst.filled().len().saturating_sub(before);
                if read_n == 0 {
                    on_done();
                    return Poll::Ready(Ok(()));
                }
                read_n
            }
            Poll::Ready(Err(e)) => {
                on_done();
                return Poll::Ready(Err(e));
            }
        }
    };
    let replenish = {
        let mut h3 = shared.lock_h3();
        if let Err(err) = h3.record_wt_local_data(session_id, n) {
            let _ = lock_mutex(recv).stop(QuinnH3Shared::varint(err.h3_error_code().as_u64()));
            drop(h3);
            on_done();
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::InvalidData, err)));
        }
        h3.maybe_replenish_wt_local(session_id, WtFcMetric::Data)
    };
    shared.maybe_queue_wt_fc(session_id, WtFcMetric::Data, replenish);
    Poll::Ready(Ok(()))
}
async fn wt_write_arc(shared: &QuinnH3Shared, session_id: u64, send: &Mutex<quinn::SendStream>, mut data: &[u8], wait_fc: bool, on_write_err: impl FnOnce()) -> Result<(), QuinnH3Error> {
    let res: Result<(), QuinnH3Error> = async {
        if !wait_fc {
            ret_if!(data.is_empty(), Ok(()));
            let reserved = {
                let mut h3 = shared.lock_h3();
                h3.check_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64)?;
                if h3.wt_peer_available_fc(session_id, WtFcMetric::Data).is_some() {
                    h3.record_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64);
                    data.len() as u64
                } else {
                    0
                }
            };
            let mut guard = WtFcReserveGuard { shared, session_id, remaining: reserved };
            while !data.is_empty() {
                let written = core::future::poll_fn(|cx| Pin::new(&mut *lock_mutex(send)).poll_write(cx, data)).await?;
                bail_if!(written == 0, QuinnH3Error::ClosedStream);
                guard.remaining = guard.remaining.saturating_sub(written as u64);
                data = &data[written..];
            }
            return Ok(());
        }
        while !data.is_empty() {
            let (chunk_len, tracked) = shared
                .wait_wt_peer_fc(session_id, WtFcMetric::Data, |h3| match h3.wt_peer_available_fc(session_id, WtFcMetric::Data) {
                    Some(0) => None,
                    Some(a) => {
                        let take = data.len().min(usize::try_from(a).unwrap_or(usize::MAX));
                        h3.record_wt_peer_fc(session_id, WtFcMetric::Data, take as u64);
                        Some(Ok((take, true)))
                    }
                    None => Some(Ok((data.len(), false))),
                })
                .await?;
            let mut guard = WtFcReserveGuard { shared, session_id, remaining: if tracked { chunk_len as u64 } else { 0 } };
            let written = core::future::poll_fn(|cx| Pin::new(&mut *lock_mutex(send)).poll_write(cx, &data[..chunk_len])).await?;
            bail_if!(written == 0, QuinnH3Error::ClosedStream);
            guard.remaining = guard.remaining.saturating_sub(written as u64);
            drop(guard);
            data = &data[written..];
        }
        Ok(())
    }
    .await;
    if matches!(res, Err(QuinnH3Error::Write(_))) {
        on_write_err();
    }
    res
}
async fn wt_read_arc(shared: &QuinnH3Shared, session_id: u64, buf: &mut CursorBuf, recv: &Mutex<quinn::RecvStream>, dst: &mut [u8], on_done: impl FnOnce()) -> Result<Option<usize>, QuinnH3Error> {
    ret_if!(dst.is_empty(), Ok(Some(0)));
    let n = if !buf.is_empty() {
        let n = buf.len().min(dst.len());
        dst[..n].copy_from_slice(&buf.as_slice()[..n]);
        buf.consume(n);
        n
    } else {
        let read_res = core::future::poll_fn(|cx| {
            let mut rbuf = ReadBuf::new(dst);
            match Pin::new(&mut *lock_mutex(recv)).poll_read(cx, &mut rbuf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            }
        })
        .await;
        match read_res {
            Ok(0) => return (on_done(), Ok(None)).1,
            Ok(n) => n,
            Err(e) => return (on_done(), Err(io_err_to_read(e))).1,
        }
    };
    let replenish = {
        let mut h3 = shared.lock_h3();
        if let Err(err) = h3.record_wt_local_data(session_id, n) {
            let _ = lock_mutex(recv).stop(QuinnH3Shared::varint(err.h3_error_code().as_u64()));
            return (drop(h3), on_done(), Err(QuinnH3Error::H3(err))).2;
        }
        h3.maybe_replenish_wt_local(session_id, WtFcMetric::Data)
    };
    shared.maybe_queue_wt_fc(session_id, WtFcMetric::Data, replenish);
    Ok(Some(n))
}
quinn_fwd! {
    @priv_fn
    release_wt_uni(shared: &QuinnH3Shared, stream_id: u64, session_id: u64, is_recv: bool, released: &mut bool) = {
        ret_if!(*released);
        *released = true;
        shared.unregister_wt_child(stream_id);
        let next_uni = {
            let mut h3 = shared.lock_h3();
            if is_recv { let _ = h3.close_uni_stream(stream_id); }
            h3.release_uni_stream_state(stream_id);
            is_recv.then(|| h3.maybe_replenish_wt_local(session_id, WtFcMetric::Uni)).flatten()
        };
        shared.maybe_queue_wt_fc(session_id, WtFcMetric::Uni, next_uni);
    };
}
quinn_fwd!(@wt_struct "Incoming peer-initiated WebTransport unidirectional stream associated with a validated session."
    => QuinnH3WebTransportUniStream, release_state, buf: buf { recv: Arc<Mutex<quinn::RecvStream>>, buf: CursorBuf, released: bool, });
quinn_fwd!(@wt_recv QuinnH3WebTransportUniStream, release_state);
impl QuinnH3WebTransportUniStream {
    quinn_fwd! {
        @priv_fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, recv: quinn::RecvStream, buf: CursorBuf) -> Self
            = { let recv = Arc::new(Mutex::new(recv)); shared.register_wt_child(stream_id, None, Some(&recv)); Self { shared, stream_id, session_id, recv, buf, released: false } };
    }
    quinn_fwd!(@priv_mut release_state(s) = release_wt_uni(&s.shared, s.stream_id, s.session_id, true, &mut s.released););
}
quinn_fwd!(@wt_struct "Locally opened outbound WebTransport unidirectional stream associated with a validated session."
    => QuinnH3WebTransportUniSendStream, release_state { send: Arc<Mutex<quinn::SendStream>>, fc_wait: Mutex<Option<WtFcWaitFuture>>, released: bool, });
quinn_fwd!(@wt_send QuinnH3WebTransportUniSendStream, release_state);
impl QuinnH3WebTransportUniSendStream {
    quinn_fwd! {
        @priv_fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, send: quinn::SendStream) -> Self
            = { let send = Arc::new(Mutex::new(send)); shared.register_wt_child(stream_id, Some(&send), None); Self { shared, stream_id, session_id, send, fc_wait: Mutex::new(None), released: false } };
    }
    quinn_fwd!(@priv_mut release_state(s) = release_wt_uni(&s.shared, s.stream_id, s.session_id, false, &mut s.released););
}
quinn_fwd! {
    @priv_fn
    finish_wt_bidi_half(shared: &QuinnH3Shared, stream_id: u64, session_id: u64, flags: &AtomicU8, is_out: bool) = {
        let bit = if is_out { STREAM_FLAG_SEND_DONE } else { STREAM_FLAG_RECV_DONE };
        let prev = flags.fetch_or(bit, Ordering::AcqRel);
        ret_if!((prev & bit) != 0);
        let cleanup = (prev | bit) & (STREAM_FLAG_SEND_DONE | STREAM_FLAG_RECV_DONE) == (STREAM_FLAG_SEND_DONE | STREAM_FLAG_RECV_DONE)
            && (flags.fetch_or(STREAM_FLAG_CLEANED_UP, Ordering::AcqRel) & STREAM_FLAG_CLEANED_UP) == 0;
        if cleanup { shared.unregister_wt_child(stream_id); }
        let next_bidi = {
            let mut h3 = shared.lock_h3();
            h3.mark_wt_bidi_fin(stream_id, is_out);
            if cleanup {
                h3.release_wt_bidi_stream(stream_id);
                ((stream_id & 0x01) == u64::from(h3.role() == H3Role::Client)).then(|| h3.maybe_replenish_wt_local(session_id, WtFcMetric::Bidi)).flatten()
            } else { None }
        };
        shared.maybe_queue_wt_fc(session_id, WtFcMetric::Bidi, next_bidi);
    };
}
quinn_fwd!(@wt_struct "Send half of a split [`QuinnH3WebTransportBidiStream`]."
    => QuinnH3WebTransportBidiSendStream, release_send { send: Arc<Mutex<quinn::SendStream>>, fc_wait: Mutex<Option<WtFcWaitFuture>>, flags: Arc<AtomicU8>, });
quinn_fwd!(@wt_send QuinnH3WebTransportBidiSendStream, release_send);
impl QuinnH3WebTransportBidiSendStream {
    quinn_fwd!(@priv_mut release_send(s) = finish_wt_bidi_half(&s.shared, s.stream_id, s.session_id, &s.flags, true););
}
quinn_fwd!(@wt_struct "Receive half of a split [`QuinnH3WebTransportBidiStream`]."
    => QuinnH3WebTransportBidiRecvStream, release_recv, buf: buf { recv: Arc<Mutex<quinn::RecvStream>>, buf: CursorBuf, flags: Arc<AtomicU8>, });
quinn_fwd!(@wt_recv QuinnH3WebTransportBidiRecvStream, release_recv);
impl QuinnH3WebTransportBidiRecvStream {
    quinn_fwd!(@priv_mut release_recv(s) = finish_wt_bidi_half(&s.shared, s.stream_id, s.session_id, &s.flags, false););
}
/// Bidirectional WebTransport stream associated with a validated WebTransport session.
pub struct QuinnH3WebTransportBidiStream {
    send: QuinnH3WebTransportBidiSendStream,
    recv: QuinnH3WebTransportBidiRecvStream,
}
quinn_fwd!(@debug QuinnH3WebTransportBidiStream, s => "stream_id": s.send.stream_id, "session_id": s.send.session_id, "buffered_len": s.recv.buf.len());
impl QuinnH3WebTransportBidiStream {
    quinn_fwd! {
        @priv_fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, send: quinn::SendStream, recv: quinn::RecvStream, buf: CursorBuf, recv_done: bool) -> Self = {
            let (flags, send, recv) = (Arc::new(AtomicU8::new(if recv_done { STREAM_FLAG_RECV_DONE } else { 0 })), Arc::new(Mutex::new(send)), Arc::new(Mutex::new(recv)));
            shared.register_wt_child(stream_id, Some(&send), Some(&recv));
            Self {
                send: QuinnH3WebTransportBidiSendStream { shared: Arc::clone(&shared), stream_id, session_id, send, fc_wait: Mutex::new(None), flags: Arc::clone(&flags) },
                recv: QuinnH3WebTransportBidiRecvStream { shared, stream_id, session_id, recv, buf, flags },
            }
        };
    }
    /// Splits this bidirectional WebTransport stream into independent send and receive halves.
    #[inline]
    pub fn split(self) -> (QuinnH3WebTransportBidiSendStream, QuinnH3WebTransportBidiRecvStream) {
        (self.send, self.recv)
    }
    quinn_fwd!(@priv_mut release_all(s) = { s.send.release_send(); s.recv.release_recv(); };);
    quinn_fwd! {
        @ref "Returns the numeric QUIC stream ID." => stream_id(s) -> u64 = s.send.stream_id;
        "Returns the parent WebTransport session ID." => session_id(s) -> u64 = s.send.session_id;
    }
    quinn_fwd! {
        @amut
        "Writes payload bytes to the send half of this WebTransport bidirectional stream, waiting asynchronously if peer session flow-control credits are temporarily exhausted."
            => write(s, data: &[u8]) -> Result<(), QuinnH3Error> = s.send.write(data).await;
        "Writes payload bytes to the send half without waiting, returning `H3Error::BodyTooLarge` immediately if peer session credits are insufficient."
            => try_write(s, data: &[u8]) -> Result<(), QuinnH3Error> = s.send.try_write(data).await;
        "Reads payload bytes from the receive half of this WebTransport bidirectional stream, enforcing local session flow control."
            => read(s, dst: &mut [u8]) -> Result<Option<usize>, QuinnH3Error> = s.recv.read(dst).await;
    }
    quinn_fwd! {
        @mut "Finishes the send half of the stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = s.send.finish();
        "Resets the send half of the stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.send.reset(code);
        "Sends `STOP_SENDING` on the receive half with an RFC 9114 [`H3ErrorCode`]." => stop(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.recv.stop(code);
    }
}
impl AsyncRead for QuinnH3WebTransportBidiStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, dst: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, dst)
    }
}
impl AsyncWrite for QuinnH3WebTransportBidiStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().send).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}
#[derive(Default)]
struct CriticalSendStream {
    stream: Option<quinn::SendStream>,
    pending: CursorBuf,
}
fn wt_fc_capsule(is_blocked: bool, metric: WtFcMetric, val: u64) -> Capsule<'static> {
    match (is_blocked, metric) {
        (false, WtFcMetric::Data) => Capsule::WtMaxData { max_data: val },
        (false, WtFcMetric::Bidi) => Capsule::WtMaxStreamsBidi { max_streams: val },
        (false, WtFcMetric::Uni) => Capsule::WtMaxStreamsUni { max_streams: val },
        (true, WtFcMetric::Data) => Capsule::WtDataBlocked { limit: val },
        (true, WtFcMetric::Bidi) => Capsule::WtStreamsBlockedBidi { limit: val },
        (true, WtFcMetric::Uni) => Capsule::WtStreamsBlockedUni { limit: val },
    }
}
#[derive(Clone)]
enum PendingCapsuleCommit {
    Close(u32, Vec<u8>),
    Drain,
    WtMax(WtFcMetric, u64),
}
impl PendingCapsuleCommit {
    quinn_fwd! {
        @priv_fn
        from_capsule(capsule: &Capsule<'_>) -> Option<Self> = match *capsule {
            Capsule::CloseWebTransportSession { error_code, message } => Some(Self::Close(error_code, message.to_vec())),
            Capsule::DrainWebTransportSession => Some(Self::Drain),
            Capsule::WtMaxData { max_data } => Some(Self::WtMax(WtFcMetric::Data, max_data)),
            Capsule::WtMaxStreamsBidi { max_streams } => Some(Self::WtMax(WtFcMetric::Bidi, max_streams)),
            Capsule::WtMaxStreamsUni { max_streams } => Some(Self::WtMax(WtFcMetric::Uni, max_streams)),
            _ => None,
        };
    }
    fn commit(self, shared: &QuinnH3Shared, stream_id: u64) {
        let (cap, close_info) = match self {
            Self::Close(error_code, message) => (Capsule::CloseWebTransportSession { error_code, message: &[] }, Some(WtSessionCloseInfo { error_code: Some(error_code), message, remote: false })),
            Self::Drain => (Capsule::DrainWebTransportSession, None),
            Self::WtMax(m, v) => (wt_fc_capsule(false, m, v), None),
        };
        if shared.lock_h3().commit_outbound_capsule(stream_id, &cap) {
            if let Some(info) = close_info {
                shared.close_wt_session_queues_with_info(stream_id, info);
            } else {
                shared.close_wt_session_queues(stream_id);
            }
        }
    }
}
struct RequestSendState {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    flags: Arc<AtomicU8>,
    stream: quinn::SendStream,
    pending: CursorBuf,
    pending_commit: Option<PendingCapsuleCommit>,
    last_synced_prio: Option<H3Priority>,
    last_prio_epoch: u64,
}
impl RequestSendState {
    quinn_fwd! {
        @priv_fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, flags: Arc<AtomicU8>, stream: quinn::SendStream) -> Self
            = Self { shared, stream_id, flags, stream, pending: CursorBuf::new(), pending_commit: None, last_synced_prio: None, last_prio_epoch: u64::MAX };
    }
    fn apply_priority_locked(&mut self, prio: H3Priority, epoch: u64) {
        if self.last_synced_prio != Some(prio) && (prio != H3Priority::DEFAULT || self.last_synced_prio.is_some()) {
            let _ = self.stream.set_priority(crate::transport::h3_priority_to_quinn(prio));
        }
        self.last_synced_prio = Some(prio);
        self.last_prio_epoch = epoch;
    }
    fn sync_priority_if_needed(&mut self) -> H3Priority {
        let epoch = self.shared.priority_epoch.load(Ordering::Acquire);
        if let Some(prio) = self.last_synced_prio
            && self.last_prio_epoch == epoch
        {
            return prio;
        }
        let prio = self.shared.lock_h3().stream_priority(self.stream_id);
        self.apply_priority_locked(prio, epoch);
        prio
    }
}
quinn_fwd!(@drop RequestSendState, s => {
    s.shared.unregister_send_stream(s.stream_id);
    if (s.flags.load(Ordering::Acquire) & STREAM_FLAG_SEND_DONE) == 0 { mark_half_done(&s.shared, s.stream_id, &s.flags, STREAM_FLAG_SEND_DONE, STREAM_FLAG_RECV_DONE, false); }
};);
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
quinn_fwd!(@drop QpackEncoderExitGuard<'_>, s => s.0.close_qpack_unblock(););
const STREAM_FLAG_SEND_DONE: u8 = 1 << 0;
const STREAM_FLAG_RECV_DONE: u8 = 1 << 1;
const STREAM_FLAG_CLEANED_UP: u8 = 1 << 2;
const STREAM_FLAG_RECV_ABORTED: u8 = 1 << 3;
const WT_FC_METRICS: [WtFcMetric; 3] = [WtFcMetric::Data, WtFcMetric::Bidi, WtFcMetric::Uni];
const fn wt_fc_idx(metric: WtFcMetric) -> usize {
    metric as usize
}
#[derive(Clone, Copy, Default)]
struct WtFcPending {
    max_caps: [Option<u64>; 3],
    blocked_caps: [Option<u64>; 3],
    last_blocked_sent: [Option<u64>; 3],
}
struct WtSessionQueue<T> {
    tx: mpsc::Sender<T>,
    rx: Arc<AsyncMutex<mpsc::Receiver<T>>>,
    ready_prev: Option<u64>,
    ready_next: Option<u64>,
    queued: bool,
}
impl<T> WtSessionQueue<T> {
    quinn_fwd!(@priv_fn new(cap: usize) -> Self = { let (tx, rx) = mpsc::channel(cap); Self { tx, rx: Arc::new(AsyncMutex::new(rx)), ready_prev: None, ready_next: None, queued: false } };);
}
#[derive(Default)]
struct WtReadyList {
    head: Option<u64>,
    tail: Option<u64>,
    len: usize,
}
impl WtReadyList {
    fn push_back<T>(&mut self, map: &mut HashMap<u64, WtSessionQueue<T>>, sid: u64) {
        let Some(q) = map.get_mut(&sid) else { return };
        ret_if!(q.queued);
        let prev = self.tail;
        (q.ready_prev, q.ready_next, q.queued) = (prev, None, true);
        if let Some(p) = prev {
            if let Some(pq) = map.get_mut(&p) {
                pq.ready_next = Some(sid);
            }
        } else {
            self.head = Some(sid);
        }
        self.tail = Some(sid);
        self.len += 1;
    }
    fn pop_front<T>(&mut self, map: &mut HashMap<u64, WtSessionQueue<T>>) -> Option<u64> {
        let sid = self.head?;
        self.remove(map, sid);
        Some(sid)
    }
    fn remove<T>(&mut self, map: &mut HashMap<u64, WtSessionQueue<T>>, sid: u64) {
        let Some(q) = map.get_mut(&sid) else { return };
        ret_if!(!q.queued);
        let (prev, next) = (q.ready_prev.take(), q.ready_next.take());
        q.queued = false;
        if let Some(p) = prev {
            if let Some(pq) = map.get_mut(&p) {
                pq.ready_next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(nq) = map.get_mut(&n) {
                nq.ready_prev = prev;
            }
        } else {
            self.tail = prev;
        }
        self.len = self.len.saturating_sub(1);
    }
}
struct WtChildHandle {
    send: Option<Weak<Mutex<quinn::SendStream>>>,
    recv: Option<Weak<Mutex<quinn::RecvStream>>>,
}
/// Control-stream event surfaced from the peer's HTTP/3 Control unidirectional stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuinnH3ControlEvent {
    /// Peer's `SETTINGS` frame was received and applied.
    Settings(PeerSettings),
    /// Peer sent a `GOAWAY` frame with stream/push `id`.
    GoAway(u64),
    /// Peer sent an RFC 9412 `ORIGIN` frame containing ASCII origin entries.
    Origin(Vec<Vec<u8>>),
    /// Peer sent an RFC 9218 `PRIORITY_UPDATE` frame.
    PriorityUpdate {
        /// `true` for push stream (`0x0f0701`), `false` for request stream (`0x0f0700`).
        is_push: bool,
        /// Target request stream ID or push ID.
        element_id: u64,
        /// Raw RFC 9218 priority field value bytes.
        priority_field_value: Vec<u8>,
    },
}
fn try_lock_or_err<T>(arc: &Arc<AsyncMutex<T>>, f: impl FnOnce(&mut T) -> Result<(), quinn::ClosedStream>) -> Result<(), QuinnH3Error> {
    arc.try_lock().map_or(Err(QuinnH3Error::H3(H3Error::Incomplete)), |mut g| f(&mut g).map_err(QuinnH3Error::from))
}
quinn_fwd! {
    @priv_fn
    finish_send_arc(send: &Arc<Mutex<quinn::SendStream>>) -> Result<(), QuinnH3Error> = lock_mutex(send).finish().map_err(QuinnH3Error::from);
    reset_send_arc(send: &Arc<Mutex<quinn::SendStream>>, raw: quinn::VarInt) -> Result<(), QuinnH3Error> = lock_mutex(send).reset(raw).map_err(QuinnH3Error::from);
    stop_recv_arc(recv: &Arc<Mutex<quinn::RecvStream>>, raw: quinn::VarInt) -> Result<(), QuinnH3Error> = lock_mutex(recv).stop(raw).map_err(QuinnH3Error::from);
    reset_send_arc_best_effort(send: &Arc<Mutex<quinn::SendStream>>, raw: quinn::VarInt) = { let _ = lock_mutex(send).reset(raw); };
    stop_recv_arc_best_effort(recv: &Arc<Mutex<quinn::RecvStream>>, raw: quinn::VarInt) = { let _ = lock_mutex(recv).stop(raw); };
}
/// Reason a WebTransport session closed, delivered by [`QuinnH3WebTransportSession::closed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WtSessionCloseInfo {
    /// Application error code from `CLOSE_WEBTRANSPORT_SESSION`, if closed via capsule.
    pub error_code: Option<u32>,
    /// UTF-8 reason message from `CLOSE_WEBTRANSPORT_SESSION`, if any.
    pub message: Vec<u8>,
    /// `true` if initiated by the remote peer (capsule, stream FIN/RESET, or connection close).
    pub remote: bool,
}
impl WtSessionCloseInfo {
    const fn remote_default() -> Self {
        Self { error_code: None, message: Vec::new(), remote: true }
    }
}
#[derive(Default)]
struct WtSessionDemux {
    uni: HashMap<u64, WtSessionQueue<QuinnH3WebTransportUniStream>>,
    bidi: HashMap<u64, WtSessionQueue<QuinnH3WebTransportBidiStream>>,
    dgrams: HashMap<u64, WtSessionQueue<Bytes>>,
    uni_ready: WtReadyList,
    bidi_ready: WtReadyList,
    dgram_ready: WtReadyList,
    active_children: HashMap<u64, WtChildHandle>,
    masque_tunnels: HashMap<u64, mpsc::Sender<(u64, Bytes)>>,
    wt_fc_pending: HashMap<u64, WtFcPending>,
    session_close: HashMap<u64, watch::Sender<Option<WtSessionCloseInfo>>>,
    wt_cap: usize,
    max_sessions: usize,
    closed: bool,
}
impl WtSessionDemux {
    quinn_fwd!(@priv_fn new(wt_cap: usize, max_sessions: usize) -> Self = Self { wt_cap, max_sessions: max_sessions.max(1), ..Self::default() };);
    fn get_or_create<'a, T>(
        map: &'a mut HashMap<u64, WtSessionQueue<T>>, ready: &mut WtReadyList, session_id: u64, cap: usize, max_sessions: usize, h3: &Mutex<H3Connection>, evicted: &mut Vec<WtSessionQueue<T>>,
    ) -> Option<&'a mut WtSessionQueue<T>> {
        if !map.contains_key(&session_id) && map.len() >= max_sessions {
            let dead: Vec<u64> = {
                let h3 = lock_mutex(h3);
                map.iter().filter(|&(&sid, q)| q.tx.is_closed() || (h3.is_webtransport_session_closed(sid) && q.tx.capacity() >= q.tx.max_capacity())).map(|(&sid, _)| sid).collect()
            };
            for sid in dead {
                ready.remove(map, sid);
                if let Some(q) = map.remove(&sid) {
                    evicted.push(q);
                }
            }
            ret_if!(map.len() >= max_sessions, None);
        }
        Some(map.entry(session_id).or_insert_with(|| WtSessionQueue::new(cap)))
    }
}
struct ZeroRttCacheInner {
    map: HashMap<Arc<str>, (PeerSettings, u64, Instant)>,
    queue: VecDeque<(Arc<str>, u64)>,
    cap: usize,
    counter: u64,
    ttl: Option<Duration>,
    hook: Option<ZeroRttPersistenceHook>,
}
/// Bounded origin-keyed cache of remembered RFC 9114 §7.2.4.2 0-RTT [`PeerSettings`] for [`QuinnH3Connection`],
/// with optional TTL expiration and persistence hooks across restarts.
#[derive(Clone)]
pub struct ZeroRttSettingsCache {
    inner: Arc<Mutex<ZeroRttCacheInner>>,
}
impl fmt::Debug for ZeroRttSettingsCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = lock_mutex(&self.inner);
        f.debug_struct("ZeroRttSettingsCache").field("len", &g.map.len()).field("cap", &g.cap).field("ttl", &g.ttl).field("has_persistence_hook", &g.hook.is_some()).finish()
    }
}
impl Default for ZeroRttSettingsCache {
    fn default() -> Self {
        Self::new(256)
    }
}
/// Persistence callback type invoked when [`ZeroRttSettingsCache`] updates (`Some`) or evicts/expires (`None`) an origin entry.
pub type ZeroRttPersistenceHook = Arc<dyn Fn(&str, Option<PeerSettings>) + Send + Sync>;
impl ZeroRttSettingsCache {
    quinn_fwd! {
        @fn
        "Creates a bounded origin-keyed 0-RTT [`PeerSettings`] cache holding at most `max_origins.max(1)` entries."
            => new(max_origins: usize) -> Self = Self { inner: Arc::new(Mutex::new(ZeroRttCacheInner { map: HashMap::new(), queue: VecDeque::new(), cap: max_origins.max(1), counter: 0, ttl: None, hook: None })) };
        "Creates a bounded origin-keyed 0-RTT [`PeerSettings`] cache whose entries expire after `ttl`."
            => with_ttl(max_origins: usize, ttl: Duration) -> Self = { let c = Self::new(max_origins); c.set_ttl(Some(ttl)); c };
    }
    /// Configures a persistence callback invoked whenever an origin's cached [`PeerSettings`] is updated (`Some`) or removed/expired (`None`).
    pub fn with_persistence_hook<F: Fn(&str, Option<PeerSettings>) + Send + Sync + 'static>(self, hook: F) -> Self {
        self.set_persistence_hook(Some(Arc::new(hook)));
        self
    }
    /// Bulk-loads persisted `(origin, PeerSettings)` entries into the cache without invoking the persistence hook.
    pub fn load_entries<I: IntoIterator<Item = (String, PeerSettings)>>(&self, entries: I) {
        entries.into_iter().for_each(|(o, s)| self.insert_inner(o, s, false));
    }
    quinn_fwd! {
        @ref
        "Replaces or clears the optional persistence callback." => set_persistence_hook(s, hook: Option<ZeroRttPersistenceHook>) -> () = { lock_mutex(&s.inner).hook = hook; };
        "Updates or clears the entry TTL expiration duration." => set_ttl(s, ttl: Option<Duration>) -> () = { lock_mutex(&s.inner).ttl = ttl; };
        "Returns the configured entry TTL expiration duration, if any." => ttl(s) -> Option<Duration> = lock_mutex(&s.inner).ttl;
        "Returns a snapshot of all currently non-expired `(origin, PeerSettings)` entries for persistence across restarts."
            => snapshot(s) -> Vec<(String, PeerSettings)> = { let g = lock_mutex(&s.inner); g.map.iter().filter(|(_, v)| g.ttl.is_none_or(|t| v.2.elapsed() < t)).map(|(k, v)| (String::from(k.as_ref()), v.0)).collect() };
        "Returns the number of cached origins." => len(s) -> usize = lock_mutex(&s.inner).map.len();
        "Returns `true` if no origins are cached." => is_empty(s) -> bool = s.len() == 0;
        "Clears all cached origins." => clear(s) -> () = { let mut g = lock_mutex(&s.inner); g.map.clear(); g.queue.clear(); };
        "Stores or updates remembered [`PeerSettings`] for `origin`, evicting the oldest origin if at capacity."
            => insert(s, origin: impl Into<String>, settings: PeerSettings) -> () = s.insert_inner(origin.into(), settings, true);
        "Looks up non-expired remembered [`PeerSettings`] for `origin`, evicting and notifying the persistence hook if expired."
            => get(s, origin: &str) -> Option<PeerSettings> = {
                let (res, hook) = {
                    let mut g = lock_mutex(&s.inner);
                    if g.ttl.is_some_and(|ttl| g.map.get(origin).is_some_and(|e| e.2.elapsed() >= ttl)) { g.map.remove(origin); (None, g.hook.clone()) } else { (g.map.get(origin).map(|v| v.0), None) }
                };
                if let Some(h) = hook { h(origin, None); } res
            };
        "Evicts all TTL-expired entries and returns the number of removed origins."
            => prune_expired(s) -> usize = {
                let (removed, dead, hook) = {
                    let mut g = lock_mutex(&s.inner); let Some(ttl) = g.ttl else { return 0 };
                    let hook = g.hook.clone();
                    if hook.is_some() {
                        let dead: Vec<Arc<str>> = g.map.extract_if(|_, v| v.2.elapsed() >= ttl).map(|(k, _)| k).collect();
                        (dead.len(), dead, hook)
                    } else {
                        let before = g.map.len(); g.map.retain(|_, v| v.2.elapsed() < ttl); (before - g.map.len(), Vec::new(), None)
                    }
                };
                if let Some(h) = hook { dead.iter().for_each(|k| h(k, None)); } removed
            };
        "Removes and returns remembered [`PeerSettings`] for `origin`, if present."
            => remove(s, origin: &str) -> Option<PeerSettings> = {
                let (removed, hook) = { let mut g = lock_mutex(&s.inner); (g.map.remove(origin).map(|v| v.0), g.hook.clone()) };
                if removed.is_some() && let Some(h) = hook { h(origin, None); } removed
            };
    }
    quinn_fwd! {
        @priv_ref
        insert_inner(s, key: String, settings: PeerSettings, notify_hook: bool) = {
            let (hook, evicted) = {
                let (mut g, now, mut evicted) = (lock_mutex(&s.inner), Instant::now(), Vec::new()); let cap = g.cap;
                if let Some(slot) = g.map.get_mut(key.as_str()) { (slot.0, slot.2) = (settings, now); } else {
                    while g.map.len() >= cap {
                        let Some((ev, seq)) = g.queue.pop_front() else { g.map.clear(); break };
                        if g.map.get(&ev).is_some_and(|v| v.1 == seq) { g.map.remove(&ev); evicted.push(ev); }
                    }
                    if g.queue.len() > cap.saturating_mul(2) { let ZeroRttCacheInner { map, queue, .. } = &mut *g; queue.retain(|(k, seq)| map.get(k).is_some_and(|v| v.1 == *seq)); }
                    g.counter = g.counter.wrapping_add(1); let seq = g.counter;
                    let arc_key: Arc<str> = Arc::from(key.as_str());
                    g.queue.push_back((Arc::clone(&arc_key), seq)); g.map.insert(arc_key, (settings, seq, now));
                }
                (notify_hook.then(|| g.hook.clone()).flatten(), evicted)
            };
            if let Some(h) = hook { evicted.iter().for_each(|ev| h(ev, None)); h(&key, Some(settings)); }
        };
    }
}
struct QuinnH3Shared {
    quic: quinn::Connection,
    h3: Mutex<H3Connection>,
    role: H3Role,
    max_frame_payload_size: usize,
    local_enable_webtransport: bool,
    conn_closed: AtomicBool,
    priority_epoch: AtomicU64,
    active_send_streams: Mutex<HashMap<u64, Weak<AsyncMutex<RequestSendState>>>>,
    local_control: AsyncMutex<CriticalSendStream>,
    local_qpack_encoder: AsyncMutex<CriticalSendStream>,
    local_qpack_decoder: AsyncMutex<CriticalSendStream>,
    qpack_enc_pending: Mutex<CursorBuf>,
    local_qpack_encoder_pending: AtomicBool,
    local_qpack_decoder_pending: AtomicBool,
    local_critical_opened: AtomicBool,
    zero_rtt_reopen_state: AtomicU8,
    qpack_unblock: Mutex<QpackUnblockState>,
    wt_demux: Mutex<WtSessionDemux>,
    wt_uni_any_notify: Notify,
    wt_bidi_any_notify: Notify,
    wt_dgram_any_notify: Notify,
    uni_driver_started: AtomicBool,
    uni_driver_done: Notify,
    bidi_demux_started: AtomicBool,
    dgram_demux_started: AtomicBool,
    dgram_demux_done: Notify,
    h3_bidi_tx: mpsc::Sender<QuinnH3BidiStream>,
    h3_bidi_rx: AsyncMutex<mpsc::Receiver<QuinnH3BidiStream>>,
    wt_max_data_notify: Notify,
    wt_peer_fc_notify: Arc<Notify>,
    wt_session_notify: Notify,
    in_0rtt: AtomicBool,
    zero_rtt_cache: Mutex<Option<(ZeroRttSettingsCache, String)>>,
    peer_settings_notify: Notify,
    control_events_tx: mpsc::Sender<QuinnH3ControlEvent>,
    control_events_rx: AsyncMutex<mpsc::Receiver<QuinnH3ControlEvent>>,
    active_request_streams: AtomicUsize,
    active_request_notify: Notify,
}
impl QuinnH3Shared {
    quinn_fwd! {
        @priv_fn varint(v: u64) -> quinn::VarInt = quinn::VarInt::try_from(v).unwrap_or(quinn::VarInt::MAX);
        reject_wt_uni(s: QuinnH3WebTransportUniStream, code: quinn::VarInt) = { let mut s = s; stop_recv_arc_best_effort(&s.recv, code); s.release_state(); };
        reject_wt_bidi(s: QuinnH3WebTransportBidiStream, code: quinn::VarInt) = { let mut s = s; reset_send_arc_best_effort(&s.send.send, code); stop_recv_arc_best_effort(&s.recv.recv, code); s.release_all(); };
        send_wt_close_info(tx: Option<watch::Sender<Option<WtSessionCloseInfo>>>, info: WtSessionCloseInfo) = {
            if let Some(tx) = tx { let _ = tx.send_if_modified(|cur| cur.is_none().then(|| *cur = Some(info)).is_some()); }
        };
    }
    quinn_fwd! {
        @priv_ref
        lock_h3(s) -> MutexGuard<'_, H3Connection> = lock_mutex(&s.h3);
        lock_unblock(s) -> MutexGuard<'_, QpackUnblockState> = lock_mutex(&s.qpack_unblock);
        lock_demux(s) -> MutexGuard<'_, WtSessionDemux> = lock_mutex(&s.wt_demux);
        register_wt_child(s, stream_id: u64, send: Option<&Arc<Mutex<quinn::SendStream>>>, recv: Option<&Arc<Mutex<quinn::RecvStream>>>)
            = { s.lock_demux().active_children.insert(stream_id, WtChildHandle { send: send.map(Arc::downgrade), recv: recv.map(Arc::downgrade) }); };
        unregister_wt_child(s, stream_id: u64) = { s.lock_demux().active_children.remove(&stream_id); };
        enqueue_wt_uni(s, wt_stream: QuinnH3WebTransportUniStream) = s.enqueue_wt_stream(wt_stream.session_id, wt_stream, |d| (&mut d.uni, &mut d.uni_ready), &s.wt_uni_any_notify, Self::reject_wt_uni);
        enqueue_wt_bidi(s, wt_stream: QuinnH3WebTransportBidiStream) = s.enqueue_wt_stream(wt_stream.session_id(), wt_stream, |d| (&mut d.bidi, &mut d.bidi_ready), &s.wt_bidi_any_notify, Self::reject_wt_bidi);
        enqueue_wt_datagram(s, session_id: u64, payload: Bytes) = s.enqueue_wt_stream(session_id, payload, |d| (&mut d.dgrams, &mut d.dgram_ready), &s.wt_dgram_any_notify, |_, _| {});
        remove_unblock_stream(s, stream_id: u64) = { s.lock_unblock().entries.remove(&stream_id); };
        maybe_queue_wt_fc(s, session_id: u64, metric: WtFcMetric, val: Option<u64>) = if let Some(v) = val { s.queue_wt_fc(session_id, false, false, metric, v); };
        maybe_queue_wt_blocked(s, session_id: u64, metric: WtFcMetric, limit: Option<u64>) = if let Some(l) = limit { s.queue_wt_fc(session_id, true, false, metric, l); };
        requeue_wt_fc(s, session_id: u64, is_blocked: bool, metric: WtFcMetric, val: u64) = if s.lock_h3().is_webtransport_session(session_id) { s.queue_wt_fc(session_id, is_blocked, true, metric, val); };
        mark_closed_and_wake(s) = {
            if !s.conn_closed.swap(true, Ordering::AcqRel) {
                s.close_all_wt_queues(); s.peer_settings_notify.notify_waiters(); s.active_request_notify.notify_waiters();
            } else {
                s.notify_all_wt();
            }
        };
        close_with_h3_code(s, code: H3ErrorCode, reason: &[u8]) = {
            s.conn_closed.store(true, Ordering::Release);
            s.quic.close(Self::varint(code.as_u64()), reason);
            s.lock_h3().lifecycle_mut().on_connection_close(&ConnectionCloseFrame::Application { error_code: code.as_u64(), reason });
            s.close_all_wt_queues(); s.peer_settings_notify.notify_waiters(); s.active_request_notify.notify_waiters();
        };
        register_send_stream(s, stream_id: u64, send: &Arc<AsyncMutex<RequestSendState>>) = { lock_mutex(&s.active_send_streams).insert(stream_id, Arc::downgrade(send)); };
        unregister_send_stream(s, stream_id: u64) = { lock_mutex(&s.active_send_streams).remove(&stream_id); };
        propagate_stream_priority(s, stream_id: u64, prio: H3Priority) = {
            let epoch = s.priority_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            let weak = lock_mutex(&s.active_send_streams).get(&stream_id).cloned();
            if let Some(arc) = weak.and_then(|w| w.upgrade())
                && let Ok(mut st) = arc.try_lock()
            {
                st.apply_priority_locked(prio, epoch);
            }
        };
        note_decoder_bytes_if_any(s, h3: &H3Connection) = if h3.has_decoder_stream_bytes() { s.local_qpack_decoder_pending.store(true, Ordering::Release); };
        notify_all_wt(s) = for n in [&s.wt_uni_any_notify, &s.wt_bidi_any_notify, &s.wt_dgram_any_notify, s.wt_peer_fc_notify.as_ref(), &s.wt_max_data_notify, &s.wt_session_notify] { n.notify_waiters(); };
    }
    fn enqueue_wt_stream<T>(
        &self, session_id: u64, stream: T, map_fn: impl FnOnce(&mut WtSessionDemux) -> (&mut HashMap<u64, WtSessionQueue<T>>, &mut WtReadyList), notify: &Notify, on_reject: impl FnOnce(T, quinn::VarInt),
    ) {
        let mut evicted = Vec::new();
        let send_res = (|| {
            let mut demux = self.lock_demux();
            ret_if!(demux.closed, Err(mpsc::error::TrySendError::Closed(stream)));
            let (cap, max_sessions) = (demux.wt_cap, demux.max_sessions);
            let (map, ready) = map_fn(&mut demux);
            let Some(q) = WtSessionDemux::get_or_create(map, ready, session_id, cap, max_sessions, &self.h3, &mut evicted) else { return Err(mpsc::error::TrySendError::Full(stream)) };
            let res = q.tx.try_send(stream);
            if res.is_ok() {
                ready.push_back(map, session_id);
            }
            res
        })();
        drop(evicted);
        match send_res {
            Ok(()) => notify.notify_waiters(),
            Err(mpsc::error::TrySendError::Full(rejected) | mpsc::error::TrySendError::Closed(rejected)) => on_reject(rejected, Self::varint(WT_BUFFERED_STREAM_REJECTED)),
        }
    }
    fn drain_wt_queue<T>(q: Option<WtSessionQueue<T>>, code: quinn::VarInt, reject: fn(T, quinn::VarInt)) {
        if let Some(q) = q
            && let Ok(mut rx) = q.rx.try_lock()
        {
            while let Ok(s) = rx.try_recv() {
                reject(s, code);
            }
        }
    }
    quinn_fwd! {
        @priv_ref
        has_pending_qpack_decoder_bytes(s) -> bool = s.local_qpack_decoder_pending.load(Ordering::Acquire);
        subscribe_wt_close(s, session_id: u64) -> watch::Receiver<Option<WtSessionCloseInfo>> = {
            let mut demux = s.lock_demux();
            if demux.closed || s.lock_h3().is_webtransport_session_closed(session_id) { return watch::channel(Some(WtSessionCloseInfo::remote_default())).1; }
            demux.session_close.entry(session_id).or_insert_with(|| watch::channel(None).0).subscribe()
        };
        close_wt_session_queues(s, session_id: u64) = s.close_wt_session_queues_with_info(session_id, WtSessionCloseInfo::remote_default());
        has_pending_wt_fc(s, session_id: u64) -> bool = s.lock_demux().wt_fc_pending.get(&session_id).is_some_and(|e| e.max_caps.iter().any(Option::is_some) || e.blocked_caps.iter().any(Option::is_some));
        propagate_conn_error(s, err: H3Error) -> QuinnH3Error = { if err.is_connection_error() { s.close_with_h3_code(err.h3_error_code(), b"HTTP/3 protocol error"); } QuinnH3Error::H3(err) };
        close_wt_session_queues_with_info(s, session_id: u64, info: WtSessionCloseInfo) = {
            s.drain_aborted_wt_children();
            let (uni_q, bidi_q, close_tx) = {
                let mut demux = s.lock_demux();
                demux.wt_fc_pending.remove(&session_id);
                let WtSessionDemux { uni, bidi, dgrams, uni_ready, bidi_ready, dgram_ready, session_close, .. } = &mut *demux;
                uni_ready.remove(uni, session_id);
                bidi_ready.remove(bidi, session_id);
                dgram_ready.remove(dgrams, session_id);
                let _ = dgrams.remove(&session_id);
                (uni.remove(&session_id), bidi.remove(&session_id), session_close.remove(&session_id))
            };
            let code = Self::varint(WT_SESSION_GONE);
            Self::drain_wt_queue(uni_q, code, Self::reject_wt_uni); Self::drain_wt_queue(bidi_q, code, Self::reject_wt_bidi);
            Self::send_wt_close_info(close_tx, info); s.notify_all_wt();
        };
        close_all_wt_queues(s) = {
            s.drain_aborted_wt_children();
            let old = {
                let mut demux = s.lock_demux(); let (wt_cap, max_sessions) = (demux.wt_cap, demux.max_sessions);
                let old = core::mem::replace(&mut *demux, WtSessionDemux::new(wt_cap, max_sessions)); demux.closed = true; old
            };
            let code = Self::varint(WT_SESSION_GONE);
            old.uni.into_values().for_each(|q| Self::drain_wt_queue(Some(q), code, Self::reject_wt_uni));
            old.bidi.into_values().for_each(|q| Self::drain_wt_queue(Some(q), code, Self::reject_wt_bidi));
            old.session_close.into_values().for_each(|tx| Self::send_wt_close_info(Some(tx), WtSessionCloseInfo::remote_default()));
            drop(old.dgrams); s.notify_all_wt();
        };
        queue_wt_fc(s, session_id: u64, is_blocked: bool, force: bool, metric: WtFcMetric, val: u64) = {
            let updated = {
                let mut demux = s.lock_demux();
                ret_if!(demux.closed || !s.lock_h3().is_webtransport_session(session_id));
                let (idx, entry) = (wt_fc_idx(metric), demux.wt_fc_pending.entry(session_id).or_default());
                let (upd, slot) = if is_blocked {
                    if force { entry.last_blocked_sent[idx] = None; }
                    (force || (entry.last_blocked_sent[idx] != Some(val) && entry.blocked_caps[idx] != Some(val)), &mut entry.blocked_caps[idx])
                } else { (entry.max_caps[idx].is_none_or(|cur| val > cur), &mut entry.max_caps[idx]) };
                if upd { *slot = Some(val); }
                upd
            };
            if updated { s.wt_max_data_notify.notify_waiters(); }
        };
        take_next_wt_fc(s, session_id: u64) -> Option<(bool, WtFcMetric, u64)> = {
            let mut demux = s.lock_demux();
            let entry = demux.wt_fc_pending.get_mut(&session_id)?;
            WT_FC_METRICS.into_iter().enumerate().find_map(|(i, m)| entry.max_caps[i].take().map(|v| (false, m, v)))
                .or_else(|| WT_FC_METRICS.into_iter().enumerate().find_map(|(i, m)| { let v = entry.blocked_caps[i].take()?; entry.last_blocked_sent[i] = Some(v); Some((true, m, v)) }))
        };
        drain_aborted_wt_children(s) = {
            let mut aborted = Vec::new(); s.lock_h3().take_aborted_wt_children(&mut aborted); ret_if!(aborted.is_empty());
            let handles: Vec<(bool, bool, WtChildHandle)> = { let mut d = s.lock_demux(); aborted.into_iter().filter_map(|(sid, u, l)| d.active_children.remove(&sid).map(|h| (u, l, h))).collect() };
            let gone = Self::varint(WT_SESSION_GONE);
            for (is_uni, is_local, handle) in handles {
                if let Some(send) = (!is_uni || is_local).then_some(handle.send).flatten().and_then(|w| w.upgrade()) { reset_send_arc_best_effort(&send, gone); }
                if let Some(recv) = (!is_uni || !is_local).then_some(handle.recv).flatten().and_then(|w| w.upgrade()) { stop_recv_arc_best_effort(&recv, gone); }
            }
        };
    }
    async fn wait_notify_or_closed<T>(&self, notify: &Notify, mut poll: impl FnMut() -> ControlFlow<Result<T, QuinnH3Error>>) -> Result<T, QuinnH3Error> {
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let ControlFlow::Break(res) = poll() {
                return res;
            }
            tokio::select! {
                () = notified => {}
                conn_err = self.quic.closed() => return Err(QuinnH3Error::Connection(conn_err)),
            }
        }
    }
    async fn wait_wt_peer_fc<T>(&self, session_id: u64, metric: WtFcMetric, mut try_acquire: impl FnMut(&mut H3Connection) -> Option<Result<T, QuinnH3Error>>) -> Result<T, QuinnH3Error> {
        self.wait_notify_or_closed(&self.wt_peer_fc_notify, || {
            let mut h3 = self.lock_h3();
            ret_if!(!h3.is_webtransport_session(session_id), ControlFlow::Break(Err(QuinnH3Error::H3(H3Error::RequestRejected))));
            if let Some(res) = try_acquire(&mut h3) {
                return ControlFlow::Break(res);
            }
            let lim = h3.wt_peer_limit_fc(session_id, metric);
            drop(h3);
            self.maybe_queue_wt_blocked(session_id, metric, lim);
            ControlFlow::Continue(())
        })
        .await
    }
    quinn_fwd! {
        @priv_aref
        bind_wt_stream_with_wait(s, stream_id: u64, session_id: u64, is_uni: bool) -> Result<(), H3Error> = {
            let deadline = tokio::time::Instant::now() + UNI_TYPE_READ_TIMEOUT;
            loop {
                let notified = s.wt_session_notify.notified(); tokio::pin!(notified); notified.as_mut().enable();
                {
                    let mut h3 = s.lock_h3();
                    let r = if is_uni { h3.bind_webtransport_uni_session(stream_id, session_id) } else { h3.bind_webtransport_bidi_session(stream_id, session_id) };
                    ret_if!(!(matches!(r, Err(H3Error::IdError)) && (session_id & 0x03) == 0 && h3.local_enable_webtransport() && !h3.is_webtransport_session_closed(session_id)), r);
                }
                tokio::select! { () = notified => {} () = tokio::time::sleep_until(deadline) => return Err(H3Error::IdError), _ = s.quic.closed() => return Err(H3Error::IdError), }
            }
        };
        drain_critical_pending_flag(s, state: &mut CriticalSendStream, flag: Option<&AtomicBool>, reason: &[u8]) -> Result<(), QuinnH3Error> = {
            let Some(stream) = state.stream.as_mut() else { return Ok(()) };
            let res = drain_send_buf(stream, &mut state.pending).await.map(|_| ()).inspect_err(|_| s.close_with_h3_code(H3ErrorCode::ClosedCriticalStream, reason));
            if res.is_ok()
                && let Some(f) = flag
                && state.pending.is_empty()
            {
                f.store(false, Ordering::Release);
            }
            res
        };
        drain_critical_pending(s, state: &mut CriticalSendStream, reason: &[u8]) -> Result<(), QuinnH3Error> = s.drain_critical_pending_flag(state, None, reason).await;
        write_or_buffer_qpack(s, state: &mut CriticalSendStream, flag: &AtomicBool, bytes: &[u8], reason: &[u8]) -> Result<(), QuinnH3Error> = {
            if !bytes.is_empty() {
                state.pending.extend_from_slice(bytes);
                flag.store(true, Ordering::Release);
            }
            s.drain_critical_pending_flag(state, Some(flag), reason).await
        };
        flush_qpack_encoder(s) -> Result<(), QuinnH3Error> = {
            let mut guard = s.local_qpack_encoder.lock().await;
            {
                let mut staged = lock_mutex(&s.qpack_enc_pending);
                if !staged.is_empty() {
                    guard.pending.extend_from_slice(staged.as_slice());
                    staged.clear();
                }
            }
            s.drain_critical_pending_flag(&mut guard, Some(&s.local_qpack_encoder_pending), b"QPACK encoder stream write failed").await?;
            if !lock_mutex(&s.qpack_enc_pending).is_empty() {
                s.local_qpack_encoder_pending.store(true, Ordering::Release);
            }
            Ok(())
        };
        flush_qpack_decoder(s) -> Result<(), QuinnH3Error> = {
            let mut guard = s.local_qpack_decoder.lock().await;
            let dec_bytes = s.lock_h3().take_decoder_stream_bytes();
            s.write_or_buffer_qpack(&mut guard, &s.local_qpack_decoder_pending, &dec_bytes, b"QPACK decoder stream write failed").await?;
            if s.lock_h3().has_decoder_stream_bytes() { s.local_qpack_decoder_pending.store(true, Ordering::Release); }
            Ok(())
        };
        wait_unblocked(s, stream_id: u64) -> Result<Result<QuinnH3StreamFrame, H3Error>, QuinnH3Error> = loop {
            let notify = {
                let mut state = s.lock_unblock();
                if let Some(entry) = state.entries.get_mut(&stream_id) && let Some(item) = entry.queue.pop_front() { return Ok(item); }
                bail_if!(state.closed, QuinnH3Error::ClosedStream);
                Arc::clone(&state.entries.entry(stream_id).or_default().notify)
            };
            tokio::select! { () = notify.notified() => {} conn_err = s.quic.closed() => return Err(QuinnH3Error::Connection(conn_err)), }
        };
    }
    quinn_fwd! { @priv_fn notify_all(notifies: Vec<Arc<Notify>>) = for notify in notifies { notify.notify_one(); }; }
    quinn_fwd! {
        @priv_ref
        deliver_unblocked_frames(s, items: Vec<(u64, Result<QuinnH3StreamFrame, H3Error>)>) = {
            ret_if!(items.is_empty());
            let mut notifies = Vec::with_capacity(items.len());
            { let mut state = s.lock_unblock(); for (sid, item) in items { let e = state.entries.entry(sid).or_default(); e.queue.push_back(item); notifies.push(Arc::clone(&e.notify)); } }
            Self::notify_all(notifies);
        };
        close_qpack_unblock(s) = {
            let notifies: Vec<Arc<Notify>> = { let mut state = s.lock_unblock(); state.closed = true; state.entries.values().map(|e| Arc::clone(&e.notify)).collect() };
            Self::notify_all(notifies);
        };
    }
}
quinn_fwd! {
    @priv_fn
    abort_bidi_pair(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream, code: H3ErrorCode) = { let raw = QuinnH3Shared::varint(code.as_u64()); let _ = send.reset(raw); let _ = recv.stop(raw); };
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
        H3Event::Capsule { capsule: Capsule::Datagram { payload }, .. } => Some(QuinnH3Capsule::Datagram(payload.to_vec())),
        H3Event::Capsule { capsule: Capsule::DrainWebTransportSession, .. } | H3Event::WebTransportSessionDrain { .. } => Some(QuinnH3Capsule::DrainWebTransportSession),
        H3Event::Capsule { capsule: Capsule::CloseWebTransportSession { error_code, message }, .. } | H3Event::WebTransportSessionClose { error_code, message, .. } => {
            Some(QuinnH3Capsule::CloseWebTransportSession { error_code, message: message.to_vec() })
        }
        H3Event::Capsule { capsule: Capsule::WtMaxData { max_data }, .. } | H3Event::WebTransportMaxData { max_data, .. } => Some(QuinnH3Capsule::WtMaxData(max_data)),
        H3Event::Capsule { capsule: Capsule::WtMaxStreamsBidi { max_streams }, .. } | H3Event::WebTransportMaxStreamsBidi { max_streams, .. } => Some(QuinnH3Capsule::WtMaxStreamsBidi(max_streams)),
        H3Event::Capsule { capsule: Capsule::WtMaxStreamsUni { max_streams }, .. } | H3Event::WebTransportMaxStreamsUni { max_streams, .. } => Some(QuinnH3Capsule::WtMaxStreamsUni(max_streams)),
        H3Event::Capsule { capsule: Capsule::WtDataBlocked { limit }, .. } | H3Event::WebTransportDataBlocked { limit, .. } => Some(QuinnH3Capsule::WtDataBlocked(limit)),
        H3Event::Capsule { capsule: Capsule::WtStreamsBlockedBidi { limit }, .. } | H3Event::WebTransportStreamsBlockedBidi { limit, .. } => Some(QuinnH3Capsule::WtStreamsBlockedBidi(limit)),
        H3Event::Capsule { capsule: Capsule::WtStreamsBlockedUni { limit }, .. } | H3Event::WebTransportStreamsBlockedUni { limit, .. } => Some(QuinnH3Capsule::WtStreamsBlockedUni(limit)),
        H3Event::Capsule { capsule: Capsule::Unknown { capsule_type, value }, .. } => Some(QuinnH3Capsule::Unknown { capsule_type, value: value.to_vec() }),
        _ => None,
    }
}
quinn_fwd! {
    @priv_fn
    snapshot_headers(h3: &H3Connection) -> QuinnH3Headers = {
        let sc = h3.header_scratch();
        let buf = sc.buffer().to_vec();
        let spans = sc.headers().iter().map(|h| (h.name.off, h.name.off + h.name.len, h.value.off, h.value.off + h.value.len)).collect();
        QuinnH3Headers { buf, spans }
    };
    owned_request_headers(head: crate::validate::H3RequestHead, h3: &H3Connection, fin: bool) -> QuinnH3RequestHeaders = {
        let sp = |s: marbhttp_header_secure::Span| (s.off, s.off + s.len);
        let headers = snapshot_headers(h3);
        QuinnH3RequestHeaders {
            method: sp(head.method),
            scheme: head.scheme.map_or((0, 0), sp),
            authority: head.authority.or(head.host).map_or((0, 0), sp),
            path: head.path.map_or((0, 0), sp),
            protocol: head.protocol.map(sp),
            content_length: head.content_length,
            headers,
            fin,
        }
    };
    map_h3_event(ev: H3Event<'_>, h3: &H3Connection) -> Option<QuinnH3StreamFrame> = match ev {
        H3Event::RequestHeaders { head, fin, .. } => Some(QuinnH3StreamFrame::RequestHeaders(owned_request_headers(head, h3, fin))),
        H3Event::InformationalResponse { head, .. } => Some(QuinnH3StreamFrame::InformationalResponse { status: head.status, headers: snapshot_headers(h3) }),
        H3Event::Response { head, fin, .. } => Some(QuinnH3StreamFrame::ResponseHeaders(QuinnH3ResponseHeaders { status: head.status, content_length: head.content_length, headers: snapshot_headers(h3), fin })),
        H3Event::Data { data, fin, .. } => Some(QuinnH3StreamFrame::Data { data: data.to_vec(), fin }),
        H3Event::Trailers { .. } => Some(QuinnH3StreamFrame::Trailers { headers: snapshot_headers(h3) }),
        H3Event::PushPromise { push_id, head, .. } => Some(QuinnH3StreamFrame::PushPromise { push_id, request: owned_request_headers(head, h3, false) }),
        H3Event::ExtensionFrame { frame_type, payload, .. } => Some(QuinnH3StreamFrame::ExtensionFrame { frame_type, payload: payload.to_vec() }),
        H3Event::HeadersBlocked { .. } => Some(QuinnH3StreamFrame::Blocked),
        _ => None,
    };
}
/// Async HTTP/3 connection adapter backed by a [`quinn::Connection`] and [`H3Connection`]. Cloning [`QuinnH3Connection`] is cheap (`Arc` clone) for concurrent uni/bidi driving.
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
    quinn_fwd! {
        @fn
        "Wraps an established server-side [`quinn::Connection`] and validates the negotiated `h3` ALPN."
            => new_server(conn: quinn::Connection, config: H3Config) -> Result<Self, QuinnH3Error> = Self::with_seed(conn, config, H3Role::Server, crate::default_hash_seed());
        "Wraps an established client-side [`quinn::Connection`] and validates the negotiated `h3` ALPN."
            => new_client(conn: quinn::Connection, config: H3Config) -> Result<Self, QuinnH3Error> = Self::with_seed(conn, config, H3Role::Client, crate::default_hash_seed());
        "Wraps a [`quinn::Connection`] and a caller-constructed [`H3Connection`] without re-running ALPN validation."
            => from_parts(conn: quinn::Connection, h3: H3Connection) -> Self = Self::from_parts_inner(conn, h3, false);
        "Wraps a `0-RTT` [`quinn::Connection`] with explicit [`H3Role`] and HashDoS `seed`, enforcing RFC 8470 [`crate::ZeroRttPolicy`]."
            => from_0rtt(conn: quinn::Connection, config: H3Config, role: H3Role, seed: u64) -> Result<Self, QuinnH3Error> = Self::from_0rtt_with_settings(conn, config, role, seed, None);
        "Wraps an established [`quinn::Connection`] with explicit [`H3Role`] and HashDoS `seed`."
            => with_seed(conn: quinn::Connection, config: H3Config, role: H3Role, seed: u64) -> Result<Self, QuinnH3Error> = {
                let mut h3 = H3Connection::with_seed(config.with_role(role), seed);
                Self::validate_conn_alpn(&conn, &mut h3, true, true)?;
                Ok(Self::from_parts(conn, h3))
            };
        "Wraps a `0-RTT` [`quinn::Connection`] and optionally restores remembered RFC 9114 §7.2.4.2 0-RTT [`PeerSettings`]."
            => from_0rtt_with_settings(conn: quinn::Connection, config: H3Config, role: H3Role, seed: u64, remembered: Option<PeerSettings>) -> Result<Self, QuinnH3Error> = {
                let mut h3 = H3Connection::with_seed(config.with_role(role), seed);
                Self::validate_conn_alpn(&conn, &mut h3, false, false)?;
                if let Err(err) = h3.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }) {
                    conn.close(QuinnH3Shared::varint(err.h3_error_code().as_u64()), b"0-RTT rejected");
                    return Err(QuinnH3Error::H3(err));
                }
                if let Some(settings) = remembered { h3.restore_zero_rtt_settings(settings)?; }
                Ok(Self::from_parts_inner(conn, h3, true))
            };
    }
    quinn_fwd! {
        @afn
        "Accepts an incoming server [`quinn::Connecting`] with `0-RTT` early-data support if available, falling back to `1-RTT`."
            => accept_0rtt(connecting: quinn::Connecting, config: H3Config) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> = Self::init_0rtt_inner(connecting, config, H3Role::Server, None).await;
        "Establishes a client [`quinn::Connecting`] with `0-RTT` support if available, falling back to `1-RTT`."
            => connect_0rtt(connecting: quinn::Connecting, config: H3Config) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> = Self::init_0rtt_inner(connecting, config, H3Role::Client, None).await;
    }
    /// Establishes a client [`quinn::Connecting`] with `0-RTT` support using an origin-keyed [`ZeroRttSettingsCache`], restoring remembered [`PeerSettings`] prior to `1-RTT` `SETTINGS`.
    pub async fn connect_0rtt_with_cache(connecting: quinn::Connecting, config: H3Config, origin: impl Into<String>, cache: &ZeroRttSettingsCache) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> {
        let origin = origin.into();
        let (h3_conn, accepted) = Self::init_0rtt_inner(connecting, config, H3Role::Client, cache.get(&origin)).await?;
        *lock_mutex(&h3_conn.shared.zero_rtt_cache) = Some((cache.clone(), origin));
        Ok((h3_conn, accepted))
    }
    quinn_fwd! {
        @priv_fn
        validate_conn_alpn(conn: &quinn::Connection, h3: &mut H3Connection, require_hs: bool, confirm: bool) -> Result<(), QuinnH3Error> = {
            let hs = (!h3.lifecycle().alpn_h3_negotiated()).then(|| conn.handshake_data()).flatten();
            let alpn = hs.as_deref().and_then(crate::transport::extract_alpn_common);
            if let Err(err) = crate::transport::sync_lifecycle_handshake(h3.lifecycle_mut(), alpn, false, confirm, require_hs) {
                conn.close(QuinnH3Shared::varint(err.h3_error_code().as_u64()), if matches!(err, H3Error::InvalidAlpn) { b"invalid ALPN" } else { b"handshake error" });
                return Err(QuinnH3Error::H3(err));
            }
            Ok(())
        };
        from_parts_inner(conn: quinn::Connection, h3: H3Connection, in_0rtt: bool) -> Self = {
            let (role, cfg, local_enable_webtransport, conn_closed, has_dec) = (h3.role(), *h3.config(), h3.local_enable_webtransport(), h3.lifecycle().is_closed(), h3.has_decoder_stream_bytes());
            let (wt_cap, max_sessions, bidi_cap) = (cfg.wt_max_buffered_streams.clamp(16, 1024), (cfg.max_concurrent_streams as usize).clamp(16, 1024), (cfg.max_concurrent_streams as usize).clamp(64, 1024));
            let ((h3_bidi_tx, h3_bidi_rx), (control_events_tx, control_events_rx)) = (mpsc::channel(bidi_cap), mpsc::channel(CONTROL_EVENT_CHANNEL_CAP));
            Self { shared: Arc::new(QuinnH3Shared {
                quic: conn, h3: Mutex::new(h3), role, max_frame_payload_size: cfg.max_frame_payload_size, local_enable_webtransport,
                conn_closed: AtomicBool::new(conn_closed), priority_epoch: AtomicU64::new(0), active_send_streams: Mutex::new(HashMap::new()),
                local_control: AsyncMutex::new(CriticalSendStream::default()), local_qpack_encoder: AsyncMutex::new(CriticalSendStream::default()),
                local_qpack_decoder: AsyncMutex::new(CriticalSendStream::default()), qpack_enc_pending: Mutex::new(CursorBuf::new()),
                local_qpack_encoder_pending: AtomicBool::new(false), local_qpack_decoder_pending: AtomicBool::new(has_dec),
                local_critical_opened: AtomicBool::new(false), zero_rtt_reopen_state: AtomicU8::new(ZERO_RTT_STATE_IDLE),
                qpack_unblock: Mutex::new(QpackUnblockState::default()), wt_demux: Mutex::new(WtSessionDemux::new(wt_cap, max_sessions)),
                wt_uni_any_notify: Notify::new(), wt_bidi_any_notify: Notify::new(), wt_dgram_any_notify: Notify::new(),
                uni_driver_started: AtomicBool::new(false), uni_driver_done: Notify::new(),
                bidi_demux_started: AtomicBool::new(false), dgram_demux_started: AtomicBool::new(false), dgram_demux_done: Notify::new(),
                h3_bidi_tx, h3_bidi_rx: AsyncMutex::new(h3_bidi_rx), wt_max_data_notify: Notify::new(), wt_peer_fc_notify: Arc::new(Notify::new()),
                wt_session_notify: Notify::new(), peer_settings_notify: Notify::new(), control_events_tx, control_events_rx: AsyncMutex::new(control_events_rx),
                active_request_streams: AtomicUsize::new(0), active_request_notify: Notify::new(), in_0rtt: AtomicBool::new(in_0rtt), zero_rtt_cache: Mutex::new(None),
            }) }
        };
    }
    async fn init_0rtt_inner(connecting: quinn::Connecting, config: H3Config, role: H3Role, remembered: Option<PeerSettings>) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> {
        let seed = crate::default_hash_seed();
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => Ok((Self::from_0rtt_with_settings(conn, config, role, seed, remembered)?, Some(accepted))),
            Err(connecting) => Ok((Self::with_seed(connecting.await?, config, role, seed)?, None)),
        }
    }
    quinn_fwd! {
        @aref
        "Completes a `0-RTT` connection once [`quinn::ZeroRttAccepted`] resolves to `accepted`, resetting and reopening local critical streams on rejection."
            => complete_0rtt(s, accepted: bool) -> Result<(), QuinnH3Error> = {
                ret_if!(accepted, s.confirm_0rtt());
                let transitioned = {
                    let mut h3 = s.shared.lock_h3();
                    if s.shared.in_0rtt.load(Ordering::Acquire) {
                        Self::validate_conn_alpn(&s.shared.quic, &mut h3, true, true)?;
                        h3.reset_local_critical_for_0rtt_rejection();
                        s.shared.in_0rtt.store(false, Ordering::Release);
                        Some(s.shared.local_critical_opened.swap(false, Ordering::AcqRel))
                    } else {
                        None
                    }
                };
                if let Some(had_critical) = transitioned {
                    if let Some((cache, origin)) = lock_mutex(&s.shared.zero_rtt_cache).as_ref() { cache.remove(origin); }
                    s.shared.zero_rtt_reopen_state.store(if had_critical { ZERO_RTT_STATE_RESET_AND_REOPEN } else { ZERO_RTT_STATE_RESET_ONLY }, Ordering::Release);
                }
                let state = s.shared.zero_rtt_reopen_state.load(Ordering::Acquire);
                if state == ZERO_RTT_STATE_RESET_ONLY || state == ZERO_RTT_STATE_RESET_AND_REOPEN {
                    let (mut any_open, no_err) = (state == ZERO_RTT_STATE_RESET_AND_REOPEN, QuinnH3Shared::varint(H3ErrorCode::NoError.as_u64()));
                    for slot in [&s.shared.local_control, &s.shared.local_qpack_encoder, &s.shared.local_qpack_decoder] {
                        let mut guard = slot.lock().await;
                        if let Some(mut st) = guard.stream.take() {
                            any_open = true;
                            s.shared.zero_rtt_reopen_state.store(ZERO_RTT_STATE_RESET_AND_REOPEN, Ordering::Release);
                            let _ = st.reset(no_err);
                        }
                        *guard = CriticalSendStream::default();
                    }
                    lock_mutex(&s.shared.qpack_enc_pending).clear();
                    s.shared.local_qpack_encoder_pending.store(false, Ordering::Release);
                    s.shared.local_qpack_decoder_pending.store(false, Ordering::Release);
                    s.shared.zero_rtt_reopen_state.store(if any_open { ZERO_RTT_STATE_REOPEN } else { ZERO_RTT_STATE_IDLE }, Ordering::Release);
                }
                if s.shared.zero_rtt_reopen_state.load(Ordering::Acquire) == ZERO_RTT_STATE_REOPEN {
                    let _ = s.open_control_streams().await?;
                    s.shared.zero_rtt_reopen_state.store(ZERO_RTT_STATE_IDLE, Ordering::Release);
                }
                Ok(())
            };
    }
    quinn_fwd! {
        @ref
        "Confirms a `0-RTT` connection's TLS 1.3 handshake once [`quinn::ZeroRttAccepted`] completes, validating `h3` ALPN and advancing to `1-RTT`."
            => confirm_0rtt(s) -> Result<(), QuinnH3Error> = {
                let mut h3 = s.shared.lock_h3();
                ret_if!(!s.shared.in_0rtt.load(Ordering::Acquire), Ok(()));
                Self::validate_conn_alpn(&s.shared.quic, &mut h3, true, true)?;
                s.shared.in_0rtt.store(false, Ordering::Release);
                Ok(())
            };
        "Restores remembered 0-RTT [`PeerSettings`] prior to receiving the peer's 1-RTT `SETTINGS` frame per RFC 9114 §7.2.4.2."
            => restore_zero_rtt_settings(s, remembered: PeerSettings) -> Result<(), QuinnH3Error> = {
                let res = s.shared.lock_h3().restore_zero_rtt_settings(remembered);
                res.map_err(|e| s.shared.propagate_conn_error(e))
            };
        "Returns `true` if this connection is still operating in `0-RTT` early data prior to `1-RTT` handshake confirmation." => is_in_early_data(s) -> bool = s.shared.in_0rtt.load(Ordering::Acquire);
        "Returns remembered 0-RTT [`PeerSettings`], if restored via [`Self::restore_zero_rtt_settings`] or [`Self::from_0rtt_with_settings`]."
            => zero_rtt_peer_settings(s) -> Option<PeerSettings> = s.shared.lock_h3().zero_rtt_peer_settings();
        "Returns a reference to the underlying [`quinn::Connection`]." => quic_connection(s) -> &quinn::Connection = &s.shared.quic;
        "Returns the endpoint [`H3Role`] (`Server` or `Client`)." => role(s) -> H3Role = s.shared.lock_h3().role();
        "Returns a snapshot of connection-level HTTP/3 counters and telemetry." => stats(s) -> H3ConnectionStats = s.shared.lock_h3().stats();
        "Returns the peer's advertised HTTP/3 [`PeerSettings`]." => peer_settings(s) -> PeerSettings = s.shared.lock_h3().peer_settings();
        "Returns `true` once the peer's initial `SETTINGS` frame has been validated." => peer_settings_received(s) -> bool = s.shared.lock_h3().peer_settings_received();
        "Returns the last `GOAWAY` stream/push ID received from the peer, if any." => peer_goaway_id(s) -> Option<u64> = s.shared.lock_h3().peer_goaway_id();
        "Returns the maximum QUIC datagram payload size reported by `quinn`, if datagrams are enabled." => max_datagram_size(s) -> Option<usize> = s.shared.quic.max_datagram_size();
        "Returns the effective RFC 9218 [`H3Priority`] for bidirectional request `stream_id`." => stream_priority(s, stream_id: u64) -> H3Priority = s.shared.lock_h3().stream_priority(stream_id);
        "Returns the effective RFC 9218 [`H3Priority`] for server `push_id`." => push_priority(s, push_id: u64) -> H3Priority = s.shared.lock_h3().push_priority(push_id);
        "Sets or overrides the RFC 9218 [`H3Priority`] tracked for bidirectional request `stream_id`."
            => set_stream_priority(s, stream_id: u64, priority: H3Priority) -> () = {
                s.shared.lock_h3().set_stream_priority(stream_id, priority);
                s.shared.propagate_stream_priority(stream_id, priority);
            };
        "Sets the WebTransport `Origin` header validation policy on this connection."
            => set_wt_origin_policy(s, policy: crate::webtransport::H3OriginPolicy) -> () = s.shared.lock_h3().set_wt_origin_policy(policy);
        "Evaluates a decoded [`QuinnH3RequestHeaders`] against an RFC 8470 [`EarlyDataPolicy`]."
            => evaluate_early_data(_s, req: &QuinnH3RequestHeaders, received_in_early_data: bool, policy: &EarlyDataPolicy) -> EarlyDataDecision = req.evaluate_early_data(received_in_early_data, policy);
        "Immediately closes the underlying QUIC connection with an RFC 9114 [`H3ErrorCode`] and reason phrase." => close(s, code: H3ErrorCode, reason: &[u8]) -> () = s.shared.close_with_h3_code(code, reason);
        "Encodes and sends a WebTransport HTTP/3 datagram on active `session_id`."
            => send_webtransport_datagram(s, session_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error>
            = if !s.shared.lock_h3().is_webtransport_session(session_id) { Err(QuinnH3Error::H3(H3Error::IdError)) } else { s.send_datagram(session_id, payload) };
        "Wraps an accepted WebTransport Extended CONNECT stream into a unified [`WebTransportSession`] handle."
            => accept_webtransport_session(s, stream: QuinnH3BidiStream) -> WebTransportSession = QuinnH3WebTransportSession::new(s.clone(), stream, None);
        "Wraps an accepted WebTransport Extended CONNECT stream into a [`WebTransportSession`] with automatic background datagram, flow-control, and capsule lifecycle driving enabled."
            => accept_webtransport_session_managed(s, stream: QuinnH3BidiStream) -> WebTransportSession = QuinnH3WebTransportSession::new(s.clone(), stream, None).with_background_driver();
        "Wraps an accepted Extended CONNECT stream into a [`QuinnH3MasqueTunnel`] with per-tunnel datagram demuxing and automatic HTTP Capsule fallback."
            => accept_masque_tunnel(s, stream: QuinnH3BidiStream, connect_ip: bool) -> Result<QuinnH3MasqueTunnel, QuinnH3Error> = {
                bail_if!(!s.shared.lock_h3().is_extended_connect_stream(stream.stream_id()), QuinnH3Error::H3(H3Error::FrameUnexpected));
                let rx = s.register_masque_tunnel(stream.stream_id())?;
                Ok(QuinnH3MasqueTunnel::new(s.clone(), stream, rx, connect_ip.then(ConnectIpSession::new), None))
            };
        "Returns the current number of active HTTP/3 request streams tracked on this connection."
            => active_request_streams(s) -> usize = s.shared.active_request_streams.load(Ordering::Acquire);
        "Non-blockingly polls the next surfaced [`QuinnH3ControlEvent`] from the peer Control stream."
            => try_next_control_event(s) -> Option<QuinnH3ControlEvent> = s.shared.control_events_rx.try_lock().ok().and_then(|mut rx| rx.try_recv().ok());
    }
    quinn_fwd! {
        @aref
        "Waits for and returns the next surfaced [`QuinnH3ControlEvent`] from the peer Control stream."
            => next_control_event(s) -> Option<QuinnH3ControlEvent> = { s.ensure_uni_driver(); s.shared.control_events_rx.lock().await.recv().await };
        "Drives the peer's HTTP/3 Control unidirectional stream until connection close or protocol error."
            => drive_control_stream(s, stream_id: u64, recv: quinn::RecvStream, buf: Vec<u8>) -> Result<(), QuinnH3Error> = s.drive_critical_uni_stream(CriticalUniKind::Control, stream_id, recv, buf).await;
        "Drives the peer's QPACK encoder unidirectional stream until connection close or protocol error."
            => drive_qpack_encoder_stream(s, stream_id: u64, recv: quinn::RecvStream, buf: Vec<u8>) -> Result<(), QuinnH3Error> = s.drive_critical_uni_stream(CriticalUniKind::QpackEncoder, stream_id, recv, buf).await;
        "Drives the peer's QPACK decoder unidirectional stream until connection close or protocol error."
            => drive_qpack_decoder_stream(s, stream_id: u64, recv: quinn::RecvStream, buf: Vec<u8>) -> Result<(), QuinnH3Error> = s.drive_critical_uni_stream(CriticalUniKind::QpackDecoder, stream_id, recv, buf).await;
        "Sends a `GOAWAY` frame with explicit `id` on the local Control stream."
            => send_goaway(s, id: u64) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_goaway(id, buf).map(|_| ())).await;
        "Sends the RFC 9114 §5.2 Phase-1 graceful `GOAWAY` frame on the local Control stream."
            => begin_graceful_shutdown(s) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_graceful_goaway_initial(buf).map(|_| ())).await;
        "Sends the RFC 9114 §5.2 Phase-2 final graceful `GOAWAY` frame on the local Control stream."
            => finish_graceful_shutdown(s) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_graceful_goaway_final(buf).map(|_| ())).await;
        "Sends an RFC 9218 `PRIORITY_UPDATE` frame on the local Control stream."
            => send_priority_update(s, is_push: bool, element_id: u64, priority_field_value: &[u8]) -> Result<(), QuinnH3Error> = {
                let mut applied = None;
                s.encode_and_write_control(|h3, buf| {
                    h3.encode_priority_update(is_push, element_id, priority_field_value, buf)?;
                    if !is_push { applied = h3.apply_outbound_priority_update(false, element_id, priority_field_value); }
                    Ok(())
                }).await?;
                if let Some(prio) = applied { s.shared.propagate_stream_priority(element_id, prio); }
                Ok(())
            };
        "Sends an RFC 9412 `ORIGIN` frame on the local Control stream."
            => send_origin(s, origins: &[&[u8]]) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_origin(origins, buf).map(|_| ())).await;
        "Waits for the underlying QUIC connection to close and returns the close reason." => closed(s) -> quinn::ConnectionError = s.shared.quic.closed().await;
        "Receives and decodes the next RFC 9298 / RFC 9484 MASQUE HTTP/3 datagram as zero-copy [`Bytes`], returning `(stream_id, context_id, payload)`."
            => recv_masque_datagram_bytes(s) -> Result<(u64, u64, Bytes), QuinnH3Error> = { let (sid, raw) = s.recv_datagram_bytes().await?; let (cid, p) = decode_masque_dgram_bytes(raw)?; Ok((sid, cid, p)) };
        "Receives and decodes the next RFC 9298 / RFC 9484 MASQUE HTTP/3 datagram, returning `(stream_id, context_id, payload)`."
            => recv_masque_datagram(s) -> Result<(u64, u64, Vec<u8>), QuinnH3Error> = s.recv_masque_datagram_bytes().await.map(|(sid, cid, p)| (sid, cid, p.to_vec()));
        "Opens a client-initiated MASQUE RFC 9298 `connect-udp` tunnel, awaiting the server `200 OK` response, with per-tunnel datagram demuxing and automatic HTTP Capsule fallback."
            => open_masque_udp_tunnel(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3MasqueTunnel, QuinnH3Error> = s.open_masque_tunnel_inner(false, authority, path).await;
        "Opens a client-initiated MASQUE RFC 9484 `connect-ip` tunnel, awaiting the server `200 OK` response, with per-tunnel datagram demuxing, automatic HTTP Capsule fallback, and stateful [`ConnectIpSession`]."
            => open_masque_ip_tunnel(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3MasqueTunnel, QuinnH3Error> = s.open_masque_tunnel_inner(true, authority, path).await;
        "Opens a client-initiated WebTransport Extended CONNECT session stream, awaits the server's `200 OK` response, and returns a unified [`WebTransportSession`] handle."
            => open_webtransport_session(s, authority: &[u8], path: &[u8]) -> Result<WebTransportSession, QuinnH3Error> = s.open_webtransport_session_with_options(authority, path, None, None).await;
        "Opens a client-initiated WebTransport Extended CONNECT session with automatic background datagram, flow-control, and capsule lifecycle driving enabled."
            => open_webtransport_session_managed(s, authority: &[u8], path: &[u8]) -> Result<WebTransportSession, QuinnH3Error>
            = s.open_webtransport_session(authority, path).await.map(QuinnH3WebTransportSession::with_background_driver);
        "Continuously receives incoming WebTransport (and MASQUE) HTTP/3 datagrams through the unified connection datagram demuxer."
            => drive_webtransport_datagrams(s) -> Result<(), QuinnH3Error> = s.drive_datagrams().await;
        "Continuously receives incoming MASQUE (and WebTransport) HTTP/3 datagrams through the unified connection datagram demuxer."
            => drive_masque_datagrams(s) -> Result<(), QuinnH3Error> = s.drive_datagrams().await;
        "Accepts a peer-initiated unidirectional stream, reads its RFC 9114 stream type varint, and classifies it into a [`QuinnH3UniStream`]."
            => accept_uni(s) -> Result<QuinnH3UniStream, QuinnH3Error> = { let r = s.shared.quic.accept_uni().await?; s.classify_uni_stream(r, None).await?.ok_or(QuinnH3Error::ClosedStream) };
    }
    quinn_fwd! {
        @priv_aref open_masque_tunnel_inner(s, is_ip: bool, authority: &[u8], path: &[u8]) -> Result<QuinnH3MasqueTunnel, QuinnH3Error> = {
            let mut st = if is_ip { s.open_connect_ip(authority, path).await? } else { s.open_connect_udp(authority, path).await? };
            let resp = await_connect_2xx(&mut st).await?;
            let has_capsule_proto = resp.headers.iter().any(|(k, v)| k == b"capsule-protocol" && crate::qpack::is_capsule_protocol_true(v));
            let bad_capsule_proto = resp.headers.iter().any(|(k, v)| k == b"capsule-protocol" && !crate::qpack::is_capsule_protocol_true(v));
            bail_if!(bad_capsule_proto || !has_capsule_proto, QuinnH3Error::H3(H3Error::InvalidHeaderValue));
            let rx = s.register_masque_tunnel(st.stream_id())?;
            Ok(QuinnH3MasqueTunnel::new(s.clone(), st, rx, is_ip.then(ConnectIpSession::new), Some(resp)))
        };
    }
    quinn_fwd! {
        @aref
        "Waits until the peer's initial `SETTINGS` frame has been received and applied, returning [`PeerSettings`]."
            => wait_peer_settings(s) -> Result<PeerSettings, QuinnH3Error> = {
                s.ensure_uni_driver();
                s.shared.wait_notify_or_closed(&s.shared.peer_settings_notify, || {
                    let h3 = s.shared.lock_h3(); if h3.peer_settings_received() { ControlFlow::Break(Ok(h3.peer_settings())) } else { ControlFlow::Continue(()) }
                }).await
            };
        "Performs a coordinated RFC 9114 §5.2 two-phase graceful shutdown: sends Phase-1 `GOAWAY`, waits up to `drain_timeout` for active request streams, sends Phase-2 `GOAWAY`, and closes with `H3_NO_ERROR`."
            => graceful_shutdown(s, drain_timeout: Duration) -> Result<(), QuinnH3Error> = {
                s.begin_graceful_shutdown().await?;
                let wait = s.shared.wait_notify_or_closed(&s.shared.active_request_notify, || {
                    if s.shared.active_request_streams.load(Ordering::Acquire) == 0 { ControlFlow::Break(Ok(())) } else { ControlFlow::Continue(()) }
                });
                let _ = tokio::time::timeout(drain_timeout, wait).await;
                if s.shared.quic.close_reason().is_none() { s.finish_graceful_shutdown().await?; }
                Ok(())
            };
    }
    async fn open_critical_uni(&self, slot: &AsyncMutex<CriticalSendStream>, init: impl FnOnce(&mut Vec<u8>) -> Result<(), H3Error>, reason: &[u8]) -> Result<u64, QuinnH3Error> {
        let mut guard = slot.lock().await;
        let id = if let Some(id) = guard.stream.as_ref().map(|s| u64::from(s.id())) {
            id
        } else {
            let mut hdr = Vec::with_capacity(64);
            init(&mut hdr)?;
            let stream = self.shared.quic.open_uni().await?;
            let id = u64::from(stream.id());
            if !guard.pending.is_empty() {
                hdr.extend_from_slice(guard.pending.as_slice());
            }
            guard.pending = cursor_from_vec_offset(hdr, 0);
            guard.stream = Some(stream);
            id
        };
        self.shared.drain_critical_pending(&mut guard, reason).await?;
        Ok(id)
    }
    quinn_fwd! {
        @aref
        "Opens the local HTTP/3 Control (`SETTINGS`) and QPACK encoder/decoder unidirectional streams idempotently, returning the local Control stream ID."
            => open_control_streams(s) -> Result<u64, QuinnH3Error> = {
                let ctrl_id = {
                    let ctrl_guard = s.shared.local_control.lock().await;
                    if s.shared.local_critical_opened.load(Ordering::Acquire) && let Some(existing) = ctrl_guard.stream.as_ref() && ctrl_guard.pending.is_empty() {
                        return Ok(u64::from(existing.id()));
                    }
                    drop(ctrl_guard);
                    s.open_critical_uni(&s.shared.local_control, |buf| s.shared.lock_h3().encode_local_control_stream(buf).map(|_| ()), b"control stream write failed").await?
                };
                let _ = s.open_critical_uni(&s.shared.local_qpack_encoder, |buf| UniStreamType::QpackEncoder.encode(buf).map(|_| ()), b"QPACK critical stream write failed").await?;
                s.shared.flush_qpack_encoder().await?;
                let _ = s.open_critical_uni(&s.shared.local_qpack_decoder, |buf| UniStreamType::QpackDecoder.encode(buf).map(|_| ()), b"QPACK critical stream write failed").await?;
                s.shared.flush_qpack_decoder().await?;
                s.shared.local_critical_opened.store(true, Ordering::Release);
                Ok(ctrl_id)
            };
    }
    quinn_fwd! {
        @priv_aref
        classify_uni_stream(s, recv: quinn::RecvStream, timeout: Option<Duration>) -> Result<Option<QuinnH3UniStream>, QuinnH3Error> = {
            let (stream_id, mut recv, mut buf, mut tmp) = (u64::from(recv.id()), recv, Vec::with_capacity(16), [0u8; UNI_TYPE_READ_BUF_SIZE]);
            let (uni_type, consumed) = loop {
                if !buf.is_empty() {
                    let res = s.shared.lock_h3().open_uni_stream(stream_id, &buf);
                    match res { Ok(parsed) => break parsed, Err(H3Error::Incomplete) => {} Err(err) => return Err(s.shared.propagate_conn_error(err)) }
                }
                let read_res = match timeout {
                    Some(limit) => match tokio::time::timeout(limit, recv.read(&mut tmp)).await {
                        Ok(res) => res, Err(_) => { let _ = recv.stop(QuinnH3Shared::varint(H3ErrorCode::NoError.as_u64())); return Ok(None); }
                    },
                    None => recv.read(&mut tmp).await,
                };
                match read_res {
                    Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                    Ok(None) if buf.is_empty() => return Ok(None),
                    Ok(None) => return Err(s.shared.propagate_conn_error(H3Error::FrameError)),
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
        };
        drive_critical_uni_stream(s, kind: CriticalUniKind, stream_id: u64, recv: quinn::RecvStream, buffered: Vec<u8>) -> Result<(), QuinnH3Error> = {
            let mut recv = recv;
            let (max_buf, chunk_size, overflow_err) = match kind {
                CriticalUniKind::Control => (s.shared.max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD), CONTROL_READ_CHUNK_SIZE, H3Error::FrameTooLarge),
                CriticalUniKind::QpackEncoder => {
                    let cap = s.shared.lock_h3().config().qpack_max_table_capacity.max(4096);
                    (cap.saturating_mul(2).saturating_add(FRAME_HEADER_OVERHEAD), CONTROL_READ_CHUNK_SIZE, H3Error::QpackEncoderStreamError)
                }
                CriticalUniKind::QpackDecoder => (4096, QPACK_DECODER_READ_CHUNK_SIZE, H3Error::QpackDecoderStreamError),
            };
            let _qpack_enc_guard = matches!(kind, CriticalUniKind::QpackEncoder).then(|| QpackEncoderExitGuard(&s.shared));
            let (mut buf, mut tmp) = (cursor_from_vec_offset(buffered, 0), vec![0u8; chunk_size].into_boxed_slice());
            loop {
                if !buf.is_empty() {
                    let consumed_res = match kind {
                        CriticalUniKind::Control => {
                            let (mut updated_settings, mut ctrl_events, mut prio_updates) = (None, Vec::new(), Vec::new());
                            let (consumed, err) = {
                                let mut h3 = s.shared.lock_h3();
                                crate::transport::drain_control_frames_with(&mut *h3, |c| c, buf.as_slice(), |conn, ev| match ev {
                                    H3Event::Settings(_) => { let ps = conn.peer_settings(); updated_settings = Some(ps); ctrl_events.push(QuinnH3ControlEvent::Settings(ps)); }
                                    H3Event::GoAway { id } => ctrl_events.push(QuinnH3ControlEvent::GoAway(id)),
                                    H3Event::Origin { payload } => ctrl_events.push(QuinnH3ControlEvent::Origin(crate::H3OriginIter::new(payload).filter_map(|r| r.ok().map(|o| o.to_vec())).collect())),
                                    H3Event::PriorityUpdate { is_push, element_id, priority_field_value } => {
                                        if !is_push { prio_updates.push((element_id, conn.stream_priority(element_id))); }
                                        ctrl_events.push(QuinnH3ControlEvent::PriorityUpdate { is_push, element_id, priority_field_value: priority_field_value.to_vec() });
                                    }
                                    _ => {}
                                })
                            };
                            if consumed > 0 { buf.consume(consumed); }
                            for (sid, prio) in prio_updates { s.shared.propagate_stream_priority(sid, prio); }
                            if let Some(settings) = updated_settings {
                                if let Some((cache, origin)) = lock_mutex(&s.shared.zero_rtt_cache).as_ref() { cache.insert(origin.clone(), settings); }
                                s.shared.peer_settings_notify.notify_waiters();
                            }
                            for cev in ctrl_events { let _ = s.shared.control_events_tx.try_send(cev); }
                            err.map_or(Ok(0), Err)
                        }
                        CriticalUniKind::QpackEncoder => {
                            let (res, unblocked, conn_err) = {
                                let (mut h3, mut unblocked, mut conn_err) = (s.shared.lock_h3(), Vec::new(), None);
                                let res = h3.feed_qpack_encoder_stream(buf.as_slice()).inspect(|_| {
                                    while let Some((bsid, ev_res)) = h3.poll_unblocked_with_stream() {
                                        match ev_res {
                                            Ok(ev) => unblocked.extend(map_h3_event(ev, &h3).map(|f| (bsid, Ok(f)))),
                                            Err(err) if err.is_connection_error() => { conn_err = Some(err); break }
                                            Err(err) => unblocked.push((bsid, Err(err))),
                                        }
                                    }
                                    h3.emit_qpack_insert_count_increment();
                                });
                                (res, unblocked, conn_err)
                            };
                            if let Ok(n) = res { buf.consume(n); }
                            s.shared.deliver_unblocked_frames(unblocked);
                            s.shared.flush_qpack_decoder().await?;
                            if let Some(err) = conn_err { return Err(s.shared.propagate_conn_error(err)); }
                            res.map(|_| 0)
                        }
                        CriticalUniKind::QpackDecoder => s.shared.lock_h3().feed_qpack_decoder_stream(buf.as_slice()),
                    };
                    match consumed_res { Ok(n) if n > 0 => buf.consume(n), Ok(_) | Err(H3Error::Incomplete) => {} Err(err) => return Err(s.shared.propagate_conn_error(err)) }
                }
                bail_if!(buf.len() > max_buf, s.shared.propagate_conn_error(overflow_err));
                match recv.read(&mut tmp).await {
                    Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                    Ok(None) => { let res = s.shared.lock_h3().close_uni_stream(stream_id); return res.map_err(|err| s.shared.propagate_conn_error(err)); }
                    Err(quinn::ReadError::ConnectionLost(e)) => return Err(QuinnH3Error::Connection(e)),
                    Err(quinn::ReadError::Reset(_)) => {
                        let err = s.shared.lock_h3().close_uni_stream(stream_id).err().unwrap_or(H3Error::ClosedCriticalStream);
                        return Err(s.shared.propagate_conn_error(err));
                    }
                    Err(err) => return Err(QuinnH3Error::Read(err)),
                }
            }
        };
    }
    quinn_fwd! {
        @priv_afn
        read_varint_with_timeout(recv: &mut quinn::RecvStream, buf: &mut Vec<u8>) -> Result<(u64, usize), H3Error> = {
            let mut tmp = [0u8; 16];
            loop {
                if !buf.is_empty() {
                    match decode_varint(buf) { Ok(v) => return Ok(v), Err(H3Error::Incomplete) if buf.len() < 8 => {} Err(err) => return Err(err) }
                }
                match tokio::time::timeout(UNI_TYPE_READ_TIMEOUT, recv.read(&mut tmp)).await {
                    Ok(Ok(Some(n))) => buf.extend_from_slice(&tmp[..n]),
                    Ok(Ok(None)) | Err(_) => return Err(H3Error::Incomplete),
                    Ok(Err(_)) => return Err(H3Error::StreamCreationError),
                }
            }
        };
    }
    quinn_fwd! {
        @priv_ref
        drive_uni_stop_and_release(s, stream_id: u64, recv: &mut quinn::RecvStream, code: H3ErrorCode, close_uni: bool) = {
            let _ = recv.stop(QuinnH3Shared::varint(code.as_u64()));
            let mut h3 = s.shared.lock_h3();
            if close_uni { let _ = h3.close_uni_stream(stream_id); }
            h3.release_uni_stream_state(stream_id);
        };
        ensure_uni_driver(s) = if !s.shared.uni_driver_started.load(Ordering::Acquire) && let Ok(h) = tokio::runtime::Handle::try_current() {
            let c = s.clone(); h.spawn(async move { let _ = c.drive_uni_streams().await; });
        };
        ensure_bidi_demuxer(s) = if s.shared.bidi_demux_started.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            let conn = s.clone();
            tokio::spawn(async move {
                let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UNI_CLASSIFIERS));
                while let Ok((send, recv)) = conn.shared.quic.accept_bi().await {
                    let Ok(permit) = Arc::clone(&sem).acquire_owned().await else { break };
                    let c = conn.clone();
                    tokio::spawn(async move { c.classify_and_dispatch_bidi(send, recv).await; drop(permit); });
                }
                conn.shared.mark_closed_and_wake();
            });
        };
        dispatch_h3_bidi(s, h3_stream: QuinnH3BidiStream) = if let Err(mpsc::error::TrySendError::Full(mut r) | mpsc::error::TrySendError::Closed(mut r)) = s.shared.h3_bidi_tx.try_send(h3_stream) {
            let _ = r.reset(H3ErrorCode::RequestRejected); let _ = r.stop(H3ErrorCode::RequestRejected);
        };
    }
    quinn_fwd! {
        @aref
        "Continuously accepts peer unidirectional streams and spawns background tasks to classify and drive peer Control, QPACK encoder/decoder, and WebTransport streams until close."
            => drive_uni_streams(s) -> Result<(), QuinnH3Error> = {
                if s.shared.uni_driver_started.swap(true, Ordering::AcqRel) {
                    let done = s.shared.uni_driver_done.notified();
                    tokio::pin!(done);
                    done.as_mut().enable();
                    ret_if!(!s.shared.uni_driver_started.load(Ordering::Acquire), Ok(()));
                    tokio::select! { _ = s.shared.quic.closed() => {} () = done => {} }
                    return Ok(());
                }
                struct UniDriverReset<'a>(&'a QuinnH3Shared);
                quinn_fwd!(@drop UniDriverReset<'_>, g => {
                    g.0.uni_driver_started.store(false, Ordering::Release);
                    if g.0.quic.close_reason().is_some() { g.0.mark_closed_and_wake(); }
                    g.0.uni_driver_done.notify_waiters();
                };);
                let _reset = UniDriverReset(&s.shared);
                let (sem, (err_tx, mut err_rx)) = (Arc::new(Semaphore::new(MAX_CONCURRENT_UNI_CLASSIFIERS)), mpsc::channel::<QuinnH3Error>(4));
                loop {
                    let recv = tokio::select! {
                        biased;
                        Some(err) = err_rx.recv() => return Err(err),
                        accepted = s.shared.quic.accept_uni() => match accepted {
                            Ok(recv) => recv,
                            Err(err) => {
                                s.shared.mark_closed_and_wake();
                                return if let Ok(ce) = err_rx.try_recv() { Err(ce) } else if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) };
                            }
                        }
                    };
                    let Ok(permit) = Arc::clone(&sem).acquire_owned().await else { return Ok(()) };
                    let (conn, err_tx) = (s.clone(), err_tx.clone());
                    tokio::spawn(async move {
                        match conn.classify_uni_stream(recv, Some(UNI_TYPE_READ_TIMEOUT)).await {
                            Ok(Some(stream)) => {
                                let (kind, stream_id, recv, buffered) = match stream {
                                    QuinnH3UniStream::Control { stream_id, recv, buffered } => (CriticalUniKind::Control, stream_id, recv, buffered),
                                    QuinnH3UniStream::QpackEncoder { stream_id, recv, buffered } => (CriticalUniKind::QpackEncoder, stream_id, recv, buffered),
                                    QuinnH3UniStream::QpackDecoder { stream_id, recv, buffered } => (CriticalUniKind::QpackDecoder, stream_id, recv, buffered),
                                    QuinnH3UniStream::ExtensionOrUnknown { stream_id, mut recv, .. } => return conn.drive_uni_stop_and_release(stream_id, &mut recv, H3ErrorCode::NoError, false),
                                    QuinnH3UniStream::Push { stream_id, mut recv, .. } => return conn.drive_uni_stop_and_release(stream_id, &mut recv, H3ErrorCode::RequestRejected, false),
                                    QuinnH3UniStream::WebTransport { stream_id, mut recv, mut buffered } => {
                                        return match Self::read_varint_with_timeout(&mut recv, &mut buffered).await {
                                            Ok((sid, used)) => match conn.shared.bind_wt_stream_with_wait(stream_id, sid, true).await {
                                                Ok(()) => conn.shared.enqueue_wt_uni(QuinnH3WebTransportUniStream::new(Arc::clone(&conn.shared), stream_id, sid, recv, cursor_from_vec_offset(buffered, used))),
                                                Err(err) => conn.drive_uni_stop_and_release(stream_id, &mut recv, err.h3_error_code(), true),
                                            },
                                            Err(err) => conn.drive_uni_stop_and_release(stream_id, &mut recv, if err == H3Error::Incomplete { H3ErrorCode::RequestRejected } else { err.h3_error_code() }, true),
                                        };
                                    }
                                };
                                drop(permit);
                                if let Err(err) = conn.drive_critical_uni_stream(kind, stream_id, recv, buffered).await
                                    && !matches!(&err, QuinnH3Error::Connection(e) if is_clean_close(e))
                                {
                                    let _ = err_tx.try_send(err);
                                }
                            }
                            Err(err) if !matches!(&err, QuinnH3Error::Connection(e) if is_clean_close(e)) => { let _ = err_tx.try_send(err); }
                            Ok(None) | Err(_) => {}
                        }
                    });
                }
            };
        "Accepts an incoming peer-initiated bidirectional HTTP/3 request stream, using a direct `accept_bi` fast path when WebTransport is disabled and demuxing concurrently when enabled."
            => accept_request_stream(s) -> Result<QuinnH3BidiStream, QuinnH3Error> = {
                s.ensure_uni_driver();
                if !s.shared.bidi_demux_started.load(Ordering::Acquire) && !s.shared.local_enable_webtransport {
                    let (send, recv) = s.shared.quic.accept_bi().await?; Ok(QuinnH3BidiStream::new(Arc::clone(&s.shared), send, recv))
                } else { s.accept_demuxed_bidi(&s.shared.h3_bidi_rx).await }
            };
    }
    quinn_fwd! {
        @priv_aref
        classify_and_dispatch_bidi(s, send: quinn::SendStream, recv: quinn::RecvStream) = {
            let (mut send, mut recv) = (send, recv);
            if !s.shared.local_enable_webtransport { return s.dispatch_h3_bidi(QuinnH3BidiStream::new(Arc::clone(&s.shared), send, recv)); }
            let (stream_id, mut buf, mut tmp, mut eof, mut wt_ty_len) = (u64::from(recv.id()), Vec::with_capacity(64), [0u8; 512], false, None::<usize>);
            let wt_parsed = loop {
                if let Some(res) = crate::transport::classify_wt_bidi_prefix(&buf, eof, &mut wt_ty_len) {
                    break match res { Ok(Some(v)) => Some(Ok(v)), Ok(None) => None, Err(e) => Some(Err(e)) };
                }
                match read_bidi_prefix_chunk(&mut recv, &mut buf, &mut tmp).await {
                    Ok(false) => {}
                    Ok(true) => { eof = true; break wt_ty_len.map(|_| Err(H3Error::Incomplete)); }
                    Err(()) => return abort_bidi_pair(&mut send, &mut recv, H3ErrorCode::RequestRejected),
                }
            };
            match wt_parsed {
                Some(Ok((session_id, used))) => match s.shared.bind_wt_stream_with_wait(stream_id, session_id, false).await {
                    Ok(()) => s.shared.enqueue_wt_bidi(QuinnH3WebTransportBidiStream::new(Arc::clone(&s.shared), stream_id, session_id, send, recv, cursor_from_vec_offset(buf, used), eof)),
                    Err(err) => abort_bidi_pair(&mut send, &mut recv, err.h3_error_code()),
                },
                Some(Err(err)) => abort_bidi_pair(&mut send, &mut recv, err.h3_error_code()),
                None => s.dispatch_h3_bidi(QuinnH3BidiStream::with_buffered(Arc::clone(&s.shared), send, recv, cursor_from_vec_offset(buf, 0), eof)),
            }
        };
    }
    async fn recv_or_closed<T>(&self, rx: &AsyncMutex<mpsc::Receiver<T>>) -> Result<Option<T>, quinn::ConnectionError> {
        let mut guard = rx.lock().await;
        if let Ok(stream) = guard.try_recv() {
            return Ok(Some(stream));
        }
        tokio::select! { stream = guard.recv() => Ok(stream), conn_err = self.shared.quic.closed() => Err(conn_err), }
    }
    async fn accept_demuxed_bidi<T>(&self, rx: &AsyncMutex<mpsc::Receiver<T>>) -> Result<T, QuinnH3Error> {
        self.ensure_bidi_demuxer();
        self.recv_or_closed(rx).await.map_err(QuinnH3Error::Connection)?.ok_or(QuinnH3Error::ClosedStream)
    }
    fn map_clean_close_opt<T>(res: Result<Option<T>, QuinnH3Error>) -> Result<Option<T>, QuinnH3Error> {
        match res {
            Err(QuinnH3Error::Connection(err)) if is_clean_close(&err) => Ok(None),
            other => other,
        }
    }
    #[doc(hidden)]
    pub fn debug_wt_ready_lens(&self) -> (usize, usize, usize) {
        let d = self.shared.lock_demux();
        (d.uni_ready.len, d.bidi_ready.len, d.dgram_ready.len)
    }
    async fn accept_wt_for_session<T>(&self, session_id: u64, select_fn: impl Fn(&mut WtSessionDemux) -> (&mut HashMap<u64, WtSessionQueue<T>>, &mut WtReadyList)) -> Result<Option<T>, QuinnH3Error> {
        let mut evicted = Vec::new();
        let rx = {
            let mut demux = self.shared.lock_demux();
            let (closed, cap, max_sessions) = (demux.closed, demux.wt_cap, demux.max_sessions);
            let (map, ready) = select_fn(&mut demux);
            if let Some(q) = map.get(&session_id) {
                Arc::clone(&q.rx)
            } else {
                ret_if!(closed || self.shared.lock_h3().is_webtransport_session_closed(session_id), Ok(None));
                Arc::clone(&WtSessionDemux::get_or_create(map, ready, session_id, cap, max_sessions, &self.shared.h3, &mut evicted).ok_or(QuinnH3Error::H3(H3Error::MaxConcurrentStreamsExceeded))?.rx)
            }
        };
        drop(evicted);
        let res = Self::map_clean_close_opt(self.recv_or_closed(&rx).await.map_err(QuinnH3Error::Connection));
        if matches!(res, Ok(Some(_))) {
            let mut demux = self.shared.lock_demux();
            let (map, ready) = select_fn(&mut demux);
            if map.get(&session_id).is_some_and(|q| q.queued && q.tx.capacity() >= q.tx.max_capacity()) {
                ready.remove(map, session_id);
            }
        }
        res
    }
    async fn accept_wt_any<T>(&self, notify: &Notify, select_fn: impl Fn(&mut WtSessionDemux) -> (&mut HashMap<u64, WtSessionQueue<T>>, &mut WtReadyList)) -> Result<Option<T>, QuinnH3Error> {
        Self::map_clean_close_opt(
            self.shared
                .wait_notify_or_closed(notify, || {
                    let mut demux = self.shared.lock_demux();
                    let closed = demux.closed;
                    let (map, ready) = select_fn(&mut demux);
                    for _ in 0..ready.len {
                        let Some(sid) = ready.pop_front(map) else { break };
                        let Some(q) = map.get(&sid) else { continue };
                        let Ok(mut guard) = q.rx.try_lock() else {
                            ready.push_back(map, sid);
                            continue;
                        };
                        if let Ok(stream) = guard.try_recv() {
                            let more = q.tx.capacity() < q.tx.max_capacity();
                            drop(guard);
                            if more {
                                ready.push_back(map, sid);
                            }
                            return ControlFlow::Break(Ok(Some(stream)));
                        }
                    }
                    if closed {
                        ControlFlow::Break(Ok(None))
                    } else {
                        ControlFlow::Continue(())
                    }
                })
                .await,
        )
    }
    quinn_fwd! {
        @aref
        "Accepts the next incoming peer-initiated WebTransport unidirectional stream belonging to `session_id`."
            => accept_webtransport_uni_for_session(s, session_id: u64) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> = s.accept_wt_for_session(session_id, |d| (&mut d.uni, &mut d.uni_ready)).await;
        "Accepts the next incoming peer-initiated WebTransport bidirectional stream belonging to `session_id`."
            => accept_webtransport_bidi_for_session(s, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = { s.ensure_bidi_demuxer();
            s.accept_wt_for_session(session_id, |d| (&mut d.bidi, &mut d.bidi_ready)).await?.ok_or(QuinnH3Error::ClosedStream) };
        "Accepts the next incoming WebTransport datagram belonging to `session_id` as zero-copy [`Bytes`]."
            => accept_webtransport_datagram_bytes_for_session(s, session_id: u64) -> Result<Option<Bytes>, QuinnH3Error> = s.accept_wt_for_session(session_id, |d| (&mut d.dgrams, &mut d.dgram_ready)).await;
        "Accepts the next incoming WebTransport datagram belonging to `session_id`."
            => accept_webtransport_datagram_for_session(s, session_id: u64) -> Result<Option<Vec<u8>>, QuinnH3Error> = s.accept_webtransport_datagram_bytes_for_session(session_id).await.map(|o| o.map(|b| b.to_vec()));
        "Accepts the next incoming peer-initiated WebTransport datagram across active sessions as zero-copy [`Bytes`]."
            => accept_webtransport_datagram_bytes(s) -> Result<Option<Bytes>, QuinnH3Error> = s.accept_wt_any(&s.shared.wt_dgram_any_notify, |d| (&mut d.dgrams, &mut d.dgram_ready)).await;
        "Accepts the next incoming peer-initiated WebTransport datagram across active sessions."
            => accept_webtransport_datagram(s) -> Result<Option<Vec<u8>>, QuinnH3Error> = s.accept_webtransport_datagram_bytes().await.map(|o| o.map(|b| b.to_vec()));
        "Accepts the next incoming peer-initiated WebTransport unidirectional stream across active sessions."
            => accept_webtransport_uni(s) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> = s.accept_wt_any(&s.shared.wt_uni_any_notify, |d| (&mut d.uni, &mut d.uni_ready)).await;
        "Accepts the next incoming peer-initiated WebTransport bidirectional stream across active sessions."
            => accept_webtransport_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = { s.ensure_bidi_demuxer();
            s.accept_wt_any(&s.shared.wt_bidi_any_notify, |d| (&mut d.bidi, &mut d.bidi_ready)).await?.ok_or(QuinnH3Error::ClosedStream) };
        "Opens a new locally initiated WebTransport unidirectional stream bound to `session_id`, waiting if peer credits are exhausted."
            => open_webtransport_uni(s, session_id: u64) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> = s.open_wt_uni_inner(session_id, true).await;
        "Attempts to open a new locally initiated WebTransport unidirectional stream without waiting."
            => try_open_webtransport_uni(s, session_id: u64) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> = s.open_wt_uni_inner(session_id, false).await;
        "Opens a new locally initiated WebTransport bidirectional stream bound to `session_id`, waiting if peer credits are exhausted."
            => open_webtransport_bidi(s, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.open_wt_bidi_inner(session_id, true).await;
        "Attempts to open a new locally initiated WebTransport bidirectional stream without waiting."
            => try_open_webtransport_bidi(s, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.open_wt_bidi_inner(session_id, false).await;
        "Opens a new client-initiated bidirectional HTTP/3 request stream."
            => open_request_stream(s) -> Result<QuinnH3BidiStream, QuinnH3Error> = {
                s.ensure_uni_driver();
                let (send, recv) = s.shared.quic.open_bi().await?;
                Ok(QuinnH3BidiStream::new(Arc::clone(&s.shared), send, recv))
            };
        "Opens a client-initiated MASQUE RFC 9298 `connect-udp` Extended CONNECT stream."
            => open_connect_udp(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3BidiStream, QuinnH3Error> = { let mut st = s.open_request_stream().await?;
            st.send_request(&connect_udp_request_headers(authority, path), false).await?; Ok(st) };
        "Opens a client-initiated MASQUE RFC 9484 `connect-ip` Extended CONNECT stream."
            => open_connect_ip(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3BidiStream, QuinnH3Error> = { let mut st = s.open_request_stream().await?;
            st.send_request(&connect_ip_request_headers(authority, path), false).await?; Ok(st) };
    }
    quinn_fwd! {
        @priv_ref
        wt_local_stream_id(s, idx: u64, is_uni: bool) -> Result<u64, QuinnH3Error> = {
            let low = u64::from(s.role() != H3Role::Client) | (u64::from(is_uni) << 1);
            idx.checked_mul(4).and_then(|v| v.checked_add(low)).ok_or(QuinnH3Error::H3(H3Error::IdError))
        };
        dgram_mtu_if_ready(s, stream_id: u64) -> Option<usize> = ((stream_id & 0x03) == 0 && stream_id <= MAX_VARINT && s.shared.lock_h3().h3_datagram_enabled()).then(|| s.shared.quic.max_datagram_size()).flatten();
        send_dgram_common(s, stream_id: u64, context_id: Option<u64>, payload: &[u8]) -> Result<(), QuinnH3Error> = {
            let mut prefix_buf = [0u8; 16];
            let prefix_len = crate::transport::prepare_outbound_datagram_prefix(&s.shared.lock_h3(), stream_id, context_id, payload.len(), s.shared.quic.max_datagram_size(), &mut prefix_buf)?;
            let mut wire = bytes::BytesMut::with_capacity(prefix_len.saturating_add(payload.len()));
            wire.extend_from_slice(&prefix_buf[..prefix_len]); wire.extend_from_slice(payload);
            s.shared.quic.send_datagram(wire.freeze())?; Ok(())
        };
        ensure_datagram_demuxer(s) = if !s.shared.dgram_demux_started.load(Ordering::Acquire) && let Ok(h) = tokio::runtime::Handle::try_current() {
            let c = s.clone(); h.spawn(async move { let _ = c.drive_datagrams().await; });
        };
        register_masque_tunnel(s, stream_id: u64) -> Result<mpsc::Receiver<(u64, Bytes)>, QuinnH3Error> = {
            let rx = {
                let mut d = s.shared.lock_demux();
                bail_if!(d.closed, QuinnH3Error::ClosedStream);
                bail_if!(!d.masque_tunnels.contains_key(&stream_id) && d.masque_tunnels.len() >= d.max_sessions, QuinnH3Error::H3(H3Error::MaxConcurrentStreamsExceeded));
                let (tx, rx) = mpsc::channel(64); d.masque_tunnels.insert(stream_id, tx); rx
            };
            s.ensure_datagram_demuxer(); Ok(rx)
        };
        dispatch_raw_datagram(s, raw: Bytes) -> Result<(), QuinnH3Error> = {
            bail_if!(raw.len() > s.shared.max_frame_payload_size, s.shared.propagate_conn_error(H3Error::FrameTooLarge));
            let res = s.shared.lock_h3().feed_datagram(&raw).map(|ev| match ev {
                H3Event::Datagram { stream_id, payload } => Some((stream_id, raw.slice(raw.len() - payload.len()..))),
                H3Event::DatagramDropped { .. } => None, _ => Some((u64::MAX, Bytes::new())),
            });
            let (stream_id, payload) = match res {
                Ok(Some((u64::MAX, _))) => return Err(s.shared.propagate_conn_error(H3Error::FrameError)),
                Ok(Some(v)) => v, Ok(None) => return Ok(()),
                Err(err) if !err.is_connection_error() => return Ok(()), Err(err) => return Err(s.shared.propagate_conn_error(err)),
            };
            let masque_tx = s.shared.lock_demux().masque_tunnels.get(&stream_id).cloned();
            if let Some(tx) = masque_tx { if let Ok((cid, inner)) = decode_masque_dgram_bytes(payload) { let _ = tx.try_send((cid, inner)); } }
            else if s.shared.lock_h3().is_webtransport_session(stream_id) { s.shared.enqueue_wt_datagram(stream_id, payload); }
            Ok(())
        };
    }
    quinn_fwd! {
        @priv_aref
        wait_or_precheck_wt(s, session_id: u64, metric: WtFcMetric, wait_fc: bool) -> Result<(), QuinnH3Error> = s.shared.wait_wt_peer_fc(session_id, metric, |h3| {
            if !wait_fc { Some(h3.check_wt_peer_fc(session_id, metric, 1).map_err(QuinnH3Error::H3)) } else { h3.wt_peer_available_fc(session_id, metric).is_none_or(|a| a > 0).then_some(Ok(())) }
        }).await;
        open_wt_uni_inner(s, session_id: u64, wait_fc: bool) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> = {
            s.wait_or_precheck_wt(session_id, WtFcMetric::Uni, wait_fc).await?;
            let mut send = s.shared.quic.open_uni().await?;
            let stream_id = s.init_wt_outbound_stream(session_id, true, wait_fc, &mut send, None).await?;
            Ok(QuinnH3WebTransportUniSendStream::new(Arc::clone(&s.shared), stream_id, session_id, send))
        };
        open_wt_bidi_inner(s, session_id: u64, wait_fc: bool) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = {
            s.wait_or_precheck_wt(session_id, WtFcMetric::Bidi, wait_fc).await?;
            let (mut send, mut recv) = s.shared.quic.open_bi().await?;
            let stream_id = s.init_wt_outbound_stream(session_id, false, wait_fc, &mut send, Some(&mut recv)).await?;
            Ok(QuinnH3WebTransportBidiStream::new(Arc::clone(&s.shared), stream_id, session_id, send, recv, CursorBuf::new(), false))
        };
        init_wt_outbound_stream(s, session_id: u64, is_uni: bool, wait_fc: bool, send: &mut quinn::SendStream, recv: Option<&mut quinn::RecvStream>) -> Result<u64, QuinnH3Error> = {
            let (stream_id, mut hdr_buf) = (s.wt_local_stream_id(send.id().index(), is_uni)?, [0u8; 16]);
            let (hdr_len, metric) = (crate::transport::encode_wt_stream_header(is_uni, session_id, &mut SliceSink::new(&mut hdr_buf))?, if is_uni { WtFcMetric::Uni } else { WtFcMetric::Bidi });
            let reg_res = s.shared.wait_wt_peer_fc(session_id, metric, |h3| match h3.check_wt_peer_fc(session_id, metric, 1) {
                Err(H3Error::MaxConcurrentStreamsExceeded) if wait_fc => None, Err(err) => Some(Err(QuinnH3Error::H3(err))),
                Ok(()) => { h3.record_wt_peer_fc(session_id, metric, 1); if is_uni { h3.register_wt_out_uni_stream(stream_id, session_id) } else { h3.register_wt_bidi_stream(stream_id, session_id) }; Some(Ok(())) }
            }).await;
            if let Err(err) = reg_res {
                let code = if let QuinnH3Error::H3(e) = &err { e.h3_error_code() } else { H3ErrorCode::RequestCancelled };
                if let Some(r) = recv { abort_bidi_pair(send, r, code) } else { let _ = send.reset(QuinnH3Shared::varint(code.as_u64())); }
                return Err(err);
            }
            let mut guard = WtOutboundSetupGuard { shared: &s.shared, send, recv, stream_id, session_id, is_uni, metric, armed: true, hdr_written: false };
            let mut off = 0usize;
            while off < hdr_len {
                let n = guard.send.write(&hdr_buf[off..hdr_len]).await?;
                if n == 0 {
                    return Err(QuinnH3Error::H3(H3Error::Incomplete));
                }
                guard.hdr_written = true;
                off += n;
            }
            guard.armed = false;
            Ok(stream_id)
        };
    }
    quinn_fwd! {
        @ref
        "Returns the maximum RFC 9297 HTTP/3 datagram payload size in bytes currently writable for client-initiated bidirectional `stream_id`."
            => max_datagram_payload_size(s, stream_id: u64) -> Option<usize> = h3_max_datagram_payload_size(s.dgram_mtu_if_ready(stream_id)?, stream_id);
        "Encodes and sends an RFC 9297 HTTP/3 datagram associated with client-initiated bidirectional `stream_id`."
            => send_datagram(s, stream_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error> = s.send_dgram_common(stream_id, None, payload);
        "Returns the maximum MASQUE datagram payload size in bytes currently writable for `stream_id` and `context_id`."
            => max_masque_datagram_payload_size(s, stream_id: u64, context_id: u64) -> Option<usize> = masque_max_datagram_payload_size(s.dgram_mtu_if_ready(stream_id)?, stream_id, context_id);
        "Encodes and sends an RFC 9298 / RFC 9484 MASQUE HTTP/3 datagram with `context_id` on client-initiated bidirectional `stream_id`."
            => send_masque_datagram(s, stream_id: u64, context_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error> = s.send_dgram_common(stream_id, Some(context_id), payload);
    }
    quinn_fwd! {
        @aref "Receives and validates the next RFC 9297 HTTP/3 datagram, returning `(stream_id, payload)`."
            => recv_datagram(s) -> Result<(u64, Vec<u8>), QuinnH3Error> = s.recv_datagram_bytes().await.map(|(sid, p)| (sid, p.to_vec()));
        "Receives and validates the next RFC 9297 HTTP/3 datagram as zero-copy [`Bytes`], returning `(stream_id, payload)`."
            => recv_datagram_bytes(s) -> Result<(u64, Bytes), QuinnH3Error> = {
                bail_if!(!s.shared.lock_h3().h3_datagram_enabled(), QuinnH3Error::H3(H3Error::SettingsError));
                loop {
                    let raw = s.shared.quic.read_datagram().await?;
                    bail_if!(raw.len() > s.shared.max_frame_payload_size, s.shared.propagate_conn_error(H3Error::FrameTooLarge));
                    let err = match s.shared.lock_h3().feed_datagram(&raw) {
                        Ok(H3Event::Datagram { stream_id, payload }) => return Ok((stream_id, raw.slice(raw.len() - payload.len()..))),
                        Ok(H3Event::DatagramDropped { .. }) => continue, Ok(_) => H3Error::FrameError, Err(err) => err,
                    };
                    return Err(s.shared.propagate_conn_error(err));
                }
            };
        "Continuously receives incoming HTTP/3 datagrams and demuxes them to registered [`QuinnH3MasqueTunnel`] channels and active WebTransport sessions (safe before peer `SETTINGS`)."
            => drive_datagrams(s) -> Result<(), QuinnH3Error> = {
                if s.shared.dgram_demux_started.swap(true, Ordering::AcqRel) {
                    let done = s.shared.dgram_demux_done.notified();
                    tokio::pin!(done);
                    done.as_mut().enable();
                    ret_if!(!s.shared.dgram_demux_started.load(Ordering::Acquire), Ok(()));
                    tokio::select! { _ = s.shared.quic.closed() => {} () = done => {} }
                    return Ok(());
                }
                struct DgramDemuxReset<'a>(&'a QuinnH3Shared);
                quinn_fwd!(@drop DgramDemuxReset<'_>, g => {
                    g.0.dgram_demux_started.store(false, Ordering::Release);
                    if g.0.quic.close_reason().is_some() { g.0.mark_closed_and_wake(); }
                    g.0.dgram_demux_done.notify_waiters();
                };);
                let (_reset, mut early) = (DgramDemuxReset(&s.shared), VecDeque::<Bytes>::new());
                loop {
                    let notified = s.shared.peer_settings_notify.notified(); tokio::pin!(notified); notified.as_mut().enable();
                    if s.shared.lock_h3().peer_settings_received() { break; }
                    tokio::select! {
                        () = notified => {}
                        res = s.shared.quic.read_datagram() => match res {
                            Ok(raw) => if raw.len() <= s.shared.max_frame_payload_size && early.len() < MAX_EARLY_DATAGRAMS { early.push_back(raw); },
                            Err(err) => { s.shared.mark_closed_and_wake(); return if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) }; }
                        },
                        err = s.shared.quic.closed() => { s.shared.mark_closed_and_wake(); return if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) }; }
                    }
                }
                if !s.shared.lock_h3().h3_datagram_enabled() {
                    bail_if!(!early.is_empty(), s.shared.propagate_conn_error(H3Error::SettingsError));
                    let err = s.shared.quic.closed().await;
                    s.shared.mark_closed_and_wake();
                    return if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) };
                }
                while let Some(raw) = early.pop_front() { s.dispatch_raw_datagram(raw)?; }
                loop {
                    match s.shared.quic.read_datagram().await {
                        Ok(raw) => s.dispatch_raw_datagram(raw)?,
                        Err(err) => { s.shared.mark_closed_and_wake(); return if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) }; }
                    }
                }
            };
    }
    /// Opens a client-initiated WebTransport Extended CONNECT session with optional `origin` and `wt-available-protocols` headers and returns a [`WebTransportSession`].
    pub async fn open_webtransport_session_with_options(&self, authority: &[u8], path: &[u8], origin: Option<&[u8]>, available_protocols: Option<&[u8]>) -> Result<WebTransportSession, QuinnH3Error> {
        if let Some(orig) = origin {
            marbhttp_header_secure::webtransport::validate_origin_allowlist(Some(orig), core::iter::once(orig)).map_err(|_| QuinnH3Error::H3(H3Error::InvalidHeaderValue))?;
        }
        if let Some(protos) = available_protocols {
            let _ = crate::webtransport::parse_wt_available_protocols(protos)?;
        }
        let (mut stream, mut n) = (self.open_request_stream().await?, 5usize);
        let mut hdrs: [(&[u8], &[u8]); 7] = [(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", authority), (b":path", path), (b"", b""), (b"", b"")];
        for (name, val) in [(crate::webtransport::ORIGIN_HEADER, origin), (crate::webtransport::WT_AVAILABLE_PROTOCOLS_HEADER, available_protocols)] {
            if let Some(v) = val {
                (hdrs[n], n) = ((name, v), n + 1);
            }
        }
        let _ = stream.send_request(&hdrs[..n], false).await?;
        let resp = await_connect_2xx(&mut stream).await?;
        Ok(QuinnH3WebTransportSession::new(self.clone(), stream, Some(resp)))
    }
    /// Validates a server WebTransport Extended CONNECT request against `allowed_origins` and `supported_protocols`, sends `200 OK`, and returns a [`WebTransportSession`].
    pub async fn negotiate_webtransport_session(
        &self, mut stream: QuinnH3BidiStream, req: &QuinnH3RequestHeaders, allowed_origins: Option<&[&[u8]]>, supported_protocols: &[&[u8]],
    ) -> Result<WebTransportSession, QuinnH3Error> {
        let reject = (!req.protocol().is_some_and(|p| p == crate::webtransport::PROTOCOL_WEBTRANSPORT || p == b"webtransport-h3")).then_some(b"400".as_slice()).or_else(|| {
            allowed_origins
                .is_some_and(|allowed| {
                    marbhttp_header_secure::webtransport::validate_origin_allowlist(req.headers.iter().find(|(k, _)| *k == crate::webtransport::ORIGIN_HEADER).map(|(_, v)| v), allowed.iter().copied()).is_err()
                })
                .then_some(b"403".as_slice())
        });
        if let Some(status) = reject {
            let _ = stream.send_response(&[(b":status", status)], true).await;
            return Err(QuinnH3Error::H3(H3Error::RequestRejected));
        }
        let avail = req.headers.iter().find(|(k, _)| *k == crate::webtransport::WT_AVAILABLE_PROTOCOLS_HEADER).filter(|_| !supported_protocols.is_empty());
        let negotiated = avail.map(|(_, v)| crate::webtransport::negotiate_wt_protocol(v, supported_protocols)).transpose()?.flatten();
        let mut quoted = Vec::new();
        let resp_hdrs: [(&[u8], &[u8]); 2] = if let Some(proto) = negotiated {
            let _ = crate::webtransport::encode_wt_protocol(proto, &mut quoted)?;
            [(b":status", b"200"), (crate::webtransport::WT_PROTOCOL_HEADER, &quoted)]
        } else {
            [(b":status", b"200"), (b"", b"")]
        };
        let _ = stream.send_response(&resp_hdrs[..1 + usize::from(negotiated.is_some())], false).await?;
        Ok(QuinnH3WebTransportSession::new(self.clone(), stream, None))
    }
    async fn send_single_request_attempt(&self, headers: &[(&[u8], &[u8])], body: Option<&[u8]>) -> Result<(QuinnH3BidiStream, QuinnH3ResponseHeaders), QuinnH3Error> {
        let mut stream = self.open_request_stream().await?;
        let has_body = body.is_some_and(|b| !b.is_empty());
        let _ = stream.send_request(headers, !has_body).await?;
        if let Some(payload) = body.filter(|b| !b.is_empty()) {
            let _ = stream.send_data(payload, true).await?;
        }
        loop {
            match stream.recv_frame().await? {
                Some(QuinnH3StreamFrame::InformationalResponse { .. }) => continue,
                Some(QuinnH3StreamFrame::ResponseHeaders(resp)) if (100..200).contains(&resp.status) => continue,
                Some(QuinnH3StreamFrame::ResponseHeaders(resp)) => return Ok((stream, resp)),
                Some(_) => return Err(QuinnH3Error::H3(H3Error::FrameUnexpected)),
                None => return Err(QuinnH3Error::ClosedStream),
            }
        }
    }
    /// Sends an HTTP/3 request with RFC 8470 / RFC 9114 §8.1 safe 0-RTT retry handling.
    ///
    /// Safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`) are sent immediately during 0-RTT early data;
    /// if QUIC rejects 0-RTT, the peer resets with `H3_REQUEST_REJECTED`, or the server replies
    /// `425 Too Early`, this awaits `zero_rtt_accepted`, completes the 1-RTT transition via
    /// [`Self::complete_0rtt`], and retries the request once over 1-RTT. Non-safe methods wait for
    /// 1-RTT confirmation before sending. Returns `(stream, response_headers, retried)`.
    pub async fn send_request_with_0rtt_retry(
        &self, headers: &[(&[u8], &[u8])], body: Option<&[u8]>, mut zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
    ) -> Result<(QuinnH3BidiStream, QuinnH3ResponseHeaders, bool), QuinnH3Error> {
        let method = headers.iter().find(|(k, _)| *k == b":method").map_or(b"".as_slice(), |(_, v)| *v);
        let safe_0rtt = crate::quic::is_safe_zero_rtt_method(method);
        if self.is_in_early_data() && !safe_0rtt {
            if let Some(zrtt) = zero_rtt_accepted.take() {
                let accepted = zrtt.await;
                self.complete_0rtt(accepted).await?;
            } else {
                return Err(QuinnH3Error::H3(H3Error::ZeroRttReplayRejected));
            }
        }
        let attempt_early = self.is_in_early_data();
        let first = self.send_single_request_attempt(headers, body).await;
        let should_retry = safe_0rtt
            && match &first {
                Ok((_, resp)) => resp.status == 425,
                Err(err) => (attempt_early && err.is_zero_rtt_rejected()) || err.is_retryable_request_error(),
            };
        if !should_retry {
            let (stream, resp) = first?;
            return Ok((stream, resp, false));
        }
        if let Some(zrtt) = zero_rtt_accepted.take() {
            let accepted = zrtt.await;
            self.complete_0rtt(accepted).await?;
        } else if self.is_in_early_data() {
            self.complete_0rtt(false).await?;
        }
        let (stream, resp) = self.send_single_request_attempt(headers, body).await?;
        Ok((stream, resp, true))
    }
    async fn encode_and_write_control<F: FnOnce(&mut H3Connection, &mut Vec<u8>) -> Result<(), H3Error>>(&self, encode: F) -> Result<(), QuinnH3Error> {
        let mut guard = self.shared.local_control.lock().await;
        bail_if!(guard.stream.is_none(), QuinnH3Error::ControlStreamNotInitialized);
        self.shared.drain_critical_pending(&mut guard, b"control stream write failed").await?;
        encode(&mut self.shared.lock_h3(), guard.pending.vec_mut())?;
        self.shared.drain_critical_pending(&mut guard, b"control stream write failed").await
    }
}
/// Async bidirectional HTTP/3 stream wrapping a `quinn` `(SendStream, RecvStream)` pair.
#[derive(Clone)]
pub struct QuinnH3BidiStream {
    send: QuinnH3SendStream,
    recv: QuinnH3RecvStream,
}
quinn_fwd!(@debug QuinnH3BidiStream, s => "stream_id": s.stream_id());
impl QuinnH3BidiStream {
    quinn_fwd! {
        @priv_fn
        new(shared: Arc<QuinnH3Shared>, send: quinn::SendStream, recv: quinn::RecvStream) -> Self = Self::with_buffered(shared, send, recv, CursorBuf::new(), false);
        with_buffered(shared: Arc<QuinnH3Shared>, send: quinn::SendStream, recv: quinn::RecvStream, buf: CursorBuf, eof: bool) -> Self = {
            shared.active_request_streams.fetch_add(1, Ordering::AcqRel);
            let (stream_id, flags, early_data) = (u64::from(send.id()), Arc::new(AtomicU8::new(0)), Arc::new(AtomicBool::new(shared.in_0rtt.load(Ordering::Acquire))));
            let shared_send = Arc::new(AsyncMutex::new(RequestSendState::new(Arc::clone(&shared), stream_id, Arc::clone(&flags), send)));
            shared.register_send_stream(stream_id, &shared_send);
            let wt_fc_send = Arc::downgrade(&shared_send);
            let recv_inner = Arc::new(AsyncMutex::new(RecvStreamInner {
                shared: Arc::clone(&shared), stream_id, recv, buf, rx_chunk: Bytes::new(), eof, remaining_data: 0, pending_blocked: 0, pending_frame: None, last_recv_prio: None,
                flags: Arc::clone(&flags), early_data: Arc::clone(&early_data), wt_fc_send,
            }));
            Self {
                send: QuinnH3SendStream { shared: Arc::clone(&shared), stream_id, send: shared_send, flags, early_data: Arc::clone(&early_data) },
                recv: QuinnH3RecvStream { shared, stream_id, early_data, inner: recv_inner },
            }
        };
    }
    /// Splits this bidirectional stream into independent send and receive halves.
    #[inline]
    pub fn split(self) -> (QuinnH3SendStream, QuinnH3RecvStream) {
        (self.send, self.recv)
    }
    quinn_fwd! {
        @ref "Returns `true` if this stream was accepted or received during `0-RTT` early data (synchronized against concurrent `1-RTT` confirmation)." => is_early_data(s) -> bool = s.send.is_early_data();
        "Returns the numeric QUIC bidirectional stream ID." => stream_id(s) -> u64 = s.send.stream_id;
        "Applies an RFC 9218 [`H3Priority`] urgency mapping to the underlying `quinn::SendStream`." => set_priority(s, priority: H3Priority) -> Result<(), QuinnH3Error> = s.send.set_priority(priority);
    }
    quinn_fwd! {
        @mut "Finishes the send half of the stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = s.send.finish();
        "Resets the send half of the stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.send.reset(code);
        "Sends `STOP_SENDING` on the receive half with an RFC 9114 [`H3ErrorCode`]." => stop(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.recv.stop(code);
    }
    quinn_fwd! {
        @amut
        "Encodes and sends an HTTP/3 `HEADERS` frame (request, response, or `1xx`), optionally finishing the send side."
            => send_headers(s, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_headers(headers, fin).await;
        "Client-side alias for [`Self::send_headers`]." => send_request(s, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_headers(headers, fin).await;
        "Server-side alias for [`Self::send_headers`]." => send_response(s, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_headers(headers, fin).await;
        "Encodes and sends an HTTP/3 `DATA` frame, optionally finishing the send side." => send_data(s, payload: &[u8], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_data(payload, fin).await;
        "Encodes and sends an HTTP/3 `DATA` frame from a [`Bytes`] payload, optionally finishing the send side."
            => send_data_bytes(s, payload: Bytes, fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_data_bytes(payload, fin).await;
        "Sends an RFC 8470 §5.2 `425 Too Early` response (`:status: 425`, `content-length: 0`) and finishes the send side." => send_too_early(s) -> Result<usize, QuinnH3Error> = s.send.send_too_early().await;
        "Encodes and sends an HTTP/3 trailing `HEADERS` frame and finishes the send side." => send_trailers(s, trailers: &[(&[u8], &[u8])]) -> Result<usize, QuinnH3Error> = s.send.send_trailers(trailers).await;
        "Encodes and sends an RFC 9297 / WebTransport [`Capsule`] wrapped in an HTTP/3 `DATA` frame."
            => send_capsule(s, capsule: &Capsule<'_>, fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_capsule(capsule, fin).await;
        "Sends a `DRAIN_WEBTRANSPORT_SESSION` capsule on this WebTransport session stream." => drain_webtransport_session(s) -> Result<usize, QuinnH3Error> = s.send.drain_webtransport_session().await;
        "Sends a `CLOSE_WEBTRANSPORT_SESSION` capsule with `FIN` and closes local session state."
            => close_webtransport_session(s, error_code: u32, message: &[u8]) -> Result<usize, QuinnH3Error> = s.send.close_webtransport_session(error_code, message).await;
        "Sends any pending `WT_MAX_DATA` flow-control replenishment capsule queued for this WebTransport session." => flush_wt_max_data(s) -> Result<bool, QuinnH3Error> = s.send.flush_wt_max_data().await;
        "Sends a `200` MASQUE response (`capsule-protocol: ?1`) on this Extended CONNECT stream." => send_masque_response(s) -> Result<usize, QuinnH3Error> = s.send.send_masque_response().await;
        "Encodes and sends an RFC 9484 `ADDRESS_ASSIGN` (`0x01`) capsule on this `connect-ip` stream."
            => send_masque_address_assign(s, entries: &[AssignedAddress], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_masque_address_assign(entries, fin).await;
        "Encodes and sends an RFC 9484 `ADDRESS_REQUEST` (`0x02`) capsule on this `connect-ip` stream."
            => send_masque_address_request(s, entries: &[RequestedAddress], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_masque_address_request(entries, fin).await;
        "Encodes and sends an RFC 9484 `ROUTE_ADVERTISEMENT` (`0x03`) capsule on this `connect-ip` stream."
            => send_masque_route_advertisement(s, ranges: &[IpAddressRange], fin: bool) -> Result<usize, QuinnH3Error> = s.send.send_masque_route_advertisement(ranges, fin).await;
        "Reads the next HTTP/3 `DATA` frame and decodes its RFC 9297 / WebTransport capsules, flushing queued WT flow-control capsules."
            => recv_capsules(s) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> = s.recv.recv_capsules().await;
        "Flushes any buffered HTTP/3 frame bytes, commits pending H3 state, and finishes the send half (`FIN`)."
            => finish_async(s) -> Result<(), QuinnH3Error> = s.send.finish_async().await;
        "Evaluates `req` against `policy`; if rejected with `425 Too Early`, sends the RFC 8470 §5.2 response with `FIN` automatically and returns the [`EarlyDataDecision`]."
            => reject_if_too_early(s, req: &QuinnH3RequestHeaders, received_in_early_data: bool, policy: &EarlyDataPolicy) -> Result<EarlyDataDecision, QuinnH3Error> = {
                let d = req.evaluate_early_data(received_in_early_data, policy);
                if d.is_rejected() { s.send.send_too_early().await?; }
                Ok(d)
            };
        "Reads and validates the next HTTP/3 frame from the receive half, returning `Ok(None)` on clean `FIN`."
            => recv_frame(s) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> = {
                let (frame, prio) = s.recv.recv_frame_with_prio().await?;
                if let Some(p) = prio { s.send.apply_priority_hint(p); }
                else if matches!(frame, Some(QuinnH3StreamFrame::RequestHeaders(_) | QuinnH3StreamFrame::ResponseHeaders(_))) { s.send.sync_priority_from_conn(); }
                Ok(frame)
            };
    }
}
quinn_fwd! {
    @priv_afn
    await_connect_2xx(stream: &mut QuinnH3BidiStream) -> Result<QuinnH3ResponseHeaders, QuinnH3Error> = loop {
        match stream.recv_frame().await? {
            Some(QuinnH3StreamFrame::InformationalResponse { .. }) => continue,
            Some(QuinnH3StreamFrame::ResponseHeaders(resp)) if (100..200).contains(&resp.status) => continue,
            Some(QuinnH3StreamFrame::ResponseHeaders(resp)) if (200..300).contains(&resp.status) => return Ok(resp),
            Some(QuinnH3StreamFrame::ResponseHeaders(_)) => return Err(QuinnH3Error::H3(H3Error::RequestRejected)),
            Some(_) => return Err(QuinnH3Error::H3(H3Error::FrameUnexpected)),
            None => return Err(QuinnH3Error::ClosedStream),
        }
    };
    drain_send_buf(stream: &mut quinn::SendStream, buf: &mut CursorBuf) -> Result<bool, QuinnH3Error> = {
        let had = !buf.is_empty();
        while !buf.is_empty() { let n = stream.write(buf.as_slice()).await.map_err(QuinnH3Error::Write)?; bail_if!(n == 0, QuinnH3Error::ClosedStream); buf.consume(n); }
        Ok(had)
    };
}
async fn drain_pending_capsule(shared: &QuinnH3Shared, stream_id: u64, st: &mut RequestSendState) -> Result<bool, QuinnH3Error> {
    if !st.pending.is_empty() && shared.local_qpack_encoder_pending.load(Ordering::Acquire) {
        shared.flush_qpack_encoder().await?;
    }
    let wrote = drain_send_buf(&mut st.stream, &mut st.pending).await?;
    if let Some(commit) = st.pending_commit.take() {
        commit.commit(shared, stream_id);
    }
    Ok(wrote)
}
async fn write_capsule_on_send(shared: &QuinnH3Shared, stream_id: u64, send: &AsyncMutex<RequestSendState>, capsule: &Capsule<'_>, wt_guard: Option<&mut WtFcInFlightGuard<'_>>) -> Result<usize, QuinnH3Error> {
    let mut st = send.lock().await;
    write_capsule_locked(shared, stream_id, &mut st, capsule, wt_guard).await
}
quinn_fwd! {
    @priv_afn
    write_capsule_locked(shared: &QuinnH3Shared, stream_id: u64, st: &mut RequestSendState, capsule: &Capsule<'_>, wt_guard: Option<&mut WtFcInFlightGuard<'_>>) -> Result<usize, QuinnH3Error> = {
        let _ = drain_pending_capsule(shared, stream_id, st).await?;
        shared.lock_h3().validate_outbound_capsule(stream_id, capsule, true)?;
        let mut hdr = [0u8; 40];
        let (hdr_len, _, payload) = crate::encode_capsule_data_prefix(capsule, &mut hdr)?;
        queue_pending_parts(st, &[&hdr[..hdr_len], payload], PendingCapsuleCommit::from_capsule(capsule));
        if let Some(guard) = wt_guard { guard.pending = None; }
        let _ = drain_pending_capsule(shared, stream_id, st).await?;
        Ok(hdr_len.saturating_add(payload.len()))
    };
    flush_wt_fc_for_stream(shared: &QuinnH3Shared, stream_id: u64, send: &AsyncMutex<RequestSendState>) -> Result<bool, QuinnH3Error> = {
        let mut sent = { let mut st = send.lock().await; drain_pending_capsule(shared, stream_id, &mut st).await? };
        while let Some((is_blocked, metric, val)) = shared.take_next_wt_fc(stream_id) {
            let (cap, mut guard) = (wt_fc_capsule(is_blocked, metric, val), WtFcInFlightGuard { shared, stream_id, pending: Some((is_blocked, metric, val)) });
            let _ = write_capsule_on_send(shared, stream_id, send, &cap, Some(&mut guard)).await?;
            (guard.pending, sent) = (None, true);
        }
        Ok(sent)
    };
}
quinn_fwd! {
    @priv_fn
    decode_masque_dgram_bytes(raw: Bytes) -> Result<(u64, Bytes), H3Error> = { let (cid, body) = decode_masque_datagram(&raw)?; Ok((cid, raw.slice(raw.len() - body.len()..))) };
    queue_pending_parts(st: &mut RequestSendState, parts: &[&[u8]], commit: Option<PendingCapsuleCommit>) = {
        st.pending.clear();
        let total: usize = parts.iter().map(|p| p.len()).sum();
        st.pending.vec_mut().reserve(total);
        parts.iter().for_each(|p| st.pending.extend_from_slice(p));
        st.pending_commit = commit;
    };
    cleanup_request_stream(shared: &QuinnH3Shared, stream_id: u64, only_if_wt_or_datagram: bool) = {
        let close_wt = {
            let mut h3 = shared.lock_h3();
            let is_wt = h3.is_webtransport_session(stream_id);
            if !only_if_wt_or_datagram || is_wt || h3.is_active_datagram_stream(stream_id) {
                h3.reset_request_stream(stream_id);
                shared.note_decoder_bytes_if_any(&h3);
            }
            is_wt || h3.is_webtransport_session_closed(stream_id)
        };
        shared.unregister_send_stream(stream_id);
        if close_wt { shared.close_wt_session_queues(stream_id); }
        shared.remove_unblock_stream(stream_id);
        if shared.active_request_streams.fetch_sub(1, Ordering::AcqRel) == 1 { shared.active_request_notify.notify_waiters(); }
    };
    update_stream_flags(flags: &AtomicU8, f: impl Fn(u8) -> u8) -> u8 = {
        let mut cur = flags.load(Ordering::Acquire); while let Err(next) = flags.compare_exchange_weak(cur, f(cur), Ordering::AcqRel, Ordering::Acquire) { cur = next; } cur
    };
    mark_half_done(shared: &QuinnH3Shared, stream_id: u64, flags: &AtomicU8, done_bit: u8, peer_bit: u8, remove_unblock: bool) = {
        let prev = update_stream_flags(flags, |cur| cur | done_bit | if (cur & peer_bit) != 0 { STREAM_FLAG_CLEANED_UP } else { 0 });
        if (prev & peer_bit) != 0 && (prev & STREAM_FLAG_CLEANED_UP) == 0 {
            cleanup_request_stream(shared, stream_id, (prev & STREAM_FLAG_RECV_ABORTED) == 0);
        } else if remove_unblock {
            shared.remove_unblock_stream(stream_id);
        }
    };
}
struct WtFcInFlightGuard<'a> {
    shared: &'a QuinnH3Shared,
    stream_id: u64,
    pending: Option<(bool, WtFcMetric, u64)>,
}
quinn_fwd!(@drop WtFcInFlightGuard<'_>, s => if let Some((b, m, v)) = s.pending.take() { s.shared.requeue_wt_fc(s.stream_id, b, m, v); };);
/// Send half of a [`QuinnH3BidiStream`].
#[derive(Clone)]
pub struct QuinnH3SendStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    send: Arc<AsyncMutex<RequestSendState>>,
    flags: Arc<AtomicU8>,
    early_data: Arc<AtomicBool>,
}
quinn_fwd!(@debug QuinnH3SendStream, s => "stream_id": s.stream_id);
impl QuinnH3SendStream {
    quinn_fwd! {
        @priv_ref
        release_if_recv_done(s) = mark_half_done(&s.shared, s.stream_id, &s.flags, STREAM_FLAG_SEND_DONE, STREAM_FLAG_RECV_DONE, false);
        handle_write_err(s, err: quinn::WriteError) -> QuinnH3Error = {
            if let quinn::WriteError::Stopped(code) = err { s.on_stop_sending(H3ErrorCode::from_u64(code.into_inner())); }
            s.release_if_recv_done();
            QuinnH3Error::Write(err)
        };
        map_send_err(s, err: QuinnH3Error) -> QuinnH3Error = match err { QuinnH3Error::Write(w) => s.handle_write_err(w), other => other };
        on_stop_sending(s, code: H3ErrorCode) = {
            let was_wt = {
                let mut h3 = s.shared.lock_h3();
                let w = h3.is_webtransport_session(s.stream_id);
                h3.on_stream_stop_sending(s.stream_id, code);
                s.shared.note_decoder_bytes_if_any(&h3);
                w
            };
            if was_wt { s.shared.close_wt_session_queues(s.stream_id); }
        };
        finish_locked(s, st: tokio::sync::MutexGuard<'_, RequestSendState>) -> Result<(), QuinnH3Error> = {
            let mut st = st;
            bail_if!(!st.pending.is_empty(), QuinnH3Error::H3(H3Error::Incomplete));
            if let Some(commit) = st.pending_commit.take() { commit.commit(&s.shared, s.stream_id); }
            let res = st.stream.finish().map_err(QuinnH3Error::from);
            drop(st);
            if s.shared.role == H3Role::Server { s.shared.lock_h3().clear_active_datagram_stream(s.stream_id); }
            s.release_if_recv_done();
            res
        };
    }
    quinn_fwd! {
        @priv_aref
        drain_locked(s, st: &mut RequestSendState) -> Result<bool, QuinnH3Error> = drain_pending_capsule(&s.shared, s.stream_id, st).await.map_err(|e| s.map_send_err(e));
    }
    async fn send_qpack_wire<F>(&mut self, fin: bool, mut encode: F) -> Result<usize, QuinnH3Error>
    where
        F: FnMut(&mut H3Connection, &mut dyn ByteSink, Option<&mut dyn ByteSink>) -> Result<usize, H3Error>,
    {
        let sid = self.stream_id;
        let mut st = self.send.lock().await;
        let _ = self.drain_locked(&mut st).await?;
        let epoch = self.shared.priority_epoch.load(Ordering::Acquire);
        let (wire_len, prio, need_flush_enc) = {
            let mut h3 = self.shared.lock_h3();
            let mut enc_staged = lock_mutex(&self.shared.qpack_enc_pending);
            let enc_before = enc_staged.len();
            st.pending.clear();
            let res = encode(&mut h3, st.pending.vec_mut(), Some(enc_staged.vec_mut()));
            if let Err(err) = res {
                st.pending.clear();
                enc_staged.vec_mut().truncate(enc_before);
                return Err(QuinnH3Error::H3(err));
            }
            let wrote_enc = enc_staged.len() > enc_before;
            if wrote_enc {
                self.shared.local_qpack_encoder_pending.store(true, Ordering::Release);
            }
            (st.pending.len(), h3.stream_priority(sid), wrote_enc || self.shared.local_qpack_encoder_pending.load(Ordering::Acquire))
        };
        if need_flush_enc {
            self.shared.flush_qpack_encoder().await?;
        }
        st.apply_priority_locked(prio, epoch);
        let _ = self.drain_locked(&mut st).await?;
        if fin {
            self.finish_locked(st)?;
        }
        Ok(wire_len)
    }
    quinn_fwd! {
        @ref
        "Returns the numeric QUIC stream ID." => stream_id(s) -> u64 = s.stream_id;
        "Returns `true` if this stream was accepted or received during `0-RTT` early data." => is_early_data(s) -> bool = s.early_data.load(Ordering::Acquire);
        "Maps RFC 9218 [`H3Priority`] (`urgency` `0..=7` and `incremental`) to `quinn` stream priority (`15` highest .. `0` lowest)."
            => set_priority(s, priority: H3Priority) -> Result<(), QuinnH3Error> = {
                let prio = crate::transport::h3_priority_to_quinn(priority);
                let epoch = s.shared.priority_epoch.load(Ordering::Acquire);
                try_lock_or_err(&s.send, move |st| {
                    let r = st.stream.set_priority(prio);
                    if r.is_ok() { (st.last_synced_prio, st.last_prio_epoch) = (Some(priority), epoch); }
                    r
                })
            };
    }
    quinn_fwd! {
        @priv_ref
        apply_priority_hint(s, prio: H3Priority) = {
            let epoch = s.shared.priority_epoch.load(Ordering::Acquire);
            if let Ok(mut st) = s.send.try_lock() { st.apply_priority_locked(prio, epoch); }
        };
        sync_priority_from_conn(s) = {
            let prio = s.shared.lock_h3().stream_priority(s.stream_id);
            s.apply_priority_hint(prio);
        };
    }
    quinn_fwd! {
        @amut
        "Encodes and writes an HTTP/3 `HEADERS` frame, flushing any QPACK encoder stream instructions first."
            => send_headers(s, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> = {
                let sid = s.stream_id;
                let w = s.send_qpack_wire(fin, |h3, wire, enc| { let (n, _, _, mp) = h3.encode_headers_checked(sid, headers, 0, fin, wire, enc)?; if let Some(p) = mp { h3.set_stream_priority(sid, p); } Ok(n) }).await?;
                s.shared.wt_session_notify.notify_waiters();
                Ok(w)
            };
        "Encodes and writes an HTTP/3 `DATA` frame coalescing header and payload writes, auto-chunking to `max_frame_payload_size` (and 16 KiB slices when `incremental` is set), and optionally finishing the stream."
            => send_data(s, payload: &[u8], fin: bool) -> Result<usize, QuinnH3Error> = {
                bail_if!(s.shared.conn_closed.load(Ordering::Acquire), QuinnH3Error::H3(H3Error::ConnectionClosed));
                let max = s.shared.max_frame_payload_size;
                let (mut st, mut total) = (s.send.lock().await, 0usize);
                let mut prio = st.sync_priority_if_needed();
                let _ = s.drain_locked(&mut st).await?;
                if payload.is_empty() {
                    let hdr = H3FrameHeaderBuf::encode_data_header(0)?;
                    total = s.write_data_chunk_locked(&mut st, hdr, &[]).await?;
                } else {
                    bail_if!(max == 0, QuinnH3Error::H3(H3Error::FrameTooLarge));
                    let mut off = 0usize;
                    while off < payload.len() {
                        let step = if prio.incremental { max.min(INCREMENTAL_CHUNK_SIZE) } else { max };
                        let end = (off + step).min(payload.len());
                        let chunk = &payload[off..end];
                        total = total.saturating_add(s.write_data_chunk_locked(&mut st, H3FrameHeaderBuf::encode_data_header(chunk.len() as u64)?, chunk).await?);
                        off = end;
                        if prio.incremental && off < payload.len() {
                            drop(st);
                            tokio::task::yield_now().await;
                            st = s.send.lock().await;
                            prio = st.sync_priority_if_needed();
                            let _ = s.drain_locked(&mut st).await?;
                        }
                    }
                }
                if fin { s.finish_locked(st)?; }
                Ok(total)
            };
        "Encodes and writes an HTTP/3 `DATA` frame from a [`Bytes`] payload with zero-copy chunked writes, auto-chunking to `max_frame_payload_size` (and 16 KiB slices when `incremental` is set)."
            => send_data_bytes(s, payload: Bytes, fin: bool) -> Result<usize, QuinnH3Error> = {
                let mut payload = payload;
                ret_if!(payload.len() <= 256, s.send_data(&payload, fin).await);
                bail_if!(s.shared.conn_closed.load(Ordering::Acquire), QuinnH3Error::H3(H3Error::ConnectionClosed));
                let max = s.shared.max_frame_payload_size;
                bail_if!(max == 0, QuinnH3Error::H3(H3Error::FrameTooLarge));
                let (mut st, mut total) = (s.send.lock().await, 0usize);
                let mut prio = st.sync_priority_if_needed();
                let _ = s.drain_locked(&mut st).await?;
                while !payload.is_empty() {
                    let step = if prio.incremental { max.min(INCREMENTAL_CHUNK_SIZE) } else { max };
                    let chunk = payload.split_to(payload.len().min(step));
                    let hdr = H3FrameHeaderBuf::encode_data_header(chunk.len() as u64)?;
                    let frame_len = hdr.len().saturating_add(chunk.len());
                    let mut bufs = [Bytes::copy_from_slice(hdr.as_bytes()), chunk];
                    let written = st.stream.write_chunks(&mut bufs).await.map_err(|e| s.handle_write_err(e))?;
                    bail_if!(written.bytes == 0, QuinnH3Error::ClosedStream);
                    if written.bytes < frame_len { queue_pending_parts(&mut st, &[bufs[0].as_ref(), bufs[1].as_ref()], None); let _ = s.drain_locked(&mut st).await?; }
                    total = total.saturating_add(frame_len);
                    if prio.incremental && !payload.is_empty() {
                        drop(st);
                        tokio::task::yield_now().await;
                        st = s.send.lock().await;
                        prio = st.sync_priority_if_needed();
                        let _ = s.drain_locked(&mut st).await?;
                    }
                }
                if fin { s.finish_locked(st)?; }
                Ok(total)
            };
        "Sends an RFC 8470 §5.2 `425 Too Early` response (`:status: 425`, `content-length: 0`) and finishes the send stream."
            => send_too_early(s) -> Result<usize, QuinnH3Error> = s.send_headers(&TOO_EARLY_H2_H3_HEADERS, true).await;
        "Encodes and writes an HTTP/3 trailing `HEADERS` frame and finishes the stream." => send_trailers(s, trailers: &[(&[u8], &[u8])]) -> Result<usize, QuinnH3Error> = { let sid = s.stream_id;
            s.send_qpack_wire(true, |h3, wire, enc| h3.encode_trailers_checked(sid, trailers, 0, true, wire, enc).map(|(n, _, _, _)| n)).await };
        "Sends a `DRAIN_WEBTRANSPORT_SESSION` capsule on this WebTransport session stream and marks the local session as draining."
            => drain_webtransport_session(s) -> Result<usize, QuinnH3Error> = s.send_capsule(&Capsule::DrainWebTransportSession, false).await;
        "Sends a `CLOSE_WEBTRANSPORT_SESSION` capsule with `FIN` on this WebTransport session stream and closes local session state."
            => close_webtransport_session(s, error_code: u32, message: &[u8]) -> Result<usize, QuinnH3Error> = s.send_capsule(&Capsule::CloseWebTransportSession { error_code, message }, true).await;
        "Sends any pending `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules queued for this WebTransport session stream."
            => flush_wt_max_data(s) -> Result<bool, QuinnH3Error> = flush_wt_fc_for_stream(&s.shared, s.stream_id, &s.send).await;
        "Sends a `200` MASQUE response (`capsule-protocol: ?1`) on this Extended CONNECT stream." => send_masque_response(s) -> Result<usize, QuinnH3Error> = s.send_headers(&masque_response_headers(), false).await;
        "Encodes and sends an RFC 9484 `ADDRESS_ASSIGN` (`0x01`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream."
            => send_masque_address_assign(s, entries: &[AssignedAddress], fin: bool) -> Result<usize, QuinnH3Error> = s.send_masque_capsule_wire(fin, |out| encode_address_assign(entries, out)).await;
        "Encodes and sends an RFC 9484 `ADDRESS_REQUEST` (`0x02`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream."
            => send_masque_address_request(s, entries: &[RequestedAddress], fin: bool) -> Result<usize, QuinnH3Error> = s.send_masque_capsule_wire(fin, |out| encode_address_request(entries, out)).await;
        "Encodes and sends an RFC 9484 `ROUTE_ADVERTISEMENT` (`0x03`) capsule inside an HTTP/3 `DATA` frame on this `connect-ip` stream."
            => send_masque_route_advertisement(s, ranges: &[IpAddressRange], fin: bool) -> Result<usize, QuinnH3Error> = s.send_masque_capsule_wire(fin, |out| encode_route_advertisement(ranges, out)).await;
        "Encodes and writes an RFC 9297 / WebTransport [`Capsule`] inside an HTTP/3 `DATA` frame on this Extended CONNECT stream."
            => send_capsule(s, capsule: &Capsule<'_>, fin: bool) -> Result<usize, QuinnH3Error> = {
                let mut st = s.send.lock().await;
                let total = write_capsule_locked(&s.shared, s.stream_id, &mut st, capsule, None).await.map_err(|e| s.map_send_err(e))?;
                if fin { s.finish_locked(st)?; } Ok(total)
            };
        "Continuously flushes pending `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules for this WebTransport session stream until the session or connection closes."
            => drive_wt_flow_control(s) -> Result<(), QuinnH3Error> = {
                let shared = Arc::clone(&s.shared);
                loop {
                    let notified = shared.wt_max_data_notify.notified(); tokio::pin!(notified); notified.as_mut().enable();
                    let _ = s.flush_wt_max_data().await?;
                    ret_if!(shared.lock_h3().is_webtransport_session_closed(s.stream_id), Ok(()));
                    tokio::select! { () = notified => {} _ = shared.quic.closed() => return Ok(()), }
                }
            };
        "Drains any buffered partial frame bytes, QPACK encoder instructions, and queued WT flow-control capsules, commits pending state, and finishes the send stream (`FIN`)."
            => finish_async(s) -> Result<(), QuinnH3Error> = {
                if s.shared.local_qpack_encoder_pending.load(Ordering::Acquire) { s.shared.flush_qpack_encoder().await?; }
                let _ = flush_wt_fc_for_stream(&s.shared, s.stream_id, &s.send).await?;
                let mut st = s.send.lock().await; let _ = s.drain_locked(&mut st).await?; s.finish_locked(st)
            };
    }
    async fn write_data_chunk_locked(&self, st: &mut RequestSendState, hdr: H3FrameHeaderBuf, chunk: &[u8]) -> Result<usize, QuinnH3Error> {
        let frame_len = hdr.len().saturating_add(chunk.len());
        if chunk.len() <= 256 {
            let mut tmp = [0u8; 272];
            tmp[..hdr.len()].copy_from_slice(hdr.as_bytes());
            tmp[hdr.len()..frame_len].copy_from_slice(chunk);
            let n = st.stream.write(&tmp[..frame_len]).await.map_err(|e| self.handle_write_err(e))?;
            bail_if!(n == 0, QuinnH3Error::ClosedStream);
            if n < frame_len {
                queue_pending_parts(st, &[&tmp[n..frame_len]], None);
                let _ = self.drain_locked(st).await?;
            }
        } else if chunk.len() <= DATA_COALESCE_BUF_LIMIT {
            queue_pending_parts(st, &[hdr.as_bytes(), chunk], None);
            let _ = self.drain_locked(st).await?;
        } else {
            struct DataChunkCancelGuard<'a> {
                st: &'a mut RequestSendState,
                hdr: H3FrameHeaderBuf,
                chunk: &'a [u8],
                written: usize,
            }
            impl Drop for DataChunkCancelGuard<'_> {
                fn drop(&mut self) {
                    let hlen = self.hdr.len();
                    let total = hlen.saturating_add(self.chunk.len());
                    if self.written > 0 && self.written < total {
                        if self.written < hlen {
                            queue_pending_parts(self.st, &[&self.hdr.as_bytes()[self.written..], self.chunk], None);
                        } else {
                            queue_pending_parts(self.st, &[&self.chunk[self.written - hlen..]], None);
                        }
                    }
                }
            }
            let hlen = hdr.len();
            let prefix_len = hlen + DATA_LARGE_PREFIX_COALESCE;
            let mut prefix = [0u8; 16 + DATA_LARGE_PREFIX_COALESCE];
            prefix[..hlen].copy_from_slice(hdr.as_bytes());
            prefix[hlen..prefix_len].copy_from_slice(&chunk[..DATA_LARGE_PREFIX_COALESCE]);
            let mut guard = DataChunkCancelGuard { st, hdr, chunk, written: 0 };
            while guard.written < prefix_len {
                let n = match guard.st.stream.write(&prefix[guard.written..prefix_len]).await {
                    Ok(0) => {
                        guard.written = 0;
                        return Err(QuinnH3Error::ClosedStream);
                    }
                    Ok(n) => n,
                    Err(e) => {
                        guard.written = 0;
                        return Err(self.handle_write_err(e));
                    }
                };
                guard.written += n;
            }
            while guard.written < frame_len {
                let coff = guard.written - hlen;
                let n = match guard.st.stream.write(&guard.chunk[coff..]).await {
                    Ok(0) => {
                        guard.written = 0;
                        return Err(QuinnH3Error::ClosedStream);
                    }
                    Ok(n) => n,
                    Err(e) => {
                        guard.written = 0;
                        return Err(self.handle_write_err(e));
                    }
                };
                guard.written += n;
            }
        }
        Ok(frame_len)
    }
    async fn send_masque_capsule_wire(&mut self, fin: bool, encode: impl FnMut(&mut dyn ByteSink) -> Result<usize, H3Error>) -> Result<usize, QuinnH3Error> {
        bail_if!(!self.shared.lock_h3().is_extended_connect_stream(self.stream_id), QuinnH3Error::H3(H3Error::FrameUnexpected));
        let wire = crate::masque::encode_masque_wire(encode)?;
        self.send_data(wire.payload_from(0), fin).await
    }
    quinn_fwd! {
        @mut
        "Finishes the send stream (`FIN`). Fails with [`H3Error::Incomplete`] if partial frame bytes, QPACK encoder instructions, or queued WebTransport capsules remain buffered."
            => finish(s) -> Result<(), QuinnH3Error> = {
                let st = s.send.try_lock().map_err(|_| QuinnH3Error::H3(H3Error::Incomplete))?;
                let pend_q = s.shared.local_critical_opened.load(Ordering::Acquire) && s.shared.local_qpack_encoder_pending.load(Ordering::Acquire);
                bail_if!(!st.pending.is_empty() || s.shared.has_pending_wt_fc(s.stream_id) || pend_q, QuinnH3Error::H3(H3Error::Incomplete));
                s.finish_locked(st)
            };
        "Resets the send stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = {
            let raw = QuinnH3Shared::varint(code.as_u64());
            let res = try_lock_or_err(&s.send, move |st| { st.pending.clear(); st.pending_commit = None; st.stream.reset(raw) });
            s.on_stop_sending(code); s.release_if_recv_done(); res
        };
    }
}
enum RecvStepFrame {
    Frame(QuinnH3StreamFrame),
    DataBytes { data: Bytes, fin: bool },
}
struct RecvStreamInner {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    recv: quinn::RecvStream,
    buf: CursorBuf,
    rx_chunk: Bytes,
    eof: bool,
    remaining_data: u64,
    pending_blocked: usize,
    pending_frame: Option<QuinnH3StreamFrame>,
    last_recv_prio: Option<H3Priority>,
    flags: Arc<AtomicU8>,
    early_data: Arc<AtomicBool>,
    wt_fc_send: Weak<AsyncMutex<RequestSendState>>,
}
quinn_fwd!(@drop RecvStreamInner, s => s.release_stream_state(););
impl RecvStreamInner {
    quinn_fwd! {
        @priv_ref mark_recv_done(s) = mark_half_done(&s.shared, s.stream_id, &s.flags, STREAM_FLAG_RECV_DONE, STREAM_FLAG_SEND_DONE, true);
        mark_done_if_frame_fin(s, frame: &QuinnH3StreamFrame) = if frame.is_fin() { s.mark_recv_done(); };
        buffered_slice(s) -> &[u8] = if !s.buf.is_empty() { s.buf.as_slice() } else { &s.rx_chunk };
        buffered_len(s) -> usize = s.buf.len() + s.rx_chunk.len();
        release_stream_state(s) = {
            let prev = update_stream_flags(&s.flags, |cur| {
                let aborted = if (cur & STREAM_FLAG_RECV_DONE) == 0 { STREAM_FLAG_RECV_ABORTED } else { 0 };
                let mut next = cur | STREAM_FLAG_RECV_DONE | aborted;
                if (cur & STREAM_FLAG_CLEANED_UP) == 0 && (cur & STREAM_FLAG_SEND_DONE) != 0 { next |= STREAM_FLAG_CLEANED_UP; }
                next
            });
            if (prev & STREAM_FLAG_CLEANED_UP) == 0 && (prev & STREAM_FLAG_SEND_DONE) != 0 {
                cleanup_request_stream(&s.shared, s.stream_id, (prev & STREAM_FLAG_RECV_DONE) != 0 && (prev & STREAM_FLAG_RECV_ABORTED) == 0);
            } else {
                s.shared.remove_unblock_stream(s.stream_id);
            }
        };
    }
    quinn_fwd! {
        @priv_mut
        consume_buffered(s, n: usize) = if !s.buf.is_empty() { s.buf.consume(n); } else { let _ = s.rx_chunk.split_to(n); };
        take_buffered_bytes(s, n: usize) -> Bytes = if !s.buf.is_empty() {
            if n == s.buf.len() { Bytes::from(s.buf.take_vec()) } else { let b = Bytes::copy_from_slice(&s.buf.as_slice()[..n]); s.buf.consume(n); b }
        } else { s.rx_chunk.split_to(n) };
        handle_h3_error(s, err: H3Error) -> QuinnH3Error = {
            if err.is_connection_error() { s.shared.close_with_h3_code(err.h3_error_code(), b"HTTP/3 protocol error"); }
            else if err.is_stream_error() { let _ = s.recv.stop(QuinnH3Shared::varint(err.h3_error_code().as_u64())); }
            s.release_stream_state(); QuinnH3Error::H3(err)
        };
        deliver_data_bytes(s, data: Bytes, is_last: bool, defer_fin: bool) -> Result<Option<RecvStepFrame>, QuinnH3Error> = {
            let (sid, feed_fin) = (s.stream_id, is_last && !defer_fin);
            s.run_h3_recv_step(feed_fin, feed_fin, |h3, _| h3.feed_request_data_chunk(sid, &data, feed_fin).map(|_| ()))?;
            Ok(Some(RecvStepFrame::DataBytes { data, fin: is_last }))
        };
    }
    fn finish_stream_eof(&mut self, check_capsules: bool) -> Result<(), QuinnH3Error> {
        let sid = self.stream_id;
        self.run_h3_recv_step(true, true, |h3, _| {
            if check_capsules && (h3.is_extended_connect_stream(sid) || h3.is_webtransport_session(sid)) {
                h3.feed_capsule_data(sid, &[], true, |_, _| {})?;
            }
            h3.finish_request_stream(sid)
        })
        .map(|_| ())
    }
    quinn_fwd! {
        @priv_amut
        handle_read_err(s, err: quinn::ReadError) -> QuinnH3Error = {
            if matches!(err, quinn::ReadError::Reset(_)) {
                let close_wt = {
                    let mut h3 = s.shared.lock_h3();
                    let is_wt = h3.is_webtransport_session(s.stream_id);
                    if is_wt {
                        h3.close_webtransport_session(s.stream_id);
                    }
                    is_wt || h3.is_webtransport_session_closed(s.stream_id)
                };
                if close_wt {
                    s.shared.close_wt_session_queues(s.stream_id);
                }
                let _ = s.shared.flush_qpack_decoder().await;
            }
            s.release_stream_state();
            QuinnH3Error::Read(err)
        };
        read_into_buf(s) -> Result<(), QuinnH3Error> = match s.recv.read_chunk(READ_CHUNK_SIZE, true).await {
            Ok(Some(c)) => {
                if s.buf.is_empty() && s.rx_chunk.is_empty() {
                    s.rx_chunk = c.bytes;
                } else {
                    if !s.rx_chunk.is_empty() {
                        s.buf.extend_from_slice(&s.rx_chunk);
                        s.rx_chunk.clear();
                    }
                    s.buf.extend_from_slice(&c.bytes);
                }
                Ok(())
            }
            Ok(None) => { s.eof = true; Ok(()) }
            Err(err) => Err(s.handle_read_err(err).await),
        };
    }
    fn run_h3_recv_step<T>(&mut self, check_wt: bool, mark_done: bool, f: impl FnOnce(&mut H3Connection, &mut Option<WtSessionCloseInfo>) -> Result<T, H3Error>) -> Result<(T, bool), QuinnH3Error> {
        let (res, closed_wt, close_info) = {
            let mut h3 = self.shared.lock_h3();
            let was_wt = check_wt && h3.is_webtransport_session(self.stream_id);
            let mut close_info = None;
            let res = f(&mut h3, &mut close_info);
            let closed = close_info.is_some() || (was_wt && !h3.is_webtransport_session(self.stream_id));
            (res, closed, close_info)
        };
        if closed_wt {
            self.shared.close_wt_session_queues_with_info(self.stream_id, close_info.unwrap_or_else(WtSessionCloseInfo::remote_default));
        }
        let val = res.map_err(|err| self.handle_h3_error(err))?;
        if mark_done {
            self.mark_recv_done();
        }
        Ok((val, closed_wt))
    }
    quinn_fwd! {
        @priv_amut
        recv_frame_step(s, defer_fin: bool) -> Result<Option<RecvStepFrame>, QuinnH3Error> = {
            let (max_payload, max_buf) = (s.shared.max_frame_payload_size, s.shared.max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD));
            loop {
                if s.shared.has_pending_qpack_decoder_bytes() { s.shared.flush_qpack_decoder().await?; }
                if let Some(f) = s.pending_frame.take() { return Ok(Some(RecvStepFrame::Frame(f))); }
                if s.pending_blocked > 0 {
                    let unblocked = s.shared.wait_unblocked(s.stream_id).await.inspect_err(|_| s.release_stream_state())?;
                    s.pending_blocked -= 1;
                    let frame = unblocked.map_err(|err| s.handle_h3_error(err))?;
                    s.mark_done_if_frame_fin(&frame);
                    return Ok(Some(RecvStepFrame::Frame(frame)));
                }
                if s.remaining_data > 0 {
                    let blen = s.buffered_len();
                    if blen > 0 {
                        let take = (blen as u64).min(s.remaining_data) as usize;
                        let is_last = s.eof && take == blen && s.remaining_data == take as u64;
                        let data = s.take_buffered_bytes(take);
                        s.remaining_data -= take as u64;
                        return s.deliver_data_bytes(data, is_last, defer_fin);
                    }
                    bail_if!(s.eof, s.handle_h3_error(H3Error::FrameError));
                    match s.recv.read_chunk(s.remaining_data.min(READ_CHUNK_SIZE as u64) as usize, true).await {
                        Ok(Some(chunk)) => { s.remaining_data -= chunk.bytes.len() as u64; return s.deliver_data_bytes(chunk.bytes, false, defer_fin); }
                        Ok(None) => return (s.eof = true, Err(s.handle_h3_error(H3Error::FrameError))).1,
                        Err(err) => return Err(s.handle_read_err(err).await),
                    }
                }
                if s.buffered_len() > 0 {
                    match H3FrameHeader::decode(s.buffered_slice()) {
                        Ok((hdr, hdr_len)) if hdr.frame_type == H3FrameType::Data => {
                            s.consume_buffered(hdr_len);
                            ret_if!(hdr.length == 0, s.deliver_data_bytes(Bytes::new(), s.eof && s.buffered_len() == 0, defer_fin));
                            s.remaining_data = hdr.length; continue;
                        }
                        Ok((hdr, hdr_len)) => {
                            let total = usize::try_from(hdr.length).ok().and_then(|n| hdr_len.checked_add(n)).ok_or_else(|| s.handle_h3_error(H3Error::FrameTooLarge))?;
                            bail_if!(hdr.length > max_payload as u64, s.handle_h3_error(H3Error::FrameTooLarge));
                            let blen = s.buffered_len();
                            if blen >= total {
                                let is_fin = s.eof && total == blen;
                                let (step, has_dec_bytes, recv_prio, need_wt_close) = {
                                    let mut h3 = s.shared.lock_h3();
                                    if s.shared.in_0rtt.load(Ordering::Acquire) { s.early_data.store(true, Ordering::Release); }
                                    let was_wt = h3.is_webtransport_session(s.stream_id);
                                    let res = h3.feed_request_frame_parsed(s.stream_id, hdr.frame_type, &s.buffered_slice()[hdr_len..total], is_fin).map(|ev| map_h3_event(ev, &h3));
                                    let recv_prio = matches!(res, Ok(Some(QuinnH3StreamFrame::RequestHeaders(_) | QuinnH3StreamFrame::ResponseHeaders(_)))).then(|| h3.stream_priority(s.stream_id));
                                    (res, h3.has_decoder_stream_bytes(), recv_prio, was_wt && !h3.is_webtransport_session(s.stream_id))
                                };
                                s.consume_buffered(total);
                                if need_wt_close { s.shared.close_wt_session_queues(s.stream_id); }
                                if let Some(p) = recv_prio { s.last_recv_prio = Some(p); }
                                let step = step.map_err(|err| s.handle_h3_error(err))?;
                                if let Some(frame) = step {
                                    if matches!(frame, QuinnH3StreamFrame::Blocked) { s.pending_blocked += 1; } else {
                                        s.mark_done_if_frame_fin(&frame);
                                        if matches!(frame, QuinnH3StreamFrame::ResponseHeaders(_)) { s.shared.wt_session_notify.notify_waiters(); }
                                        ret_if!(!has_dec_bytes, Ok(Some(RecvStepFrame::Frame(frame))));
                                        s.shared.local_qpack_decoder_pending.store(true, Ordering::Release);
                                        s.pending_frame = Some(frame);
                                        s.shared.flush_qpack_decoder().await?;
                                        return Ok(s.pending_frame.take().map(RecvStepFrame::Frame));
                                    }
                                }
                                if has_dec_bytes {
                                    s.shared.local_qpack_decoder_pending.store(true, Ordering::Release);
                                    s.shared.flush_qpack_decoder().await?;
                                }
                                continue;
                            } else if s.eof { return Err(s.handle_h3_error(H3Error::FrameError)); }
                        }
                        Err(H3Error::Incomplete) if s.eof => return Err(s.handle_h3_error(H3Error::FrameError)),
                        Err(H3Error::Incomplete) => {}
                        Err(err) => return Err(s.handle_h3_error(err)),
                    }
                }
                if s.eof { if !defer_fin { s.finish_stream_eof(false)?; } return Ok(None); }
                bail_if!(s.buffered_len() > max_buf, s.handle_h3_error(H3Error::FrameTooLarge));
                s.read_into_buf().await?;
            }
        };
        recv_frame_inner(s, defer_fin: bool) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> = Ok(s.recv_frame_step(defer_fin).await?.map(|step| match step {
            RecvStepFrame::Frame(f) => f,
            RecvStepFrame::DataBytes { data, fin } => QuinnH3StreamFrame::Data { data: data.into(), fin },
        }));
    }
    async fn recv_capsules_once(&mut self) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> {
        let sid = self.stream_id;
        loop {
            match self.recv_frame_step(true).await? {
                Some(RecvStepFrame::DataBytes { data, fin }) => {
                    let (mut out, mut notify_fc) = (Vec::new(), false);
                    let ((), closed_wt) = self.run_h3_recv_step(true, fin, |h3, close_info| {
                        h3.feed_capsule_data(sid, &data, fin, |ev, _| {
                            if let Some(cap) = map_capsule_event(ev) {
                                notify_fc |= matches!(cap, QuinnH3Capsule::WtMaxData(_) | QuinnH3Capsule::WtMaxStreamsBidi(_) | QuinnH3Capsule::WtMaxStreamsUni(_));
                                if let QuinnH3Capsule::CloseWebTransportSession { error_code, ref message } = cap {
                                    *close_info = Some(WtSessionCloseInfo { error_code: Some(error_code), message: message.clone(), remote: true });
                                }
                                out.push(cap);
                            }
                        })?;
                        if fin {
                            h3.finish_request_stream(sid)?;
                        }
                        Ok(())
                    })?;
                    if !closed_wt && notify_fc {
                        self.shared.wt_peer_fc_notify.notify_waiters();
                    }
                    ret_if!(!out.is_empty(), Ok(Some(out)));
                    ret_if!(fin, Ok(None));
                }
                Some(RecvStepFrame::Frame(QuinnH3StreamFrame::ResponseHeaders(resp))) if resp.status >= 300 => {
                    self.pending_frame = Some(QuinnH3StreamFrame::ResponseHeaders(resp));
                    return Ok(None);
                }
                Some(_) => continue,
                None => {
                    self.finish_stream_eof(true)?;
                    return Ok(None);
                }
            }
        }
    }
}
/// Receive half of a [`QuinnH3BidiStream`].
#[derive(Clone)]
pub struct QuinnH3RecvStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    early_data: Arc<AtomicBool>,
    inner: Arc<AsyncMutex<RecvStreamInner>>,
}
quinn_fwd!(@debug QuinnH3RecvStream, s => "stream_id": s.stream_id);
impl QuinnH3RecvStream {
    quinn_fwd! {
        @priv_aref
        recv_frame_with_prio(s) -> Result<(Option<QuinnH3StreamFrame>, Option<H3Priority>), QuinnH3Error> = {
            let mut inner = s.inner.lock().await;
            let frame = inner.recv_frame_inner(false).await?;
            let prio = inner.last_recv_prio.take();
            Ok((frame, prio))
        };
    }
    quinn_fwd! {
        @ref "Returns the numeric QUIC stream ID." => stream_id(s) -> u64 = s.stream_id;
        "Returns `true` if this stream was accepted or received during `0-RTT` early data." => is_early_data(s) -> bool = s.early_data.load(Ordering::Acquire);
    }
    quinn_fwd! {
        @mut
        "Sends `STOP_SENDING` on the receive stream with an RFC 9114 [`H3ErrorCode`]."
            => stop(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = {
                let raw = QuinnH3Shared::varint(code.as_u64());
                try_lock_or_err(&s.inner, move |st| { let r = st.recv.stop(raw); st.release_stream_state(); r })
            };
    }
    quinn_fwd! {
        @amut "Reads and validates the next HTTP/3 frame from this stream, returning `Ok(None)` on clean `FIN`."
            => recv_frame(s) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> = s.inner.lock().await.recv_frame_inner(false).await;
    }
    /// Reads the next HTTP/3 `DATA` frame from this Extended CONNECT / WebTransport stream, decodes RFC 9297 capsules, and flushes queued WT flow-control capsules.
    pub async fn recv_capsules(&mut self) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> {
        let (mut inner, shared) = (self.inner.lock().await, Arc::clone(&self.shared));
        let wt_fc_send = inner.wt_fc_send.clone();
        loop {
            let notified = shared.wt_max_data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(send) = wt_fc_send.upgrade() {
                let _ = flush_wt_fc_for_stream(&shared, self.stream_id, &send).await?;
            }
            tokio::select! { res = inner.recv_capsules_once() => return res, () = notified => {} }
        }
    }
}
struct MasqueTunnelGuard {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
}
quinn_fwd! {
    @drop MasqueTunnelGuard, s => { s.shared.lock_demux().masque_tunnels.remove(&s.stream_id); };
}
struct WtOutboundSetupGuard<'a> {
    shared: &'a QuinnH3Shared,
    send: &'a mut quinn::SendStream,
    recv: Option<&'a mut quinn::RecvStream>,
    stream_id: u64,
    session_id: u64,
    is_uni: bool,
    metric: WtFcMetric,
    armed: bool,
    hdr_written: bool,
}
quinn_fwd!(@drop WtOutboundSetupGuard<'_>, s => if s.armed {
    {
        let mut h3 = s.shared.lock_h3();
        if !s.hdr_written {
            h3.rollback_wt_peer_fc(s.session_id, s.metric, 1);
        }
        if s.is_uni { h3.release_uni_stream_state(s.stream_id); } else { h3.release_wt_bidi_stream(s.stream_id); }
    }
    let code = H3ErrorCode::RequestCancelled;
    if let Some(r) = s.recv.as_deref_mut() {
        abort_bidi_pair(s.send, r, code);
    } else {
        let _ = s.send.reset(QuinnH3Shared::varint(code.as_u64()));
    }
    if !s.hdr_written {
        s.shared.wt_peer_fc_notify.notify_waiters();
    }
};);
quinn_fwd! {
    @priv_afn
    send_masque_packet_inner(conn: &QuinnH3Connection, send: &mut QuinnH3SendStream, context_id: u64, payload: &[u8]) -> Result<bool, QuinnH3Error> = {
        let sid = send.stream_id();
        if conn.max_masque_datagram_payload_size(sid, context_id).is_some_and(|max| payload.len() <= max) {
            match conn.send_masque_datagram(sid, context_id, payload) {
                Ok(()) => return Ok(true),
                Err(QuinnH3Error::SendDatagram(quinn::SendDatagramError::TooLarge | quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled)) => {}
                Err(err) => return Err(err),
            }
        }
        let cap_len = varint_len(context_id).ok_or(H3Error::VarIntOverflow)?.checked_add(payload.len()).ok_or(H3Error::FrameTooLarge)?;
        let data_len = 1usize.saturating_add(varint_len(cap_len as u64).ok_or(H3Error::VarIntOverflow)?).checked_add(cap_len).ok_or(H3Error::FrameTooLarge)?;
        let data_hdr = H3FrameHeaderBuf::encode_data_header(data_len as u64)?;
        let (mut pfx, mut pfx_len) = ([0u8; 32], data_hdr.len());
        pfx[..pfx_len].copy_from_slice(data_hdr.as_bytes());
        pfx[pfx_len] = 0x00;
        pfx_len += 1 + crate::varint::encode_varint(cap_len as u64, &mut pfx[pfx_len + 1..])?;
        pfx_len += crate::varint::encode_varint(context_id, &mut pfx[pfx_len..])?;
        let mut st = send.send.lock().await;
        let _ = send.drain_locked(&mut st).await?;
        conn.shared.lock_h3().validate_outbound_capsule(sid, &Capsule::Datagram { payload: &[] }, true)?;
        queue_pending_parts(&mut st, &[&pfx[..pfx_len], payload], None);
        let _ = send.drain_locked(&mut st).await?;
        Ok(false)
    };
    recv_masque_packet_inner(
        recv: &mut QuinnH3RecvStream, dgram_rx: &mut mpsc::Receiver<(u64, Bytes)>, pending_packets: &mut VecDeque<(u64, Bytes)>, ip_session: &mut Option<ConnectIpSession>,
    ) -> Result<Option<(u64, Bytes)>, QuinnH3Error> = loop {
        if let Some(pkt) = pending_packets.pop_front() { return Ok(Some(pkt)); }
        tokio::select! {
            dgram = dgram_rx.recv() => {
                if let Some(pkt) = dgram { return Ok(Some(pkt)); }
                let Some(caps) = recv.recv_capsules().await? else { return Ok(None); };
                ingest_capsules(pending_packets, ip_session, caps)?;
            }
            res = recv.recv_capsules() => match res? {
                Some(caps) => ingest_capsules(pending_packets, ip_session, caps)?,
                None => return Ok(dgram_rx.try_recv().ok()),
            }
        }
    };
}
quinn_fwd! {
    @priv_fn
    ingest_capsules(pending: &mut VecDeque<(u64, Bytes)>, ip_session: &mut Option<ConnectIpSession>, caps: Vec<QuinnH3Capsule>) -> Result<(), QuinnH3Error> = {
        for cap in caps {
            match cap {
                QuinnH3Capsule::Datagram(raw) => { let (cid, body) = decode_masque_dgram_bytes(Bytes::from(raw))?; pending.push_back((cid, body)); }
                QuinnH3Capsule::Unknown { capsule_type, value } if matches!(capsule_type, CAPSULE_TYPE_ADDRESS_ASSIGN | CAPSULE_TYPE_ADDRESS_REQUEST | CAPSULE_TYPE_ROUTE_ADVERTISEMENT) => {
                    if let Some(session) = ip_session.as_mut() { session.apply_raw_capsule(capsule_type, &value)?; }
                }
                _ => {}
            }
        }
        Ok(())
    };
}
/// Send half of a split [`QuinnH3MasqueTunnel`] for concurrent full-duplex MASQUE transmission.
pub struct QuinnH3MasqueTunnelSend {
    conn: QuinnH3Connection,
    send: QuinnH3SendStream,
    _guard: Arc<MasqueTunnelGuard>,
}
quinn_fwd!(@debug QuinnH3MasqueTunnelSend, s => "stream_id": s.send.stream_id());
impl QuinnH3MasqueTunnelSend {
    quinn_fwd! {
        @ref "Returns the underlying Extended CONNECT bidirectional stream ID." => stream_id(s) -> u64 = s.send.stream_id();
        "Returns a shared reference to the underlying [`QuinnH3SendStream`]." => send_stream(s) -> &QuinnH3SendStream = &s.send;
    }
    quinn_fwd! {
        @mut "Returns a mutable reference to the underlying [`QuinnH3SendStream`]." => send_stream_mut(s) -> &mut QuinnH3SendStream = &mut s.send;
        "Finishes the send half of the MASQUE stream (`FIN`)." => finish(s) -> Result<(), QuinnH3Error> = s.send.finish();
        "Resets the send half of the MASQUE stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = s.send.reset(code);
    }
    quinn_fwd! {
        @amut
        "Drains any buffered partial frame bytes and finishes the send half (`FIN`)." => finish_async(s) -> Result<(), QuinnH3Error> = s.send.finish_async().await;
        "Sends a MASQUE packet via QUIC datagram when supported and within MTU, falling back to an HTTP `DATAGRAM` capsule (`Ok(false)`)."
            => send_packet(s, context_id: u64, payload: &[u8]) -> Result<bool, QuinnH3Error> = send_masque_packet_inner(&s.conn, &mut s.send, context_id, payload).await;
    }
}
/// Receive half of a split [`QuinnH3MasqueTunnel`] for concurrent full-duplex MASQUE reception.
pub struct QuinnH3MasqueTunnelRecv {
    recv: QuinnH3RecvStream,
    dgram_rx: mpsc::Receiver<(u64, Bytes)>,
    pending_packets: VecDeque<(u64, Bytes)>,
    ip_session: Option<ConnectIpSession>,
    response: Option<QuinnH3ResponseHeaders>,
    _guard: Arc<MasqueTunnelGuard>,
}
quinn_fwd!(@debug QuinnH3MasqueTunnelRecv, s => "stream_id": s.recv.stream_id(), "connect_ip": s.ip_session.is_some());
impl QuinnH3MasqueTunnelRecv {
    quinn_fwd! {
        @ref "Returns the underlying Extended CONNECT bidirectional stream ID." => stream_id(s) -> u64 = s.recv.stream_id();
        "Returns a shared reference to the underlying [`QuinnH3RecvStream`]." => recv_stream(s) -> &QuinnH3RecvStream = &s.recv;
        "Returns a shared reference to the RFC 9484 [`ConnectIpSession`] state (for `connect-ip` tunnels)." => ip_session(s) -> Option<&ConnectIpSession> = s.ip_session.as_ref();
        "Returns the server `2xx` Extended CONNECT response headers, if opened by a client." => response(s) -> Option<&QuinnH3ResponseHeaders> = s.response.as_ref();
    }
    quinn_fwd! {
        @mut "Returns a mutable reference to the underlying [`QuinnH3RecvStream`]." => recv_stream_mut(s) -> &mut QuinnH3RecvStream = &mut s.recv;
        "Returns a mutable reference to the RFC 9484 [`ConnectIpSession`] state (for `connect-ip` tunnels)." => ip_session_mut(s) -> Option<&mut ConnectIpSession> = s.ip_session.as_mut();
    }
    quinn_fwd! {
        @amut
        "Receives the next MASQUE `(context_id, payload)` packet as zero-copy [`Bytes`], auto-applying RFC 9484 capsules to [`Self::ip_session`]."
            => recv_packet_bytes(s) -> Result<Option<(u64, Bytes)>, QuinnH3Error> = recv_masque_packet_inner(&mut s.recv, &mut s.dgram_rx, &mut s.pending_packets, &mut s.ip_session).await;
        "Receives the next MASQUE `(context_id, payload)` packet from demuxed QUIC datagrams or HTTP `DATAGRAM` capsules, auto-applying RFC 9484 capsules to [`Self::ip_session`]."
            => recv_packet(s) -> Result<Option<(u64, Vec<u8>)>, QuinnH3Error> = Ok(s.recv_packet_bytes().await?.map(|(cid, b)| (cid, b.to_vec())));
    }
}
/// High-level MASQUE (`connect-udp` / `connect-ip`) tunnel handle with per-tunnel HTTP/3 datagram demuxing, automatic HTTP `DATAGRAM` capsule fallback, and optional RFC 9484 [`ConnectIpSession`].
pub struct QuinnH3MasqueTunnel {
    conn: QuinnH3Connection,
    stream: QuinnH3BidiStream,
    dgram_rx: mpsc::Receiver<(u64, Bytes)>,
    pending_packets: VecDeque<(u64, Bytes)>,
    ip_session: Option<ConnectIpSession>,
    response: Option<QuinnH3ResponseHeaders>,
    guard: Arc<MasqueTunnelGuard>,
}
quinn_fwd!(@debug QuinnH3MasqueTunnel, s => "stream_id": s.stream.stream_id(), "connect_ip": s.ip_session.is_some());
impl QuinnH3MasqueTunnel {
    quinn_fwd! {
        @priv_fn new(conn: QuinnH3Connection, stream: QuinnH3BidiStream, dgram_rx: mpsc::Receiver<(u64, Bytes)>, ip_session: Option<ConnectIpSession>, response: Option<QuinnH3ResponseHeaders>) -> Self = {
            let guard = Arc::new(MasqueTunnelGuard { shared: Arc::clone(&conn.shared), stream_id: stream.stream_id() });
            Self { conn, stream, dgram_rx, pending_packets: VecDeque::new(), ip_session, response, guard }
        };
    }
    /// Splits this MASQUE tunnel into independent send and receive halves for concurrent full-duplex I/O.
    #[inline]
    pub fn split(self) -> (QuinnH3MasqueTunnelSend, QuinnH3MasqueTunnelRecv) {
        let (send, recv) = self.stream.split();
        (
            QuinnH3MasqueTunnelSend { conn: self.conn, send, _guard: Arc::clone(&self.guard) },
            QuinnH3MasqueTunnelRecv { recv, dgram_rx: self.dgram_rx, pending_packets: self.pending_packets, ip_session: self.ip_session, response: self.response, _guard: self.guard },
        )
    }
    quinn_fwd! {
        @ref "Returns the underlying Extended CONNECT bidirectional stream ID." => stream_id(s) -> u64 = s.stream.stream_id();
        "Returns a shared reference to the underlying [`QuinnH3BidiStream`]." => stream(s) -> &QuinnH3BidiStream = &s.stream;
        "Returns a shared reference to the RFC 9484 [`ConnectIpSession`] state (for `connect-ip` tunnels)." => ip_session(s) -> Option<&ConnectIpSession> = s.ip_session.as_ref();
        "Returns the server `2xx` Extended CONNECT response headers, if opened by a client." => response(s) -> Option<&QuinnH3ResponseHeaders> = s.response.as_ref();
    }
    quinn_fwd! {
        @mut "Returns a mutable reference to the underlying [`QuinnH3BidiStream`]." => stream_mut(s) -> &mut QuinnH3BidiStream = &mut s.stream;
        "Returns a mutable reference to the RFC 9484 [`ConnectIpSession`] state (for `connect-ip` tunnels)." => ip_session_mut(s) -> Option<&mut ConnectIpSession> = s.ip_session.as_mut();
    }
    quinn_fwd! {
        @amut
        "Sends a MASQUE packet via QUIC datagram when supported and within MTU, falling back to an HTTP `DATAGRAM` capsule (`Ok(false)`)."
            => send_packet(s, context_id: u64, payload: &[u8]) -> Result<bool, QuinnH3Error> = send_masque_packet_inner(&s.conn, &mut s.stream.send, context_id, payload).await;
        "Receives the next MASQUE `(context_id, payload)` packet as zero-copy [`Bytes`], auto-applying RFC 9484 capsules to [`Self::ip_session`]."
            => recv_packet_bytes(s) -> Result<Option<(u64, Bytes)>, QuinnH3Error> = recv_masque_packet_inner(&mut s.stream.recv, &mut s.dgram_rx, &mut s.pending_packets, &mut s.ip_session).await;
        "Receives the next MASQUE `(context_id, payload)` packet from demuxed QUIC datagrams or HTTP `DATAGRAM` capsules, auto-applying RFC 9484 capsules to [`Self::ip_session`]."
            => recv_packet(s) -> Result<Option<(u64, Vec<u8>)>, QuinnH3Error> = Ok(s.recv_packet_bytes().await?.map(|(cid, b)| (cid, b.to_vec())));
    }
}
struct WtSessionInner {
    conn: QuinnH3Connection,
    response: Option<QuinnH3ResponseHeaders>,
    close_rx: watch::Receiver<Option<WtSessionCloseInfo>>,
    bg_started: AtomicBool,
    bg_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}
quinn_fwd!(@drop WtSessionInner, s => if let Some(h) = lock_mutex(&s.bg_handle).take() { h.abort(); };);
/// Unified high-level cloneable WebTransport session handle bundling the Extended CONNECT session stream,
/// per-session stream/datagram demuxing, `closed().await` lifecycle notifications, and optional automatic background driving.
#[derive(Clone)]
pub struct QuinnH3WebTransportSession {
    inner: Arc<WtSessionInner>,
    stream: QuinnH3BidiStream,
}
/// Convenience alias for [`QuinnH3WebTransportSession`].
pub type WebTransportSession = QuinnH3WebTransportSession;
quinn_fwd!(@debug QuinnH3WebTransportSession, s => "session_id": s.stream.stream_id());
impl QuinnH3WebTransportSession {
    quinn_fwd! {
        @priv_fn new(conn: QuinnH3Connection, stream: QuinnH3BidiStream, response: Option<QuinnH3ResponseHeaders>) -> Self = {
            conn.ensure_datagram_demuxer();
            let close_rx = conn.shared.subscribe_wt_close(stream.stream_id());
            Self { inner: Arc::new(WtSessionInner { conn, response, close_rx, bg_started: AtomicBool::new(false), bg_handle: Mutex::new(None) }), stream }
        };
    }
    quinn_fwd! {
        @ref
        "Starts an idempotent background lifecycle task driving connection datagrams, session flow-control replenishment, and inbound session capsules until close."
            => start_background_driver(s) -> () = {
                s.inner.conn.ensure_datagram_demuxer();
                if s.inner.bg_started.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok() && let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let ((mut send, mut recv), shared, sid) = (s.stream.clone().split(), Arc::clone(&s.inner.conn.shared), s.stream.stream_id());
                    *lock_mutex(&s.inner.bg_handle) = Some(handle.spawn(async move {
                        tokio::select! {
                            _ = send.drive_wt_flow_control() => {}
                            _ = async { while let Ok(Some(_)) = recv.recv_capsules().await {} } => {}
                            _ = shared.quic.closed() => {}
                        }
                        if !shared.lock_h3().is_webtransport_session_closed(sid) { shared.close_wt_session_queues(sid); }
                    }));
                }
            };
        "Returns the session close reason immediately if the session has already closed." => close_reason(s) -> Option<WtSessionCloseInfo> = s.inner.close_rx.borrow().clone();
        "Returns the WebTransport session ID (the Extended CONNECT stream ID)." => session_id(s) -> u64 = s.stream.stream_id();
        "Returns a shared reference to the parent [`QuinnH3Connection`]." => connection(s) -> &QuinnH3Connection = &s.inner.conn;
        "Returns a shared reference to the underlying Extended CONNECT [`QuinnH3BidiStream`]." => stream(s) -> &QuinnH3BidiStream = &s.stream;
        "Returns the server `2xx` Extended CONNECT response headers, if opened by a client." => response(s) -> Option<&QuinnH3ResponseHeaders> = s.inner.response.as_ref();
        "Returns the negotiated `wt-protocol` response header value, if any." => negotiated_protocol(s) -> Option<&[u8]>
            = s.inner.response.as_ref().and_then(|r| r.headers.iter().find(|(k, _)| *k == crate::webtransport::WT_PROTOCOL_HEADER).map(|(_, v)| v));
        "Returns the maximum RFC 9297 datagram payload size writable on this session." => max_datagram_payload_size(s) -> Option<usize> = s.inner.conn.max_datagram_payload_size(s.stream.stream_id());
        "Encodes and sends a WebTransport HTTP/3 datagram on this session." => send_datagram(s, payload: &[u8]) -> Result<(), QuinnH3Error> = s.inner.conn.send_webtransport_datagram(s.stream.stream_id(), payload);
    }
    /// Enables automatic background lifecycle driving for datagrams, flow-control, and capsules, returning `self`.
    #[inline]
    pub fn with_background_driver(self) -> Self {
        self.start_background_driver();
        self
    }
    quinn_fwd! {
        @mut "Returns a mutable reference to the underlying Extended CONNECT [`QuinnH3BidiStream`]." => stream_mut(s) -> &mut QuinnH3BidiStream = &mut s.stream;
    }
    /// Consumes this session handle and returns the underlying Extended CONNECT [`QuinnH3BidiStream`].
    #[inline]
    pub fn into_stream(self) -> QuinnH3BidiStream {
        self.stream
    }
    quinn_fwd! {
        @aref
        "Waits until this WebTransport session closes (via `CLOSE_WEBTRANSPORT_SESSION` capsule, stream `FIN`/`RESET`, local [`Self::close`], or underlying QUIC connection close) and returns the [`WtSessionCloseInfo`]."
            => closed(s) -> WtSessionCloseInfo = {
                let mut rx = s.inner.close_rx.clone();
                loop {
                    if let Some(info) = rx.borrow_and_update().clone() { return info; }
                    tokio::select! {
                        res = rx.changed() => if res.is_err() { return WtSessionCloseInfo::remote_default(); },
                        _ = s.inner.conn.shared.quic.closed() => return rx.borrow().clone().unwrap_or_else(WtSessionCloseInfo::remote_default),
                    }
                }
            };
        "Opens a locally initiated WebTransport unidirectional stream on this session, waiting if peer credits are exhausted."
            => open_uni(s) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> = s.inner.conn.open_webtransport_uni(s.stream.stream_id()).await;
        "Attempts to open a locally initiated WebTransport unidirectional stream without waiting."
            => try_open_uni(s) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> = s.inner.conn.try_open_webtransport_uni(s.stream.stream_id()).await;
        "Opens a locally initiated WebTransport bidirectional stream on this session, waiting if peer credits are exhausted."
            => open_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.inner.conn.open_webtransport_bidi(s.stream.stream_id()).await;
        "Attempts to open a locally initiated WebTransport bidirectional stream without waiting."
            => try_open_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.inner.conn.try_open_webtransport_bidi(s.stream.stream_id()).await;
        "Accepts the next peer-initiated WebTransport unidirectional stream belonging to this session."
            => accept_uni(s) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> = s.inner.conn.accept_webtransport_uni_for_session(s.stream.stream_id()).await;
        "Accepts the next peer-initiated WebTransport bidirectional stream belonging to this session."
            => accept_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.inner.conn.accept_webtransport_bidi_for_session(s.stream.stream_id()).await;
        "Receives the next WebTransport datagram belonging to this session as zero-copy [`Bytes`] from its bounded per-session demux queue."
            => recv_datagram_bytes(s) -> Result<Option<Bytes>, QuinnH3Error> = s.inner.conn.accept_webtransport_datagram_bytes_for_session(s.stream.stream_id()).await;
        "Receives the next WebTransport datagram belonging to this session from its bounded per-session demux queue."
            => recv_datagram(s) -> Result<Option<Vec<u8>>, QuinnH3Error> = s.inner.conn.accept_webtransport_datagram_for_session(s.stream.stream_id()).await;
    }
    quinn_fwd! {
        @amut
        "Reads capsules from the session stream while automatically flushing queued `WT_MAX_*` and `WT_*_BLOCKED` flow-control capsules."
            => recv_capsules(s) -> Result<Option<Vec<QuinnH3Capsule>>, QuinnH3Error> = s.stream.recv_capsules().await;
        "Flushes any queued `WT_MAX_*` and `WT_*_BLOCKED` flow-control capsules on the session stream." => flush_flow_control(s) -> Result<bool, QuinnH3Error> = s.stream.flush_wt_max_data().await;
        "Sends a `DRAIN_WEBTRANSPORT_SESSION` capsule on this session." => drain(s) -> Result<usize, QuinnH3Error> = s.stream.drain_webtransport_session().await;
        "Sends a `CLOSE_WEBTRANSPORT_SESSION` capsule with `FIN` and closes local session state."
            => close(s, error_code: u32, message: &[u8]) -> Result<usize, QuinnH3Error> = s.stream.close_webtransport_session(error_code, message).await;
    }
}
/// Error returned by [`QuinnH3ClientPool`] operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum QuinnH3PoolError<E = QuinnH3Error> {
    /// Pool admission, capacity, or draining error from [`marbhttp_header_secure::pool::ConnectionPool`].
    Pool(PoolError),
    /// QUIC/H3 dial or handshake error returned by the caller's dial closure.
    Dial(E),
}
impl<E: fmt::Display> fmt::Display for QuinnH3PoolError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pool(e) => write!(f, "H3 pool error: {e}"),
            Self::Dial(e) => write!(f, "H3 dial error: {e}"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for QuinnH3PoolError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Pool(e) => Some(e),
            Self::Dial(e) => Some(e),
        }
    }
}
struct QuinnH3PoolInner {
    pool: ConnectionPool<QuinnH3Connection>,
    alt_svc: AltSvcCache,
    idle_timeout_secs: u64,
    zero_rtt_cache: ZeroRttSettingsCache,
    epoch: Instant,
    draining: bool,
}
impl QuinnH3PoolInner {
    quinn_fwd!(@priv_ref now_secs(s) -> u64 = s.epoch.elapsed().as_secs(););
    fn shared_liveness(shared: &QuinnH3Shared) -> MuxLiveness {
        if shared.quic.close_reason().is_some() {
            MuxLiveness::Dead
        } else if shared.lock_h3().peer_goaway_id().is_some() {
            MuxLiveness::Draining
        } else {
            MuxLiveness::Alive
        }
    }
    fn conn_liveness(c: &QuinnH3Connection) -> MuxLiveness {
        Self::shared_liveness(&c.shared)
    }
    fn release_stream(&mut self, id: MuxConnId, now: u64) -> Option<QuinnH3Connection> {
        match self.pool.release_mux_stream(id, now) {
            MuxReleaseOutcome::Drained(c) => Some(c),
            _ => None,
        }
    }
}
struct H3DialGuard<'a> {
    inner: &'a Mutex<QuinnH3PoolInner>,
    key: &'a PoolKey,
    armed: bool,
}
quinn_fwd!(@drop H3DialGuard<'_>, s => if s.armed {
    let (_, wakers) = lock_mutex(s.inner).pool.cancel_dial_taking_wakers(s.key);
    wakers.into_iter().for_each(core::task::Waker::wake);
};);
/// Async HTTP/3 client connection pool wrapping [`marbhttp_header_secure::pool::ConnectionPool`]
/// (O(1) singleflight dial coalescing, multiplexed stream accounting, and QUIC/GOAWAY liveness checks),
/// [`marbhttp_header_secure::altsvc::AltSvcCache`] RFC 7838 discovery, and [`ZeroRttSettingsCache`] 0-RTT settings persistence.
pub struct QuinnH3ClientPool {
    inner: Mutex<QuinnH3PoolInner>,
}
impl QuinnH3ClientPool {
    quinn_fwd! {
        @fn "Creates a new [`QuinnH3ClientPool`] with the given pool and `Alt-Svc` cache configurations and a default [`ZeroRttSettingsCache`]."
            => new(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig) -> Self
            = Self::with_zero_rtt_cache(pool_config, alt_svc_config, ZeroRttSettingsCache::default());
        "Creates a new [`QuinnH3ClientPool`] wired to an explicit [`ZeroRttSettingsCache`] (with custom TTL or persistence hooks)."
            => with_zero_rtt_cache(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig, zero_rtt_cache: ZeroRttSettingsCache) -> Self
            = {
                let idle_timeout_secs = pool_config.idle_timeout_secs;
                let inner = QuinnH3PoolInner {
                    pool: ConnectionPool::new(pool_config),
                    alt_svc: AltSvcCache::new(alt_svc_config),
                    idle_timeout_secs,
                    zero_rtt_cache,
                    epoch: Instant::now(),
                    draining: false,
                };
                Self { inner: Mutex::new(inner) }
            };
    }
    fn with_pool_now<R>(&self, f: impl FnOnce(&mut QuinnH3PoolInner, u64) -> R) -> R {
        let mut g = lock_mutex(&self.inner);
        let now = g.now_secs();
        f(&mut g, now)
    }
    /// Parses an RFC 9412 `ORIGIN` frame payload and registers only those `https` origins verified by
    /// `tls_san_matches(host, port)` against the peer's TLS certificate SANs.
    pub fn register_coalesced_origin_frame<F>(&self, id: MuxConnId, origin_frame_payload: &[u8], mut tls_san_matches: F) -> Result<usize, OriginPayloadError>
    where
        F: FnMut(&[u8], u16) -> bool,
    {
        let mut filtered = Vec::new();
        for item in OriginPayloadIter::new(origin_frame_payload) {
            let raw = item?;
            if let Some((host, port)) = parse_https_origin_host_port(raw)
                && port != 0
                && tls_san_matches(host, port)
                && let Ok(len) = u16::try_from(raw.len())
            {
                filtered.extend_from_slice(&len.to_be_bytes());
                filtered.extend_from_slice(raw);
            }
        }
        lock_mutex(&self.inner).pool.register_coalesced_origin_frame(id, &filtered)
    }
    quinn_fwd! {
        @ref
        "Returns the configured idle timeout in seconds for pooled connections."
            => idle_timeout_secs(s) -> u64 = lock_mutex(&s.inner).idle_timeout_secs;
        "Returns a cheap `Arc`-cloned handle to this pool's [`ZeroRttSettingsCache`]."
            => zero_rtt_cache(s) -> ZeroRttSettingsCache = lock_mutex(&s.inner).zero_rtt_cache.clone();
        "Looks up non-expired remembered 0-RTT [`PeerSettings`] for `origin` from this pool's cache."
            => cached_zero_rtt_settings(s, origin: &str) -> Option<PeerSettings> = s.zero_rtt_cache().get(origin);
        "Stores or updates remembered 0-RTT [`PeerSettings`] for `origin` in this pool's cache."
            => remember_zero_rtt_settings(s, origin: &str, settings: PeerSettings) -> () = s.zero_rtt_cache().insert(origin, settings);
        "Looks up a pooled [`QuinnH3Connection`] by [`MuxConnId`] in O(1), returning `None` if removed or evicted."
            => get_conn(s, id: MuxConnId) -> Option<QuinnH3Connection> = lock_mutex(&s.inner).pool.mux_conn(id).cloned();
        "Ingests an RFC 7838 `Alt-Svc` header value for `origin`."
            => record_alt_svc(s, origin: &OriginKey, raw_header: &[u8]) -> Result<(), AltSvcError> = s.with_pool_now(|g, now| g.alt_svc.ingest_header(origin, raw_header, now));
        "Records a QUIC/H3 dial failure for an `Alt-Svc` target, applying exponential backoff and returning the cooldown timestamp."
            => report_alt_svc_failure(s, origin: &OriginKey, failed_key: &PoolKey) -> u64 = s.with_pool_now(|g, now| g.pool.report_alt_svc_failure(origin, failed_key, &mut g.alt_svc, now));
        "Finds a live, non-draining HTTPS multiplexed connection coalesced for `key` via RFC 9412 `ORIGIN`, enforcing explicit SNI compatibility."
            => find_coalesced_mux(s, key: &PoolKey) -> Option<MuxConnId> = {
                let g = lock_mutex(&s.inner);
                let id = g.pool.find_coalesced_mux(key)?;
                let conn = g.pool.mux_conn(id)?;
                matches!(QuinnH3PoolInner::conn_liveness(conn), MuxLiveness::Alive).then_some(id)
            };
        "Releases one active stream slot on multiplexed connection `id`, dropping any drained connection outside the pool lock."
            => release_stream(s, id: MuxConnId) -> () = drop(s.with_pool_now(|g, now| g.release_stream(id, now)));
        "Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active."
            => mark_goaway(s, id: MuxConnId) -> Option<QuinnH3Connection> = lock_mutex(&s.inner).pool.mark_mux_goaway(id);
        "Removes multiplexed connection `id` from the pool and returns it if present."
            => remove_mux_conn(s, id: MuxConnId) -> Option<QuinnH3Connection> = lock_mutex(&s.inner).pool.remove_mux_conn(id);
        "Updates the advertised maximum concurrent streams limit for pooled multiplexed connection `id`."
            => update_mux_max_streams(s, id: MuxConnId, max_streams: usize) -> bool = lock_mutex(&s.inner).pool.update_mux_max_streams(id, max_streams);
        "Transitions the pool into graceful draining mode, returning all immediately idle connections."
            => start_drain(s) -> Vec<QuinnH3Connection> = {
                let (drained, wakers) = {
                    let mut g = lock_mutex(&s.inner);
                    g.draining = true;
                    g.pool.start_drain_taking_wakers()
                };
                wakers.into_iter().for_each(core::task::Waker::wake);
                drained
            };
        "Returns `true` when the pool is draining and has no remaining active, idle, or in-flight connections."
            => is_drained(s) -> bool = lock_mutex(&s.inner).pool.is_drained();
        "Evicts expired idle connections and returns them for clean closure."
            => evict_expired(s) -> Vec<QuinnH3Connection> = s.with_pool_now(|g, now| g.pool.evict_expired(now));
        "Returns a snapshot of multiplexed connection pool statistics."
            => mux_stats(s) -> MuxPoolStats = lock_mutex(&s.inner).pool.mux_stats();
        "Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing while enforcing QUIC/GOAWAY liveness and explicit SNI isolation."
            => select_target(s, base_key: &PoolKey, preferred_protocols: &[&[u8]]) -> Result<AltSvcPoolDecision, PoolError> = {
                let mut dropped = Vec::new();
                let res = s.with_pool_now(|g, now| {
                    let max_tries = g.pool.mux_stats().mux_connections.saturating_add(2);
                    for _ in 0..max_tries {
                        let decision = g.pool.select_and_acquire_mux(base_key, &g.alt_svc, preferred_protocols, now)?;
                        let conn_id = match &decision {
                            AltSvcPoolDecision::OriginNeedNew { target_key } | AltSvcPoolDecision::AltSvcNeedNew { target_key, .. } => {
                                g.pool.discard_mux_dial(target_key);
                                return Ok(decision);
                            }
                            AltSvcPoolDecision::Coalesced { id, .. } | AltSvcPoolDecision::OriginReused { id, .. } | AltSvcPoolDecision::AltSvcReused { id, .. } => *id,
                        };
                        match g.pool.mux_conn(conn_id).map(QuinnH3PoolInner::conn_liveness) {
                            Some(MuxLiveness::Alive) | None => return Ok(decision),
                            Some(MuxLiveness::Dead) => {
                                dropped.extend(g.release_stream(conn_id, now));
                                dropped.extend(g.pool.remove_mux_conn(conn_id));
                            }
                            Some(MuxLiveness::Draining) => {
                                dropped.extend(g.release_stream(conn_id, now));
                                dropped.extend(g.pool.mark_mux_goaway(conn_id));
                            }
                        }
                    }
                    Ok(AltSvcPoolDecision::OriginNeedNew { target_key: base_key.clone() })
                });
                drop(dropped);
                res
            };
    }
    #[doc(hidden)]
    pub fn debug_tracked_conn_count(&self) -> usize {
        self.mux_stats().mux_connections
    }
    /// Acquires a stream slot on an alive, non-GOAWAY pooled [`QuinnH3Connection`] for `key`, or coalesces concurrent
    /// callers behind a singleflight async dial with O(1) wakeup and cancellation cleanup.
    pub async fn acquire_or_dial<E, F: FnOnce() -> Fut, Fut: core::future::Future<Output = Result<QuinnH3Connection, E>>>(
        &self, key: &PoolKey, max_streams: usize, dial: F,
    ) -> Result<(MuxConnId, QuinnH3Connection), QuinnH3PoolError<E>> {
        let mut joined = false;
        let reused = core::future::poll_fn(|cx| {
            let mut evicted = Vec::new();
            let poll = self.with_pool_now(|g, now| {
                match g.pool.acquire_mux_stream_with_liveness(key, now, |c| QuinnH3PoolInner::conn_liveness(c), &mut evicted) {
                    Ok(MuxAcquireOutcome::Reused { id, .. }) => {
                        if let Some(conn) = g.pool.mux_conn(id).cloned() {
                            return core::task::Poll::Ready(Ok(Some((id, conn))));
                        }
                        if let Some(c) = g.release_stream(id, now) {
                            evicted.push(c);
                        }
                    }
                    Ok(MuxAcquireOutcome::NeedNew) => g.pool.discard_mux_dial(key),
                    Err(PoolError::OriginLimitReached) => {}
                    Err(e) => return core::task::Poll::Ready(Err(e)),
                }
                if joined && g.pool.register_dial_waker_ref(key.as_ref_key(), cx.waker()) {
                    return core::task::Poll::Pending;
                }
                joined = false;
                match g.pool.begin_dial_with_waker(key, cx.waker()) {
                    Ok(DialOutcome::StartDial) => core::task::Poll::Ready(Ok(None)),
                    Ok(DialOutcome::JoinInFlight { .. }) => {
                        joined = true;
                        core::task::Poll::Pending
                    }
                    Err(e) => core::task::Poll::Ready(Err(e)),
                }
            });
            drop(evicted);
            poll
        })
        .await
        .map_err(QuinnH3PoolError::Pool)?;
        if let Some(pair) = reused {
            return Ok(pair);
        }
        let mut guard = H3DialGuard { inner: &self.inner, key, armed: true };
        let conn = dial().await.map_err(QuinnH3PoolError::Dial)?;
        guard.armed = false;
        let (res, wakers, evicted) = self.with_pool_now(|g, now| {
            let conn_clone = conn.clone();
            let (out, wakers) = g.pool.finish_dial_taking_wakers(key, conn, max_streams.max(1), 1, now);
            match out {
                Ok(fin) => (Ok((fin.id, conn_clone)), wakers, fin.evicted_idle),
                Err(returned) => {
                    let err = if g.draining { PoolError::Draining } else { PoolError::OriginLimitReached };
                    (Err(err), wakers, Some(returned))
                }
            }
        });
        wakers.into_iter().for_each(core::task::Waker::wake);
        drop(evicted);
        res.map_err(QuinnH3PoolError::Pool)
    }
    /// Acquires a pooled connection or runs a 0-RTT-capable singleflight dial closure wired to this pool's [`ZeroRttSettingsCache`].
    pub async fn acquire_or_dial_0rtt<E, F: FnOnce(ZeroRttSettingsCache) -> Fut, Fut: core::future::Future<Output = Result<QuinnH3Connection, E>>>(
        &self, key: &PoolKey, max_streams: usize, dial: F,
    ) -> Result<(MuxConnId, QuinnH3Connection), QuinnH3PoolError<E>> {
        let cache = self.zero_rtt_cache();
        self.acquire_or_dial(key, max_streams, move || dial(cache)).await
    }
}
