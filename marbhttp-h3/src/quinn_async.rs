//! Opt-in async [`quinn`] transport adapter wrapping [`quinn::Connection`] to drive [`H3Connection`].
//! Enabled via the `quinn` Cargo feature (default builds remain `#![no_std]` + `alloc` with zero third-party deps).
use crate::{
    conn::{H3Config, H3Connection, H3Event, H3Role, PeerSettings},
    conn_state::{CursorBuf, WtFcMetric},
    error::{H3Error, H3ErrorCode},
    frame::{
        encode_h3_datagram, encode_webtransport_bidi_header, encode_webtransport_uni_header, h3_max_datagram_payload_size, Capsule, H3FrameHeader, H3FrameHeaderBuf, H3FrameType, H3Priority, UniStreamType,
        BIDI_STREAM_WEBTRANSPORT, WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE,
    },
    masque::{
        connect_ip_request_headers, connect_udp_request_headers, decode_ip_capsule_raw, decode_masque_datagram, encode_address_assign, encode_address_request, encode_h3_masque_datagram, encode_route_advertisement,
        masque_max_datagram_payload_size, masque_response_headers, AssignedAddress, ConnectIpSession, IpAddressRange, IpCapsule, RequestedAddress, CAPSULE_TYPE_ADDRESS_ASSIGN, CAPSULE_TYPE_ADDRESS_REQUEST,
        CAPSULE_TYPE_ROUTE_ADVERTISEMENT,
    },
    qlog::H3ConnectionStats,
    quic::{ConnectionCloseFrame, QuicPacketHeader, QUIC_VERSION_1},
    varint::{decode_varint, varint_len, MAX_VARINT},
    EarlyDataDecision, EarlyDataPolicy, EarlyDataRequest, SliceSink, TOO_EARLY_H2_H3_HEADERS,
};
use alloc::{
    collections::VecDeque,
    string::String,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use bytes::Bytes;
use core::fmt;
use core::ops::ControlFlow;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use marbhttp_header_secure::{
    altsvc::{AltSvcCache, AltSvcCacheConfig, AltSvcError, OriginKey},
    binary_http::StageBuf,
    pool::{AltSvcPoolDecision, ConnectionPool, DialOutcome, MuxAcquireOutcome, MuxConnId, MuxPoolStats, PoolConfig, PoolError, PoolKey},
    ByteSink,
};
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
    (@priv_amut $($fn:ident($s:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty = $body:expr;)*) => {
        $(async fn $fn(&mut self $(, $arg: $ty)*) -> $ret { let $s = self; $body })*
    };
    (@priv_aref $($fn:ident($s:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty = $body:expr;)*) => {
        $(async fn $fn(&self $(, $arg: $ty)*) -> $ret { let $s = self; $body })*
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
            => has_credentials(s) -> bool = s.headers.iter().any(|(name, _)| {
                name.eq_ignore_ascii_case(b"authorization") || name.eq_ignore_ascii_case(b"proxy-authorization") || name.eq_ignore_ascii_case(b"cookie")
            });
        "Builds an RFC 8470 [`EarlyDataRequest`] view over these decoded request headers."
            => early_data_request(s, received_in_early_data: bool) -> EarlyDataRequest<'_> = {
                let (has_early, has_creds) = crate::quic::scan_early_data_and_credentials(s.headers.iter());
                EarlyDataRequest::new(s.method(), s.path())
                    .with_received_in_early_data(received_in_early_data)
                    .with_has_early_data_header(has_early)
                    .with_has_credentials(has_creds)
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
async fn wt_write_arc(shared: &QuinnH3Shared, session_id: u64, send: &AsyncMutex<quinn::SendStream>, mut data: &[u8], wait_fc: bool, on_write_err: impl FnOnce()) -> Result<(), QuinnH3Error> {
    let mut guard = send.lock().await;
    let res: Result<(), QuinnH3Error> = async {
        if !wait_fc && !data.is_empty() {
            shared.lock_h3().check_wt_peer_fc(session_id, WtFcMetric::Data, data.len() as u64)?;
        }
        while !data.is_empty() {
            let chunk_len = if !wait_fc {
                data.len()
            } else {
                shared
                    .wait_wt_peer_fc(session_id, WtFcMetric::Data, |h3| {
                        let avail = h3.wt_peer_available_fc(session_id, WtFcMetric::Data);
                        ret_if!(avail == Some(0), None);
                        Some(Ok(avail.map_or(data.len(), |a| data.len().min(usize::try_from(a).unwrap_or(usize::MAX)))))
                    })
                    .await?
            };
            let written = guard.write(&data[..chunk_len]).await?;
            bail_if!(written == 0, QuinnH3Error::ClosedStream);
            shared.lock_h3().record_wt_peer_fc(session_id, WtFcMetric::Data, written as u64);
            data = &data[written..];
        }
        Ok(())
    }
    .await;
    drop(guard);
    if matches!(res, Err(QuinnH3Error::Write(_))) {
        on_write_err();
    }
    res
}
async fn wt_read_arc(shared: &QuinnH3Shared, session_id: u64, buf: &mut CursorBuf, recv: &AsyncMutex<quinn::RecvStream>, dst: &mut [u8], on_done: impl FnOnce()) -> Result<Option<usize>, QuinnH3Error> {
    ret_if!(dst.is_empty(), Ok(Some(0)));
    let mut guard = recv.lock().await;
    let n = if !buf.is_empty() {
        let n = buf.len().min(dst.len());
        dst[..n].copy_from_slice(&buf.as_slice()[..n]);
        buf.consume(n);
        n
    } else {
        match guard.read(dst).await {
            Ok(Some(n)) => n,
            res => {
                drop(guard);
                on_done();
                return res.map(|_| None).map_err(QuinnH3Error::Read);
            }
        }
    };
    let replenish = {
        let mut h3 = shared.lock_h3();
        if let Err(err) = h3.record_wt_local_data(session_id, n) {
            let _ = guard.stop(QuinnH3Shared::varint(err.h3_error_code().as_u64()));
            drop(h3);
            drop(guard);
            on_done();
            return Err(QuinnH3Error::H3(err));
        }
        h3.maybe_replenish_wt_local(session_id, WtFcMetric::Data)
    };
    drop(guard);
    shared.maybe_queue_wt_fc(session_id, WtFcMetric::Data, replenish);
    Ok(Some(n))
}
fn release_wt_uni(shared: &QuinnH3Shared, stream_id: u64, session_id: u64, is_recv: bool, released: &mut bool) {
    ret_if!(*released);
    *released = true;
    shared.unregister_wt_child(stream_id);
    let next_uni = {
        let mut h3 = shared.lock_h3();
        if is_recv {
            let _ = h3.close_uni_stream(stream_id);
        }
        h3.release_uni_stream_state(stream_id);
        is_recv.then(|| h3.maybe_replenish_wt_local(session_id, WtFcMetric::Uni)).flatten()
    };
    shared.maybe_queue_wt_fc(session_id, WtFcMetric::Uni, next_uni);
}
quinn_fwd!(@wt_struct "Incoming peer-initiated WebTransport unidirectional stream associated with a validated session."
    => QuinnH3WebTransportUniStream, release_state, buf: buf { recv: Arc<AsyncMutex<quinn::RecvStream>>, buf: CursorBuf, released: bool, });
quinn_fwd!(@wt_recv QuinnH3WebTransportUniStream, release_state);
impl QuinnH3WebTransportUniStream {
    fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, recv: quinn::RecvStream, buf: CursorBuf) -> Self {
        let recv = Arc::new(AsyncMutex::new(recv));
        shared.register_wt_child(stream_id, None, Some(&recv));
        Self { shared, stream_id, session_id, recv, buf, released: false }
    }
    quinn_fwd!(@priv_mut release_state(s) = release_wt_uni(&s.shared, s.stream_id, s.session_id, true, &mut s.released););
}
quinn_fwd!(@wt_struct "Locally opened outbound WebTransport unidirectional stream associated with a validated session."
    => QuinnH3WebTransportUniSendStream, release_state { send: Arc<AsyncMutex<quinn::SendStream>>, released: bool, });
quinn_fwd!(@wt_send QuinnH3WebTransportUniSendStream, release_state);
impl QuinnH3WebTransportUniSendStream {
    fn new(shared: Arc<QuinnH3Shared>, stream_id: u64, session_id: u64, send: quinn::SendStream) -> Self {
        let send = Arc::new(AsyncMutex::new(send));
        shared.register_wt_child(stream_id, Some(&send), None);
        Self { shared, stream_id, session_id, send, released: false }
    }
    quinn_fwd!(@priv_mut release_state(s) = release_wt_uni(&s.shared, s.stream_id, s.session_id, false, &mut s.released););
}
fn finish_wt_bidi_half(shared: &QuinnH3Shared, stream_id: u64, session_id: u64, flags: &AtomicU8, is_out: bool) {
    let bit = if is_out { STREAM_FLAG_SEND_DONE } else { STREAM_FLAG_RECV_DONE };
    let prev = flags.fetch_or(bit, Ordering::AcqRel);
    ret_if!((prev & bit) != 0);
    let cleanup =
        (prev | bit) & (STREAM_FLAG_SEND_DONE | STREAM_FLAG_RECV_DONE) == (STREAM_FLAG_SEND_DONE | STREAM_FLAG_RECV_DONE) && (flags.fetch_or(STREAM_FLAG_CLEANED_UP, Ordering::AcqRel) & STREAM_FLAG_CLEANED_UP) == 0;
    // Acquire `wt_demux` outside `h3` lock to maintain strict lock order (`wt_demux` -> `h3`) and prevent AB-BA deadlocks.
    if cleanup {
        shared.unregister_wt_child(stream_id);
    }
    let next_bidi = {
        let mut h3 = shared.lock_h3();
        h3.mark_wt_bidi_fin(stream_id, is_out);
        if cleanup {
            h3.release_wt_bidi_stream(stream_id);
            let is_peer = (stream_id & 0x01) == u64::from(h3.role() == H3Role::Client);
            is_peer.then(|| h3.maybe_replenish_wt_local(session_id, WtFcMetric::Bidi)).flatten()
        } else {
            None
        }
    };
    shared.maybe_queue_wt_fc(session_id, WtFcMetric::Bidi, next_bidi);
}
quinn_fwd!(@wt_struct "Send half of a split [`QuinnH3WebTransportBidiStream`]." => QuinnH3WebTransportBidiSendStream, release_send { send: Arc<AsyncMutex<quinn::SendStream>>, flags: Arc<AtomicU8>, });
quinn_fwd!(@wt_send QuinnH3WebTransportBidiSendStream, release_send);
impl QuinnH3WebTransportBidiSendStream {
    quinn_fwd!(@priv_mut release_send(s) = finish_wt_bidi_half(&s.shared, s.stream_id, s.session_id, &s.flags, true););
}
quinn_fwd!(@wt_struct "Receive half of a split [`QuinnH3WebTransportBidiStream`]."
    => QuinnH3WebTransportBidiRecvStream, release_recv, buf: buf { recv: Arc<AsyncMutex<quinn::RecvStream>>, buf: CursorBuf, flags: Arc<AtomicU8>, });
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
    #[doc = "Splits this bidirectional WebTransport stream into independent send and receive halves."]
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
#[derive(Default)]
struct CriticalSendStream {
    stream: Option<quinn::SendStream>,
    pending: Vec<u8>,
    pending_off: usize,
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
#[derive(Clone, Copy)]
enum PendingCapsuleCommit {
    Close,
    Drain,
    WtMax(WtFcMetric, u64),
}
impl PendingCapsuleCommit {
    fn from_capsule(capsule: &Capsule<'_>) -> Option<Self> {
        match *capsule {
            Capsule::CloseWebTransportSession { .. } => Some(Self::Close),
            Capsule::DrainWebTransportSession => Some(Self::Drain),
            Capsule::WtMaxData { max_data } => Some(Self::WtMax(WtFcMetric::Data, max_data)),
            Capsule::WtMaxStreamsBidi { max_streams } => Some(Self::WtMax(WtFcMetric::Bidi, max_streams)),
            Capsule::WtMaxStreamsUni { max_streams } => Some(Self::WtMax(WtFcMetric::Uni, max_streams)),
            _ => None,
        }
    }
    fn commit(self, shared: &QuinnH3Shared, stream_id: u64) {
        let cap = match self {
            Self::Close => Capsule::CloseWebTransportSession { error_code: 0, message: &[] },
            Self::Drain => Capsule::DrainWebTransportSession,
            Self::WtMax(m, v) => wt_fc_capsule(false, m, v),
        };
        if shared.lock_h3().commit_outbound_capsule(stream_id, &cap) {
            shared.close_wt_session_queues(stream_id);
        }
    }
}
struct RequestSendState {
    stream: quinn::SendStream,
    pending_capsule: Vec<u8>,
    pending_capsule_off: usize,
    pending_commit: Option<PendingCapsuleCommit>,
}
impl RequestSendState {
    quinn_fwd!(@priv_fn new(stream: quinn::SendStream) -> Self = Self { stream, pending_capsule: Vec::new(), pending_capsule_off: 0, pending_commit: None };);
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
quinn_fwd!(@drop QpackEncoderExitGuard<'_>, s => s.0.close_qpack_unblock(););
const STREAM_FLAG_SEND_DONE: u8 = 1 << 0;
const STREAM_FLAG_RECV_DONE: u8 = 1 << 1;
const STREAM_FLAG_CLEANED_UP: u8 = 1 << 2;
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
    queued: bool,
}
impl<T> WtSessionQueue<T> {
    quinn_fwd!(@priv_fn new(cap: usize) -> Self = { let (tx, rx) = mpsc::channel(cap); Self { tx, rx: Arc::new(AsyncMutex::new(rx)), queued: false } };);
}
struct WtChildHandle {
    send: Option<Weak<AsyncMutex<quinn::SendStream>>>,
    recv: Option<Weak<AsyncMutex<quinn::RecvStream>>>,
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
    match arc.try_lock() {
        Ok(mut guard) => f(&mut guard).map_err(QuinnH3Error::from),
        Err(_) => Err(QuinnH3Error::H3(H3Error::Incomplete)),
    }
}
fn try_or_spawn_best_effort<T: Send + 'static>(arc: &Arc<AsyncMutex<T>>, f: impl FnOnce(&mut T) -> Result<(), quinn::ClosedStream> + Send + 'static) {
    match arc.try_lock() {
        Ok(mut guard) => {
            let _ = f(&mut guard);
        }
        Err(_) => {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let a = Arc::clone(arc);
                handle.spawn(async move {
                    let _ = f(&mut *a.lock().await);
                });
            }
        }
    }
}
quinn_fwd! {
    @priv_fn finish_send_arc(send: &Arc<AsyncMutex<quinn::SendStream>>) -> Result<(), QuinnH3Error> = try_lock_or_err(send, quinn::SendStream::finish);
    reset_send_arc(send: &Arc<AsyncMutex<quinn::SendStream>>, raw: quinn::VarInt) -> Result<(), QuinnH3Error> = try_lock_or_err(send, move |s| s.reset(raw));
    stop_recv_arc(recv: &Arc<AsyncMutex<quinn::RecvStream>>, raw: quinn::VarInt) -> Result<(), QuinnH3Error> = try_lock_or_err(recv, move |r| r.stop(raw));
    reset_send_arc_best_effort(send: &Arc<AsyncMutex<quinn::SendStream>>, raw: quinn::VarInt) = try_or_spawn_best_effort(send, move |s| s.reset(raw));
    stop_recv_arc_best_effort(recv: &Arc<AsyncMutex<quinn::RecvStream>>, raw: quinn::VarInt) = try_or_spawn_best_effort(recv, move |r| r.stop(raw));
}
#[derive(Default)]
struct WtSessionDemux {
    uni: HashMap<u64, WtSessionQueue<QuinnH3WebTransportUniStream>>,
    bidi: HashMap<u64, WtSessionQueue<QuinnH3WebTransportBidiStream>>,
    dgrams: HashMap<u64, WtSessionQueue<Bytes>>,
    uni_ready: VecDeque<u64>,
    bidi_ready: VecDeque<u64>,
    dgram_ready: VecDeque<u64>,
    active_children: HashMap<u64, WtChildHandle>,
    masque_tunnels: HashMap<u64, mpsc::Sender<(u64, Bytes)>>,
    wt_fc_pending: HashMap<u64, WtFcPending>,
    wt_cap: usize,
    max_sessions: usize,
    closed: bool,
}
impl WtSessionDemux {
    quinn_fwd!(@priv_fn new(wt_cap: usize, max_sessions: usize) -> Self = Self { wt_cap, max_sessions: max_sessions.max(1), ..Self::default() };);
    fn get_or_create<'a, T>(map: &'a mut HashMap<u64, WtSessionQueue<T>>, session_id: u64, cap: usize, max_sessions: usize, h3: &Mutex<H3Connection>) -> Option<&'a mut WtSessionQueue<T>> {
        if !map.contains_key(&session_id) && map.len() >= max_sessions {
            let h3 = lock_mutex(h3);
            map.retain(|&sid, q| q.tx.capacity() < q.tx.max_capacity() || (!q.tx.is_closed() && !h3.is_webtransport_session_closed(sid)));
            ret_if!(map.len() >= max_sessions, None);
        }
        Some(map.entry(session_id).or_insert_with(|| WtSessionQueue::new(cap)))
    }
}
type ZeroRttCacheState = (HashMap<String, (PeerSettings, u64)>, VecDeque<(String, u64)>, usize, u64);
/// Bounded origin-keyed cache of remembered RFC 9114 §7.2.4.2 0-RTT [`PeerSettings`] for [`QuinnH3Connection`].
#[derive(Clone, Debug)]
pub struct ZeroRttSettingsCache {
    inner: Arc<Mutex<ZeroRttCacheState>>,
}
impl Default for ZeroRttSettingsCache {
    fn default() -> Self {
        Self::new(256)
    }
}
impl ZeroRttSettingsCache {
    quinn_fwd! {
        @fn "Creates a bounded origin-keyed 0-RTT [`PeerSettings`] cache holding at most `max_origins.max(1)` entries."
            => new(max_origins: usize) -> Self = Self { inner: Arc::new(Mutex::new((HashMap::new(), VecDeque::new(), max_origins.max(1), 0))) };
    }
    quinn_fwd! {
        @ref "Looks up remembered [`PeerSettings`] for `origin`." => get(s, origin: &str) -> Option<PeerSettings> = lock_mutex(&s.inner).0.get(origin).map(|v| v.0);
        "Returns the number of cached origins." => len(s) -> usize = lock_mutex(&s.inner).0.len();
        "Returns `true` if no origins are cached." => is_empty(s) -> bool = s.len() == 0;
        "Clears all cached origins." => clear(s) -> () = { let mut g = lock_mutex(&s.inner); g.0.clear(); g.1.clear(); };
        "Removes and returns remembered [`PeerSettings`] for `origin`, if present."
            => remove(s, origin: &str) -> Option<PeerSettings> = lock_mutex(&s.inner).0.remove(origin).map(|v| v.0);
    }
    /// Stores or updates remembered [`PeerSettings`] for `origin`, evicting the oldest origin if at capacity.
    pub fn insert(&self, origin: impl Into<String>, settings: PeerSettings) {
        let key = origin.into();
        let mut g = lock_mutex(&self.inner);
        let (map, queue, cap, counter) = &mut *g;
        let cap = *cap;
        if let Some(slot) = map.get_mut(&key) {
            slot.0 = settings;
            return;
        }
        while map.len() >= cap {
            let Some((ev, seq)) = queue.pop_front() else {
                map.clear();
                break;
            };
            if map.get(&ev).is_some_and(|v| v.1 == seq) {
                map.remove(&ev);
            }
        }
        if queue.len() > cap.saturating_mul(2) {
            queue.retain(|(k, seq)| map.get(k).is_some_and(|v| v.1 == *seq));
        }
        *counter = counter.wrapping_add(1);
        queue.push_back((key.clone(), *counter));
        map.insert(key, (settings, *counter));
    }
}
struct QuinnH3Shared {
    quic: quinn::Connection,
    h3: Mutex<H3Connection>,
    role: H3Role,
    max_frame_payload_size: usize,
    local_enable_webtransport: bool,
    local_control: AsyncMutex<CriticalSendStream>,
    local_qpack_encoder: AsyncMutex<CriticalSendStream>,
    local_qpack_decoder: AsyncMutex<CriticalSendStream>,
    qpack_encoder_pending: AtomicBool,
    qpack_decoder_pending: AtomicBool,
    local_critical_opened: AtomicBool,
    zero_rtt_reopen_state: AtomicU8,
    qpack_unblock: Mutex<QpackUnblockState>,
    wt_demux: Mutex<WtSessionDemux>,
    wt_uni_any_notify: Notify,
    wt_bidi_any_notify: Notify,
    wt_dgram_any_notify: Notify,
    bidi_demux_started: AtomicBool,
    dgram_demux_started: AtomicBool,
    dgram_demux_done: Notify,
    h3_bidi_tx: mpsc::Sender<QuinnH3BidiStream>,
    h3_bidi_rx: AsyncMutex<mpsc::Receiver<QuinnH3BidiStream>>,
    wt_max_data_notify: Notify,
    wt_peer_fc_notify: Notify,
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
    }
    quinn_fwd! {
        @priv_ref
        lock_h3(s) -> MutexGuard<'_, H3Connection> = lock_mutex(&s.h3);
        lock_unblock(s) -> MutexGuard<'_, QpackUnblockState> = lock_mutex(&s.qpack_unblock);
        lock_demux(s) -> MutexGuard<'_, WtSessionDemux> = lock_mutex(&s.wt_demux);
        register_wt_child(s, stream_id: u64, send: Option<&Arc<AsyncMutex<quinn::SendStream>>>, recv: Option<&Arc<AsyncMutex<quinn::RecvStream>>>)
            = { s.lock_demux().active_children.insert(stream_id, WtChildHandle { send: send.map(Arc::downgrade), recv: recv.map(Arc::downgrade) }); };
        unregister_wt_child(s, stream_id: u64) = { s.lock_demux().active_children.remove(&stream_id); };
        enqueue_wt_uni(s, wt_stream: QuinnH3WebTransportUniStream) = s.enqueue_wt_stream(wt_stream.session_id, wt_stream, |d| (&mut d.uni, &mut d.uni_ready), &s.wt_uni_any_notify, Self::reject_wt_uni);
        enqueue_wt_bidi(s, wt_stream: QuinnH3WebTransportBidiStream) = s.enqueue_wt_stream(wt_stream.session_id(), wt_stream, |d| (&mut d.bidi, &mut d.bidi_ready), &s.wt_bidi_any_notify, Self::reject_wt_bidi);
        enqueue_wt_datagram(s, session_id: u64, payload: Bytes) = s.enqueue_wt_stream(session_id, payload, |d| (&mut d.dgrams, &mut d.dgram_ready), &s.wt_dgram_any_notify, |_, _| {});
        remove_unblock_stream(s, stream_id: u64) = { s.lock_unblock().entries.remove(&stream_id); };
        maybe_queue_wt_fc(s, session_id: u64, metric: WtFcMetric, val: Option<u64>) = if let Some(v) = val { s.queue_wt_fc(session_id, false, false, metric, v); };
        maybe_queue_wt_blocked(s, session_id: u64, metric: WtFcMetric, limit: Option<u64>) = if let Some(l) = limit { s.queue_wt_fc(session_id, true, false, metric, l); };
        requeue_wt_fc(s, session_id: u64, is_blocked: bool, metric: WtFcMetric, val: u64) = if s.lock_h3().is_webtransport_session(session_id) { s.queue_wt_fc(session_id, is_blocked, true, metric, val); };
        close_with_h3_code(s, code: H3ErrorCode, reason: &[u8]) = {
            s.quic.close(Self::varint(code.as_u64()), reason);
            s.lock_h3().lifecycle_mut().on_connection_close(&ConnectionCloseFrame::Application { error_code: code.as_u64(), reason });
            s.close_all_wt_queues();
            s.peer_settings_notify.notify_waiters();
            s.active_request_notify.notify_waiters();
        };
        notify_all_wt(s) = for n in [&s.wt_uni_any_notify, &s.wt_bidi_any_notify, &s.wt_dgram_any_notify, &s.wt_peer_fc_notify, &s.wt_max_data_notify, &s.wt_session_notify] { n.notify_waiters(); };
    }
    fn drain_aborted_wt_children(&self) {
        let mut aborted = Vec::new();
        self.lock_h3().take_aborted_wt_children(&mut aborted);
        ret_if!(aborted.is_empty());
        let handles: Vec<(bool, bool, WtChildHandle)> = {
            let mut demux = self.lock_demux();
            aborted.into_iter().filter_map(|(sid, is_uni, is_local)| demux.active_children.remove(&sid).map(|h| (is_uni, is_local, h))).collect()
        };
        let gone = Self::varint(WT_SESSION_GONE);
        for (is_uni, is_local, handle) in handles {
            if let Some(send) = (!is_uni || is_local).then_some(handle.send).flatten().and_then(|w| w.upgrade()) {
                reset_send_arc_best_effort(&send, gone);
            }
            if let Some(recv) = (!is_uni || !is_local).then_some(handle.recv).flatten().and_then(|w| w.upgrade()) {
                stop_recv_arc_best_effort(&recv, gone);
            }
        }
    }
    fn enqueue_wt_stream<T>(
        &self, session_id: u64, stream: T, map_fn: impl FnOnce(&mut WtSessionDemux) -> (&mut HashMap<u64, WtSessionQueue<T>>, &mut VecDeque<u64>), notify: &Notify, on_reject: impl FnOnce(T, quinn::VarInt),
    ) {
        let send_res = (|| {
            let mut demux = self.lock_demux();
            ret_if!(demux.closed, Err(mpsc::error::TrySendError::Closed(stream)));
            let (cap, max_sessions) = (demux.wt_cap, demux.max_sessions);
            let (map, ready) = map_fn(&mut demux);
            let Some(q) = WtSessionDemux::get_or_create(map, session_id, cap, max_sessions, &self.h3) else { return Err(mpsc::error::TrySendError::Full(stream)) };
            let res = q.tx.try_send(stream);
            if res.is_ok() && !q.queued {
                q.queued = true;
                ready.push_back(session_id);
            }
            res
        })();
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
    fn close_wt_session_queues(&self, session_id: u64) {
        self.drain_aborted_wt_children();
        let (uni_q, bidi_q) = {
            let mut demux = self.lock_demux();
            demux.wt_fc_pending.remove(&session_id);
            let _ = demux.dgrams.remove(&session_id);
            (demux.uni.remove(&session_id), demux.bidi.remove(&session_id))
        };
        let code = Self::varint(WT_SESSION_GONE);
        Self::drain_wt_queue(uni_q, code, Self::reject_wt_uni);
        Self::drain_wt_queue(bidi_q, code, Self::reject_wt_bidi);
        self.notify_all_wt();
    }
    fn close_all_wt_queues(&self) {
        self.drain_aborted_wt_children();
        let old = {
            let mut demux = self.lock_demux();
            let replacement = WtSessionDemux { closed: true, ..WtSessionDemux::new(demux.wt_cap, demux.max_sessions) };
            core::mem::replace(&mut *demux, replacement)
        };
        let code = Self::varint(WT_SESSION_GONE);
        for (_, q) in old.uni {
            Self::drain_wt_queue(Some(q), code, Self::reject_wt_uni);
        }
        for (_, q) in old.bidi {
            Self::drain_wt_queue(Some(q), code, Self::reject_wt_bidi);
        }
        self.notify_all_wt();
    }
    quinn_fwd! {
        @priv_ref
        propagate_conn_error(s, err: H3Error) -> QuinnH3Error = { if err.is_connection_error() { s.close_with_h3_code(err.h3_error_code(), b"HTTP/3 protocol error"); } QuinnH3Error::H3(err) };
    }
    fn queue_wt_fc(&self, session_id: u64, is_blocked: bool, force: bool, metric: WtFcMetric, val: u64) {
        let updated = {
            let mut demux = self.lock_demux();
            ret_if!(demux.closed || !self.lock_h3().is_webtransport_session(session_id));
            let (idx, entry) = (wt_fc_idx(metric), demux.wt_fc_pending.entry(session_id).or_default());
            let (upd, slot) = if is_blocked {
                if force {
                    entry.last_blocked_sent[idx] = None;
                }
                (force || (entry.last_blocked_sent[idx] != Some(val) && entry.blocked_caps[idx] != Some(val)), &mut entry.blocked_caps[idx])
            } else {
                (entry.max_caps[idx].is_none_or(|cur| val > cur), &mut entry.max_caps[idx])
            };
            if upd {
                *slot = Some(val);
            }
            upd
        };
        if updated {
            self.wt_max_data_notify.notify_waiters();
        }
    }
    fn take_next_wt_fc(&self, session_id: u64) -> Option<(bool, WtFcMetric, u64)> {
        let mut demux = self.lock_demux();
        let entry = demux.wt_fc_pending.get_mut(&session_id)?;
        WT_FC_METRICS.into_iter().enumerate().find_map(|(i, m)| entry.max_caps[i].take().map(|v| (false, m, v))).or_else(|| {
            WT_FC_METRICS.into_iter().enumerate().find_map(|(i, m)| {
                let v = entry.blocked_caps[i].take()?;
                entry.last_blocked_sent[i] = Some(v);
                Some((true, m, v))
            })
        })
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
    async fn bind_wt_stream_with_wait(&self, stream_id: u64, session_id: u64, is_uni: bool) -> Result<(), H3Error> {
        let deadline = tokio::time::Instant::now() + UNI_TYPE_READ_TIMEOUT;
        loop {
            let notified = self.wt_session_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut h3 = self.lock_h3();
                let r = if is_uni { h3.bind_webtransport_uni_session(stream_id, session_id) } else { h3.bind_webtransport_bidi_session(stream_id, session_id) };
                ret_if!(!(matches!(r, Err(H3Error::IdError)) && (session_id & 0x03) == 0 && h3.local_enable_webtransport() && !h3.is_webtransport_session_closed(session_id)), r);
            }
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep_until(deadline) => return Err(H3Error::IdError),
                _ = self.quic.closed() => return Err(H3Error::IdError),
            }
        }
    }
    quinn_fwd! {
        @priv_ref
        has_pending_qpack_decoder_bytes(s) -> bool = s.qpack_decoder_pending.load(Ordering::Acquire) || s.lock_h3().has_decoder_stream_bytes();
    }
    quinn_fwd! {
        @priv_aref
        drain_critical_pending(s, state: &mut CriticalSendStream, reason: &[u8]) -> Result<(), QuinnH3Error> = {
            let Some(stream) = state.stream.as_mut() else { return Ok(()) };
            drain_send_buf(stream, &mut state.pending, &mut state.pending_off).await.map(|_| ()).inspect_err(|_| s.close_with_h3_code(H3ErrorCode::ClosedCriticalStream, reason))
        };
        drain_qpack_encoder_locked(s, guard: &mut CriticalSendStream) -> Result<(), QuinnH3Error> = {
            s.drain_critical_pending(guard, b"QPACK encoder stream write failed").await?;
            if guard.stream.is_some() && guard.pending_off >= guard.pending.len() {
                s.qpack_encoder_pending.store(false, Ordering::Release);
            }
            Ok(())
        };
        flush_qpack_decoder(s) -> Result<(), QuinnH3Error> = {
            let mut guard = s.local_qpack_decoder.lock().await;
            let dec_bytes = s.lock_h3().take_decoder_stream_bytes();
            if !dec_bytes.is_empty() {
                guard.pending.extend_from_slice(&dec_bytes);
                s.qpack_decoder_pending.store(true, Ordering::Release);
            }
            s.drain_critical_pending(&mut guard, b"QPACK decoder stream write failed").await?;
            if guard.stream.is_some() && guard.pending_off >= guard.pending.len() && !s.lock_h3().has_decoder_stream_bytes() {
                s.qpack_decoder_pending.store(false, Ordering::Release);
            }
            Ok(())
        };
    }
    quinn_fwd! { @priv_fn notify_all(notifies: Vec<Arc<Notify>>) = for notify in notifies { notify.notify_one(); }; }
    fn deliver_unblocked_frames(&self, items: Vec<(u64, Result<QuinnH3StreamFrame, H3Error>)>) {
        ret_if!(items.is_empty());
        let mut notifies = Vec::with_capacity(items.len());
        {
            let mut state = self.lock_unblock();
            for (stream_id, item) in items {
                let entry = state.entries.entry(stream_id).or_default();
                entry.queue.push_back(item);
                notifies.push(Arc::clone(&entry.notify));
            }
        }
        Self::notify_all(notifies);
    }
    fn close_qpack_unblock(&self) {
        let notifies: Vec<Arc<Notify>> = {
            let mut state = self.lock_unblock();
            state.closed = true;
            state.entries.values().map(|e| Arc::clone(&e.notify)).collect()
        };
        Self::notify_all(notifies);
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
                bail_if!(state.closed, QuinnH3Error::ClosedStream);
                Arc::clone(&state.entries.entry(stream_id).or_default().notify)
            };
            tokio::select! {
                () = notify.notified() => {}
                conn_err = self.quic.closed() => return Err(QuinnH3Error::Connection(conn_err)),
            }
        }
    }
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
fn snapshot_headers(h3: &H3Connection) -> QuinnH3Headers {
    let sc = h3.header_scratch();
    let src = sc.buffer();
    let hdrs = sc.headers();
    let total: usize = hdrs.iter().map(|h| h.name.len as usize + h.value.len as usize).sum();
    let mut buf = Vec::with_capacity(total);
    let mut spans = Vec::with_capacity(hdrs.len());
    for h in hdrs {
        let ns = buf.len() as u32;
        buf.extend_from_slice(h.name.as_slice(src));
        let ne = buf.len() as u32;
        buf.extend_from_slice(h.value.as_slice(src));
        let ve = buf.len() as u32;
        spans.push((ns, ne, ne, ve));
    }
    QuinnH3Headers { buf, spans }
}
fn owned_request_headers(head: crate::validate::H3RequestHead, h3: &H3Connection, fin: bool) -> QuinnH3RequestHeaders {
    let headers = snapshot_headers(h3);
    let (mut method, mut scheme, mut authority, mut host_fb, mut path, mut protocol) = ((0, 0), (0, 0), None, None, (0, 0), None);
    for &(ns, ne, vs, ve) in &headers.spans {
        match &headers.buf[ns as usize..ne as usize] {
            b":method" => method = (vs, ve),
            b":scheme" => scheme = (vs, ve),
            b":authority" => authority = Some((vs, ve)),
            b"host" if host_fb.is_none() => host_fb = Some((vs, ve)),
            b":path" => path = (vs, ve),
            b":protocol" => protocol = Some((vs, ve)),
            _ => {}
        }
    }
    QuinnH3RequestHeaders { method, scheme, authority: authority.or(host_fb).unwrap_or((0, 0)), path, protocol, content_length: head.content_length, headers, fin }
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
    }
    quinn_fwd! {
        @afn
        "Accepts an incoming server [`quinn::Connecting`] with `0-RTT` early-data support if available, falling back to `1-RTT`."
            => accept_0rtt(connecting: quinn::Connecting, config: H3Config) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> = Self::init_0rtt_inner(connecting, config, H3Role::Server, None).await;
        "Establishes a client [`quinn::Connecting`] with `0-RTT` support if available, falling back to `1-RTT`."
            => connect_0rtt(connecting: quinn::Connecting, config: H3Config) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> = Self::init_0rtt_inner(connecting, config, H3Role::Client, None).await;
    }
    fn validate_conn_alpn(conn: &quinn::Connection, h3: &mut H3Connection, require_hs: bool, confirm: bool) -> Result<(), QuinnH3Error> {
        let hs = (!h3.lifecycle().alpn_h3_negotiated()).then(|| conn.handshake_data()).flatten();
        let alpn = hs.as_deref().and_then(crate::transport::extract_alpn_common);
        if let Err(err) = crate::transport::sync_lifecycle_handshake(h3.lifecycle_mut(), alpn, false, confirm, require_hs) {
            let msg: &[u8] = if matches!(err, H3Error::InvalidAlpn) { b"invalid ALPN" } else { b"handshake error" };
            conn.close(QuinnH3Shared::varint(err.h3_error_code().as_u64()), msg);
            return Err(QuinnH3Error::H3(err));
        }
        Ok(())
    }
    fn from_parts_inner(conn: quinn::Connection, h3: H3Connection, in_0rtt: bool) -> Self {
        let (role, cfg, local_enable_webtransport) = (h3.role(), *h3.config(), h3.local_enable_webtransport());
        let (wt_cap, max_sessions, bidi_cap) = (cfg.wt_max_buffered_streams.clamp(16, 1024), (cfg.max_concurrent_streams as usize).clamp(16, 1024), (cfg.max_concurrent_streams as usize).clamp(64, 1024));
        let (h3_bidi_tx, h3_bidi_rx) = mpsc::channel(bidi_cap);
        let (control_events_tx, control_events_rx) = mpsc::channel(CONTROL_EVENT_CHANNEL_CAP);
        Self {
            shared: Arc::new(QuinnH3Shared {
                quic: conn,
                h3: Mutex::new(h3),
                role,
                max_frame_payload_size: cfg.max_frame_payload_size,
                local_enable_webtransport,
                local_control: AsyncMutex::new(CriticalSendStream::default()),
                local_qpack_encoder: AsyncMutex::new(CriticalSendStream::default()),
                local_qpack_decoder: AsyncMutex::new(CriticalSendStream::default()),
                qpack_encoder_pending: AtomicBool::new(false),
                qpack_decoder_pending: AtomicBool::new(false),
                local_critical_opened: AtomicBool::new(false),
                zero_rtt_reopen_state: AtomicU8::new(ZERO_RTT_STATE_IDLE),
                qpack_unblock: Mutex::new(QpackUnblockState::default()),
                wt_demux: Mutex::new(WtSessionDemux::new(wt_cap, max_sessions)),
                wt_uni_any_notify: Notify::new(),
                wt_bidi_any_notify: Notify::new(),
                wt_dgram_any_notify: Notify::new(),
                bidi_demux_started: AtomicBool::new(false),
                dgram_demux_started: AtomicBool::new(false),
                dgram_demux_done: Notify::new(),
                h3_bidi_tx,
                h3_bidi_rx: AsyncMutex::new(h3_bidi_rx),
                wt_max_data_notify: Notify::new(),
                wt_peer_fc_notify: Notify::new(),
                wt_session_notify: Notify::new(),
                peer_settings_notify: Notify::new(),
                control_events_tx,
                control_events_rx: AsyncMutex::new(control_events_rx),
                active_request_streams: AtomicUsize::new(0),
                active_request_notify: Notify::new(),
                in_0rtt: AtomicBool::new(in_0rtt),
                zero_rtt_cache: Mutex::new(None),
            }),
        }
    }
    /// Wraps a `0-RTT` [`quinn::Connection`] and optionally restores remembered RFC 9114 §7.2.4.2 0-RTT [`PeerSettings`].
    pub fn from_0rtt_with_settings(conn: quinn::Connection, config: H3Config, role: H3Role, seed: u64, remembered: Option<PeerSettings>) -> Result<Self, QuinnH3Error> {
        let mut h3 = H3Connection::with_seed(config.with_role(role), seed);
        Self::validate_conn_alpn(&conn, &mut h3, false, false)?;
        if let Err(err) = h3.lifecycle_mut().on_zero_rtt_packet(&QuicPacketHeader::ZeroRtt { version: QUIC_VERSION_1, dcid: &[], scid: &[], payload_len: 0, pn_len: 1 }) {
            conn.close(QuinnH3Shared::varint(err.h3_error_code().as_u64()), b"0-RTT rejected");
            return Err(QuinnH3Error::H3(err));
        }
        if let Some(settings) = remembered {
            h3.restore_zero_rtt_settings(settings)?;
        }
        Ok(Self::from_parts_inner(conn, h3, true))
    }
    /// Establishes a client [`quinn::Connecting`] with `0-RTT` support using an origin-keyed [`ZeroRttSettingsCache`],
    /// restoring remembered [`PeerSettings`] prior to `1-RTT` `SETTINGS` and updating the cache once `1-RTT` `SETTINGS` is validated.
    pub async fn connect_0rtt_with_cache(connecting: quinn::Connecting, config: H3Config, origin: impl Into<String>, cache: &ZeroRttSettingsCache) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> {
        let origin = origin.into();
        let (h3_conn, accepted) = Self::init_0rtt_inner(connecting, config, H3Role::Client, cache.get(&origin)).await?;
        *lock_mutex(&h3_conn.shared.zero_rtt_cache) = Some((cache.clone(), origin));
        Ok((h3_conn, accepted))
    }
    async fn init_0rtt_inner(connecting: quinn::Connecting, config: H3Config, role: H3Role, remembered: Option<PeerSettings>) -> Result<(Self, Option<quinn::ZeroRttAccepted>), QuinnH3Error> {
        let seed = crate::default_hash_seed();
        match connecting.into_0rtt() {
            Ok((conn, accepted)) => Ok((Self::from_0rtt_with_settings(conn, config, role, seed, remembered)?, Some(accepted))),
            Err(connecting) => Ok((Self::with_seed(connecting.await?, config, role, seed)?, None)),
        }
    }
    /// Completes a `0-RTT` connection once [`quinn::ZeroRttAccepted`] resolves to `accepted`.
    ///
    /// When `accepted` is `true`, validates ALPN and advances to `1-RTT`. When `accepted` is `false` (server rejected `0-RTT` early data and fell back to `1-RTT`), resets local critical stream slots
    /// and QPACK state and reopens the local Control (`SETTINGS`), QPACK encoder, and QPACK decoder streams only if they were previously opened during `0-RTT`.
    pub async fn complete_0rtt(&self, accepted: bool) -> Result<(), QuinnH3Error> {
        ret_if!(accepted, self.confirm_0rtt());
        if self.shared.in_0rtt.swap(false, Ordering::AcqRel) {
            let had_critical = {
                let mut h3 = self.shared.lock_h3();
                Self::validate_conn_alpn(&self.shared.quic, &mut h3, true, true)?;
                h3.reset_local_critical_for_0rtt_rejection();
                self.shared.local_critical_opened.swap(false, Ordering::AcqRel)
            };
            if let Some((cache, origin)) = lock_mutex(&self.shared.zero_rtt_cache).as_ref() {
                cache.remove(origin);
            }
            let next = if had_critical { ZERO_RTT_STATE_RESET_AND_REOPEN } else { ZERO_RTT_STATE_RESET_ONLY };
            self.shared.zero_rtt_reopen_state.store(next, Ordering::Release);
        }
        let reset_state = self.shared.zero_rtt_reopen_state.load(Ordering::Acquire);
        if reset_state == ZERO_RTT_STATE_RESET_ONLY || reset_state == ZERO_RTT_STATE_RESET_AND_REOPEN {
            let mut reopen = reset_state == ZERO_RTT_STATE_RESET_AND_REOPEN;
            let no_err = QuinnH3Shared::varint(H3ErrorCode::NoError.as_u64());
            for slot in [&self.shared.local_control, &self.shared.local_qpack_encoder, &self.shared.local_qpack_decoder] {
                let mut guard = slot.lock().await;
                if let Some(mut s) = guard.stream.take() {
                    reopen = true;
                    self.shared.zero_rtt_reopen_state.store(ZERO_RTT_STATE_RESET_AND_REOPEN, Ordering::Release);
                    let _ = s.reset(no_err);
                }
                *guard = CriticalSendStream::default();
            }
            self.shared.qpack_encoder_pending.store(false, Ordering::Release);
            self.shared.qpack_decoder_pending.store(false, Ordering::Release);
            let next = if reopen { ZERO_RTT_STATE_REOPEN } else { ZERO_RTT_STATE_IDLE };
            self.shared.zero_rtt_reopen_state.store(next, Ordering::Release);
        }
        if self.shared.zero_rtt_reopen_state.load(Ordering::Acquire) == ZERO_RTT_STATE_REOPEN {
            let _ = self.open_control_streams().await?;
            self.shared.zero_rtt_reopen_state.store(ZERO_RTT_STATE_IDLE, Ordering::Release);
        }
        Ok(())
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
            => set_stream_priority(s, stream_id: u64, priority: H3Priority) -> () = s.shared.lock_h3().set_stream_priority(stream_id, priority);
        "Sets the WebTransport `Origin` header validation policy on this connection."
            => set_wt_origin_policy(s, policy: crate::webtransport::H3OriginPolicy) -> () = s.shared.lock_h3().set_wt_origin_policy(policy);
        "Evaluates a decoded [`QuinnH3RequestHeaders`] against an RFC 8470 [`EarlyDataPolicy`]."
            => evaluate_early_data(_s, req: &QuinnH3RequestHeaders, received_in_early_data: bool, policy: &EarlyDataPolicy) -> EarlyDataDecision = req.evaluate_early_data(received_in_early_data, policy);
        "Immediately closes the underlying QUIC connection with an RFC 9114 [`H3ErrorCode`] and reason phrase." => close(s, code: H3ErrorCode, reason: &[u8]) -> () = s.shared.close_with_h3_code(code, reason);
        "Encodes and sends a WebTransport HTTP/3 datagram on active `session_id`."
            => send_webtransport_datagram(s, session_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error>
            = if !s.shared.lock_h3().is_webtransport_session(session_id) { Err(QuinnH3Error::H3(H3Error::IdError)) } else { s.send_datagram(session_id, payload) };
        "Wraps an accepted WebTransport Extended CONNECT stream into a unified [`WebTransportSession`] handle."
            => accept_webtransport_session(s, stream: QuinnH3BidiStream) -> WebTransportSession = QuinnH3WebTransportSession { conn: s.clone(), stream, response: None };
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
            => next_control_event(s) -> Option<QuinnH3ControlEvent> = s.shared.control_events_rx.lock().await.recv().await;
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
            => send_priority_update(s, is_push: bool, element_id: u64, priority_field_value: &[u8]) -> Result<(), QuinnH3Error>
            = s.encode_and_write_control(|h3, buf| h3.encode_priority_update(is_push, element_id, priority_field_value, buf).map(|_| ())).await;
        "Sends an RFC 9412 `ORIGIN` frame on the local Control stream."
            => send_origin(s, origins: &[&[u8]]) -> Result<(), QuinnH3Error> = s.encode_and_write_control(|h3, buf| h3.encode_origin(origins, buf).map(|_| ())).await;
        "Waits for the underlying QUIC connection to close and returns the close reason." => closed(s) -> quinn::ConnectionError = s.shared.quic.closed().await;
        "Receives and decodes the next RFC 9298 / RFC 9484 MASQUE HTTP/3 datagram, returning `(stream_id, context_id, payload)`."
            => recv_masque_datagram(s) -> Result<(u64, u64, Vec<u8>), QuinnH3Error> = { let (sid, raw) = s.recv_datagram_bytes().await?; let (cid, p) = decode_masque_dgram_bytes(raw)?; Ok((sid, cid, p.to_vec())) };
        "Opens a client-initiated MASQUE RFC 9298 `connect-udp` tunnel, awaiting the server `200 OK` response, with per-tunnel datagram demuxing and automatic HTTP Capsule fallback."
            => open_masque_udp_tunnel(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3MasqueTunnel, QuinnH3Error> = s.open_masque_tunnel_inner(false, authority, path).await;
        "Opens a client-initiated MASQUE RFC 9484 `connect-ip` tunnel, awaiting the server `200 OK` response, with per-tunnel datagram demuxing, automatic HTTP Capsule fallback, and stateful [`ConnectIpSession`]."
            => open_masque_ip_tunnel(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3MasqueTunnel, QuinnH3Error> = s.open_masque_tunnel_inner(true, authority, path).await;
        "Opens a client-initiated WebTransport Extended CONNECT session stream, awaits the server's `200 OK` response, and returns a unified [`WebTransportSession`] handle."
            => open_webtransport_session(s, authority: &[u8], path: &[u8]) -> Result<WebTransportSession, QuinnH3Error> = s.open_webtransport_session_with_options(authority, path, None, None).await;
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
    /// Waits until the peer's initial `SETTINGS` frame has been received and applied, returning [`PeerSettings`].
    pub async fn wait_peer_settings(&self) -> Result<PeerSettings, QuinnH3Error> {
        loop {
            let notified = self.shared.peer_settings_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let h3 = self.shared.lock_h3();
                if h3.peer_settings_received() {
                    return Ok(h3.peer_settings());
                }
            }
            tokio::select! {
                () = notified => {}
                err = self.shared.quic.closed() => return Err(QuinnH3Error::Connection(err)),
            }
        }
    }
    /// Performs a coordinated RFC 9114 §5.2 two-phase graceful shutdown: sends Phase-1 `GOAWAY`, waits up to `drain_timeout`
    /// for active request streams to finish, sends Phase-2 final `GOAWAY`, and closes the QUIC connection with `H3_NO_ERROR`.
    pub async fn graceful_shutdown(&self, drain_timeout: Duration) -> Result<(), QuinnH3Error> {
        self.begin_graceful_shutdown().await?;
        let drain = async {
            loop {
                let notified = self.shared.active_request_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.shared.active_request_streams.load(Ordering::Acquire) == 0 {
                    return;
                }
                tokio::select! {
                    () = notified => {}
                    _ = self.shared.quic.closed() => return,
                }
            }
        };
        let _ = tokio::time::timeout(drain_timeout, drain).await;
        if self.shared.quic.close_reason().is_none() {
            self.finish_graceful_shutdown().await?;
        }
        Ok(())
    }
    async fn open_critical_uni(&self, slot: &AsyncMutex<CriticalSendStream>, init: impl FnOnce(&mut Vec<u8>) -> Result<(), H3Error>, extra: Option<Vec<u8>>, reason: &[u8]) -> Result<u64, QuinnH3Error> {
        let mut guard = slot.lock().await;
        let id = if let Some(id) = guard.stream.as_ref().map(|s| u64::from(s.id())) {
            id
        } else {
            let mut hdr = Vec::with_capacity(64);
            init(&mut hdr)?;
            let stream = self.shared.quic.open_uni().await?;
            let id = u64::from(stream.id());
            if guard.pending_off > 0 {
                let off = core::mem::take(&mut guard.pending_off);
                guard.pending.drain(..off);
            }
            let old = core::mem::replace(&mut guard.pending, hdr);
            guard.pending.extend_from_slice(&old);
            guard.stream = Some(stream);
            id
        };
        if let Some(extra) = extra {
            guard.pending.extend_from_slice(&extra);
        }
        self.shared.drain_critical_pending(&mut guard, reason).await?;
        Ok(id)
    }
    /// Opens the local HTTP/3 Control unidirectional stream (sending initial `SETTINGS`) and local QPACK encoder/decoder unidirectional streams, returning the local Control stream ID.
    ///
    /// Calling this method after the local critical streams have already been opened returns the existing local Control stream ID without emitting duplicate RFC 9114 critical streams.
    pub async fn open_control_streams(&self) -> Result<u64, QuinnH3Error> {
        let ctrl_id = {
            let ctrl_guard = self.shared.local_control.lock().await;
            if self.shared.local_critical_opened.load(Ordering::Acquire)
                && let Some(existing) = ctrl_guard.stream.as_ref()
                && ctrl_guard.pending_off >= ctrl_guard.pending.len()
            {
                return Ok(u64::from(existing.id()));
            }
            drop(ctrl_guard);
            self.open_critical_uni(&self.shared.local_control, |buf| self.shared.lock_h3().encode_local_control_stream(buf).map(|_| ()), None, b"control stream write failed").await?
        };
        let _ = self.open_critical_uni(&self.shared.local_qpack_encoder, |buf| UniStreamType::QpackEncoder.encode(buf).map(|_| ()), None, b"QPACK critical stream write failed").await?;
        self.shared.qpack_encoder_pending.store(false, Ordering::Release);
        let dec_extra = self.shared.lock_h3().take_decoder_stream_bytes();
        let _ = self
            .open_critical_uni(&self.shared.local_qpack_decoder, |buf| UniStreamType::QpackDecoder.encode(buf).map(|_| ()), (!dec_extra.is_empty()).then_some(dec_extra), b"QPACK critical stream write failed")
            .await?;
        if !self.shared.lock_h3().has_decoder_stream_bytes() {
            self.shared.qpack_decoder_pending.store(false, Ordering::Release);
        }
        self.shared.local_critical_opened.store(true, Ordering::Release);
        Ok(ctrl_id)
    }
    async fn classify_uni_stream(&self, mut recv: quinn::RecvStream, timeout: Option<Duration>) -> Result<Option<QuinnH3UniStream>, QuinnH3Error> {
        let (stream_id, mut buf, mut tmp) = (u64::from(recv.id()), Vec::with_capacity(16), [0u8; UNI_TYPE_READ_BUF_SIZE]);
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
                Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(None) if buf.is_empty() => return Ok(None),
                Ok(None) => return Err(self.shared.propagate_conn_error(H3Error::FrameError)),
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
            CriticalUniKind::Control => (self.shared.max_frame_payload_size.saturating_add(FRAME_HEADER_OVERHEAD), CONTROL_READ_CHUNK_SIZE, H3Error::FrameTooLarge),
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
                        let (mut res, mut updated_settings, mut ctrl_events) = (Ok(0), None, Vec::new());
                        {
                            let mut h3 = self.shared.lock_h3();
                            while !buf.is_empty() {
                                match h3.feed_control_frame(buf.as_slice()) {
                                    Ok((ev, n)) => {
                                        match ev {
                                            H3Event::Settings(_) => {
                                                let ps = h3.peer_settings();
                                                updated_settings = Some(ps);
                                                ctrl_events.push(QuinnH3ControlEvent::Settings(ps));
                                            }
                                            H3Event::GoAway { id } => ctrl_events.push(QuinnH3ControlEvent::GoAway(id)),
                                            H3Event::Origin { payload } => {
                                                let origins: Vec<Vec<u8>> = crate::H3OriginIter::new(payload).filter_map(|r| r.ok().map(|o| o.to_vec())).collect();
                                                ctrl_events.push(QuinnH3ControlEvent::Origin(origins));
                                            }
                                            H3Event::PriorityUpdate { is_push, element_id, priority_field_value } => {
                                                ctrl_events.push(QuinnH3ControlEvent::PriorityUpdate { is_push, element_id, priority_field_value: priority_field_value.to_vec() });
                                            }
                                            _ => {}
                                        }
                                        buf.consume(n);
                                    }
                                    Err(H3Error::Incomplete) => break,
                                    Err(err) => {
                                        res = Err(err);
                                        break;
                                    }
                                }
                            }
                        }
                        if let Some(settings) = updated_settings {
                            if let Some((cache, origin)) = lock_mutex(&self.shared.zero_rtt_cache).as_ref() {
                                cache.insert(origin.clone(), settings);
                            }
                            self.shared.peer_settings_notify.notify_waiters();
                        }
                        for cev in ctrl_events {
                            let _ = self.shared.control_events_tx.try_send(cev);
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
                                        Ok(ev) => unblocked.extend(map_h3_event(ev, &h3).map(|f| (bsid, Ok(f)))),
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
                        if let Ok(n) = res {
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
            bail_if!(buf.len() > max_buf, self.shared.propagate_conn_error(overflow_err));
            match recv.read(&mut tmp).await {
                Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(None) => {
                    let res = self.shared.lock_h3().close_uni_stream(stream_id);
                    return res.map_err(|err| self.shared.propagate_conn_error(err));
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
    /// Continuously accepts peer unidirectional streams and spawns background tasks to classify and drive the peer's Control, QPACK encoder, and QPACK decoder streams until the connection closes.
    ///
    /// Incoming stream type varint reads execute concurrently under a bounded concurrency cap with an idle read timeout so stalled peer streams cannot head-of-line block critical streams. Per RFC 9114 §6.2,
    /// unknown/GREASE unidirectional streams are stopped cleanly with `H3_NO_ERROR`, and per-stream resets or empty closes before a stream type varint are treated as non-fatal per-stream events.
    pub async fn drive_uni_streams(&self) -> Result<(), QuinnH3Error> {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UNI_CLASSIFIERS));
        let (err_tx, mut err_rx) = mpsc::channel::<QuinnH3Error>(4);
        loop {
            let recv = tokio::select! {
                biased;
                Some(err) = err_rx.recv() => return Err(err),
                accepted = self.shared.quic.accept_uni() => match accepted {
                    Ok(recv) => recv,
                    Err(err) => {
                        if let Ok(crit_err) = err_rx.try_recv() {
                            return Err(crit_err);
                        }
                        return if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) };
                    }
                }
            };
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else { return Ok(()) };
            let conn = self.clone();
            let err_tx = err_tx.clone();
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
                                let bound = match Self::read_varint_with_timeout(&mut recv, &mut buffered).await {
                                    Ok((sid, used)) => conn.shared.bind_wt_stream_with_wait(stream_id, sid, true).await.map(|()| (sid, used)),
                                    Err(err) => Err(err),
                                };
                                return match bound {
                                    Ok((session_id, used)) => conn.shared.enqueue_wt_uni(QuinnH3WebTransportUniStream::new(Arc::clone(&conn.shared), stream_id, session_id, recv, cursor_from_vec_offset(buffered, used))),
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
                    Ok(None) => {}
                    Err(err) if !matches!(&err, QuinnH3Error::Connection(e) if is_clean_close(e)) => {
                        let _ = err_tx.try_send(err);
                    }
                    Err(_) => {}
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
                    let Ok(permit) = Arc::clone(&sem).acquire_owned().await else { break };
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
        if !self.shared.local_enable_webtransport {
            self.dispatch_h3_bidi(QuinnH3BidiStream::new(Arc::clone(&self.shared), send, recv));
            return;
        }
        let (stream_id, mut buf, mut tmp, mut eof) = (u64::from(recv.id()), Vec::with_capacity(64), [0u8; 512], false);
        let mut wt_ty_len: Option<usize> = None;
        let wt_parsed = loop {
            if !buf.is_empty() {
                if wt_ty_len.is_none() {
                    match decode_varint(&buf) {
                        Ok((BIDI_STREAM_WEBTRANSPORT, n)) => wt_ty_len = Some(n),
                        Ok(_) => break None,
                        Err(H3Error::Incomplete) if !eof && buf.len() < 8 => {}
                        Err(_) => break None,
                    }
                }
                if let Some(ty_len) = wt_ty_len {
                    match decode_varint(&buf[ty_len..]) {
                        Ok((sid, n)) => break Some(Ok((sid, ty_len + n))),
                        Err(H3Error::Incomplete) if !eof && buf.len() < ty_len + 8 => {}
                        Err(err) => break Some(Err(err)),
                    }
                }
            }
            match read_bidi_prefix_chunk(&mut recv, &mut buf, &mut tmp).await {
                Ok(false) => {}
                Ok(true) => {
                    eof = true;
                    break wt_ty_len.map(|_| Err(H3Error::Incomplete));
                }
                Err(()) => {
                    abort_bidi_pair(&mut send, &mut recv, H3ErrorCode::RequestRejected);
                    return;
                }
            }
        };
        match wt_parsed {
            Some(Ok((session_id, used))) => match self.shared.bind_wt_stream_with_wait(stream_id, session_id, false).await {
                Ok(()) => self.shared.enqueue_wt_bidi(QuinnH3WebTransportBidiStream::new(Arc::clone(&self.shared), stream_id, session_id, send, recv, cursor_from_vec_offset(buf, used), eof)),
                Err(err) => abort_bidi_pair(&mut send, &mut recv, err.h3_error_code()),
            },
            Some(Err(err)) => abort_bidi_pair(&mut send, &mut recv, err.h3_error_code()),
            None => self.dispatch_h3_bidi(QuinnH3BidiStream::with_buffered(Arc::clone(&self.shared), send, recv, cursor_from_vec_offset(buf, 0), eof)),
        }
    }
    /// Accepts an incoming peer-initiated bidirectional HTTP/3 request stream, using a zero-spawn direct `quinn::Connection::accept_bi` fast path when WebTransport is disabled and demuxing
    /// concurrently from WebTransport bidirectional streams when enabled.
    pub async fn accept_request_stream(&self) -> Result<QuinnH3BidiStream, QuinnH3Error> {
        if !self.shared.bidi_demux_started.load(Ordering::Acquire) && !self.shared.local_enable_webtransport {
            let (send, recv) = self.shared.quic.accept_bi().await?;
            return Ok(QuinnH3BidiStream::new(Arc::clone(&self.shared), send, recv));
        }
        self.accept_demuxed_bidi(&self.shared.h3_bidi_rx).await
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
    async fn accept_wt_for_session<T>(&self, session_id: u64, map_fn: impl FnOnce(&mut WtSessionDemux) -> &mut HashMap<u64, WtSessionQueue<T>>) -> Result<Option<T>, QuinnH3Error> {
        let rx = {
            let mut demux = self.shared.lock_demux();
            let (closed, cap, max_sessions) = (demux.closed, demux.wt_cap, demux.max_sessions);
            let map = map_fn(&mut demux);
            if let Some(q) = map.get(&session_id) {
                Arc::clone(&q.rx)
            } else {
                ret_if!(closed || self.shared.lock_h3().is_webtransport_session_closed(session_id), Ok(None));
                Arc::clone(&WtSessionDemux::get_or_create(map, session_id, cap, max_sessions, &self.shared.h3).ok_or(QuinnH3Error::H3(H3Error::MaxConcurrentStreamsExceeded))?.rx)
            }
        };
        Self::map_clean_close_opt(self.recv_or_closed(&rx).await.map_err(QuinnH3Error::Connection))
    }
    async fn accept_wt_any<T>(&self, notify: &Notify, select_fn: impl Fn(&mut WtSessionDemux) -> (&mut HashMap<u64, WtSessionQueue<T>>, &mut VecDeque<u64>)) -> Result<Option<T>, QuinnH3Error> {
        Self::map_clean_close_opt(
            self.shared
                .wait_notify_or_closed(notify, || {
                    let mut demux = self.shared.lock_demux();
                    let closed = demux.closed;
                    let (map, ready) = select_fn(&mut demux);
                    for _ in 0..ready.len() {
                        let Some(sid) = ready.pop_front() else { break };
                        let Some(q) = map.get_mut(&sid) else { continue };
                        let Ok(mut guard) = q.rx.try_lock() else {
                            ready.push_back(sid);
                            continue;
                        };
                        if let Ok(stream) = guard.try_recv() {
                            if q.tx.capacity() < q.tx.max_capacity() {
                                ready.push_back(sid);
                            } else {
                                q.queued = false;
                            }
                            return ControlFlow::Break(Ok(Some(stream)));
                        }
                        q.queued = false;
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
            => accept_webtransport_uni_for_session(s, session_id: u64) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> = s.accept_wt_for_session(session_id, |d| &mut d.uni).await;
        "Accepts the next incoming peer-initiated WebTransport bidirectional stream belonging to `session_id`."
            => accept_webtransport_bidi_for_session(s, session_id: u64) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = { s.ensure_bidi_demuxer();
            s.accept_wt_for_session(session_id, |d| &mut d.bidi).await?.ok_or(QuinnH3Error::ClosedStream) };
        "Accepts the next incoming WebTransport datagram belonging to `session_id`."
            => accept_webtransport_datagram_for_session(s, session_id: u64) -> Result<Option<Vec<u8>>, QuinnH3Error> = s.accept_wt_for_session(session_id, |d| &mut d.dgrams).await.map(|o| o.map(|b| b.to_vec()));
        "Accepts the next incoming peer-initiated WebTransport datagram across active sessions."
            => accept_webtransport_datagram(s) -> Result<Option<Vec<u8>>, QuinnH3Error> = s.accept_wt_any(&s.shared.wt_dgram_any_notify, |d| (&mut d.dgrams, &mut d.dgram_ready)).await.map(|o| o.map(|b| b.to_vec()));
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
            => open_request_stream(s) -> Result<QuinnH3BidiStream, QuinnH3Error> = { let (send, recv) = s.shared.quic.open_bi().await?; Ok(QuinnH3BidiStream::new(Arc::clone(&s.shared), send, recv)) };
        "Opens a client-initiated MASQUE RFC 9298 `connect-udp` Extended CONNECT stream."
            => open_connect_udp(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3BidiStream, QuinnH3Error> = { let mut st = s.open_request_stream().await?;
            st.send_request(&connect_udp_request_headers(authority, path), false).await?; Ok(st) };
        "Opens a client-initiated MASQUE RFC 9484 `connect-ip` Extended CONNECT stream."
            => open_connect_ip(s, authority: &[u8], path: &[u8]) -> Result<QuinnH3BidiStream, QuinnH3Error> = { let mut st = s.open_request_stream().await?;
            st.send_request(&connect_ip_request_headers(authority, path), false).await?; Ok(st) };
    }
    async fn wait_or_precheck_wt(&self, session_id: u64, metric: WtFcMetric, wait_fc: bool) -> Result<(), QuinnH3Error> {
        self.shared
            .wait_wt_peer_fc(session_id, metric, |h3| {
                if !wait_fc {
                    Some(h3.check_wt_peer_fc(session_id, metric, 1).map_err(QuinnH3Error::H3))
                } else {
                    h3.wt_peer_available_fc(session_id, metric).is_none_or(|avail| avail > 0).then_some(Ok(()))
                }
            })
            .await
    }
    quinn_fwd! {
        @priv_ref
        wt_local_stream_id(s, idx: u64, is_uni: bool) -> Result<u64, QuinnH3Error> = {
            let low = u64::from(s.role() != H3Role::Client) | (u64::from(is_uni) << 1);
            idx.checked_mul(4).and_then(|v| v.checked_add(low)).ok_or(QuinnH3Error::H3(H3Error::IdError))
        };
        dgram_mtu_if_ready(s, stream_id: u64) -> Option<usize> = ((stream_id & 0x03) == 0 && stream_id <= MAX_VARINT && s.shared.lock_h3().h3_datagram_enabled()).then(|| s.shared.quic.max_datagram_size()).flatten();
    }
    quinn_fwd! {
        @priv_aref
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
    }
    async fn init_wt_outbound_stream(&self, session_id: u64, is_uni: bool, wait_fc: bool, send: &mut quinn::SendStream, recv: Option<&mut quinn::RecvStream>) -> Result<u64, QuinnH3Error> {
        let stream_id = self.wt_local_stream_id(send.id().index(), is_uni)?;
        let mut hdr_buf = [0u8; 16];
        let (hdr_len, metric) = {
            let mut sink = SliceSink::new(&mut hdr_buf);
            if is_uni {
                (encode_webtransport_uni_header(session_id, &mut sink)?, WtFcMetric::Uni)
            } else {
                (encode_webtransport_bidi_header(session_id, &mut sink)?, WtFcMetric::Bidi)
            }
        };
        let reg_res = self
            .shared
            .wait_wt_peer_fc(session_id, metric, |h3| match h3.check_wt_peer_fc(session_id, metric, 1) {
                Err(H3Error::MaxConcurrentStreamsExceeded) if wait_fc => None,
                Err(err) => Some(Err(QuinnH3Error::H3(err))),
                Ok(()) => {
                    h3.record_wt_peer_fc(session_id, metric, 1);
                    if is_uni {
                        h3.register_wt_out_uni_stream(stream_id, session_id)
                    } else {
                        h3.register_wt_bidi_stream(stream_id, session_id)
                    };
                    Some(Ok(()))
                }
            })
            .await;
        if let Err(err) = reg_res {
            let code = if let QuinnH3Error::H3(e) = &err { e.h3_error_code() } else { H3ErrorCode::RequestCancelled };
            if let Some(r) = recv {
                abort_bidi_pair(send, r, code)
            } else {
                let _ = send.reset(QuinnH3Shared::varint(code.as_u64()));
            }
            return Err(err);
        }
        let mut guard = WtOutboundSetupGuard { shared: &self.shared, stream_id, session_id, is_uni, metric, armed: true };
        send.write_all(&hdr_buf[..hdr_len]).await?;
        guard.armed = false;
        Ok(stream_id)
    }
    fn send_dgram_common(&self, stream_id: u64, inner_len: usize, encode: impl FnOnce(&mut Vec<u8>) -> Result<usize, H3Error>) -> Result<(), QuinnH3Error> {
        bail_if!((stream_id & 0x03) != 0 || stream_id > MAX_VARINT, QuinnH3Error::H3(H3Error::IdError));
        let qid_len = self.shared.lock_h3().validate_outbound_datagram(stream_id, inner_len, self.shared.quic.max_datagram_size())?;
        let mut wire = Vec::with_capacity(qid_len.saturating_add(inner_len));
        encode(&mut wire)?;
        self.shared.quic.send_datagram(Bytes::from(wire))?;
        Ok(())
    }
    quinn_fwd! {
        @ref
        "Returns the maximum RFC 9297 HTTP/3 datagram payload size in bytes currently writable for client-initiated bidirectional `stream_id`."
            => max_datagram_payload_size(s, stream_id: u64) -> Option<usize> = h3_max_datagram_payload_size(s.dgram_mtu_if_ready(stream_id)?, stream_id);
        "Encodes and sends an RFC 9297 HTTP/3 datagram associated with client-initiated bidirectional `stream_id`."
            => send_datagram(s, stream_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error> = s.send_dgram_common(stream_id, payload.len(), |w| encode_h3_datagram(stream_id, payload, w));
        "Returns the maximum MASQUE datagram payload size in bytes currently writable for `stream_id` and `context_id`."
            => max_masque_datagram_payload_size(s, stream_id: u64, context_id: u64) -> Option<usize> = masque_max_datagram_payload_size(s.dgram_mtu_if_ready(stream_id)?, stream_id, context_id);
        "Encodes and sends an RFC 9298 / RFC 9484 MASQUE HTTP/3 datagram with `context_id` on client-initiated bidirectional `stream_id`."
            => send_masque_datagram(s, stream_id: u64, context_id: u64, payload: &[u8]) -> Result<(), QuinnH3Error> = {
                let inner_len = varint_len(context_id).ok_or(H3Error::VarIntOverflow)?.checked_add(payload.len()).ok_or(H3Error::FrameTooLarge)?;
                s.send_dgram_common(stream_id, inner_len, |w| encode_h3_masque_datagram(stream_id, context_id, payload, w))
            };
    }
    quinn_fwd! {
        @aref "Receives and validates the next RFC 9297 HTTP/3 datagram, returning `(stream_id, payload)`."
            => recv_datagram(s) -> Result<(u64, Vec<u8>), QuinnH3Error> = s.recv_datagram_bytes().await.map(|(sid, p)| (sid, p.to_vec()));
    }
    async fn recv_datagram_bytes(&self) -> Result<(u64, Bytes), QuinnH3Error> {
        bail_if!(!self.shared.lock_h3().h3_datagram_enabled(), QuinnH3Error::H3(H3Error::SettingsError));
        loop {
            let raw = self.shared.quic.read_datagram().await?;
            bail_if!(raw.len() > self.shared.max_frame_payload_size, self.shared.propagate_conn_error(H3Error::FrameTooLarge));
            let err = match self.shared.lock_h3().feed_datagram(&raw) {
                Ok(H3Event::Datagram { stream_id, payload }) => return Ok((stream_id, raw.slice(raw.len() - payload.len()..))),
                Ok(H3Event::DatagramDropped { .. }) => continue,
                Ok(_) => H3Error::FrameError,
                Err(err) => err,
            };
            return Err(self.shared.propagate_conn_error(err));
        }
    }
    fn ensure_datagram_demuxer(&self) {
        if !self.shared.dgram_demux_started.load(Ordering::Acquire)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let conn = self.clone();
            handle.spawn(async move {
                let _ = conn.drive_datagrams().await;
            });
        }
    }
    fn dispatch_raw_datagram(&self, raw: Bytes) -> Result<(), QuinnH3Error> {
        bail_if!(raw.len() > self.shared.max_frame_payload_size, self.shared.propagate_conn_error(H3Error::FrameTooLarge));
        let (stream_id, payload) = match self.shared.lock_h3().feed_datagram(&raw) {
            Ok(H3Event::Datagram { stream_id, payload }) => (stream_id, raw.slice(raw.len() - payload.len()..)),
            Ok(H3Event::DatagramDropped { .. }) => return Ok(()),
            Ok(_) => return Err(self.shared.propagate_conn_error(H3Error::FrameError)),
            Err(err) if !err.is_connection_error() => return Ok(()),
            Err(err) => return Err(self.shared.propagate_conn_error(err)),
        };
        let masque_tx = self.shared.lock_demux().masque_tunnels.get(&stream_id).cloned();
        if let Some(tx) = masque_tx {
            if let Ok((context_id, inner)) = decode_masque_dgram_bytes(payload) {
                let _ = tx.try_send((context_id, inner));
            }
        } else if self.shared.lock_h3().is_webtransport_session(stream_id) {
            self.shared.enqueue_wt_datagram(stream_id, payload);
        }
        Ok(())
    }
    /// Continuously receives incoming HTTP/3 datagrams in a single unified loop and demuxes them to both registered
    /// [`QuinnH3MasqueTunnel`] channels and active WebTransport session queues without racing multiple readers.
    ///
    /// Safe to spawn before peer `SETTINGS` arrives: early datagrams are boundedly buffered until `SETTINGS` is processed.
    pub async fn drive_datagrams(&self) -> Result<(), QuinnH3Error> {
        if self.shared.dgram_demux_started.swap(true, Ordering::AcqRel) {
            tokio::select! {
                _ = self.shared.quic.closed() => {}
                () = self.shared.dgram_demux_done.notified() => {}
            }
            return Ok(());
        }
        struct DgramDemuxReset<'a>(&'a QuinnH3Shared);
        quinn_fwd!(@drop DgramDemuxReset<'_>, s => { s.0.dgram_demux_started.store(false, Ordering::Release); s.0.dgram_demux_done.notify_waiters(); };);
        let _reset = DgramDemuxReset(&self.shared);
        let mut early: VecDeque<Bytes> = VecDeque::new();
        loop {
            let notified = self.shared.peer_settings_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.shared.lock_h3().peer_settings_received() {
                break;
            }
            tokio::select! {
                () = notified => {}
                res = self.shared.quic.read_datagram() => match res {
                    Ok(raw) => {
                        if raw.len() <= self.shared.max_frame_payload_size && early.len() < MAX_EARLY_DATAGRAMS {
                            early.push_back(raw);
                        }
                    }
                    Err(err) if is_clean_close(&err) => return Ok(()),
                    Err(err) => return Err(QuinnH3Error::Connection(err)),
                },
                err = self.shared.quic.closed() => {
                    return if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) };
                }
            }
        }
        if !self.shared.lock_h3().h3_datagram_enabled() {
            bail_if!(!early.is_empty(), self.shared.propagate_conn_error(H3Error::SettingsError));
            let err = self.shared.quic.closed().await;
            return if is_clean_close(&err) { Ok(()) } else { Err(QuinnH3Error::Connection(err)) };
        }
        while let Some(raw) = early.pop_front() {
            self.dispatch_raw_datagram(raw)?;
        }
        loop {
            match self.shared.quic.read_datagram().await {
                Ok(raw) => self.dispatch_raw_datagram(raw)?,
                Err(err) if is_clean_close(&err) => return Ok(()),
                Err(err) => return Err(QuinnH3Error::Connection(err)),
            }
        }
    }
    /// Opens a client-initiated WebTransport Extended CONNECT session stream with optional `origin` and
    /// `wt-available-protocols` headers, awaits the server's `200 OK` response, and returns a unified [`WebTransportSession`] handle.
    pub async fn open_webtransport_session_with_options(&self, authority: &[u8], path: &[u8], origin: Option<&[u8]>, available_protocols: Option<&[u8]>) -> Result<WebTransportSession, QuinnH3Error> {
        if let Some(orig) = origin {
            marbhttp_header_secure::webtransport::validate_origin_allowlist(Some(orig), core::iter::once(orig)).map_err(|_| QuinnH3Error::H3(H3Error::InvalidHeaderValue))?;
        }
        if let Some(protos) = available_protocols {
            let _ = crate::webtransport::parse_wt_available_protocols(protos)?;
        }
        let mut stream = self.open_request_stream().await?;
        let mut hdrs: [(&[u8], &[u8]); 7] = [(b":method", b"CONNECT"), (b":protocol", b"webtransport"), (b":scheme", b"https"), (b":authority", authority), (b":path", path), (b"", b""), (b"", b"")];
        let mut n = 5usize;
        for (name, val) in [(crate::webtransport::ORIGIN_HEADER, origin), (crate::webtransport::WT_AVAILABLE_PROTOCOLS_HEADER, available_protocols)] {
            if let Some(v) = val {
                hdrs[n] = (name, v);
                n += 1;
            }
        }
        let _ = stream.send_request(&hdrs[..n], false).await?;
        let resp = await_connect_2xx(&mut stream).await?;
        Ok(QuinnH3WebTransportSession { conn: self.clone(), stream, response: Some(resp) })
    }
    /// Validates a server-received WebTransport Extended CONNECT request against optional `allowed_origins` and
    /// `supported_protocols`, sends `200 OK` (including negotiated `wt-protocol` if matched), and returns a [`WebTransportSession`].
    pub async fn negotiate_webtransport_session(
        &self, mut stream: QuinnH3BidiStream, req: &QuinnH3RequestHeaders, allowed_origins: Option<&[&[u8]]>, supported_protocols: &[&[u8]],
    ) -> Result<WebTransportSession, QuinnH3Error> {
        let reject = if !req.protocol().is_some_and(|p| p == crate::webtransport::PROTOCOL_WEBTRANSPORT || p == b"webtransport-h3") {
            Some(b"400".as_slice())
        } else if allowed_origins.is_some_and(|allowed| {
            marbhttp_header_secure::webtransport::validate_origin_allowlist(req.headers.iter().find(|(k, _)| *k == crate::webtransport::ORIGIN_HEADER).map(|(_, v)| v), allowed.iter().copied()).is_err()
        }) {
            Some(b"403".as_slice())
        } else {
            None
        };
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
        Ok(QuinnH3WebTransportSession { conn: self.clone(), stream, response: None })
    }
    fn register_masque_tunnel(&self, stream_id: u64) -> Result<mpsc::Receiver<(u64, Bytes)>, QuinnH3Error> {
        let rx = {
            let mut demux = self.shared.lock_demux();
            bail_if!(demux.closed, QuinnH3Error::ClosedStream);
            bail_if!(!demux.masque_tunnels.contains_key(&stream_id) && demux.masque_tunnels.len() >= demux.max_sessions, QuinnH3Error::H3(H3Error::MaxConcurrentStreamsExceeded));
            let (tx, rx) = mpsc::channel(64);
            demux.masque_tunnels.insert(stream_id, tx);
            rx
        };
        self.ensure_datagram_demuxer();
        Ok(rx)
    }
    async fn encode_and_write_control<F: FnOnce(&mut H3Connection, &mut Vec<u8>) -> Result<(), H3Error>>(&self, encode: F) -> Result<(), QuinnH3Error> {
        let mut guard = self.shared.local_control.lock().await;
        bail_if!(guard.stream.is_none(), QuinnH3Error::ControlStreamNotInitialized);
        self.shared.drain_critical_pending(&mut guard, b"control stream write failed").await?;
        encode(&mut self.shared.lock_h3(), &mut guard.pending)?;
        self.shared.drain_critical_pending(&mut guard, b"control stream write failed").await
    }
}
/// Async bidirectional HTTP/3 stream wrapping a `quinn` `(SendStream, RecvStream)` pair.
pub struct QuinnH3BidiStream {
    send: QuinnH3SendStream,
    recv: QuinnH3RecvStream,
}
quinn_fwd!(@debug QuinnH3BidiStream, s => "stream_id": s.stream_id());
impl QuinnH3BidiStream {
    fn new(shared: Arc<QuinnH3Shared>, send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self::with_buffered(shared, send, recv, CursorBuf::new(), false)
    }
    fn with_buffered(shared: Arc<QuinnH3Shared>, send: quinn::SendStream, recv: quinn::RecvStream, buf: CursorBuf, eof: bool) -> Self {
        shared.active_request_streams.fetch_add(1, Ordering::AcqRel);
        let stream_id = u64::from(send.id());
        let flags = Arc::new(AtomicU8::new(0));
        let early_data = Arc::new(AtomicBool::new(shared.in_0rtt.load(Ordering::Acquire)));
        let shared_send = Arc::new(AsyncMutex::new(RequestSendState::new(send)));
        let wt_fc_send = Arc::downgrade(&shared_send);
        Self {
            send: QuinnH3SendStream { shared: Arc::clone(&shared), stream_id, send: shared_send, flags: Arc::clone(&flags), early_data: Arc::clone(&early_data), last_synced_prio: None },
            recv: QuinnH3RecvStream { shared, stream_id, recv, buf, eof, remaining_data: 0, pending_blocked: 0, pending_frame: None, last_recv_prio: None, flags, early_data, wt_fc_send },
        }
    }
    #[doc = "Splits this bidirectional stream into independent send and receive halves."]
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
    }
    #[doc = "Evaluates `req` against `policy`; if rejected with `425 Too Early`, sends the RFC 8470 §5.2 response with `FIN` automatically and returns the [`EarlyDataDecision`]."]
    pub async fn reject_if_too_early(&mut self, req: &QuinnH3RequestHeaders, received_in_early_data: bool, policy: &EarlyDataPolicy) -> Result<EarlyDataDecision, QuinnH3Error> {
        let decision = req.evaluate_early_data(received_in_early_data, policy);
        if decision.is_rejected() {
            self.send.send_too_early().await?;
        }
        Ok(decision)
    }
    #[doc = "Reads and validates the next HTTP/3 frame from the receive half, returning `Ok(None)` on clean `FIN`."]
    pub async fn recv_frame(&mut self) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> {
        let frame = self.recv.recv_frame().await?;
        if let Some(prio) = self.recv.last_recv_prio.take() {
            self.send.apply_priority(prio);
        } else if matches!(frame, Some(QuinnH3StreamFrame::RequestHeaders(_) | QuinnH3StreamFrame::ResponseHeaders(_))) {
            self.send.sync_priority_from_conn();
        }
        Ok(frame)
    }
}
async fn await_connect_2xx(stream: &mut QuinnH3BidiStream) -> Result<QuinnH3ResponseHeaders, QuinnH3Error> {
    loop {
        match stream.recv_frame().await? {
            Some(QuinnH3StreamFrame::InformationalResponse { .. }) => continue,
            Some(QuinnH3StreamFrame::ResponseHeaders(resp)) if (100..200).contains(&resp.status) => continue,
            Some(QuinnH3StreamFrame::ResponseHeaders(resp)) if (200..300).contains(&resp.status) => return Ok(resp),
            Some(QuinnH3StreamFrame::ResponseHeaders(_)) => return Err(QuinnH3Error::H3(H3Error::RequestRejected)),
            Some(_) => return Err(QuinnH3Error::H3(H3Error::FrameUnexpected)),
            None => return Err(QuinnH3Error::ClosedStream),
        }
    }
}
fn decode_masque_dgram_bytes(raw: Bytes) -> Result<(u64, Bytes), H3Error> {
    let (cid, body) = decode_masque_datagram(&raw)?;
    Ok((cid, raw.slice(raw.len() - body.len()..)))
}
fn decode_masque_dgram_in_place(mut raw: Vec<u8>) -> Result<(u64, Vec<u8>), H3Error> {
    let (cid, off) = {
        let (c, b) = decode_masque_datagram(&raw)?;
        (c, raw.len() - b.len())
    };
    raw.drain(..off);
    Ok((cid, raw))
}
fn queue_pending_parts(st: &mut RequestSendState, parts: &[&[u8]], commit: Option<PendingCapsuleCommit>) {
    st.pending_capsule.clear();
    st.pending_capsule.reserve(parts.iter().map(|p| p.len()).sum());
    parts.iter().for_each(|p| st.pending_capsule.extend_from_slice(p));
    (st.pending_capsule_off, st.pending_commit) = (0, commit);
}
async fn drain_send_buf(stream: &mut quinn::SendStream, buf: &mut Vec<u8>, off: &mut usize) -> Result<bool, QuinnH3Error> {
    let had_pending = *off < buf.len();
    while *off < buf.len() {
        let n = stream.write(&buf[*off..]).await.map_err(QuinnH3Error::Write)?;
        bail_if!(n == 0, QuinnH3Error::ClosedStream);
        *off += n;
    }
    buf.clear();
    *off = 0;
    Ok(had_pending)
}
async fn drain_pending_capsule(shared: &QuinnH3Shared, stream_id: u64, st: &mut RequestSendState) -> Result<bool, QuinnH3Error> {
    if st.pending_capsule_off < st.pending_capsule.len() && shared.qpack_encoder_pending.load(Ordering::Acquire) {
        let mut enc_guard = shared.local_qpack_encoder.lock().await;
        shared.drain_qpack_encoder_locked(&mut enc_guard).await?;
    }
    let wrote = drain_send_buf(&mut st.stream, &mut st.pending_capsule, &mut st.pending_capsule_off).await?;
    if let Some(commit) = st.pending_commit.take() {
        commit.commit(shared, stream_id);
    }
    Ok(wrote)
}
async fn write_capsule_locked(shared: &QuinnH3Shared, stream_id: u64, st: &mut RequestSendState, capsule: &Capsule<'_>, wt_guard: Option<&mut WtFcInFlightGuard<'_>>) -> Result<usize, QuinnH3Error> {
    let _ = drain_pending_capsule(shared, stream_id, st).await?;
    shared.lock_h3().validate_outbound_capsule(stream_id, capsule, true)?;
    let mut hdr = [0u8; 40];
    let (hdr_len, _, payload) = crate::encode_capsule_data_prefix(capsule, &mut hdr)?;
    let total = hdr_len.saturating_add(payload.len());
    queue_pending_parts(st, &[&hdr[..hdr_len], payload], PendingCapsuleCommit::from_capsule(capsule));
    if let Some(guard) = wt_guard {
        guard.pending = None;
    }
    let _ = drain_pending_capsule(shared, stream_id, st).await?;
    Ok(total)
}
async fn write_capsule_on_send(shared: &QuinnH3Shared, stream_id: u64, send: &AsyncMutex<RequestSendState>, capsule: &Capsule<'_>, wt_guard: Option<&mut WtFcInFlightGuard<'_>>) -> Result<usize, QuinnH3Error> {
    let mut st = send.lock().await;
    write_capsule_locked(shared, stream_id, &mut st, capsule, wt_guard).await
}
struct WtFcInFlightGuard<'a> {
    shared: &'a QuinnH3Shared,
    stream_id: u64,
    pending: Option<(bool, WtFcMetric, u64)>,
}
impl Drop for WtFcInFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some((is_blocked, metric, val)) = self.pending.take() {
            self.shared.requeue_wt_fc(self.stream_id, is_blocked, metric, val);
        }
    }
}
async fn flush_wt_fc_for_stream(shared: &QuinnH3Shared, stream_id: u64, send: &AsyncMutex<RequestSendState>) -> Result<bool, QuinnH3Error> {
    let mut sent = {
        let mut st = send.lock().await;
        drain_pending_capsule(shared, stream_id, &mut st).await?
    };
    while let Some((is_blocked, metric, val)) = shared.take_next_wt_fc(stream_id) {
        let cap = wt_fc_capsule(is_blocked, metric, val);
        let mut guard = WtFcInFlightGuard { shared, stream_id, pending: Some((is_blocked, metric, val)) };
        let _ = write_capsule_on_send(shared, stream_id, send, &cap, Some(&mut guard)).await?;
        guard.pending = None;
        sent = true;
    }
    Ok(sent)
}
fn update_stream_flags(flags: &AtomicU8, f: impl Fn(u8) -> u8) -> u8 {
    let mut cur = flags.load(Ordering::Acquire);
    while let Err(next) = flags.compare_exchange_weak(cur, f(cur), Ordering::AcqRel, Ordering::Acquire) {
        cur = next;
    }
    cur
}
fn cleanup_request_stream(shared: &QuinnH3Shared, stream_id: u64, only_if_wt_or_datagram: bool) {
    let close_wt = {
        let mut h3 = shared.lock_h3();
        let is_wt = h3.is_webtransport_session(stream_id);
        if !only_if_wt_or_datagram || is_wt || h3.is_active_datagram_stream(stream_id) {
            h3.reset_request_stream(stream_id);
        }
        is_wt || h3.is_webtransport_session_closed(stream_id)
    };
    if close_wt {
        shared.close_wt_session_queues(stream_id);
    }
    shared.remove_unblock_stream(stream_id);
    if shared.active_request_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
        shared.active_request_notify.notify_waiters();
    }
}
fn mark_half_done(shared: &QuinnH3Shared, stream_id: u64, flags: &AtomicU8, done_bit: u8, peer_bit: u8, remove_unblock: bool) {
    let prev = update_stream_flags(flags, |cur| cur | done_bit | if (cur & peer_bit) != 0 { STREAM_FLAG_CLEANED_UP } else { 0 });
    if (prev & peer_bit) != 0 && (prev & STREAM_FLAG_CLEANED_UP) == 0 {
        cleanup_request_stream(shared, stream_id, true);
    } else if remove_unblock {
        shared.remove_unblock_stream(stream_id);
    }
}
/// Send half of a [`QuinnH3BidiStream`].
pub struct QuinnH3SendStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    send: Arc<AsyncMutex<RequestSendState>>,
    flags: Arc<AtomicU8>,
    early_data: Arc<AtomicBool>,
    last_synced_prio: Option<H3Priority>,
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
    }
    fn on_stop_sending(&self, code: H3ErrorCode) {
        let was_wt = {
            let mut h3 = self.shared.lock_h3();
            let was_wt = h3.is_webtransport_session(self.stream_id);
            h3.on_stream_stop_sending(self.stream_id, code);
            was_wt
        };
        if was_wt {
            self.shared.close_wt_session_queues(self.stream_id);
        }
    }
    async fn drain_locked(&self, st: &mut RequestSendState) -> Result<bool, QuinnH3Error> {
        drain_pending_capsule(&self.shared, self.stream_id, st).await.map_err(|e| self.map_send_err(e))
    }
    async fn send_qpack_wire<F>(&mut self, fin: bool, mut encode: F) -> Result<usize, QuinnH3Error>
    where
        F: FnMut(&mut H3Connection, &mut dyn ByteSink, Option<&mut dyn ByteSink>) -> Result<usize, H3Error>,
    {
        let sid = self.stream_id;
        let mut st = self.send.lock().await;
        let _ = self.drain_locked(&mut st).await?;
        let (wire_len, prio) = {
            let mut enc_guard = self.shared.local_qpack_encoder.lock().await;
            let (wire_buf, enc_buf, prio) = {
                let mut h3 = self.shared.lock_h3();
                let (mut ws, mut es) = (StageBuf::new(0), StageBuf::new(0));
                encode(&mut h3, &mut ws, Some(&mut es))?;
                (ws, es, h3.stream_priority(sid))
            };
            let enc_slice = enc_buf.payload_from(0);
            if !enc_slice.is_empty() {
                enc_guard.pending.extend_from_slice(enc_slice);
                self.shared.qpack_encoder_pending.store(true, Ordering::Release);
            }
            let wire_slice = wire_buf.payload_from(0);
            queue_pending_parts(&mut st, &[wire_slice], None);
            let wire_len = wire_slice.len();
            self.shared.drain_qpack_encoder_locked(&mut enc_guard).await?;
            (wire_len, prio)
        };
        if self.last_synced_prio != Some(prio) && (prio != H3Priority::DEFAULT || self.last_synced_prio.is_some()) {
            let _ = st.stream.set_priority(crate::transport::h3_priority_to_quinn(prio));
            self.last_synced_prio = Some(prio);
        }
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
        "Maps RFC 9218 urgency (`0..=7`) to `quinn` stream priority (`7` highest .. `0` lowest)."
            => set_priority(s, priority: H3Priority) -> Result<(), QuinnH3Error> = {
                let prio = crate::transport::h3_priority_to_quinn(priority);
                try_lock_or_err(&s.send, move |st| st.stream.set_priority(prio))
            };
    }
    quinn_fwd! {
        @priv_mut
        apply_priority(s, prio: H3Priority) = if s.last_synced_prio != Some(prio) && (prio != H3Priority::DEFAULT || s.last_synced_prio.is_some()) { let _ = s.set_priority(prio); s.last_synced_prio = Some(prio); };
        sync_priority_from_conn(s) = { let prio = s.shared.lock_h3().stream_priority(s.stream_id); s.apply_priority(prio); };
    }
    /// Encodes and writes an HTTP/3 `HEADERS` frame, flushing any QPACK encoder stream instructions first.
    pub async fn send_headers(&mut self, headers: &[(&[u8], &[u8])], fin: bool) -> Result<usize, QuinnH3Error> {
        let sid = self.stream_id;
        let written = self
            .send_qpack_wire(fin, |h3, wire, enc| {
                let (n, _, _, merged_prio) = h3.encode_headers_checked(sid, headers, 0, fin, wire, enc)?;
                if let Some(p) = merged_prio {
                    h3.set_stream_priority(sid, p);
                }
                Ok(n)
            })
            .await?;
        self.shared.wt_session_notify.notify_waiters();
        Ok(written)
    }
    /// Encodes and writes an HTTP/3 `DATA` frame without copying `payload` into an intermediate heap buffer, auto-chunking to `max_frame_payload_size` and optionally finishing the stream.
    pub async fn send_data(&mut self, payload: &[u8], fin: bool) -> Result<usize, QuinnH3Error> {
        let (prio, max) = {
            let h3 = self.shared.lock_h3();
            (h3.stream_priority(self.stream_id), h3.check_data_frame_limit()?)
        };
        self.apply_priority(prio);
        if payload.is_empty() {
            let hdr = H3FrameHeaderBuf::encode_data_header(0)?;
            let mut s = self.send.lock().await;
            let _ = self.drain_locked(&mut s).await?;
            queue_pending_parts(&mut s, &[hdr.as_bytes()], None);
            let _ = self.drain_locked(&mut s).await?;
            if fin {
                self.finish_locked(s)?;
            }
            return Ok(hdr.len());
        }
        bail_if!(max == 0, QuinnH3Error::H3(H3Error::FrameTooLarge));
        let (mut s, mut total) = (self.send.lock().await, 0usize);
        let _ = self.drain_locked(&mut s).await?;
        for chunk in payload.chunks(max) {
            let hdr = H3FrameHeaderBuf::encode_data_header(chunk.len() as u64)?;
            queue_pending_parts(&mut s, &[hdr.as_bytes(), chunk], None);
            let _ = self.drain_locked(&mut s).await?;
            total = total.saturating_add(hdr.len().saturating_add(chunk.len()));
        }
        if fin {
            self.finish_locked(s)?;
        }
        Ok(total)
    }
    quinn_fwd! {
        @amut
        "Encodes and writes an HTTP/3 `DATA` frame from a [`Bytes`] payload, auto-chunking to `max_frame_payload_size`."
            => send_data_bytes(s, payload: Bytes, fin: bool) -> Result<usize, QuinnH3Error> = s.send_data(&payload, fin).await;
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
                if fin {
                    s.finish_locked(st)?;
                }
                Ok(total)
            };
    }
    /// Continuously flushes pending `WT_MAX_DATA` / `WT_MAX_STREAMS_*` flow-control replenishment capsules for this WebTransport session stream until the session or connection closes.
    pub async fn drive_wt_flow_control(&mut self) -> Result<(), QuinnH3Error> {
        let shared = Arc::clone(&self.shared);
        loop {
            let notified = shared.wt_max_data_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = self.flush_wt_max_data().await?;
            ret_if!(shared.lock_h3().is_webtransport_session_closed(self.stream_id), Ok(()));
            tokio::select! {
                () = notified => {}
                _ = shared.quic.closed() => return Ok(()),
            }
        }
    }
    async fn send_masque_capsule_wire(&mut self, fin: bool, encode: impl FnMut(&mut dyn ByteSink) -> Result<usize, H3Error>) -> Result<usize, QuinnH3Error> {
        bail_if!(!self.shared.lock_h3().is_extended_connect_stream(self.stream_id), QuinnH3Error::H3(H3Error::FrameUnexpected));
        let wire = crate::masque::encode_masque_wire(encode)?;
        self.send_data(wire.payload_from(0), fin).await
    }
    fn finish_locked(&self, mut st: tokio::sync::MutexGuard<'_, RequestSendState>) -> Result<(), QuinnH3Error> {
        bail_if!(st.pending_capsule_off < st.pending_capsule.len(), QuinnH3Error::H3(H3Error::Incomplete));
        if let Some(commit) = st.pending_commit.take() {
            commit.commit(&self.shared, self.stream_id);
        }
        let res = st.stream.finish().map_err(QuinnH3Error::from);
        drop(st);
        if self.shared.role == H3Role::Server {
            self.shared.lock_h3().clear_active_datagram_stream(self.stream_id);
        }
        self.release_if_recv_done();
        res
    }
    /// Drains any buffered partial frame bytes, commits pending WebTransport session state, and finishes the send stream (`FIN`).
    pub async fn finish_async(&mut self) -> Result<(), QuinnH3Error> {
        let mut st = self.send.lock().await;
        let _ = self.drain_locked(&mut st).await?;
        self.finish_locked(st)
    }
    quinn_fwd! {
        @mut
        "Finishes the send stream (`FIN`). Fails with [`H3Error::Incomplete`] if partial frame bytes remain buffered from a cancelled write." => finish(s) -> Result<(), QuinnH3Error> = {
            let st = s.send.try_lock().map_err(|_| QuinnH3Error::H3(H3Error::Incomplete))?;
            s.finish_locked(st)
        };
        "Resets the send stream with an RFC 9114 [`H3ErrorCode`]." => reset(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = {
            let raw = QuinnH3Shared::varint(code.as_u64());
            let res = try_lock_or_err(&s.send, move |st| {
                st.pending_capsule.clear();
                st.pending_capsule_off = 0;
                st.pending_commit = None;
                st.stream.reset(raw)
            });
            s.on_stop_sending(code);
            s.release_if_recv_done();
            res
        };
    }
}
/// Receive half of a [`QuinnH3BidiStream`].
pub struct QuinnH3RecvStream {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
    recv: quinn::RecvStream,
    buf: CursorBuf,
    eof: bool,
    remaining_data: u64,
    pending_blocked: usize,
    pending_frame: Option<QuinnH3StreamFrame>,
    last_recv_prio: Option<H3Priority>,
    flags: Arc<AtomicU8>,
    early_data: Arc<AtomicBool>,
    wt_fc_send: Weak<AsyncMutex<RequestSendState>>,
}
quinn_fwd!(@debug QuinnH3RecvStream, s => "stream_id": s.stream_id, "buffered_len": s.buf.len(), "eof": s.eof);
impl QuinnH3RecvStream {
    quinn_fwd! {
        @priv_ref mark_recv_done(s) = mark_half_done(&s.shared, s.stream_id, &s.flags, STREAM_FLAG_RECV_DONE, STREAM_FLAG_SEND_DONE, true);
        mark_done_if_frame_fin(s, frame: &QuinnH3StreamFrame) = if frame.is_fin() { s.mark_recv_done(); };
    }
    fn release_stream_state(&self) {
        let prev = update_stream_flags(&self.flags, |cur| {
            let mut next = cur | STREAM_FLAG_RECV_DONE;
            if (cur & STREAM_FLAG_CLEANED_UP) == 0 && ((cur & STREAM_FLAG_RECV_DONE) == 0 || (cur & STREAM_FLAG_SEND_DONE) != 0) {
                next |= STREAM_FLAG_CLEANED_UP;
            }
            next
        });
        if (prev & STREAM_FLAG_CLEANED_UP) == 0 && ((prev & STREAM_FLAG_RECV_DONE) == 0 || (prev & STREAM_FLAG_SEND_DONE) != 0) {
            cleanup_request_stream(&self.shared, self.stream_id, (prev & STREAM_FLAG_RECV_DONE) != 0);
        }
    }
    quinn_fwd! {
        @ref "Returns the numeric QUIC stream ID." => stream_id(s) -> u64 = s.stream_id;
        "Returns `true` if this stream was accepted or received during `0-RTT` early data." => is_early_data(s) -> bool = s.early_data.load(Ordering::Acquire);
    }
    quinn_fwd! {
        @mut
        "Sends `STOP_SENDING` on the receive stream with an RFC 9114 [`H3ErrorCode`]."
            => stop(s, code: H3ErrorCode) -> Result<(), QuinnH3Error> = { let res = s.recv.stop(QuinnH3Shared::varint(code.as_u64())); s.release_stream_state(); res?; Ok(()) };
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
        match self.recv.read_chunk(READ_CHUNK_SIZE, true).await {
            Ok(Some(chunk)) => {
                if self.buf.is_empty() {
                    self.buf = cursor_from_vec_offset(chunk.bytes.into(), 0);
                } else {
                    self.buf.extend_from_slice(&chunk.bytes);
                }
                Ok(())
            }
            Ok(None) => {
                self.eof = true;
                Ok(())
            }
            Err(err) => Err(self.handle_read_err(err).await),
        }
    }
    fn run_h3_recv_step<T>(&mut self, check_wt: bool, mark_done: bool, f: impl FnOnce(&mut H3Connection, &mut bool) -> Result<T, H3Error>) -> Result<(T, bool), QuinnH3Error> {
        let (res, closed_wt) = {
            let mut h3 = self.shared.lock_h3();
            let was_wt = check_wt && h3.is_webtransport_session(self.stream_id);
            let mut closed_wt = false;
            let res = f(&mut h3, &mut closed_wt);
            (res, closed_wt || (was_wt && !h3.is_webtransport_session(self.stream_id)))
        };
        if closed_wt {
            self.shared.close_wt_session_queues(self.stream_id);
        }
        let val = res.map_err(|err| self.handle_h3_error(err))?;
        if mark_done {
            self.mark_recv_done();
        }
        Ok((val, closed_wt))
    }
    fn deliver_data_chunk(&mut self, data: Vec<u8>, is_last: bool, defer_fin: bool) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> {
        let (sid, feed_fin) = (self.stream_id, is_last && !defer_fin);
        self.run_h3_recv_step(feed_fin, feed_fin, |h3, _| h3.feed_request_data_chunk(sid, &data, feed_fin).map(|_| ()))?;
        Ok(Some(QuinnH3StreamFrame::Data { data, fin: is_last }))
    }
    quinn_fwd! {
        @amut "Reads and validates the next HTTP/3 frame from this stream, returning `Ok(None)` on clean `FIN`."
            => recv_frame(s) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> = s.recv_frame_inner(false).await;
    }
    async fn recv_frame_inner(&mut self, defer_fin: bool) -> Result<Option<QuinnH3StreamFrame>, QuinnH3Error> {
        let max_payload = self.shared.max_frame_payload_size;
        let max_buf = max_payload.saturating_add(FRAME_HEADER_OVERHEAD);
        loop {
            if self.pending_frame.is_some() {
                if self.shared.has_pending_qpack_decoder_bytes() {
                    self.shared.flush_qpack_decoder().await?;
                }
                return Ok(self.pending_frame.take());
            }
            if self.shared.qpack_decoder_pending.load(Ordering::Acquire) {
                self.shared.flush_qpack_decoder().await?;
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
                    let is_last = self.eof && take == self.buf.len() && self.remaining_data == take as u64;
                    let data = if take == self.buf.len() { self.buf.take_vec() } else { (self.buf.as_slice()[..take].to_vec(), self.buf.consume(take)).0 };
                    self.remaining_data -= take as u64;
                    return self.deliver_data_chunk(data, is_last, defer_fin);
                }
                bail_if!(self.eof, self.handle_h3_error(H3Error::FrameError));
                match self.recv.read_chunk(self.remaining_data.min(READ_CHUNK_SIZE as u64) as usize, true).await {
                    Ok(Some(chunk)) => {
                        self.remaining_data -= chunk.bytes.len() as u64;
                        return self.deliver_data_chunk(chunk.bytes.into(), false, defer_fin);
                    }
                    Ok(None) => return (self.eof = true, Err(self.handle_h3_error(H3Error::FrameError))).1,
                    Err(err) => return Err(self.handle_read_err(err).await),
                }
            }
            if !self.buf.is_empty() {
                match H3FrameHeader::decode(self.buf.as_slice()) {
                    Ok((hdr, hdr_len)) if hdr.frame_type == H3FrameType::Data => {
                        self.buf.consume(hdr_len);
                        ret_if!(hdr.length == 0, self.deliver_data_chunk(Vec::new(), self.eof && self.buf.is_empty(), defer_fin));
                        self.remaining_data = hdr.length;
                        continue;
                    }
                    Ok((hdr, hdr_len)) => {
                        let total = usize::try_from(hdr.length).ok().and_then(|n| hdr_len.checked_add(n)).ok_or_else(|| self.handle_h3_error(H3Error::FrameTooLarge))?;
                        bail_if!(hdr.length > max_payload as u64, self.handle_h3_error(H3Error::FrameTooLarge));
                        if self.buf.len() >= total {
                            let is_fin = self.eof && total == self.buf.len();
                            let (step, has_dec_bytes, recv_prio, need_wt_close) = {
                                let mut h3 = self.shared.lock_h3();
                                if self.shared.in_0rtt.load(Ordering::Acquire) {
                                    self.early_data.store(true, Ordering::Release);
                                }
                                let was_wt = h3.is_webtransport_session(self.stream_id);
                                let res = h3.feed_request_frame_parsed(self.stream_id, hdr.frame_type, &self.buf.as_slice()[hdr_len..total], is_fin).map(|ev| map_h3_event(ev, &h3));
                                let recv_prio = matches!(res, Ok(Some(QuinnH3StreamFrame::RequestHeaders(_) | QuinnH3StreamFrame::ResponseHeaders(_)))).then(|| h3.stream_priority(self.stream_id));
                                (res, h3.has_decoder_stream_bytes(), recv_prio, was_wt && !h3.is_webtransport_session(self.stream_id))
                            };
                            self.buf.consume(total);
                            if need_wt_close {
                                self.shared.close_wt_session_queues(self.stream_id);
                            }
                            if let Some(p) = recv_prio {
                                self.last_recv_prio = Some(p);
                            }
                            let step = step.map_err(|err| self.handle_h3_error(err))?;
                            if let Some(frame) = step {
                                if matches!(frame, QuinnH3StreamFrame::Blocked) {
                                    self.pending_blocked += 1;
                                } else {
                                    self.mark_done_if_frame_fin(&frame);
                                    if matches!(frame, QuinnH3StreamFrame::ResponseHeaders(_)) {
                                        self.shared.wt_session_notify.notify_waiters();
                                    }
                                    ret_if!(!has_dec_bytes, Ok(Some(frame)));
                                    self.shared.qpack_decoder_pending.store(true, Ordering::Release);
                                    self.pending_frame = Some(frame);
                                    self.shared.flush_qpack_decoder().await?;
                                    return Ok(self.pending_frame.take());
                                }
                            }
                            if has_dec_bytes {
                                self.shared.qpack_decoder_pending.store(true, Ordering::Release);
                                self.shared.flush_qpack_decoder().await?;
                            }
                            continue;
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
                if !defer_fin {
                    self.finish_stream_eof(false)?;
                }
                return Ok(None);
            }
            bail_if!(self.buf.len() > max_buf, self.handle_h3_error(H3Error::FrameTooLarge));
            self.read_into_buf().await?;
        }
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
        let sid = self.stream_id;
        loop {
            match self.recv_frame_inner(true).await? {
                Some(QuinnH3StreamFrame::Data { data, fin }) => {
                    let (mut out, mut notify_fc) = (Vec::new(), false);
                    let ((), closed_wt) = self.run_h3_recv_step(true, fin, |h3, closed_wt| {
                        h3.feed_capsule_data(sid, &data, fin, |ev, _| {
                            if let Some(cap) = map_capsule_event(ev) {
                                notify_fc |= matches!(cap, QuinnH3Capsule::WtMaxData(_) | QuinnH3Capsule::WtMaxStreamsBidi(_) | QuinnH3Capsule::WtMaxStreamsUni(_));
                                *closed_wt |= matches!(cap, QuinnH3Capsule::CloseWebTransportSession { .. });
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
                Some(QuinnH3StreamFrame::ResponseHeaders(resp)) if resp.status >= 300 => {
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
struct MasqueTunnelGuard {
    shared: Arc<QuinnH3Shared>,
    stream_id: u64,
}
quinn_fwd! {
    @drop QuinnH3SendStream, s => if (s.flags.load(Ordering::Acquire) & STREAM_FLAG_SEND_DONE) == 0 { s.release_if_recv_done(); };
    QuinnH3RecvStream, s => s.release_stream_state();
    MasqueTunnelGuard, s => { s.shared.lock_demux().masque_tunnels.remove(&s.stream_id); };
}
struct WtOutboundSetupGuard<'a> {
    shared: &'a QuinnH3Shared,
    stream_id: u64,
    session_id: u64,
    is_uni: bool,
    metric: WtFcMetric,
    armed: bool,
}
quinn_fwd!(@drop WtOutboundSetupGuard<'_>, s => if s.armed {
    {
        let mut h3 = s.shared.lock_h3();
        h3.rollback_wt_peer_fc(s.session_id, s.metric, 1);
        if s.is_uni { h3.release_uni_stream_state(s.stream_id); } else { h3.release_wt_bidi_stream(s.stream_id); }
    }
    s.shared.wt_peer_fc_notify.notify_waiters();
};);
async fn send_masque_packet_inner(conn: &QuinnH3Connection, send: &mut QuinnH3SendStream, context_id: u64, payload: &[u8]) -> Result<bool, QuinnH3Error> {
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
}
fn ingest_masque_capsules(pending: &mut VecDeque<(u64, Bytes)>, ip_session: &mut Option<ConnectIpSession>, caps: Vec<QuinnH3Capsule>) -> Result<(), QuinnH3Error> {
    for cap in caps {
        match cap {
            QuinnH3Capsule::Datagram(raw) => {
                let (cid, body) = decode_masque_dgram_in_place(raw)?;
                pending.push_back((cid, Bytes::from(body)));
            }
            QuinnH3Capsule::Unknown { capsule_type, value } if matches!(capsule_type, CAPSULE_TYPE_ADDRESS_ASSIGN | CAPSULE_TYPE_ADDRESS_REQUEST | CAPSULE_TYPE_ROUTE_ADVERTISEMENT) => {
                if let Some(session) = ip_session.as_mut() {
                    session.apply_raw_capsule(capsule_type, &value)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}
async fn recv_masque_packet_inner(
    recv: &mut QuinnH3RecvStream, dgram_rx: &mut mpsc::Receiver<(u64, Bytes)>, pending_packets: &mut VecDeque<(u64, Bytes)>, ip_session: &mut Option<ConnectIpSession>,
) -> Result<Option<(u64, Bytes)>, QuinnH3Error> {
    loop {
        if let Some(pkt) = pending_packets.pop_front() {
            return Ok(Some(pkt));
        }
        tokio::select! {
            dgram = dgram_rx.recv() => {
                if let Some(pkt) = dgram { return Ok(Some(pkt)); }
                let Some(caps) = recv.recv_capsules().await? else { return Ok(None); };
                ingest_masque_capsules(pending_packets, ip_session, caps)?;
            }
            res = recv.recv_capsules() => match res? {
                Some(caps) => ingest_masque_capsules(pending_packets, ip_session, caps)?,
                None => return Ok(dgram_rx.try_recv().ok()),
            }
        }
    }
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
    /// Receives the next MASQUE `(context_id, payload)` packet as zero-copy [`Bytes`], auto-applying RFC 9484 capsules to [`Self::ip_session`].
    pub async fn recv_packet_bytes(&mut self) -> Result<Option<(u64, Bytes)>, QuinnH3Error> {
        recv_masque_packet_inner(&mut self.recv, &mut self.dgram_rx, &mut self.pending_packets, &mut self.ip_session).await
    }
    /// Receives the next MASQUE `(context_id, payload)` packet from demuxed QUIC datagrams or HTTP `DATAGRAM` capsules, auto-applying RFC 9484 capsules to [`Self::ip_session`].
    pub async fn recv_packet(&mut self) -> Result<Option<(u64, Vec<u8>)>, QuinnH3Error> {
        Ok(self.recv_packet_bytes().await?.map(|(cid, b)| (cid, b.to_vec())))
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
    fn new(conn: QuinnH3Connection, stream: QuinnH3BidiStream, dgram_rx: mpsc::Receiver<(u64, Bytes)>, ip_session: Option<ConnectIpSession>, response: Option<QuinnH3ResponseHeaders>) -> Self {
        let guard = Arc::new(MasqueTunnelGuard { shared: Arc::clone(&conn.shared), stream_id: stream.stream_id() });
        Self { conn, stream, dgram_rx, pending_packets: VecDeque::new(), ip_session, response, guard }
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
    /// Sends a MASQUE packet via QUIC datagram when supported and within MTU, falling back to an HTTP `DATAGRAM` capsule (`Ok(false)`).
    pub async fn send_packet(&mut self, context_id: u64, payload: &[u8]) -> Result<bool, QuinnH3Error> {
        send_masque_packet_inner(&self.conn, &mut self.stream.send, context_id, payload).await
    }
    /// Receives the next MASQUE `(context_id, payload)` packet as zero-copy [`Bytes`], auto-applying RFC 9484 capsules to [`Self::ip_session`].
    pub async fn recv_packet_bytes(&mut self) -> Result<Option<(u64, Bytes)>, QuinnH3Error> {
        recv_masque_packet_inner(&mut self.stream.recv, &mut self.dgram_rx, &mut self.pending_packets, &mut self.ip_session).await
    }
    /// Receives the next MASQUE `(context_id, payload)` packet from demuxed QUIC datagrams or HTTP `DATAGRAM` capsules, auto-applying RFC 9484 capsules to [`Self::ip_session`].
    pub async fn recv_packet(&mut self) -> Result<Option<(u64, Vec<u8>)>, QuinnH3Error> {
        Ok(self.recv_packet_bytes().await?.map(|(cid, b)| (cid, b.to_vec())))
    }
}
/// Unified high-level WebTransport session handle bundling the Extended CONNECT session stream, per-session stream/datagram demuxing, and automatic flow-control capsule management.
pub struct QuinnH3WebTransportSession {
    conn: QuinnH3Connection,
    stream: QuinnH3BidiStream,
    response: Option<QuinnH3ResponseHeaders>,
}
/// Convenience alias for [`QuinnH3WebTransportSession`].
pub type WebTransportSession = QuinnH3WebTransportSession;
quinn_fwd!(@debug QuinnH3WebTransportSession, s => "session_id": s.stream.stream_id());
impl QuinnH3WebTransportSession {
    quinn_fwd! {
        @ref "Returns the WebTransport session ID (the Extended CONNECT stream ID)." => session_id(s) -> u64 = s.stream.stream_id();
        "Returns a shared reference to the parent [`QuinnH3Connection`]." => connection(s) -> &QuinnH3Connection = &s.conn;
        "Returns a shared reference to the underlying Extended CONNECT [`QuinnH3BidiStream`]." => stream(s) -> &QuinnH3BidiStream = &s.stream;
        "Returns the server `2xx` Extended CONNECT response headers, if opened by a client." => response(s) -> Option<&QuinnH3ResponseHeaders> = s.response.as_ref();
        "Returns the negotiated `wt-protocol` response header value, if any." => negotiated_protocol(s) -> Option<&[u8]>
            = s.response.as_ref().and_then(|r| r.headers.iter().find(|(k, _)| *k == crate::webtransport::WT_PROTOCOL_HEADER).map(|(_, v)| v));
        "Returns the maximum RFC 9297 datagram payload size writable on this session." => max_datagram_payload_size(s) -> Option<usize> = s.conn.max_datagram_payload_size(s.stream.stream_id());
        "Encodes and sends a WebTransport HTTP/3 datagram on this session." => send_datagram(s, payload: &[u8]) -> Result<(), QuinnH3Error> = s.conn.send_webtransport_datagram(s.stream.stream_id(), payload);
    }
    quinn_fwd! {
        @mut "Returns a mutable reference to the underlying Extended CONNECT [`QuinnH3BidiStream`]." => stream_mut(s) -> &mut QuinnH3BidiStream = &mut s.stream;
    }
    #[doc = "Consumes this session handle and returns the underlying Extended CONNECT [`QuinnH3BidiStream`]."]
    #[inline]
    pub fn into_stream(self) -> QuinnH3BidiStream {
        self.stream
    }
    quinn_fwd! {
        @aref
        "Opens a locally initiated WebTransport unidirectional stream on this session, waiting if peer credits are exhausted."
            => open_uni(s) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> = s.conn.open_webtransport_uni(s.stream.stream_id()).await;
        "Attempts to open a locally initiated WebTransport unidirectional stream without waiting."
            => try_open_uni(s) -> Result<QuinnH3WebTransportUniSendStream, QuinnH3Error> = s.conn.try_open_webtransport_uni(s.stream.stream_id()).await;
        "Opens a locally initiated WebTransport bidirectional stream on this session, waiting if peer credits are exhausted."
            => open_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.conn.open_webtransport_bidi(s.stream.stream_id()).await;
        "Attempts to open a locally initiated WebTransport bidirectional stream without waiting."
            => try_open_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.conn.try_open_webtransport_bidi(s.stream.stream_id()).await;
        "Accepts the next peer-initiated WebTransport unidirectional stream belonging to this session."
            => accept_uni(s) -> Result<Option<QuinnH3WebTransportUniStream>, QuinnH3Error> = s.conn.accept_webtransport_uni_for_session(s.stream.stream_id()).await;
        "Accepts the next peer-initiated WebTransport bidirectional stream belonging to this session."
            => accept_bidi(s) -> Result<QuinnH3WebTransportBidiStream, QuinnH3Error> = s.conn.accept_webtransport_bidi_for_session(s.stream.stream_id()).await;
        "Receives the next WebTransport datagram belonging to this session from its bounded per-session demux queue."
            => recv_datagram(s) -> Result<Option<Vec<u8>>, QuinnH3Error> = s.conn.accept_webtransport_datagram_for_session(s.stream.stream_id()).await;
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
    /// Pool admission, capacity, or draining error from [`ConnectionPool`].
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
    in_flight: HashMap<PoolKey, Arc<Notify>>,
    epoch: std::time::Instant,
}
impl QuinnH3PoolInner {
    quinn_fwd!(@priv_ref now_secs(s) -> u64 = s.epoch.elapsed().as_secs(););
}
struct H3DialGuard<'a> {
    inner: &'a Mutex<QuinnH3PoolInner>,
    key: &'a PoolKey,
    armed: bool,
}
quinn_fwd!(@drop H3DialGuard<'_>, s => if s.armed {
    let notify = { let mut g = lock_mutex(s.inner); g.pool.cancel_dial(s.key); g.in_flight.remove(s.key) };
    if let Some(n) = notify { n.notify_waiters(); }
};);
/// Async HTTP/3 client connection pool wrapping [`marbhttp_header_secure::pool::ConnectionPool`]
/// (O(1) singleflight dial coalescing, multiplexed stream accounting, and QUIC/GOAWAY liveness checks)
/// and [`marbhttp_header_secure::altsvc::AltSvcCache`] RFC 7838 discovery and failure backoff.
pub struct QuinnH3ClientPool {
    inner: Mutex<QuinnH3PoolInner>,
}
impl QuinnH3ClientPool {
    quinn_fwd! {
        @fn "Creates a new [`QuinnH3ClientPool`] with the given pool and `Alt-Svc` cache configurations."
            => new(pool_config: PoolConfig, alt_svc_config: AltSvcCacheConfig) -> Self
            = Self { inner: Mutex::new(QuinnH3PoolInner { pool: ConnectionPool::new(pool_config), alt_svc: AltSvcCache::new(alt_svc_config), in_flight: HashMap::new(), epoch: std::time::Instant::now() }) };
    }
    quinn_fwd! {
        @ref
        "Ingests an RFC 7838 `Alt-Svc` header value for `origin`."
            => record_alt_svc(s, origin: &OriginKey, raw_header: &[u8]) -> Result<(), AltSvcError>
            = { let mut g = lock_mutex(&s.inner); let now = g.now_secs(); g.alt_svc.ingest_header(origin, raw_header, now) };
        "Records a QUIC/H3 dial failure for an `Alt-Svc` target, applying exponential backoff and returning the cooldown timestamp."
            => report_alt_svc_failure(s, origin: &OriginKey, failed_key: &PoolKey) -> u64
            = { let mut g = lock_mutex(&s.inner); let now = g.now_secs(); let QuinnH3PoolInner { pool, alt_svc, .. } = &mut *g; pool.report_alt_svc_failure(origin, failed_key, alt_svc, now) };
        "Releases one active stream slot on multiplexed connection `id`."
            => release_stream(s, id: MuxConnId) -> () = { let mut g = lock_mutex(&s.inner); let now = g.now_secs(); let _ = g.pool.release_mux_stream(id, now); };
        "Marks connection `id` as draining upon receiving `GOAWAY`, returning it if no streams remain active."
            => mark_goaway(s, id: MuxConnId) -> Option<QuinnH3Connection> = lock_mutex(&s.inner).pool.mark_mux_goaway(id);
        "Evicts expired idle connections and returns them for clean closure."
            => evict_expired(s) -> Vec<QuinnH3Connection> = { let mut g = lock_mutex(&s.inner); let now = g.now_secs(); g.pool.evict_expired(now) };
        "Returns a snapshot of multiplexed connection pool statistics."
            => mux_stats(s) -> MuxPoolStats = lock_mutex(&s.inner).pool.mux_stats();
    }
    /// Selects or acquires a multiplexed connection for `base_key`, consulting `Alt-Svc` upgrades and `ORIGIN` coalescing.
    /// When a new connection is needed, releases the transient dial reservation so callers proceeding to [`Self::acquire_or_dial`] never leak dial slots.
    pub fn select_target(&self, base_key: &PoolKey, preferred_protocols: &[&[u8]]) -> Result<AltSvcPoolDecision, PoolError> {
        let mut g = lock_mutex(&self.inner);
        let now = g.now_secs();
        let QuinnH3PoolInner { pool, alt_svc, .. } = &mut *g;
        let decision = pool.select_and_acquire_mux(base_key, alt_svc, preferred_protocols, now)?;
        if let AltSvcPoolDecision::OriginNeedNew { target_key } | AltSvcPoolDecision::AltSvcNeedNew { target_key, .. } = &decision {
            pool.discard_mux_dial(target_key);
        }
        Ok(decision)
    }
    /// Acquires a stream slot on an alive, non-GOAWAY pooled [`QuinnH3Connection`] for `key`, or coalesces concurrent
    /// callers behind a singleflight async dial with O(1) wakeup and cancellation cleanup.
    pub async fn acquire_or_dial<E, F: FnOnce() -> Fut, Fut: core::future::Future<Output = Result<QuinnH3Connection, E>>>(
        &self, key: &PoolKey, max_streams: usize, dial: F,
    ) -> Result<(MuxConnId, QuinnH3Connection), QuinnH3PoolError<E>> {
        loop {
            let wait_notify: Option<Arc<Notify>> = {
                let mut g = lock_mutex(&self.inner);
                let (now, mut hit_limit) = (g.now_secs(), false);
                match g.pool.acquire_mux_stream_if(key, now, |c| c.quic_connection().close_reason().is_none() && c.peer_goaway_id().is_none()) {
                    Ok(MuxAcquireOutcome::Reused { id, .. }) => {
                        if let Some(conn) = g.pool.mux_conn(id).cloned().filter(|c| c.peer_goaway_id().is_none()) {
                            return Ok((id, conn));
                        }
                        let _ = (g.pool.release_mux_stream(id, now), g.pool.mark_mux_goaway(id));
                    }
                    Ok(MuxAcquireOutcome::NeedNew) => g.pool.discard_mux_dial(key),
                    Err(PoolError::OriginLimitReached) => hit_limit = true,
                    Err(e) => return Err(QuinnH3PoolError::Pool(e)),
                }
                match g.in_flight.get(key).cloned() {
                    Some(n) => Some(n),
                    None => {
                        bail_if!(hit_limit, QuinnH3PoolError::Pool(PoolError::OriginLimitReached));
                        match g.pool.begin_dial(key).map_err(QuinnH3PoolError::Pool)? {
                            DialOutcome::StartDial => (g.in_flight.insert(key.clone(), Arc::new(Notify::new())), None).1,
                            DialOutcome::JoinInFlight { .. } => Some(Arc::clone(g.in_flight.entry(key.clone()).or_insert_with(|| Arc::new(Notify::new())))),
                        }
                    }
                }
            };
            let Some(notify) = wait_notify else { break };
            let mut notified = core::pin::pin!(notify.notified());
            notified.as_mut().enable();
            if lock_mutex(&self.inner).in_flight.get(key).is_some_and(|cur| Arc::ptr_eq(cur, &notify)) {
                notified.await;
            }
        }
        let mut guard = H3DialGuard { inner: &self.inner, key, armed: true };
        let conn = dial().await.map_err(QuinnH3PoolError::Dial)?;
        guard.armed = false;
        let (res, notify) = {
            let mut g = lock_mutex(&self.inner);
            let (now, conn_clone) = (g.now_secs(), conn.clone());
            (g.pool.finish_dial(key, conn, max_streams.max(1), 1, now).map(|out| (out.id, conn_clone)).map_err(|_| QuinnH3PoolError::Pool(PoolError::OriginLimitReached)), g.in_flight.remove(key))
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
        res
    }
}
